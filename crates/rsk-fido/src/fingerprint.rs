// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! The worker lends one reader to both transports. Only FIDO can turn a
//! completed observation into a UV result or publish a pending template.

use core::num::NonZeroU32;
use rsk_bio::{Channel, Error, Event, ManagedSensor, Pending, Service, StoreError};
use rsk_fs::{Fs, Storage};

use crate::{CtapError, Ctx, Rng, clientpin};

#[path = "bio_enrollment.rs"]
mod enrollment;
mod policy;
pub(crate) use enrollment::enroll;

const VERIFY_ATTEMPTS: u8 = 3;
const RETRY_FEEDBACK_MS: u64 = 1_000;

/// Uses the same uptime as the worker's command stamp. Waiting yields to USB;
/// cancellation is scoped to the current job, not the last active HID CID.
pub trait Interaction {
    fn now_ms(&self) -> u64;
    fn cancelled(&self) -> bool;
    fn wait(&self);
    fn set_waiting(&self, _waiting: bool) {}
}

pub struct Reader {
    service: Service<&'static mut dyn ManagedSensor<Error = CtapError>>,
    interaction: &'static dyn Interaction,
    samples: u8,
    pending: Option<(Channel, Pending)>,
    token_channel: u32,
}

impl Reader {
    pub fn new(
        sensor: &'static mut dyn ManagedSensor<Error = CtapError>,
        interaction: &'static dyn Interaction,
    ) -> Self {
        Self {
            samples: sensor.samples(),
            service: Service::new(sensor),
            interaction,
            pending: None,
            token_channel: 0,
        }
    }

    pub(crate) fn abort(&mut self) {
        if let Some((owner, _)) = self.pending.take() {
            // An expired session has already cancelled its backend.
            let _ = self.service.cancel(owner, self.interaction.now_ms());
        }
    }

    pub(crate) fn reset<S: Storage>(&mut self, fs: &mut Fs<S>) -> Result<(), CtapError> {
        self.service.reset(fs).map_err(sensor_error)
    }

    fn feedback(&mut self, success: bool) {
        // An enrollment stays open between samples; only publication is success.
        if let Some(sensor) = self.service.idle() {
            sensor.feedback(success);
        }
    }

    fn retry_feedback(&mut self, now_ms: &mut u64, deadline: u64) -> Result<(), CtapError> {
        self.feedback(false);
        let until = now_ms.saturating_add(RETRY_FEEDBACK_MS);
        // The worker owns the reader, so drive the queued red light here before
        // the next inventory can supersede it. Identification waits for lift.
        while *now_ms < until {
            self.maintain()?;
            self.interaction.wait();
            self.check(now_ms, deadline)?;
        }
        Ok(())
    }

    /// The worker calls this between dispatches; an open enrollment holds power.
    pub fn maintain(&mut self) -> Result<(), CtapError> {
        let now = self.interaction.now_ms();
        if self.service.expire(now).is_err() {
            self.pending = None;
        }
        if let Some(sensor) = self.service.idle() {
            sensor.maintain(now)?;
        }
        Ok(())
    }

    pub(crate) fn wait_touch(&mut self) -> Option<crate::Presence> {
        let Some(sensor) = self.service.idle() else {
            return Some(crate::Presence::Declined);
        };
        Some(match sensor.wait_touch()? {
            Ok(()) => crate::Presence::Confirmed,
            Err(CtapError::KeepAliveCancel) => crate::Presence::Cancelled,
            Err(CtapError::UserActionTimeout) => crate::Presence::Timeout,
            Err(_) => crate::Presence::Declined,
        })
    }

    fn check(&self, now_ms: &mut u64, deadline: u64) -> Result<(), CtapError> {
        let now = self.interaction.now_ms();
        if self.interaction.cancelled() {
            return Err(CtapError::KeepAliveCancel);
        }
        if now < *now_ms || now >= deadline {
            return Err(CtapError::UserActionTimeout);
        }
        *now_ms = now;
        Ok(())
    }

    fn finish<S: Storage>(
        &mut self,
        fs: &mut Fs<S>,
        owner: Channel,
        now_ms: &mut u64,
        deadline: u64,
    ) -> Result<Event, CtapError> {
        self.interaction.set_waiting(true);
        let result = (|| {
            loop {
                self.check(now_ms, deadline)?;
                if let Some(event) = self
                    .service
                    .poll(fs, owner, *now_ms)
                    .map_err(sensor_error)?
                {
                    // Flash and the final UART exchange can outlive the request.
                    self.check(now_ms, deadline)?;
                    return Ok(event);
                }
                self.interaction.wait();
            }
        })();
        self.interaction.set_waiting(false);
        if result.is_err() {
            let _ = self.service.cancel(owner, self.interaction.now_ms());
        }
        result
    }
}

fn channel(cid: u32) -> Channel {
    NonZeroU32::new(cid).map_or(Channel::Ccid, Channel::Hid)
}

pub(super) fn store_error(error: StoreError) -> CtapError {
    match error {
        StoreError::Full => CtapError::KeyStoreFull,
        StoreError::Blocked => CtapError::UvBlocked,
        StoreError::Stale | StoreError::Unconfigured => CtapError::NotAllowed,
        StoreError::Corrupt | StoreError::Isolated => CtapError::IntegrityFailure,
        StoreError::Io => CtapError::Other,
    }
}

fn sensor_error(error: Error<CtapError>) -> CtapError {
    match error {
        Error::Sensor(e) => e,
        Error::Store(e) => store_error(e),
        Error::Timeout => CtapError::UserActionTimeout,
        Error::WrongSession | Error::Busy => CtapError::NotAllowed,
        Error::InventoryChanged | Error::Unexpected => CtapError::IntegrityFailure,
    }
}

pub(crate) fn live_pin<S: Storage, R: Rng>(ctx: &mut Ctx<S, R>) -> Result<(), CtapError> {
    match clientpin::pin_retries_left(ctx.fs) {
        None => Err(CtapError::NotAllowed),
        Some(0) => Err(CtapError::UvBlocked),
        Some(_) if ctx.state.needs_power_cycle => Err(CtapError::UvBlocked),
        Some(_) if clientpin::force_change_pending(ctx) => Err(CtapError::PinPolicyViolation),
        Some(_) => Ok(()),
    }
}

pub(crate) fn check_token_binding<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
) -> Result<(), CtapError> {
    if let crate::uvm::Method::Fingerprint(binding) = ctx.state.paut.uv_method {
        live_pin(ctx)?;
        binding.check(ctx.fs).map_err(store_error)?;
    }
    Ok(())
}

pub(crate) fn verify<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
) -> Result<rsk_bio::Reservation, CtapError> {
    live_pin(ctx)?;
    // A second attempt supersedes the first, even if cancelled or refused.
    if ctx.state.paut.uv_method.is_fingerprint() {
        ctx.state.stop_using_token();
    }
    let owner = channel(ctx.state.channel);
    let reader = ctx
        .state
        .fingerprint
        .as_mut()
        .ok_or(CtapError::NotAllowed)?;
    let deadline = ctx.now_ms.saturating_add(rsk_bio::SESSION_MS);
    let mut attempts = VERIFY_ATTEMPTS;
    let result = loop {
        reader.check(&mut ctx.now_ms, deadline)?;
        // Reconcile and debit the shared budget before every identification.
        reader
            .service
            .verify(owner, ctx.now_ms, deadline)
            .map_err(sensor_error)?;
        match reader.finish(ctx.fs, owner, &mut ctx.now_ms, deadline) {
            Ok(Event::Matched(binding)) => break live_pin(ctx).map(|()| binding),
            Ok(Event::NoMatch) => match rsk_bio::retries(ctx.fs) {
                Ok(Some(0)) => break Err(CtapError::UvBlocked),
                Ok(Some(_)) if attempts > 1 => {
                    attempts -= 1;
                    reader.retry_feedback(&mut ctx.now_ms, deadline)?;
                }
                Ok(Some(_)) => break Err(CtapError::UvInvalid),
                Ok(None) => break Err(CtapError::IntegrityFailure),
                Err(e) => break Err(store_error(e)),
            },
            Ok(_) => break Err(CtapError::IntegrityFailure),
            Err(e) => break Err(e),
        }
    };
    if let Some(reader) = &mut ctx.state.fingerprint {
        reader.feedback(result.is_ok());
    }
    result
}
