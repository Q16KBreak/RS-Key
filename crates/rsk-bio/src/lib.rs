// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! One worker owns the sensor and shares the retry budget across transports.
//! A bound match is still an observation, not a CTAP grant.

#![cfg_attr(not(test), no_std)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use core::num::NonZeroU32;

mod bindings;
mod directory;
mod records;
pub use bindings::{Event, Pending, Receipt};
pub use directory::{MAX_RETRIES, Templates, configured, rename, restore_after_pin, retries};
pub use records::{NAME_MAX, StoreError};

#[cfg(any(test, feature = "fpm583f"))]
pub mod fpm583f;

pub const MAX_TEMPLATES: u16 = 16;
pub const SESSION_MS: u64 = 30_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    Hid(NonZeroU32),
    Ccid,
}

/// A slot reserved by the directory, not the ID suggested by the module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reservation {
    slot: u16,
    generation: NonZeroU32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Inventory,
    Capture { slot: u16, sample: u8 },
    Identify,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reading {
    Inventory(u128),
    Sample { remaining: u8 },
    Saved(u16),
    Match(u16),
    NoMatch,
}

/// A single outstanding operation. A backend must enforce fresh release and
/// reject new work until cancelled wire traffic has drained.
pub trait Sensor {
    type Error;
    fn samples(&self) -> u8;
    fn start(&mut self, command: Command, now_ms: u64, deadline_ms: u64)
    -> Result<(), Self::Error>;
    fn poll(&mut self, now_ms: u64) -> Result<Option<Reading>, Self::Error>;
    fn cancel(&mut self, now_ms: u64);
}

/// A backend offered for CTAP management must acknowledge physical erasure.
/// Removing an already absent slot succeeds, so a torn erase can be retried.
pub trait ManagedSensor: Sensor {
    fn remove(&mut self, slot: u16) -> Result<(), Self::Error>;
    fn clear(&mut self) -> Result<(), Self::Error>;
    /// Optional presence-only input. A failed wait must not try another source.
    fn wait_touch(&mut self) -> Option<Result<(), Self::Error>> {
        None
    }
    /// Queue the final biometric outcome, not a raw match or intermediate sample.
    fn feedback(&mut self, _success: bool) {}
    /// Finish cancelled work and release power only between sessions.
    fn maintain(&mut self, _now_ms: u64) -> Result<(), Self::Error> {
        Ok(())
    }
}

// A worker can lend the service its board-specific sensor without making
// either the transport or the applet generic over that board.
impl<T: Sensor + ?Sized> Sensor for &mut T {
    type Error = T::Error;
    fn samples(&self) -> u8 {
        (**self).samples()
    }
    fn start(
        &mut self,
        command: Command,
        now_ms: u64,
        deadline_ms: u64,
    ) -> Result<(), Self::Error> {
        (**self).start(command, now_ms, deadline_ms)
    }
    fn poll(&mut self, now_ms: u64) -> Result<Option<Reading>, Self::Error> {
        (**self).poll(now_ms)
    }
    fn cancel(&mut self, now_ms: u64) {
        (**self).cancel(now_ms);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error<E> {
    Busy,
    WrongSession,
    Timeout,
    InventoryChanged,
    Unexpected,
    Sensor(E),
    Store(StoreError),
}

#[derive(Debug, PartialEq, Eq)]
enum Observation {
    Inventory { slots: u128, deadline_ms: u64 },
    Conflict(u128),
    Sample { remaining: u8 },
    Stored(Reservation),
    Candidate { slot: u16, generation: NonZeroU32 },
    NoMatch,
}

#[derive(Clone, Copy)]
struct Enrollment {
    reservation: Reservation,
    before: u16,
    sample: u8,
}

#[derive(Clone, Copy)]
enum Step {
    Reconcile,
    Inspect(Enrollment),
    Capture(Enrollment),
    Next(Enrollment),
    Confirm(Enrollment),
    Identify {
        authorized: u16,
        generation: NonZeroU32,
    },
}

struct Session {
    channel: Channel,
    step: Step,
    last_ms: u64,
    deadline_ms: u64,
}

pub struct Service<S> {
    sensor: S,
    session: Option<Session>,
}

impl<S: Sensor> Service<S> {
    pub fn new(sensor: S) -> Self {
        Self {
            sensor,
            session: None,
        }
    }

    /// Power management and draining may borrow the backend between sessions,
    /// never between enrollment samples.
    pub fn idle(&mut self) -> Option<&mut S> {
        self.session.is_none().then_some(&mut self.sensor)
    }

    /// Check availability before reserving a slot or changing persistent state.
    fn prepare(&mut self, now_ms: u64, deadline_ms: u64) -> Result<u64, Error<S::Error>> {
        self.expire(now_ms)?;
        if self.session.is_some() {
            return Err(Error::Busy);
        }
        if now_ms >= deadline_ms {
            return Err(Error::Timeout);
        }
        Ok(deadline_ms.min(now_ms.saturating_add(SESSION_MS)))
    }

    /// The expected inventory excludes the newly reserved slot.
    fn enroll(
        &mut self,
        channel: Channel,
        reservation: Reservation,
        inventory: u16,
        now_ms: u64,
        deadline_ms: u64,
    ) -> Result<(), Error<S::Error>> {
        if reservation.slot >= MAX_TEMPLATES || inventory & (1 << reservation.slot) != 0 {
            return Err(Error::InventoryChanged);
        }
        let enrollment = Enrollment {
            reservation,
            before: inventory,
            sample: 1,
        };
        self.start(
            channel,
            Step::Inspect(enrollment),
            Command::Inventory,
            now_ms,
            deadline_ms,
        )
    }

    /// Use a fresh directory snapshot for each request. A returned candidate
    /// carries its generation so revocation can be checked again at commit.
    fn identify(
        &mut self,
        channel: Channel,
        authorized: u16,
        generation: NonZeroU32,
        now_ms: u64,
        deadline_ms: u64,
    ) -> Result<(), Error<S::Error>> {
        if authorized == 0 {
            return Err(Error::InventoryChanged);
        }
        let deadline_ms = self.prepare(now_ms, deadline_ms)?;
        self.start(
            channel,
            Step::Identify {
                authorized,
                generation,
            },
            Command::Identify,
            now_ms,
            deadline_ms,
        )
    }

    fn start(
        &mut self,
        channel: Channel,
        step: Step,
        command: Command,
        now_ms: u64,
        deadline_ms: u64,
    ) -> Result<(), Error<S::Error>> {
        self.sensor
            .start(command, now_ms, deadline_ms)
            .map_err(Error::Sensor)?;
        self.session = Some(Session {
            channel,
            step,
            last_ms: now_ms,
            deadline_ms,
        });
        Ok(())
    }

    pub fn next_sample(
        &mut self,
        channel: Channel,
        reservation: Reservation,
        now_ms: u64,
        deadline_ms: u64,
    ) -> Result<(), Error<S::Error>> {
        let mut session = self.take(channel, now_ms)?;
        let enrollment = match session.step {
            Step::Next(enrollment) if enrollment.reservation == reservation => enrollment,
            _ => {
                self.session = Some(session);
                return Err(Error::WrongSession);
            }
        };
        if now_ms >= deadline_ms {
            return Err(Error::Timeout);
        }
        session.deadline_ms = deadline_ms.min(now_ms.saturating_add(SESSION_MS));
        self.capture(&mut session, enrollment, now_ms)?;
        self.session = Some(session);
        Ok(())
    }

    fn capture(
        &mut self,
        session: &mut Session,
        enrollment: Enrollment,
        now_ms: u64,
    ) -> Result<(), Error<S::Error>> {
        let command = Command::Capture {
            slot: enrollment.reservation.slot,
            sample: enrollment.sample,
        };
        self.sensor
            .start(command, now_ms, session.deadline_ms)
            .map_err(Error::Sensor)?;
        session.step = Step::Capture(enrollment);
        Ok(())
    }

    /// Called by the worker even when no client returns for another sample.
    pub fn expire(&mut self, now_ms: u64) -> Result<(), Error<S::Error>> {
        if let Some(session) = &mut self.session {
            if now_ms < session.last_ms || now_ms >= session.deadline_ms {
                self.session = None;
                self.sensor.cancel(now_ms);
                return Err(Error::Timeout);
            }
            session.last_ms = now_ms;
        }
        Ok(())
    }

    fn take(&mut self, channel: Channel, now_ms: u64) -> Result<Session, Error<S::Error>> {
        self.expire(now_ms)?;
        self.session
            .take_if(|s| s.channel == channel)
            .ok_or(Error::WrongSession)
    }

    pub fn cancel(&mut self, channel: Channel, now_ms: u64) -> Result<(), Error<S::Error>> {
        self.take(channel, now_ms)?;
        self.sensor.cancel(now_ms);
        Ok(())
    }

    fn poll_sensor(
        &mut self,
        channel: Channel,
        now_ms: u64,
    ) -> Result<Option<Observation>, Error<S::Error>> {
        let mut session = self.take(channel, now_ms)?;
        if matches!(session.step, Step::Next(_)) {
            self.session = Some(session);
            return Err(Error::WrongSession);
        }
        let Some(reading) = self.sensor.poll(now_ms).map_err(Error::Sensor)? else {
            self.session = Some(session);
            return Ok(None);
        };
        let result = match (session.step, reading) {
            (Step::Reconcile, Reading::Inventory(slots)) => {
                return Ok(Some(Observation::Inventory {
                    slots,
                    deadline_ms: session.deadline_ms,
                }));
            }
            (Step::Inspect(enrollment), Reading::Inventory(slots)) => {
                if slots != u128::from(enrollment.before) {
                    return Ok(Some(Observation::Conflict(slots)));
                }
                self.capture(&mut session, enrollment, now_ms)?;
                None
            }
            (Step::Capture(mut enrollment), Reading::Sample { remaining }) => {
                if remaining == 0
                    || self.sensor.samples().checked_sub(enrollment.sample) != Some(remaining)
                {
                    return Err(Error::Unexpected);
                }
                enrollment.sample += 1;
                session.step = Step::Next(enrollment);
                session.deadline_ms = now_ms.saturating_add(SESSION_MS);
                Some(Observation::Sample { remaining })
            }
            (Step::Capture(enrollment), Reading::Saved(slot))
                if slot == enrollment.reservation.slot =>
            {
                self.sensor
                    .start(Command::Inventory, now_ms, session.deadline_ms)
                    .map_err(Error::Sensor)?;
                session.step = Step::Confirm(enrollment);
                None
            }
            (Step::Confirm(enrollment), Reading::Inventory(slots)) => {
                let changed = slots ^ u128::from(enrollment.before);
                if changed != 1 << enrollment.reservation.slot {
                    return Ok(Some(Observation::Conflict(slots)));
                }
                return Ok(Some(Observation::Stored(enrollment.reservation)));
            }
            (
                Step::Identify {
                    authorized,
                    generation,
                },
                Reading::Match(slot),
            ) => {
                let result = if slot < MAX_TEMPLATES && authorized & (1 << slot) != 0 {
                    Observation::Candidate { slot, generation }
                } else {
                    Observation::NoMatch
                };
                return Ok(Some(result));
            }
            (Step::Identify { .. }, Reading::NoMatch) => return Ok(Some(Observation::NoMatch)),
            _ => return Err(Error::Unexpected),
        };
        self.session = Some(session);
        Ok(result)
    }
}

#[cfg(test)]
mod tests;
