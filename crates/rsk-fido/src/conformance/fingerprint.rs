// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::{Authr, assert_ok, field_at, pin_auth};
use crate::CtapError;
use crate::consts::{CTAP_BIO_ENROLLMENT, PUAT_MAX_USAGE_PERIOD_MS};
use crate::fingerprint::{Interaction, Reader};
use crate::state::{PERM_BE, PERM_MC};
use core::cell::Cell;
use rsk_bio::{Command, ManagedSensor, Reading, Sensor};

#[path = "fingerprint_protocol_tests.rs"]
mod protocol;

#[derive(Default)]
struct Clock {
    now: Cell<u64>,
    cancelled: Cell<bool>,
    saved: Cell<bool>,
    cancel_on_save: Cell<bool>,
    waiting: Cell<bool>,
    idle: Cell<bool>,
    feedback: Cell<Option<bool>>,
    no_match: Cell<bool>,
}

impl Interaction for Clock {
    fn now_ms(&self) -> u64 {
        self.now.get()
    }
    fn cancelled(&self) -> bool {
        self.cancelled.get()
    }
    fn wait(&self) {
        self.now.set(self.now.get() + 1);
    }
    fn set_waiting(&self, waiting: bool) {
        self.waiting.set(waiting);
    }
}

struct Port(&'static Clock, Option<Command>);

impl Sensor for Port {
    type Error = CtapError;
    fn samples(&self) -> u8 {
        2
    }
    fn start(&mut self, command: Command, _: u64, _: u64) -> Result<(), CtapError> {
        self.1 = Some(command);
        Ok(())
    }
    fn poll(&mut self, _: u64) -> Result<Option<Reading>, CtapError> {
        assert!(self.0.waiting.get());
        Ok(Some(match self.1.take().unwrap() {
            Command::Inventory => Reading::Inventory(u128::from(self.0.saved.get())),
            Command::Capture { sample: 1, .. } => Reading::Sample { remaining: 1 },
            Command::Capture { slot, .. } => {
                self.0.saved.set(true);
                self.0.cancelled.set(self.0.cancel_on_save.get());
                Reading::Saved(slot)
            }
            Command::Identify if self.0.no_match.get() => Reading::NoMatch,
            Command::Identify => Reading::Match(0),
        }))
    }
    fn cancel(&mut self, _: u64) {
        self.1 = None;
    }
}

impl ManagedSensor for Port {
    fn feedback(&mut self, success: bool) {
        self.0.feedback.set(Some(success));
    }

    fn maintain(&mut self, _: u64) -> Result<(), CtapError> {
        self.0.idle.set(true);
        Ok(())
    }
    fn remove(&mut self, _: u16) -> Result<(), CtapError> {
        self.clear()
    }
    fn clear(&mut self) -> Result<(), CtapError> {
        self.0.saved.set(false);
        Ok(())
    }
}

fn device() -> (Authr, &'static Clock) {
    let mut a = Authr::fresh();
    let clock = Box::leak(Box::new(Clock::default()));
    clock.now.set(1000);
    a.state.channel = 7;
    a.state.fingerprint = Some(Reader::new(Box::leak(Box::new(Port(clock, None))), clock));
    (a, clock)
}

fn request(token: &[u8; 32], sub: u8, params: &[u8]) -> Vec<u8> {
    let mut body = vec![0xa5, 1, 1, 2, sub, 3];
    body.extend_from_slice(params);
    body.extend_from_slice(&[4, 2, 5, 0x58, 32]);
    body.extend_from_slice(&pin_auth(token, &[&[1, sub][..], params].concat()));
    body
}

fn begin(a: &mut Authr) -> Vec<u8> {
    let token = a.arm_token(PERM_BE);
    let result = a.send(CTAP_BIO_ENROLLMENT, &request(&token, 1, &[0xa0]));
    assert_ok(&result);
    let mut params = vec![0xa1, 1, 0x50];
    params.extend_from_slice(field_at(&result.body, 4).unwrap().bytes().unwrap());
    request(&token, 2, &params)
}

#[test]
fn canonical_request_needs_pin_derived_be_and_mac_over_the_actual_params() {
    let (mut a, _) = device();
    let token = a.arm_token(PERM_MC);
    let mut data = request(&token, 1, &[0xa1, 3, 10]);
    assert_eq!(
        a.send(CTAP_BIO_ENROLLMENT, &data).status,
        CtapError::PinAuthInvalid.as_u8()
    );
    a.arm_token(PERM_BE);
    data[8] = 11;
    assert_eq!(
        a.send(CTAP_BIO_ENROLLMENT, &data).status,
        CtapError::PinAuthInvalid.as_u8()
    );
    data.push(0);
    assert_eq!(
        a.send(CTAP_BIO_ENROLLMENT, &data).status,
        CtapError::InvalidCbor.as_u8()
    );
    assert_eq!(rsk_bio::retries(&mut a.fs), Ok(None));
}

#[test]
fn another_transport_cannot_finish_or_cancel_and_rotation_retires_the_session() {
    let (mut a, clock) = device();
    let next = begin(&mut a);
    clock.now.set(2000);
    a.state.channel = 0;
    assert_eq!(
        a.send(CTAP_BIO_ENROLLMENT, &next).status,
        CtapError::PinAuthInvalid.as_u8()
    );
    assert_eq!(
        a.send(CTAP_BIO_ENROLLMENT, &[0xa2, 1, 1, 2, 3]).status,
        CtapError::NotAllowed.as_u8()
    );
    a.state.channel = 7;
    a.state.reset_pin_uv_auth_token(&mut a.rng);
    a.arm_token(PERM_BE);
    clock.now.set(4000);
    assert_eq!(
        a.send(CTAP_BIO_ENROLLMENT, &next).status,
        CtapError::NotAllowed.as_u8()
    );
    assert!(!clock.saved.get());
}

#[test]
fn u2f_on_a_display_still_needs_the_pin_pad_with_a_reader_attached() {
    use crate::consts::{CTAP_REGISTER, EF_ALWAYS_UV};
    use rsk_sdk::{apdu::Apdu, sw::Sw};

    struct Pad;
    impl crate::UserPresence for Pad {
        fn request(&mut self, _: crate::Confirm<'_>) -> crate::Presence {
            crate::Presence::Confirmed
        }
        fn shows_confirm(&self) -> bool {
            true
        }
        fn uv_available(&self) -> bool {
            true
        }
        fn collect_pin(&mut self, _: usize, _: &mut [u8]) -> crate::PinEntry {
            crate::PinEntry::Declined
        }
    }

    let (mut a, clock) = device();
    let next = begin(&mut a);
    clock.now.set(2000);
    assert_ok(&a.send(CTAP_BIO_ENROLLMENT, &next));
    a.fs.put(EF_ALWAYS_UV, &[1]).unwrap();
    let mut ctx = crate::Ctx {
        dev: super::dev(),
        fs: &mut a.fs,
        rng: &mut a.rng,
        state: &mut a.state,
        now_ms: clock.now.get(),
        presence: &mut Pad,
    };
    let mut bytes = [0; 69];
    bytes[..5].copy_from_slice(&[0, CTAP_REGISTER, 0, 0, 64]);
    let register = Apdu::parse(&bytes).unwrap();
    assert_eq!(
        crate::u2f::process_u2f(&mut ctx, &register, &mut [0; 1024]),
        (Sw::CONDITIONS_NOT_SATISFIED, 0)
    );
}

#[test]
fn enrollment_signals_success_only_after_publication() {
    let (mut a, clock) = device();
    let next = begin(&mut a);
    assert_eq!(clock.feedback.get(), None);
    clock.now.set(2000);
    assert_ok(&a.send(CTAP_BIO_ENROLLMENT, &next));
    assert_eq!(rsk_bio::configured(&mut a.fs), Ok(true));
    assert_eq!(clock.feedback.get(), Some(true));
}

#[test]
fn verification_signals_the_outcome_of_each_attempt() {
    let (mut a, clock) = device();
    let next = begin(&mut a);
    clock.now.set(2000);
    assert_ok(&a.send(CTAP_BIO_ENROLLMENT, &next));
    for success in [false, true] {
        clock.no_match.set(!success);
        clock.feedback.set(None);
        let result = crate::fingerprint::verify(&mut crate::Ctx {
            dev: super::dev(),
            fs: &mut a.fs,
            rng: &mut a.rng,
            state: &mut a.state,
            now_ms: clock.now.get(),
            presence: &mut super::AlwaysConfirm,
        });
        assert_eq!(result.is_ok(), success);
        assert_eq!(clock.feedback.get(), Some(success));
    }
}

#[test]
fn cancel_during_save_never_publishes_a_physical_slot() {
    let (mut a, clock) = device();
    let next = begin(&mut a);
    clock.now.set(2000);
    clock.cancel_on_save.set(true);
    assert_eq!(
        a.send(CTAP_BIO_ENROLLMENT, &next).status,
        CtapError::KeepAliveCancel.as_u8()
    );
    assert!(clock.saved.get());
    assert_eq!(clock.feedback.get(), Some(false));
    assert!(!clock.waiting.get());
    assert_eq!(rsk_bio::configured(&mut a.fs), Ok(false));
}

#[test]
fn between_samples_only_session_expiry_returns_the_module_to_idle() {
    let (mut a, clock) = device();
    let _ = begin(&mut a);
    let reader = a.state.fingerprint.as_mut().unwrap();
    reader.maintain().unwrap();
    assert!(!clock.idle.get());
    clock.now.set(clock.now.get() + rsk_bio::SESSION_MS);
    reader.maintain().unwrap();
    assert!(clock.idle.get());
    assert_eq!(rsk_bio::configured(&mut a.fs), Ok(false));
}

#[test]
fn absolute_token_expiry_during_the_final_inventory_prevents_publication() {
    let (mut a, clock) = device();
    a.clock = PUAT_MAX_USAGE_PERIOD_MS - 2001;
    clock.now.set(a.clock + 1000);
    let next = begin(&mut a);
    a.state.paut.issued_at_ms = 0;
    clock.now.set(a.clock + 1000);
    assert_eq!(
        a.send(CTAP_BIO_ENROLLMENT, &next).status,
        CtapError::PinAuthInvalid.as_u8()
    );
    assert!(clock.saved.get());
    assert_eq!(clock.feedback.get(), Some(false));
    assert_eq!(rsk_bio::configured(&mut a.fs), Ok(false));
}
