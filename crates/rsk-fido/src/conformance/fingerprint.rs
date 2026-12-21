// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::{Authr, assert_ok, field_at, pin_auth};
use crate::CtapError;
use crate::consts::{CTAP_BIO_ENROLLMENT, CTAP_CLIENT_PIN, PUAT_MAX_USAGE_PERIOD_MS};
use crate::fingerprint::{Interaction, Reader};
use crate::state::{PERM_BE, PERM_CM, PERM_GA, PERM_LBW, PERM_MC};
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
    misses: Cell<u8>,
    red: Cell<u8>,
    cancel_on_red: Cell<bool>,
    touch: Cell<Option<Result<(), CtapError>>>,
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
            Command::Identify if self.0.misses.get() > 0 => {
                self.0.misses.set(self.0.misses.get() - 1);
                Reading::NoMatch
            }
            Command::Identify => Reading::Match(0),
        }))
    }
    fn cancel(&mut self, _: u64) {
        self.1 = None;
    }
}

impl ManagedSensor for Port {
    fn wait_touch(&mut self) -> Option<Result<(), CtapError>> {
        self.0.touch.take()
    }

    fn feedback(&mut self, success: bool) {
        self.0.feedback.set(Some(success));
        if !success {
            self.0.red.set(self.0.red.get() + 1);
            if self.0.cancel_on_red.get() {
                self.0.cancelled.set(true);
            }
        }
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

#[test]
fn wake_touch_is_presence_only_and_cannot_approve_reset() {
    use crate::consts::{CTAP_MAKE_CREDENTIAL, CTAP_RESET, CTAP_SELECTION, FLAG_UP, FLAG_UV};

    let (mut a, clock) = device();
    a.confirm = false;
    let retries = rsk_bio::retries(&mut a.fs);
    clock.touch.set(Some(Ok(())));
    assert_eq!(
        a.send(CTAP_RESET, &[]).status,
        CtapError::UserActionTimeout.as_u8()
    );
    assert_eq!(clock.touch.get(), Some(Ok(())));
    super::assert_ok_empty(&a.send(CTAP_SELECTION, &[]));
    assert_eq!(clock.touch.get(), None);

    clock.touch.set(Some(Ok(())));
    let result = a.send(CTAP_MAKE_CREDENTIAL, &super::getassertion::mc_rk_request());
    assert_ok(&result);
    let flags = field_at(&result.body, 2).unwrap().bytes().unwrap()[32];
    assert_eq!(flags & (FLAG_UP | FLAG_UV), FLAG_UP);
    assert_eq!(rsk_bio::retries(&mut a.fs), retries);
    assert_eq!(clock.feedback.get(), None);
    assert!(!a.state.user_verified());
}

#[test]
fn cancelled_or_failed_wake_never_falls_back_to_the_button() {
    use crate::consts::CTAP_SELECTION;

    let (mut a, clock) = device();
    for (failure, expected) in [
        (CtapError::KeepAliveCancel, CtapError::KeepAliveCancel),
        (CtapError::UserActionTimeout, CtapError::UserActionTimeout),
        (CtapError::Other, CtapError::OperationDenied),
    ] {
        clock.touch.set(Some(Err(failure)));
        assert_eq!(a.send(CTAP_SELECTION, &[]).status, expected.as_u8());
    }
    // A backend with no wake input retains the original button path.
    super::assert_ok_empty(&a.send(CTAP_SELECTION, &[]));
}

#[test]
fn a_wake_edge_neither_substitutes_for_uv_nor_restores_retries() {
    let (mut a, clock) = device();
    let next = begin(&mut a);
    clock.now.set(2000);
    assert_ok(&a.send(CTAP_BIO_ENROLLMENT, &next));
    clock.now.set(3000);
    clock.misses.set(3);
    clock.touch.set(Some(Ok(())));
    let request = uv_request(u64::from(PERM_GA), Some("example.com"));
    let response = a.send(CTAP_CLIENT_PIN, &request);
    assert_eq!(response.status, CtapError::UvInvalid.as_u8());
    assert_eq!(clock.touch.get(), Some(Ok(())));
    let remaining = Ok(Some(rsk_bio::MAX_RETRIES - 3));
    assert_eq!(rsk_bio::retries(&mut a.fs), remaining);
    a.confirm = false;
    super::assert_ok_empty(&a.send(crate::consts::CTAP_SELECTION, &[]));
    assert_eq!(rsk_bio::retries(&mut a.fs), remaining);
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
        clock.misses.set(if success { 0 } else { 3 });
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

fn uv_request(permissions: u64, rp: Option<&str>) -> Vec<u8> {
    let (x, y) = rsk_crypto::pinproto::public_xy(&[7; 32]).unwrap();
    let mut buf = [0; 128];
    let mut enc = minicbor::Encoder::new(minicbor::encode::write::Cursor::new(&mut buf[..]));
    enc.map(if rp.is_some() { 5 } else { 4 }).unwrap();
    enc.u8(1).unwrap().u8(2).unwrap();
    enc.u8(2).unwrap().u8(6).unwrap();
    enc.u8(3).unwrap();
    crate::cose::cose_key_ecdh(&mut enc, &x, &y).unwrap();
    enc.u8(9).unwrap().u64(permissions).unwrap();
    if let Some(site) = rp {
        enc.u8(10).unwrap().str(site).unwrap();
    }
    let n = enc.writer().position();
    buf[..n].to_vec()
}

#[test]
fn windows_uv_permissions_require_a_passkey_site_and_advertised_blob_support() {
    let (mut a, clock) = device();
    let next = begin(&mut a);
    clock.now.set(2000);
    assert_ok(&a.send(CTAP_BIO_ENROLLMENT, &next));
    clock.feedback.set(None);
    let rp = Some("example.com");
    let windows = u64::from(PERM_MC | PERM_GA | PERM_LBW);
    for (bits, site) in [
        (windows, None),
        (windows, Some("")),
        (u64::from(PERM_LBW), rp),
        (windows | u64::from(PERM_CM), rp),
        (windows | 0x100, rp),
    ] {
        let result = a.send(CTAP_CLIENT_PIN, &uv_request(bits, site));
        assert_eq!(result.status, CtapError::UnauthorizedPermission.as_u8());
        assert_eq!(clock.feedback.get(), None);
    }
    clock.now.set(a.clock + 1000);
    let result = a.send(CTAP_CLIENT_PIN, &uv_request(windows, rp));
    if crate::consts::LARGE_BLOB_EXT {
        assert_eq!(result.status, CtapError::UnauthorizedPermission.as_u8());
        assert_eq!(clock.feedback.get(), None);
    } else {
        assert_ok(&result);
        assert_eq!(clock.feedback.get(), Some(true));
        assert_eq!(a.state.paut.permissions, 0x13);
        assert!(a.state.paut.has_rp_id);
        assert_eq!(a.state.paut.rp_id_hash, rsk_crypto::sha256(b"example.com"));
    }
}

#[test]
fn silent_selection_preserves_the_fingerprint_for_one_real_assertion() {
    use crate::consts::{CTAP_GET_ASSERTION, CTAP_MAKE_CREDENTIAL, FLAG_UP, FLAG_UV};

    let (mut a, clock) = device();
    assert_ok(&a.send(CTAP_MAKE_CREDENTIAL, &super::getassertion::mc_rk_request()));
    clock.now.set(a.clock + 1000);
    let next = begin(&mut a);
    clock.now.set(a.clock + 1000);
    assert_ok(&a.send(CTAP_BIO_ENROLLMENT, &next));
    clock.now.set(a.clock + 1000);
    let rp = "example.com";
    let req = uv_request(u64::from(PERM_GA), Some(rp));
    assert_ok(&a.send(CTAP_CLIENT_PIN, &req));
    let token = a.state.paut.token;
    let assertion = |up: bool| {
        let cdh = [u8::from(up); 32];
        let mut e = minicbor::Encoder::new(minicbor::encode::write::Cursor::new([0; 128]));
        e.map(5).unwrap();
        e.u8(1).unwrap().str(rp).unwrap();
        e.u8(2).unwrap().bytes(&cdh).unwrap();
        e.u8(5)
            .unwrap()
            .map(1)
            .unwrap()
            .str("up")
            .unwrap()
            .bool(up)
            .unwrap();
        e.u8(6).unwrap().bytes(&pin_auth(&token, &cdh)).unwrap();
        e.u8(7).unwrap().u8(2).unwrap();
        let n = e.writer().position();
        e.into_writer().into_inner()[..n].to_vec()
    };
    for up in [false, true] {
        let result = a.send(CTAP_GET_ASSERTION, &assertion(up));
        assert_ok(&result);
        let flags = field_at(&result.body, 2).unwrap().bytes().unwrap()[32];
        assert_ne!(flags & FLAG_UV, 0);
        assert_eq!(flags & FLAG_UP != 0, up);
        assert_eq!(a.state.user_present(), !up);
        assert_eq!(a.state.user_verified(), !up);
    }
    assert_eq!(
        a.send(CTAP_GET_ASSERTION, &assertion(true)).status,
        CtapError::PinAuthInvalid.as_u8()
    );
}

#[cfg(not(feature = "largeblob-ext"))]
#[test]
fn retained_blob_writes_still_need_the_issuing_channel_and_a_live_binding() {
    use super::stateful::{lb_param, lb_set};
    use crate::consts::{CTAP_LARGE_BLOBS, EF_LARGEBLOB, LARGEBLOB_INITIAL};

    let (mut a, clock) = device();
    let next = begin(&mut a);
    clock.now.set(2000);
    assert_ok(&a.send(CTAP_BIO_ENROLLMENT, &next));
    clock.now.set(3000);
    let req = uv_request(u64::from(PERM_GA | PERM_LBW), Some("example.com"));
    assert_ok(&a.send(CTAP_CLIENT_PIN, &req));
    a.state.consume_after_user_presence();
    assert!(!a.state.user_present() && !a.state.user_verified());
    assert_eq!(a.state.paut.permissions, PERM_LBW);

    let data = [0x81, 0xa0];
    let mac = lb_param(&a.state.paut.token, 0, &data);
    let start = lb_set(&data, 0, Some(18), &mac);
    let digest = &rsk_crypto::sha256(&data)[..16];
    let end = lb_set(digest, 2, None, &lb_param(&a.state.paut.token, 2, digest));
    let owner = a.state.channel;
    a.state.channel = 0;
    assert_eq!(
        a.send(CTAP_LARGE_BLOBS, &start).status,
        CtapError::PinAuthInvalid.as_u8()
    );
    a.state.channel = owner;
    super::assert_ok_empty(&a.send(CTAP_LARGE_BLOBS, &start));
    // A reset in progress isolates the directory before its records disappear.
    a.state
        .fingerprint
        .as_mut()
        .unwrap()
        .reset(&mut a.fs)
        .unwrap();
    assert_eq!(
        a.send(CTAP_LARGE_BLOBS, &end).status,
        CtapError::IntegrityFailure.as_u8()
    );
    let mut stored = [0; 18];
    let n = a.fs.read(EF_LARGEBLOB, &mut stored).unwrap();
    assert_eq!(&stored[..n], &LARGEBLOB_INITIAL);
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
