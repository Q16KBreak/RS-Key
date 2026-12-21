// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use crate::clientpin::{UvOutcome, builtin_uv_step, ceremony_uv_enabled};
use crate::conformance::{AlwaysConfirm, Resp, assert_ok_empty, dev, int_map_keys};
use crate::consts::{CTAP_CLIENT_PIN, EF_MINPINLEN, MAX_RAW_SUBPARA};
use crate::state::{PERM_CM, PERM_GA};
use crate::uvm::Method;

fn bio(a: &mut Authr, data: &[u8]) -> Resp {
    a.send(CTAP_BIO_ENROLLMENT, data)
}

fn enrolled() -> (Authr, &'static Clock) {
    let (mut a, clock) = device();
    let next = begin(&mut a);
    clock.now.set(a.clock + 1000);
    let response = bio(&mut a, &next);
    assert_ok(&response);
    assert_eq!(response.body, [0xa2, 5, 0, 6, 0]);
    (a, clock)
}

#[test]
fn discovery_and_cbor_validation_require_a_reader() {
    let query = [0xa1, 6, 0xf5];
    let trailing = [0xa1, 6, 0xf5, 0];
    for data in [&query[..], &[0xff], &trailing] {
        assert_eq!(
            bio(&mut Authr::fresh(), data).status,
            CtapError::InvalidCommand.as_u8()
        );
    }
    let (mut a, _) = device();
    assert_eq!(bio(&mut a, &query).body, [0xa1, 1, 1]);
    assert_eq!(
        bio(&mut a, &trailing).status,
        CtapError::InvalidCbor.as_u8()
    );
    assert_eq!(
        bio(&mut a, &[0xa1, 6, 0xf4]).status,
        CtapError::InvalidParameter.as_u8()
    );
    assert_eq!(
        bio(&mut a, &[0xa2, 1, 1, 2, 7]).body,
        [0xa3, 2, 1, 3, 2, 8, 0x18, 64]
    );
    assert_eq!(
        bio(&mut a, &[0xa2, 1, 2, 2, 7]).status,
        CtapError::InvalidParameter.as_u8()
    );
}

fn check_options(a: &mut Authr, active: bool) {
    let info = a.get_info();
    assert_ok(&info);
    let keys = int_map_keys(&info.body);
    assert!(!keys.contains(&0x11));
    assert!(keys.contains(&0x12));
    let mut d = field_at(&info.body, 4).unwrap();
    let mut flags = Vec::new();
    for _ in 0..d.map().unwrap().unwrap() {
        let name = d.str().unwrap();
        let flag = d.bool().unwrap();
        if matches!(name, "uv" | "bioEnroll") {
            flags.push((name, flag));
        }
    }
    assert_eq!(flags, [("uv", active), ("bioEnroll", active)]);
}

#[test]
fn get_info_needs_both_a_pin_and_a_live_binding() {
    let (mut a, _) = device();
    check_options(&mut a, false);
    a.set_pin_file();
    check_options(&mut a, false);
    let (mut a, _) = enrolled();
    check_options(&mut a, true);
    a.fs.delete(crate::consts::EF_PIN).unwrap();
    check_options(&mut a, false);
}

#[test]
fn enumeration_rename_and_removal_use_the_published_id() {
    let (mut a, clock) = enrolled();
    let token = a.arm_token(PERM_BE);
    let list = request(&token, 4, &[0xa0]);
    let first = bio(&mut a, &list);
    assert_ok(&first);
    let mut d = field_at(&first.body, 7).unwrap();
    assert_eq!(d.array().unwrap(), Some(1));
    assert_eq!(d.map().unwrap(), Some(1));
    assert_eq!(d.u8().unwrap(), 1);
    let id = d.bytes().unwrap();
    assert_eq!(id.len(), 16);
    let mut params = vec![0xa2, 1, 0x50];
    params.extend_from_slice(id);
    for len in [65, 64] {
        let mut rename = params.clone();
        rename.extend([2, 0x78, len]);
        rename.extend(std::iter::repeat_n(b'x', usize::from(len)));
        let result = bio(&mut a, &request(&token, 5, &rename));
        if len == 65 {
            assert_eq!(result.status, CtapError::InvalidLength.as_u8());
        } else {
            assert_ok_empty(&result);
        }
    }
    let renamed = bio(&mut a, &list);
    let mut d = field_at(&renamed.body, 7).unwrap();
    assert_eq!(d.array().unwrap(), Some(1));
    assert_eq!(d.map().unwrap(), Some(2));
    assert_eq!(d.u8().unwrap(), 1);
    assert_eq!(d.bytes().unwrap(), id);
    assert_eq!(d.u8().unwrap(), 2);
    assert_eq!(d.str().unwrap(), "x".repeat(64));
    params[0] = 0xa1;
    assert_ok_empty(&bio(&mut a, &request(&token, 6, &params)));
    assert!(!clock.saved.get());
    assert_eq!(bio(&mut a, &list).body, [0xa1, 7, 0x80]);
}

#[test]
fn only_pin_verified_enrollment_tokens_can_manage_templates() {
    let (mut a, _) = device();
    let token = a.arm_token(PERM_BE);
    let list = request(&token, 4, &[0xa0]);
    a.state.paut.user_verified = false;
    assert_eq!(bio(&mut a, &list).status, CtapError::PinAuthInvalid.as_u8());
    a.arm_token(PERM_BE);
    a.state.paut.uv_method = Method::PasscodeInternal;
    assert_eq!(bio(&mut a, &list).status, CtapError::PinAuthInvalid.as_u8());
    a.arm_token(PERM_BE);
    a.state.needs_power_cycle = true;
    assert_eq!(bio(&mut a, &list).status, CtapError::UvBlocked.as_u8());
    a.state.needs_power_cycle = false;
    a.fs.put(EF_MINPINLEN, &[4, crate::pinpolicy::FORCE_CHANGE])
        .unwrap();
    assert_eq!(
        bio(&mut a, &list).status,
        CtapError::PinPolicyViolation.as_u8()
    );
}

#[test]
fn signed_parameters_cannot_exceed_the_protocol_buffer() {
    let (mut a, _) = device();
    let token = a.arm_token(PERM_BE);
    let mut params = vec![0xa1, 8, 0x59, 1, 0x7c];
    params.resize(MAX_RAW_SUBPARA + 1, 0);
    assert_eq!(
        bio(&mut a, &request(&token, 4, &params)).status,
        CtapError::LimitExceeded.as_u8()
    );
}

#[test]
fn capture_needs_the_pending_id_and_stops_on_cancel() {
    let (mut a, clock) = device();
    let next = begin(&mut a);
    let wrong = request(&a.state.paut.token, 2, &[0xa1, 1, 0x41, 0]);
    clock.now.set(2000);
    assert_eq!(bio(&mut a, &wrong).status, CtapError::NotAllowed.as_u8());
    assert_ok_empty(&bio(&mut a, &[0xa2, 1, 1, 2, 3]));
    clock.now.set(4000);
    assert_eq!(bio(&mut a, &next).status, CtapError::NotAllowed.as_u8());
    assert!(!clock.saved.get());
}

#[test]
fn enrollment_rejects_clock_rollback_and_the_exact_deadline() {
    for now in [999, 1010] {
        let (mut a, clock) = device();
        let token = a.arm_token(PERM_BE);
        clock.now.set(now);
        let result = bio(&mut a, &request(&token, 1, &[0xa1, 3, 10]));
        assert_eq!(result.status, CtapError::UserActionTimeout.as_u8());
        assert_eq!(rsk_bio::retries(&mut a.fs), Ok(None));
    }
}

#[test]
fn reset_erases_the_sensor_and_latches_the_directory_until_store_wipe() {
    let (mut a, clock) = enrolled();
    let reader = a.state.fingerprint.as_mut().unwrap();
    reader.reset(&mut a.fs).unwrap();
    assert!(!clock.saved.get());
    assert_eq!(
        rsk_bio::configured(&mut a.fs),
        Err(rsk_bio::StoreError::Isolated)
    );
}

fn client_pin(pin: bool, permissions: u64, site: Option<&str>) -> Vec<u8> {
    let (x, y) = rsk_crypto::pinproto::public_xy(&[7; 32]).unwrap();
    let mut buf = [0; 160];
    let mut e = minicbor::Encoder::new(minicbor::encode::write::Cursor::new(&mut buf[..]));
    e.map(4 + u64::from(site.is_some()) + u64::from(pin))
        .unwrap();
    e.u8(1).unwrap().u8(2).unwrap();
    e.u8(2).unwrap().u8(if pin { 9 } else { 6 }).unwrap();
    e.u8(3).unwrap();
    crate::cose::cose_key_ecdh(&mut e, &x, &y).unwrap();
    if pin {
        e.u8(6).unwrap().bytes(&[0; 32]).unwrap();
    }
    e.u8(9).unwrap().u64(permissions).unwrap();
    if let Some(rp) = site {
        e.u8(10).unwrap().str(rp).unwrap();
    }
    let n = e.writer().position();
    buf[..n].to_vec()
}

#[test]
fn enrollment_and_verification_permissions_are_disjoint() {
    let (mut a, clock) = enrolled();
    let rp = Some("example.com");
    for (pin, bits, site) in [
        (true, PERM_BE | PERM_MC, None),
        (true, PERM_BE, rp),
        (false, PERM_GA, None),
        (false, PERM_CM, rp),
    ] {
        clock.now.set(a.clock + 1000);
        let result = a.send(CTAP_CLIENT_PIN, &client_pin(pin, u64::from(bits), site));
        assert_eq!(result.status, CtapError::UnauthorizedPermission.as_u8());
    }
    assert_eq!(rsk_bio::retries(&mut a.fs), Ok(Some(rsk_bio::MAX_RETRIES)));
}

#[test]
fn platform_sees_each_miss_before_the_red_pulse_finishes() {
    let (mut a, clock) = enrolled();
    let req = client_pin(false, u64::from(PERM_GA), Some("example.com"));
    clock.misses.set(1);
    let start = a.clock + 1000;
    clock.now.set(start);
    assert_eq!(
        a.send(CTAP_CLIENT_PIN, &req).status,
        CtapError::UvInvalid.as_u8()
    );
    assert_eq!(clock.now.get(), start + 1);
    assert_eq!(clock.feedback.get(), Some(false));
    assert_eq!(rsk_bio::retries(&mut a.fs), Ok(Some(7)));

    // Authr::send advances its command stamp by one second. Retry after 100 ms.
    a.clock = clock.now.get() + 100 - 1000;
    clock.now.set(a.clock + 1000);
    assert_ok(&a.send(CTAP_CLIENT_PIN, &req));
    assert!(clock.idle.get());
    assert_eq!(clock.now.get(), start + 1002);
    assert_eq!(clock.feedback.get(), Some(true));
    assert_eq!(rsk_bio::retries(&mut a.fs), Ok(Some(rsk_bio::MAX_RETRIES)));
    assert!(a.state.user_present());
}

#[test]
fn fingerprint_retries_stop_at_the_shared_limit() {
    let (mut a, clock) = enrolled();
    let req = client_pin(false, u64::from(PERM_GA), Some("example.com"));
    clock.misses.set(8);
    for remaining in (0..8).rev() {
        let error = if remaining == 0 {
            CtapError::UvBlocked
        } else {
            CtapError::UvInvalid
        };
        clock.now.set(a.clock + 1000);
        assert_eq!(a.send(CTAP_CLIENT_PIN, &req).status, error.as_u8());
        assert_eq!(clock.red.get(), 8 - remaining);
        assert_eq!(rsk_bio::retries(&mut a.fs), Ok(Some(remaining)));
    }
}

#[test]
fn fingerprint_retry_respects_cancellation_and_original_deadline() {
    for cancel in [true, false] {
        let (mut a, clock) = enrolled();
        let req = client_pin(false, u64::from(PERM_GA), Some("example.com"));
        clock.misses.set(1);
        clock.now.set(a.clock + 1000);
        assert_eq!(
            a.send(CTAP_CLIENT_PIN, &req).status,
            CtapError::UvInvalid.as_u8()
        );
        clock.cancelled.set(cancel);
        clock
            .now
            .set(a.clock + 1000 + if cancel { 0 } else { rsk_bio::SESSION_MS });
        let expected = if cancel {
            CtapError::KeepAliveCancel
        } else {
            CtapError::UserActionTimeout
        };
        assert_eq!(a.send(CTAP_CLIENT_PIN, &req).status, expected.as_u8());
        assert_eq!(rsk_bio::retries(&mut a.fs), Ok(Some(7)));
        assert!(!clock.waiting.get());
    }
}

#[test]
fn only_an_rp_bound_fingerprint_carries_fresh_presence_on_its_own_channel() {
    let (mut a, clock) = enrolled();
    let req = client_pin(false, u64::from(PERM_GA), Some("example.com"));
    clock.misses.set(1);
    clock.now.set(a.clock + 1000);
    assert_eq!(
        a.send(CTAP_CLIENT_PIN, &req).status,
        CtapError::UvInvalid.as_u8()
    );
    clock.now.set(a.clock + 1000);
    assert_ok(&a.send(CTAP_CLIENT_PIN, &req));
    assert!(a.state.user_present());
    assert!(a.state.paut.uv_method.is_fingerprint());
    let param = pin_auth(&a.state.paut.token, b"assertion");
    let mut ctx = crate::Ctx {
        dev: dev(),
        fs: &mut a.fs,
        rng: &mut a.rng,
        state: &mut a.state,
        now_ms: clock.now.get(),
        presence: &mut AlwaysConfirm,
    };
    assert!(UvOutcome::token(&mut ctx).unwrap().up_collected);
    ctx.state.paut.user_present = false;
    assert!(!UvOutcome::token(&mut ctx).unwrap().up_collected);
    for (channel, allowed) in [(7, true), (0, false)] {
        ctx.state.channel = channel;
        assert_eq!(
            ctx.state
                .verify_token(rsk_crypto::PinProto::Two, b"assertion", &param),
            allowed
        );
    }
}

#[test]
fn a_reader_without_a_binding_is_not_a_pin_pad() {
    struct Pad;
    impl crate::UserPresence for Pad {
        fn request(&mut self, _: crate::Confirm<'_>) -> crate::Presence {
            crate::Presence::Confirmed
        }
        fn uv_available(&self) -> bool {
            true
        }
        fn collect_pin(&mut self, _: usize, _: &mut [u8]) -> crate::PinEntry {
            crate::PinEntry::Declined
        }
    }
    let (mut a, clock) = device();
    a.set_pin_file();
    let mut ctx = crate::Ctx {
        dev: dev(),
        fs: &mut a.fs,
        rng: &mut a.rng,
        state: &mut a.state,
        now_ms: clock.now.get(),
        presence: &mut AlwaysConfirm,
    };
    assert_eq!(ceremony_uv_enabled(&mut ctx), Ok(false));
    assert!(matches!(
        builtin_uv_step(&mut ctx),
        Err(CtapError::PuatRequired)
    ));
    let mut pad = Pad;
    ctx.presence = &mut pad;
    assert!(matches!(
        builtin_uv_step(&mut ctx),
        Err(CtapError::OperationDenied)
    ));
}
