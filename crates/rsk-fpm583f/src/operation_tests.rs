// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use crate::tests::response;

fn deliver(
    op: &mut Operation,
    now: u64,
    request: Request,
    status: u32,
    data: &[u8],
) -> Result<Option<Observation>, Failure> {
    assert_eq!(op.next_request(now)?, Some(request));
    assert_eq!(op.next_request(now)?, None);
    let bytes = response(request, status, data);
    let (prefix, _) = bytes.split_at(bytes.len() - 1);
    assert_eq!(op.receive(now, prefix)?, None);
    op.receive(now, &bytes)
}

#[test]
fn removal_confirms_the_same_slot_and_retries_only_the_result() -> Result<(), Failure> {
    let slot = Slot(99);
    let check = Request::Occupied(slot);
    let mut op = Operation::remove(slot, 0, 500);
    assert_eq!(
        deliver(&mut op, 0, check, 0, &[0, 0, 99])?,
        Some(Observation::Erased)
    );
    for occupied in [0, 1] {
        let mut op = Operation::remove(slot, 0, 500);
        deliver(&mut op, 0, check, 0, &[1, 0, 99])?;
        deliver(&mut op, 1, Request::Delete(slot), 0, &[])?;
        deliver(&mut op, 2, Request::DeleteResult, 4, &[])?;
        assert_eq!(op.next_request(201)?, None);
        deliver(&mut op, 202, Request::DeleteResult, 0, &[])?;
        assert!(!op.fresh());
        let result = deliver(&mut op, 203, check, 0, &[occupied, 0, 99]);
        if occupied == 0 {
            assert_eq!(result?, Some(Observation::Erased));
        } else {
            assert_eq!(result, Err(Failure::InconsistentInventory));
        }
    }
    Ok(())
}

#[test]
fn reset_needs_a_completed_clear_and_a_zero_count() -> Result<(), Failure> {
    for count in [0, 1] {
        let mut op = Operation::clear(0, 500);
        deliver(&mut op, 0, Request::Clear, 0, &[])?;
        deliver(&mut op, 1, Request::DeleteResult, 0, &[])?;
        let result = deliver(&mut op, 2, Request::Count, 0, &[0, count]);
        if count == 0 {
            assert_eq!(result?, Some(Observation::Erased));
        } else {
            assert_eq!(result, Err(Failure::InconsistentInventory));
        }
    }
    Ok(())
}

#[test]
fn two_matches_require_two_releases_and_consume_each_reply_once() -> Result<(), Failure> {
    for start in [0, 1000] {
        let mut op = Operation::verify(start, start + 900);
        assert_eq!(deliver(&mut op, start, Request::Finger, 0, &[1])?, None);
        assert_eq!(op.next_request(start + 199)?, None);
        let now = start + 200;
        assert_eq!(deliver(&mut op, now, Request::Finger, 0, &[0])?, None);
        assert_eq!(
            deliver(&mut op, now, Request::Light(Light::Waiting), 0, &[])?,
            None
        );
        assert_eq!(deliver(&mut op, now, Request::Match, 0, &[])?, None);
        assert_eq!(deliver(&mut op, now, Request::MatchResult, 4, &[])?, None);
        assert_eq!(op.next_request(now + 199)?, None);
        let result = deliver(
            &mut op,
            now + 200,
            Request::MatchResult,
            0,
            &[0, 1, 0x27, 15, 0, 3],
        )?;
        assert_eq!(
            result,
            Some(Observation::Matched {
                slot: Slot(3),
                score: 9999
            })
        );
        assert_eq!(op.next_request(now + 200), Err(Failure::Closed));
        assert_eq!(
            op.receive(
                now + 200,
                &response(Request::MatchResult, 0, &[0, 1, 0, 0, 0, 3])
            ),
            Err(Failure::Closed)
        );
    }
    Ok(())
}

fn capture(sample: u8) -> Result<Operation, Failure> {
    let mut op = Operation::capture(Slot(3), sample, 0, 500).map_err(Failure::Protocol)?;
    assert_eq!(deliver(&mut op, 0, Request::Finger, 0, &[0])?, None);
    deliver(&mut op, 0, Request::Light(Light::Waiting), 0, &[])?;
    assert_eq!(deliver(&mut op, 0, Request::Capture(sample), 0, &[])?, None);
    Ok(op)
}

#[test]
fn save_only_a_completed_capture_to_the_reserved_slot() -> Result<(), Failure> {
    for n in 1..ENROLL_SAMPLES {
        let mut op = capture(n)?;
        let result = deliver(&mut op, 5, Request::CaptureResult, 0, &[0, 1, n * 16])?;
        assert_eq!(
            result,
            Some(Observation::Sample {
                remaining: ENROLL_SAMPLES - n
            })
        );
        assert_eq!(op.next_request(6), Err(Failure::Closed));
    }
    let mut op = capture(ENROLL_SAMPLES)?;
    assert_eq!(
        deliver(&mut op, 5, Request::CaptureResult, 0, &[0, 1, 100])?,
        None
    );
    assert_eq!(deliver(&mut op, 5, Request::Save(Slot(3)), 0, &[])?, None);
    let saved = deliver(&mut op, 6, Request::SaveResult(Slot(3)), 0, &[0, 3])?;
    assert_eq!(saved, Some(Observation::Saved(Slot(3))));
    Ok(())
}

#[test]
fn incomplete_and_misdirected_saves_fail_closed() -> Result<(), Failure> {
    let mut op = capture(ENROLL_SAMPLES)?;
    assert_eq!(
        deliver(&mut op, 5, Request::CaptureResult, 0, &[0, 1, 99]),
        Err(Failure::Incomplete)
    );
    assert_eq!(op.next_request(6), Err(Failure::Closed));
    let mut op = capture(3)?;
    deliver(&mut op, 5, Request::CaptureResult, 0, &[0, 1, 100])?;
    deliver(&mut op, 5, Request::Save(Slot(3)), 0, &[])?;
    assert_eq!(
        deliver(&mut op, 6, Request::SaveResult(Slot(3)), 0, &[0, 1]),
        Err(Failure::Protocol(Error::Slot))
    );
    Ok(())
}

#[test]
fn stale_cancelled_and_late_frames_cannot_finish_a_match() -> Result<(), Failure> {
    let bytes = response(Request::MatchResult, 0, &[0, 1, 0, 0, 0, 3]);
    let mut unsolicited = Operation::verify(0, 100);
    assert_eq!(unsolicited.receive(0, &bytes), Err(Failure::Unexpected));
    for (now, cancel, error) in [
        (5, true, Failure::Closed),
        (100, false, Failure::Timeout),
        (3, false, Failure::Timeout),
    ] {
        let mut op = Operation::verify(0, 100);
        deliver(&mut op, 1, Request::Finger, 0, &[0])?;
        deliver(&mut op, 1, Request::Light(Light::Waiting), 0, &[])?;
        deliver(&mut op, 2, Request::Match, 0, &[])?;
        assert_eq!(op.next_request(4)?, Some(Request::MatchResult));
        if cancel {
            op.cancel();
        }
        assert_eq!(op.receive(now, &bytes), Err(error));
        assert_eq!(op.receive(6, &bytes), Err(Failure::Closed));
    }
    Ok(())
}

#[test]
fn a_mismatch_or_capture_timeout_does_not_rearm_matching() -> Result<(), Failure> {
    let mut op = Operation::verify(0, 1000);
    deliver(&mut op, 1, Request::Finger, 0, &[0])?;
    deliver(&mut op, 1, Request::Light(Light::Waiting), 0, &[])?;
    deliver(&mut op, 2, Request::Match, 0, &[])?;
    assert_eq!(
        deliver(&mut op, 3, Request::MatchResult, 0, &[0; 6])?,
        Some(Observation::NoMatch)
    );
    assert_eq!(op.next_request(203), Err(Failure::Closed));
    let request = Request::CaptureResult;
    assert_eq!(
        request.decode(&response(request, 8, &[])),
        Err(Error::Module(8))
    );
    Ok(())
}

#[test]
fn do_not_retry_start_commands_or_use_data_from_a_failed_query() -> Result<(), Failure> {
    let mut op = Operation::verify(0, 100);
    deliver(&mut op, 1, Request::Finger, 0, &[0])?;
    deliver(&mut op, 1, Request::Light(Light::Waiting), 0, &[])?;
    assert_eq!(
        deliver(&mut op, 2, Request::Match, 4, &[]),
        Err(Failure::Unexpected)
    );
    let mut op = Operation::verify(0, 100);
    deliver(&mut op, 1, Request::Finger, 0, &[0])?;
    deliver(&mut op, 1, Request::Light(Light::Waiting), 0, &[])?;
    deliver(&mut op, 2, Request::Match, 0, &[])?;
    assert_eq!(
        deliver(&mut op, 3, Request::MatchResult, 0x0a, &[0, 1, 0, 0, 0, 3]),
        Err(Failure::Protocol(Error::Module(0x0a)))
    );
    Ok(())
}

fn scan(before: u16, occupied: &[u16], after: u16) -> Result<Inventory, Failure> {
    let mut op = Operation::inventory(0, 1500);
    assert_eq!(
        deliver(&mut op, 0, Request::Count, 0, &before.to_be_bytes())?,
        None
    );
    for id in 0..SLOT_COUNT {
        let [hi, lo] = id.to_be_bytes();
        let request = Request::Occupied(Slot(id));
        let data = [u8::from(occupied.contains(&id)), hi, lo];
        assert_eq!(
            deliver(&mut op, u64::from(id + 1) * 8, request, 0, &data)?,
            None
        );
    }
    let result = deliver(&mut op, 808, Request::Count, 0, &after.to_be_bytes());
    assert_eq!(op.next_request(809), Err(Failure::Closed));
    match result? {
        Some(Observation::Inventory(slots)) => Ok(slots),
        _ => Err(Failure::Unexpected),
    }
}

#[test]
fn inventory_reads_every_physical_slot_without_extra_delays() -> Result<(), Failure> {
    let occupied = [0, 1, 63, 64, 99];
    let slots = scan(5, &occupied, 5)?;
    assert_eq!(slots.mask(), 3 | (1 << 63) | (1 << 64) | (1 << 99));
    for id in 0..SLOT_COUNT {
        assert_eq!(slots.contains(Slot(id)), occupied.contains(&id));
    }
    assert_eq!(slots.first_free(), Some(Slot(2)));
    assert_eq!(scan(0, &[], 0)?.first_free(), Some(Slot(0)));
    let all: Vec<_> = (0..SLOT_COUNT).collect();
    assert_eq!(scan(SLOT_COUNT, &all, SLOT_COUNT)?.first_free(), None);
    Ok(())
}

#[test]
fn inconsistent_or_partial_inventory_is_never_published() -> Result<(), Failure> {
    for (before, after) in [(1, 2), (2, 1), (0, 0), (2, 2)] {
        assert_eq!(
            scan(before, &[99], after),
            Err(Failure::InconsistentInventory)
        );
    }
    let mut op = Operation::inventory(0, 200);
    deliver(&mut op, 0, Request::Count, 0, &[0, 1])?;
    assert_eq!(
        deliver(&mut op, 1, Request::Occupied(Slot(0)), 0, &[1, 0, 1]),
        Err(Failure::Protocol(Error::Slot))
    );
    assert_eq!(op.next_request(2), Err(Failure::Closed));
    Ok(())
}
