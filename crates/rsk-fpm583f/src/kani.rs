// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[kani::proof]
fn match_requires_a_positive_flag_and_a_physical_slot() {
    let [a, b, c, d, hi, lo]: [u8; 6] = kani::any();
    let result = Request::MatchResult.success(&[a, b, c, d, hi, lo]);
    let id = u16::from_be_bytes([hi, lo]);
    let valid = [a, b] == [0, 1] && id < SLOT_COUNT;
    kani::cover!(valid);
    assert_eq!(matches!(result, Ok(Reply::Matched { .. })), valid);
    if let Ok(Reply::Matched { slot, score }) = result {
        assert_eq!(slot.id(), id);
        assert_eq!(score, u16::from_be_bytes([c, d]));
    }
}
