// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[kani::proof]
fn only_bounded_mirrored_v1_retries_are_accepted() {
    let bytes: [u8; 3] = kani::any();
    let [version, remaining, inverse] = bytes;
    let valid = version == 1 && remaining <= 8 && remaining ^ inverse == 0xff;
    kani::cover!(valid && remaining == 0);
    assert_eq!(decode_retries(&bytes).ok(), valid.then_some(remaining));
}
