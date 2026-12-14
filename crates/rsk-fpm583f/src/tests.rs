// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

pub(crate) fn response(request: Request, status: u32, data: &[u8]) -> Vec<u8> {
    let mut app = PASSWORD.to_vec();
    app.extend_from_slice(&request.command());
    app.extend_from_slice(&status.to_be_bytes());
    app.extend_from_slice(data);
    app.push(checksum(&app));
    let mut frame = HEADER.to_vec();
    #[expect(
        clippy::expect_used,
        reason = "a malformed test fixture must fail the test"
    )]
    let len = u16::try_from(app.len()).expect("short module reply");
    frame.extend_from_slice(&len.to_be_bytes());
    frame.push(checksum(&frame));
    frame.extend(app);
    frame
}

// Manual pp16, 22, 26. Deliberately independent of the codec.
const CAPTURE: [u8; 19] = [
    0xf1, 0x1f, 0xe2, 0x2e, 0xb6, 0x6b, 0xa8, 0x8a, 0, 8, 0x85, 0, 0, 0, 0, 1, 0x11, 1, 0xed,
];
const MATCH: [u8; 28] = [
    0xf1, 0x1f, 0xe2, 0x2e, 0xb6, 0x6b, 0xa8, 0x8a, 0, 0x11, 0x7c, 0, 0, 0, 0, 1, 0x22, 0, 0, 0, 0,
    0, 1, 0x27, 0x0f, 0, 3, 0xa3,
];
const BUSY: [u8; 22] = [
    0xf1, 0x1f, 0xe2, 0x2e, 0xb6, 0x6b, 0xa8, 0x8a, 0, 0x0b, 0x82, 0, 0, 0, 0, 1, 0x22, 0, 0, 0, 4,
    0xd9,
];
const SLOT: [u8; 25] = [
    0xf1, 0x1f, 0xe2, 0x2e, 0xb6, 0x6b, 0xa8, 0x8a, 0, 0x0e, 0x7f, 0, 0, 0, 0, 1, 0x33, 0, 0, 0, 0,
    1, 0, 1, 0xca,
];

#[test]
fn manual_requests_and_responses() -> Result<(), Error> {
    assert_eq!(MAX_REPLY, MATCH.len());
    let mut out = [0xff; MAX_REQUEST];
    assert_eq!(Request::Capture(1).encode(&mut out)?, CAPTURE);
    assert_eq!(
        Request::MatchResult.decode(&MATCH)?,
        Some(Reply::Matched {
            slot: Slot::new(3)?,
            score: 9999,
        })
    );
    assert_eq!(Request::MatchResult.decode(&BUSY)?, Some(Reply::Busy));
    assert_eq!(
        Request::Occupied(Slot::new(1)?).decode(&SLOT)?,
        Some(Reply::Occupied(true))
    );
    assert_eq!(
        Request::Occupied(Slot::new(2)?).decode(&SLOT),
        Err(Error::Slot)
    );
    Ok(())
}

#[test]
fn only_a_complete_single_frame_can_report_a_match() -> Result<(), Error> {
    for n in 0..MATCH.len() {
        assert_eq!(
            Request::MatchResult.decode(MATCH.get(..n).ok_or(Error::Length)?)?,
            None
        );
    }
    for i in 0..MATCH.len() {
        let mut modified = MATCH;
        *modified.get_mut(i).ok_or(Error::Length)? ^= 1;
        assert!(Request::MatchResult.decode(&modified).is_err());
    }
    let extra = [MATCH.as_slice(), BUSY.as_slice()].concat();
    assert_eq!(Request::MatchResult.decode(&extra), Err(Error::Length));
    Ok(())
}

#[test]
fn inconsistent_lengths_are_refused_at_the_link_header() {
    let mut prefix = [0xf1, 0x1f, 0xe2, 0x2e, 0xb6, 0x6b, 0xa8, 0x8a, 0, 0, 0];
    for length in [0u16, 10, 12, 16, 18, 256, u16::MAX] {
        prefix[8..10].copy_from_slice(&length.to_be_bytes());
        prefix[10] = checksum(&prefix[..10]);
        assert_eq!(Request::MatchResult.decode(&prefix), Err(Error::Length));
    }
    let mut wrong = MATCH;
    wrong[1] ^= 1;
    wrong[10] = checksum(&wrong[..10]);
    assert_eq!(Request::MatchResult.decode(&wrong), Err(Error::Header));
}

#[test]
fn finger_status_is_binary_and_sleep_requires_an_empty_ack() {
    let mut finger = [
        0xf1, 0x1f, 0xe2, 0x2e, 0xb6, 0x6b, 0xa8, 0x8a, 0, 12, 0x81, 0, 0, 0, 0, 1, 0x35, 0, 0, 0,
        0, 0, 0xca,
    ];
    for (state, expected) in [
        (0, Ok(Some(Reply::Finger(false)))),
        (1, Ok(Some(Reply::Finger(true)))),
        (2, Err(Error::Parameter)),
    ] {
        finger[21] = state;
        finger[22] = checksum(&finger[11..22]);
        assert_eq!(Request::Finger.decode(&finger), expected);
    }
    let asleep = [
        0xf1, 0x1f, 0xe2, 0x2e, 0xb6, 0x6b, 0xa8, 0x8a, 0, 11, 0x82, 0, 0, 0, 0, 2, 0x0c, 0, 0, 0,
        0, 0xf2,
    ];
    assert_eq!(Request::Sleep.decode(&asleep), Ok(Some(Reply::Ack)));
    assert_eq!(Request::Match.decode(&asleep), Err(Error::Command));
    assert_eq!(Request::Sleep.decode(&finger), Err(Error::Length));
}

#[test]
fn correct_checksums_cannot_mask_bad_fields() {
    let mut short = BUSY;
    short[20] = 0;
    short[21] = 0xdd;
    assert_eq!(Request::MatchResult.decode(&short), Err(Error::Length));
    for (offset, value, error) in [
        (11, 1, Error::Password),
        (16, 0x23, Error::Command),
        (17, 1, Error::Module(1 << 24)),
        (20, 0x0a, Error::Module(0x0a)),
        (21, 1, Error::Parameter),
        (22, 2, Error::Parameter),
        (26, 100, Error::Slot),
    ] {
        let mut bytes = MATCH;
        if let Some(byte) = bytes.get_mut(offset) {
            *byte = value;
        }
        bytes[27] = checksum(&bytes[11..27]);
        assert_eq!(Request::MatchResult.decode(&bytes), Err(error));
    }
    let mut miss = MATCH;
    miss[22] = 0;
    miss[27] = checksum(&miss[11..27]);
    assert_eq!(Request::MatchResult.decode(&miss), Ok(Some(Reply::NoMatch)));
}

#[test]
fn out_of_profile_parameters_cannot_reach_the_wire() -> Result<(), Error> {
    let mut out = [0xff; MAX_REQUEST];
    assert_eq!(Slot::new(100), Err(Error::Slot));
    assert_eq!(Slot::new(u16::MAX), Err(Error::Slot));
    for sample in [0, 7, u8::MAX] {
        assert_eq!(
            Request::Capture(sample).encode(&mut out),
            Err(Error::Parameter)
        );
    }
    let last = Slot::new(99)?;
    let mut longest = 0;
    for (request, app) in [
        (Request::Capture(6), &[1, 0x11, 6, 0xe8][..]),
        (
            Request::Light(Light::Waiting),
            &[2, 0x0f, 1, 4, 0, 0, 0, 0xea],
        ),
        (
            Request::Light(Light::Success),
            &[2, 0x0f, 4, 1, 100, 1, 1, 0x84],
        ),
        (
            Request::Light(Light::Failure),
            &[2, 0x0f, 4, 2, 100, 1, 1, 0x83],
        ),
        (Request::CaptureResult, &[1, 0x12, 0xed]),
        (Request::Save(last), &[1, 0x13, 0, 99, 0x89]),
        (Request::SaveResult(last), &[1, 0x14, 0xeb]),
        (Request::Cancel, &[1, 0x15, 0xea]),
        (Request::Match, &[1, 0x21, 0xde]),
        (Request::MatchResult, &[1, 0x22, 0xdd]),
        (Request::Delete(last), &[1, 0x31, 0, 0, 99, 0x6b]),
        (Request::Clear, &[1, 0x31, 1, 0, 1, 0xcc]),
        (Request::DeleteResult, &[1, 0x32, 0xcd]),
        (Request::Occupied(last), &[1, 0x33, 0, 99, 0x69]),
        (Request::Finger, &[1, 0x35, 0xca]),
        (Request::Count, &[2, 3, 0xfb]),
        (Request::Sleep, &[2, 0x0c, 0, 0xf2]),
    ] {
        let wire = request.encode(&mut out)?;
        longest = longest.max(wire.len());
        let (link, body) = wire.split_first_chunk::<LINK>().ok_or(Error::Length)?;
        assert_eq!(checksum(link), 0);
        assert_eq!(usize::from(link[9]), body.len());
        assert_eq!(body.strip_prefix(&PASSWORD), Some(app));
    }
    assert_eq!(MAX_REQUEST, longest);
    Ok(())
}

#[test]
fn data_must_fit_the_specific_request() -> Result<(), Error> {
    let mut bytes = SLOT;
    bytes[16] = 0x12;
    bytes[21..24].copy_from_slice(&[0, 1, 100]);
    bytes[24] = checksum(&bytes[11..24]);
    assert_eq!(
        Request::CaptureResult.decode(&bytes)?,
        Some(Reply::Captured {
            suggested: Slot::new(1)?,
            progress: 100,
        })
    );
    let mut saved = [
        0xf1, 0x1f, 0xe2, 0x2e, 0xb6, 0x6b, 0xa8, 0x8a, 0, 0x0d, 0x80, 0, 0, 0, 0, 1, 0x14, 0, 0,
        0, 0, 0, 1, 0xea,
    ];
    let slot = Slot::new(1)?;
    assert_eq!(
        Request::SaveResult(slot).decode(&saved)?,
        Some(Reply::Saved(slot))
    );
    assert_eq!(
        Request::SaveResult(Slot::new(0)?).decode(&saved),
        Err(Error::Slot)
    );
    saved[15..17].copy_from_slice(&[2, 3]);
    for (count, expected) in [(100, Ok(Some(Reply::Count(100)))), (101, Err(Error::Slot))] {
        saved[22] = count;
        saved[23] = checksum(&saved[11..23]);
        assert_eq!(Request::Count.decode(&saved), expected);
    }
    Ok(())
}
