// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! FPM583F UART, eight-byte-header V1.2.0 profile. Checksums detect line
//! errors, not sensor impersonation. A match is an observation, not UV.

#![cfg_attr(not(test), no_std)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

mod exchange;
pub mod operation;
pub mod uart;

pub const SLOT_COUNT: u16 = 100;
pub const ENROLL_SAMPLES: u8 = 6;
const HEADER: [u8; 8] = [0xf1, 0x1f, 0xe2, 0x2e, 0xb6, 0x6b, 0xa8, 0x8a];
const LINK: usize = HEADER.len() + 3;
const PASSWORD: [u8; 4] = [0; 4];
const REQUEST: usize = PASSWORD.len() + 2 + 1;
const RESPONSE: usize = REQUEST + 4;
/// LED control carries five parameters; the largest reply is a match.
pub const MAX_REQUEST: usize = LINK + REQUEST + 5;
pub const MAX_REPLY: usize = LINK + RESPONSE + 6;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Slot(u16);

impl Slot {
    pub fn new(id: u16) -> Result<Self, Error> {
        if id < SLOT_COUNT {
            Ok(Self(id))
        } else {
            Err(Error::Slot)
        }
    }

    pub fn id(self) -> u16 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Light {
    Waiting,
    Success,
    Failure,
}

impl Light {
    // Original protocol §5.31: solid blue, or a single 100 × 10 ms pulse.
    // The module ends the pulse itself, even while the host is busy.
    fn params(self) -> &'static [u8; 5] {
        match self {
            Self::Waiting => &[1, 4, 0, 0, 0],
            Self::Success => &[4, 1, 100, 1, 1],
            Self::Failure => &[4, 2, 100, 1, 1],
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    Light(Light),
    Finger,
    Capture(u8),
    CaptureResult,
    Save(Slot),
    SaveResult(Slot),
    Cancel,
    Match,
    MatchResult,
    Delete(Slot),
    Clear,
    DeleteResult,
    Occupied(Slot),
    Count,
    Sleep,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply {
    Ack,
    LightRejected,
    Busy,
    Finger(bool),
    Captured { suggested: Slot, progress: u8 },
    Saved(Slot),
    NoFinger,
    NoMatch,
    Matched { slot: Slot, score: u16 },
    Occupied(bool),
    Count(u16),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Header,
    Length,
    Checksum,
    Password,
    Command,
    Slot,
    Parameter,
    Module(u32),
}

fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |sum, b| sum.wrapping_sub(*b))
}

impl Request {
    fn command(self) -> [u8; 2] {
        match self {
            Self::Capture(_) => [1, 0x11],
            Self::CaptureResult => [1, 0x12],
            Self::Save(_) => [1, 0x13],
            Self::SaveResult(_) => [1, 0x14],
            Self::Cancel => [1, 0x15],
            Self::Match => [1, 0x21],
            Self::MatchResult => [1, 0x22],
            Self::Delete(_) | Self::Clear => [1, 0x31],
            Self::DeleteResult => [1, 0x32],
            Self::Occupied(_) => [1, 0x33],
            Self::Finger => [1, 0x35],
            Self::Count => [2, 3],
            Self::Sleep => [2, 0x0c],
            Self::Light(_) => [2, 0x0f],
        }
    }

    pub fn encode(self, out: &mut [u8; MAX_REQUEST]) -> Result<&[u8], Error> {
        let params: &[u8] = match self {
            Self::Light(light) => light.params(),
            Self::Capture(n @ 1..=ENROLL_SAMPLES) => &[n],
            Self::Capture(_) => return Err(Error::Parameter),
            Self::Save(slot) | Self::Occupied(slot) => &slot.id().to_be_bytes(),
            Self::Delete(slot) => {
                let [hi, lo] = slot.id().to_be_bytes();
                &[0, hi, lo]
            }
            Self::Clear => &[1, 0, 1], // CL_FLAG=1, ID ignored (manual §5.12)
            Self::Sleep => &[0],       // ordinary sleep, retain touch wake
            _ => &[],
        };
        let len = REQUEST + params.len();
        let (link, app) = out.split_at_mut(LINK);
        let (sum, header) = link.split_last_mut().ok_or(Error::Length)?;
        let (prefix, length) = header.split_at_mut(HEADER.len());
        prefix.copy_from_slice(&HEADER);
        length.copy_from_slice(&u16::try_from(len).map_err(|_| Error::Length)?.to_be_bytes());
        *sum = checksum(header);
        let app = app.get_mut(..len).ok_or(Error::Length)?;
        let (sum, body) = app.split_last_mut().ok_or(Error::Length)?;
        let (password, rest) = body.split_at_mut(PASSWORD.len());
        password.copy_from_slice(&PASSWORD);
        let (command, args) = rest.split_at_mut(2);
        command.copy_from_slice(&self.command());
        args.copy_from_slice(params);
        *sum = checksum(body);
        out.get(..LINK + len).ok_or(Error::Length)
    }

    fn payload_len(self) -> usize {
        match self {
            Self::Finger => 1,
            Self::SaveResult(_) | Self::Count => 2,
            Self::CaptureResult | Self::Occupied(_) => 3,
            Self::MatchResult => 6,
            _ => 0,
        }
    }

    /// Decode the entire accumulated UART reply. None means more bytes are
    /// needed. Extra bytes never start another transaction on this link.
    pub fn decode(self, bytes: &[u8]) -> Result<Option<Reply>, Error> {
        let Some((link, app)) = bytes.split_first_chunk::<LINK>() else {
            return Ok(None);
        };
        let [hi, lo, _] = link.strip_prefix(&HEADER).ok_or(Error::Header)? else {
            return Err(Error::Length);
        };
        if checksum(link) != 0 {
            return Err(Error::Checksum);
        }
        let len = usize::from(u16::from_be_bytes([*hi, *lo]));
        // Some firmware returns just the status on busy or failure (manual p22).
        if (len != RESPONSE && len != RESPONSE + self.payload_len()) || app.len() > len {
            return Err(Error::Length);
        }
        if app.len() < len {
            return Ok(None);
        }
        if checksum(app) != 0 {
            return Err(Error::Checksum);
        }
        let body = app.strip_prefix(&PASSWORD).ok_or(Error::Password)?;
        let body = body.strip_prefix(&self.command()).ok_or(Error::Command)?;
        let [a, b, c, d, data @ .., _] = body else {
            return Err(Error::Length);
        };
        match u32::from_be_bytes([*a, *b, *c, *d]) {
            0 => self.success(data).map(Some),
            // An optional LED command can be refused. Only a verified frame
            // for that exact command can end the indication exchange.
            _ if matches!(self, Self::Light(_)) => Ok(Some(Reply::LightRejected)),
            4 => Ok(Some(Reply::Busy)),
            8 if self == Self::MatchResult => Ok(Some(Reply::NoFinger)),
            code => Err(Error::Module(code)),
        }
    }

    fn success(self, data: &[u8]) -> Result<Reply, Error> {
        let slot = |hi, lo| Slot::new(u16::from_be_bytes([hi, lo]));
        match (self, data) {
            (Self::CaptureResult, &[hi, lo, progress]) => Ok(Reply::Captured {
                suggested: slot(hi, lo)?,
                progress,
            }),
            (Self::SaveResult(expected), &[hi, lo]) => {
                if slot(hi, lo)? != expected {
                    return Err(Error::Slot);
                }
                Ok(Reply::Saved(expected))
            }
            (Self::MatchResult, [0, 0, _, _, _, _]) => Ok(Reply::NoMatch),
            (Self::MatchResult, &[0, 1, a, b, hi, lo]) => Ok(Reply::Matched {
                slot: slot(hi, lo)?,
                score: u16::from_be_bytes([a, b]),
            }),
            (Self::Occupied(expected), &[state @ 0..=1, hi, lo]) => {
                if slot(hi, lo)? != expected {
                    return Err(Error::Slot);
                }
                Ok(Reply::Occupied(state == 1))
            }
            (Self::Finger, &[state @ 0..=1]) => Ok(Reply::Finger(state == 1)),
            (Self::Count, &[hi, lo]) => {
                let count = u16::from_be_bytes([hi, lo]);
                if count > SLOT_COUNT {
                    return Err(Error::Slot);
                }
                Ok(Reply::Count(count))
            }
            (_, []) if self.payload_len() == 0 => Ok(Reply::Ack),
            (_, []) => Err(Error::Length),
            _ => Err(Error::Parameter),
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
#[path = "kani.rs"]
mod proofs;
