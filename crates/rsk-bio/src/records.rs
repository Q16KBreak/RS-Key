// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Legacy v1 payloads inside the authenticated store. The CRC is for format
//! compatibility, not a substitute for storage authentication.

use core::num::NonZeroU32;
use rsk_crypto::crc::crc32;
use rsk_fs::{Fs, Storage};

pub(super) use rsk_fs::biometric::{FIRST, HEAD, LEGACY_END, RESET, UV_STATE};
pub(super) const VERSION: u8 = 1;
pub const NAME_MAX: u8 = 64;
const PREFIX: usize = 1 + 1 + 4 + 16 + 1;
const CRC: usize = 4;
const MAX_RECORD: usize = PREFIX + NAME_MAX as usize + CRC;

#[derive(Debug, PartialEq, Eq)]
pub enum StoreError {
    Io,
    Corrupt,
    Isolated,
    Full,
    Stale,
    Unconfigured,
    Blocked,
}

pub(super) type Result<T> = core::result::Result<T, StoreError>;

pub(super) fn read<'a, S: Storage>(
    fs: &mut Fs<S>,
    fid: u16,
    buf: &'a mut [u8],
) -> Result<Option<&'a [u8]>> {
    let Some(len) = fs.try_read(fid, buf).map_err(|_| StoreError::Io)? else {
        return Ok(None);
    };
    buf.get(..len).map(Some).ok_or(StoreError::Corrupt)
}

pub(super) fn commit<S: Storage>(fs: &mut Fs<S>, fid: u16, data: &[u8]) -> Result<()> {
    fs.put(fid, data).map_err(|_| StoreError::Io)?;
    if read(fs, fid, &mut [0; MAX_RECORD])? != Some(data) {
        return Err(StoreError::Io);
    }
    Ok(())
}

fn payload(record: &[u8]) -> Result<&[u8]> {
    let (bytes, checksum) = record
        .split_last_chunk::<CRC>()
        .ok_or(StoreError::Corrupt)?;
    if crc32(bytes).to_le_bytes() != *checksum {
        return Err(StoreError::Corrupt);
    }
    bytes.strip_prefix(&[VERSION]).ok_or(StoreError::Corrupt)
}

fn checked_write<S: Storage>(fs: &mut Fs<S>, fid: u16, record: &mut [u8]) -> Result<()> {
    let (bytes, checksum) = record
        .split_last_chunk_mut::<CRC>()
        .ok_or(StoreError::Corrupt)?;
    *checksum = crc32(bytes).to_le_bytes();
    commit(fs, fid, record)
}

pub(super) fn head<S: Storage>(fs: &mut Fs<S>) -> Result<Option<NonZeroU32>> {
    let mut marker = [0; 6];
    let reset = read(fs, RESET, &mut marker)?.map(payload).transpose()?;
    match reset {
        Some([1]) => return Err(StoreError::Isolated),
        Some([0]) | None => (),
        _ => return Err(StoreError::Corrupt),
    }
    let mut bytes = [0; 10];
    let Some(record) = read(fs, HEAD, &mut bytes)? else {
        return Ok(None);
    };
    match payload(record)? {
        [0, a, b, c, d] if reset.is_some() => NonZeroU32::new(u32::from_le_bytes([*a, *b, *c, *d]))
            .map(Some)
            .ok_or(StoreError::Corrupt),
        [1, _, _, _, _] => Err(StoreError::Isolated),
        _ => Err(StoreError::Corrupt),
    }
}

pub(super) fn provision<S: Storage>(fs: &mut Fs<S>) -> Result<()> {
    checked_write(fs, RESET, &mut [VERSION, 0, 0, 0, 0, 0])
}

pub(super) fn latch_reset<S: Storage>(fs: &mut Fs<S>) -> Result<()> {
    checked_write(fs, RESET, &mut [VERSION, 1, 0, 0, 0, 0])
}

pub(super) fn write_head<S: Storage>(
    fs: &mut Fs<S>,
    generation: u32,
    isolated: bool,
) -> Result<()> {
    let [a, b, c, d] = generation.to_le_bytes();
    checked_write(
        fs,
        HEAD,
        &mut [VERSION, u8::from(isolated), a, b, c, d, 0, 0, 0, 0],
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Stage {
    Pending = 1,
    Saved = 2,
    Authorized = 3,
    Deleting = 4,
    Retired = 5,
}

#[derive(Clone, Copy)]
pub(super) struct Entry {
    pub stage: Stage,
    pub generation: NonZeroU32,
    pub id: [u8; 16],
}

pub(super) fn entry<S: Storage>(fs: &mut Fs<S>, slot: u16) -> Result<Option<Entry>> {
    named_entry(fs, slot, &mut [0; MAX_RECORD]).map(|entry| entry.map(|(e, _)| e))
}

pub(super) fn named_entry<'a, S: Storage>(
    fs: &mut Fs<S>,
    slot: u16,
    bytes: &'a mut [u8],
) -> Result<Option<(Entry, &'a str)>> {
    let Some(record) = read(fs, FIRST + slot, bytes)? else {
        return Ok(None);
    };
    let [tag, a, b, c, d, rest @ ..] = payload(record)? else {
        return Err(StoreError::Corrupt);
    };
    let stage = match tag {
        1 => Stage::Pending,
        2 => Stage::Saved,
        3 => Stage::Authorized,
        4 => Stage::Deleting,
        5 => Stage::Retired,
        _ => return Err(StoreError::Corrupt),
    };
    let generation =
        NonZeroU32::new(u32::from_le_bytes([*a, *b, *c, *d])).ok_or(StoreError::Corrupt)?;
    let (id, tail) = rest.split_first_chunk::<16>().ok_or(StoreError::Corrupt)?;
    let (length, name) = tail.split_first().ok_or(StoreError::Corrupt)?;
    if usize::from(*length) != name.len() || *length > NAME_MAX {
        return Err(StoreError::Corrupt);
    }
    Ok(Some((
        Entry {
            stage,
            generation,
            id: *id,
        },
        core::str::from_utf8(name).map_err(|_| StoreError::Corrupt)?,
    )))
}

pub(super) fn visit<S: Storage>(
    fs: &mut Fs<S>,
    slot: u16,
    visit: impl FnOnce(&[u8; 16], &str),
) -> Result<()> {
    let mut bytes = [0; MAX_RECORD];
    let (entry, name) = named_entry(fs, slot, &mut bytes)?.ok_or(StoreError::Stale)?;
    if entry.stage != Stage::Authorized {
        return Err(StoreError::Stale);
    }
    visit(&entry.id, name);
    Ok(())
}

pub(super) fn rename<S: Storage>(fs: &mut Fs<S>, slot: u16, name: &str) -> Result<()> {
    let mut bytes = [0; MAX_RECORD];
    let (entry, _) = named_entry(fs, slot, &mut bytes)?.ok_or(StoreError::Stale)?;
    if entry.stage != Stage::Authorized {
        return Err(StoreError::Stale);
    }
    *bytes.get_mut(PREFIX - 1).ok_or(StoreError::Corrupt)? =
        u8::try_from(name.len()).map_err(|_| StoreError::Full)?;
    let end = PREFIX + name.len();
    bytes
        .get_mut(PREFIX..end)
        .ok_or(StoreError::Full)?
        .copy_from_slice(name.as_bytes());
    checked_write(
        fs,
        FIRST + slot,
        bytes.get_mut(..end + CRC).ok_or(StoreError::Full)?,
    )
}

/// New entries are unnamed. Never rewrite a legacy name to change the stage.
pub(super) fn reserve<S: Storage>(
    fs: &mut Fs<S>,
    slot: u16,
    generation: NonZeroU32,
    id: [u8; 16],
) -> Result<()> {
    let mut bytes = [0; PREFIX + CRC];
    let [version, stage, a, b, c, d, template @ .., _, _, _, _, _] = &mut bytes;
    *version = VERSION;
    *stage = Stage::Pending as u8;
    [*a, *b, *c, *d] = generation.get().to_le_bytes();
    *template = id;
    checked_write(fs, FIRST + slot, &mut bytes)
}

pub(super) fn transition<S: Storage>(fs: &mut Fs<S>, slot: u16, stage: Stage) -> Result<()> {
    let mut bytes = [0; MAX_RECORD];
    let len = fs
        .try_read(FIRST + slot, &mut bytes)
        .map_err(|_| StoreError::Io)?
        .ok_or(StoreError::Stale)?;
    let record = bytes.get_mut(..len).ok_or(StoreError::Corrupt)?;
    payload(record)?;
    *record.get_mut(1).ok_or(StoreError::Corrupt)? = stage as u8;
    checked_write(fs, FIRST + slot, record)
}

#[cfg(test)]
#[path = "records_tests.rs"]
mod tests;
