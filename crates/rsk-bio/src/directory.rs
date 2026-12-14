// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! A slot is usable only while both the directory and the module agree.
//! Abandoned saves stay unbound. A missing binding cannot heal by reappearing.

use crate::records::{self, Entry, Result, Stage, StoreError, UV_STATE};
use crate::{MAX_TEMPLATES, Reservation};
use core::num::NonZeroU32;
use rsk_fs::{Fs, Storage};

pub const MAX_RETRIES: u8 = 8;

pub fn retries<S: Storage>(fs: &mut Fs<S>) -> Result<Option<u8>> {
    records::read(fs, UV_STATE, &mut [0; 3])?
        .map(decode_retries)
        .transpose()
}

fn decode_retries(record: &[u8]) -> Result<u8> {
    match record {
        [records::VERSION, n, inverse] if *n <= MAX_RETRIES && *n == !inverse => Ok(*n),
        _ => Err(StoreError::Corrupt),
    }
}

fn set_retries<S: Storage>(fs: &mut Fs<S>, n: u8) -> Result<()> {
    records::commit(fs, UV_STATE, &[records::VERSION, n, !n])
}

/// Only an independently verified PIN can unblock UV. Never recreate a lost
/// counter behind an existing directory.
pub fn restore_after_pin<S: Storage>(fs: &mut Fs<S>) -> Result<()> {
    if retries(fs)?.is_some_and(|n| n != MAX_RETRIES) {
        set_retries(fs, MAX_RETRIES)?;
    }
    Ok(())
}

struct Directory {
    generation: Option<NonZeroU32>,
    entries: [Option<Entry>; MAX_TEMPLATES as usize],
    authorized: u16,
}

impl Directory {
    fn load<S: Storage>(fs: &mut Fs<S>) -> Result<Self> {
        let generation = records::head(fs)?;
        // The v1 namespace reserved more FIDs than it could authorize. The
        // boot index answers confirmed absence without a flash read.
        for fid in records::FIRST + MAX_TEMPLATES..records::LEGACY_END {
            if fs
                .try_read(fid, &mut [])
                .map_err(|_| StoreError::Io)?
                .is_some()
            {
                return Err(StoreError::Corrupt);
            }
        }
        let mut entries = [None; MAX_TEMPLATES as usize];
        let mut authorized = 0;
        for slot in 0..MAX_TEMPLATES {
            let Some(entry) = records::entry(fs, slot)? else {
                continue;
            };
            if Some(entry.generation) > generation
                || entries.iter().flatten().any(|other: &Entry| {
                    entry.id == other.id || entry.generation == other.generation
                })
            {
                return Err(StoreError::Corrupt);
            }
            if entry.stage == Stage::Authorized {
                authorized |= 1 << slot;
            }
            *entries
                .get_mut(usize::from(slot))
                .ok_or(StoreError::Corrupt)? = Some(entry);
        }
        Ok(Self {
            generation,
            entries,
            authorized,
        })
    }

    fn current(&self, binding: Reservation, stage: Stage) -> Result<Entry> {
        let entry = self
            .entries
            .get(usize::from(binding.slot))
            .copied()
            .flatten()
            .ok_or(StoreError::Stale)?;
        if self.generation != Some(binding.generation) || entry.stage != stage {
            return Err(StoreError::Stale);
        }
        Ok(entry)
    }
}

pub fn configured<S: Storage>(fs: &mut Fs<S>) -> Result<bool> {
    Ok(Directory::load(fs)?.authorized != 0)
}

pub(super) fn reserve<S: Storage>(
    fs: &mut Fs<S>,
    nonce: [u8; 12],
) -> Result<(Reservation, [u8; 16], u16)> {
    let directory = Directory::load(fs)?;
    let slot = (0..MAX_TEMPLATES)
        .zip(directory.entries)
        .find_map(|(slot, entry)| {
            entry
                .is_none_or(|e| matches!(e.stage, Stage::Retired | Stage::Pending))
                .then_some(slot)
        })
        .ok_or(StoreError::Full)?;
    let generation = match directory.generation {
        Some(current) => current.checked_add(1).ok_or(StoreError::Full)?,
        None => NonZeroU32::MIN,
    };
    let mut id = [0; 16];
    let [salt @ .., a, b, c, d] = &mut id;
    *salt = nonce;
    [*a, *b, *c, *d] = generation.get().to_le_bytes();
    if directory.entries.iter().flatten().any(|e| id == e.id) {
        return Err(StoreError::Stale);
    }
    if retries(fs)?.is_none() {
        if directory.generation.is_some() {
            return Err(StoreError::Corrupt);
        }
        set_retries(fs, MAX_RETRIES)?;
    }
    if directory.generation.is_none() {
        records::provision(fs)?;
    }
    records::write_head(fs, generation.get(), false)?;
    records::reserve(fs, slot, generation, id)?;
    Ok((Reservation { slot, generation }, id, directory.authorized))
}

pub(super) fn publish<S: Storage>(
    fs: &mut Fs<S>,
    binding: Reservation,
    id: [u8; 16],
) -> Result<()> {
    let entry = Directory::load(fs)?.current(binding, Stage::Pending)?;
    if entry.id != id || entry.generation != binding.generation || retries(fs)?.is_none() {
        return Err(StoreError::Stale);
    }
    records::transition(fs, binding.slot, Stage::Authorized)
}

/// Reconcile once before a match, never a second time on the reply path.
/// Unknown occupancy locks the directory; disappearance retires that binding.
pub(super) fn reconcile<S: Storage>(
    fs: &mut Fs<S>,
    slots: u128,
) -> Result<(u16, Option<NonZeroU32>)> {
    let directory = Directory::load(fs)?;
    let mut unknown = slots;
    let mut changed = false;
    for (slot, entry) in (0..MAX_TEMPLATES).zip(directory.entries) {
        let Some(entry) = entry else { continue };
        let present = slots & (1 << slot) != 0;
        if entry.stage != Stage::Retired {
            unknown &= !(1 << slot);
        }
        match (entry.stage, present) {
            (Stage::Authorized, false) => {
                records::transition(fs, slot, Stage::Deleting)?;
                changed = true;
            }
            (Stage::Pending, true) => records::transition(fs, slot, Stage::Saved)?,
            _ => (),
        }
    }
    if unknown != 0 {
        records::write_head(fs, directory.generation.map_or(0, NonZeroU32::get), true)?;
        return Err(StoreError::Isolated);
    }
    if changed {
        return Err(StoreError::Stale);
    }
    Ok((directory.authorized, directory.generation))
}

pub(super) fn spend<S: Storage>(fs: &mut Fs<S>, slots: u128) -> Result<(u16, NonZeroU32)> {
    let (authorized, generation) = reconcile(fs, slots)?;
    if authorized == 0 {
        return Err(StoreError::Unconfigured);
    }
    let generation = generation.ok_or(StoreError::Unconfigured)?;
    let remaining = retries(fs)?.ok_or(StoreError::Corrupt)?;
    set_retries(fs, remaining.checked_sub(1).ok_or(StoreError::Blocked)?)?;
    Ok((authorized, generation))
}

pub(super) fn accept<S: Storage>(fs: &mut Fs<S>, candidate: Reservation) -> Result<()> {
    Directory::load(fs)?.current(candidate, Stage::Authorized)?;
    if retries(fs)?.is_none() {
        return Err(StoreError::Corrupt);
    }
    set_retries(fs, MAX_RETRIES)
}

#[cfg(kani)]
#[path = "directory_kani.rs"]
mod proofs;
