// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use crate::directory;
use rsk_fs::storage::ram::RamStorage;

#[test]
fn directory_requires_a_reset_marker_and_distinct_ids_and_generations() -> Result<()> {
    let mut fs = Fs::new(RamStorage::new());
    let first = NonZeroU32::MIN;
    let second = first.checked_add(1).ok_or(StoreError::Full)?;
    write_head(&mut fs, second.get(), false)?;
    assert_eq!(head(&mut fs), Err(StoreError::Corrupt));
    provision(&mut fs)?;
    reserve(&mut fs, 0, first, [1; 16])?;
    reserve(&mut fs, 1, second, [2; 16])?;
    transition(&mut fs, 1, Stage::Authorized)?;
    assert!(directory::configured(&mut fs)?);
    assert_eq!(directory::reconcile(&mut fs, 2)?.0, 2);
    for (generation, id) in [(first, [2; 16]), (second, [1; 16])] {
        reserve(&mut fs, 1, generation, id)?;
        assert_eq!(directory::configured(&mut fs), Err(StoreError::Corrupt));
    }
    Ok(())
}

#[test]
fn template_listing_and_rename_only_use_the_named_authorized_slots() -> Result<()> {
    let mut fs = Fs::new(RamStorage::new());
    let (first, id, _) = directory::reserve(&mut fs, [1; 12])?;
    directory::publish(&mut fs, first, id)?;
    let (second, other, _) = directory::reserve(&mut fs, [2; 12])?;
    directory::publish(&mut fs, second, other)?;
    assert_eq!(
        directory::rename(&mut fs, &[0; 16], "x"),
        Err(StoreError::Stale)
    );
    directory::rename(&mut fs, &other, "右手")?;
    let mut fs = Fs::new(fs.into_storage());
    let templates = directory::Templates::load(&mut fs)?;
    assert_eq!(templates.count(), 2);
    let mut names = Vec::new();
    templates.visit(&mut fs, |id, name| names.push((*id, name.to_owned())))?;
    assert_eq!(names, [(id, String::new()), (other, "右手".to_owned())]);
    transition(&mut fs, second.slot, Stage::Deleting)?;
    assert_eq!(templates.visit(&mut fs, |_, _| {}), Err(StoreError::Stale));
    assert_eq!(rename(&mut fs, second.slot, "x"), Err(StoreError::Stale));
    assert_eq!(directory::Templates::load(&mut fs)?.count(), 1);
    Ok(())
}

#[test]
fn publishing_needs_the_original_id_generation_and_retry_record() -> Result<()> {
    let mut fs = Fs::new(RamStorage::new());
    let (binding, id, _) = directory::reserve(&mut fs, [7; 12])?;
    assert_eq!(
        directory::publish(&mut fs, binding, [0; 16]),
        Err(StoreError::Stale)
    );
    let mut stale = Fs::new(RamStorage::new());
    let (mut newer, old_id, _) = directory::reserve(&mut stale, [7; 12])?;
    newer.generation = newer.generation.checked_add(1).ok_or(StoreError::Full)?;
    write_head(&mut stale, newer.generation.get(), false)?;
    assert_eq!(
        directory::publish(&mut stale, newer, old_id),
        Err(StoreError::Stale)
    );
    fs.delete(UV_STATE).map_err(|_| StoreError::Io)?;
    assert_eq!(
        directory::publish(&mut fs, binding, id),
        Err(StoreError::Stale)
    );
    assert!(!directory::configured(&mut fs)?);
    Ok(())
}

#[test]
fn a_save_interrupted_before_publication_cannot_be_claimed_or_reused() -> Result<()> {
    let mut fs = Fs::new(RamStorage::new());
    let (binding, id, _) = directory::reserve(&mut fs, [7; 12])?;
    let mut fs = Fs::new(fs.into_storage());
    assert_eq!(directory::reconcile(&mut fs, 1)?.0, 0);
    assert_eq!(entry(&mut fs, 0)?.map(|e| e.stage), Some(Stage::Saved));
    assert_eq!(
        directory::publish(&mut fs, binding, id),
        Err(StoreError::Stale)
    );
    let (next, _, _) = directory::reserve(&mut fs, [8; 12])?;
    assert_eq!(next.slot, 1);
    transition(&mut fs, 0, Stage::Retired)?;
    assert_eq!(entry(&mut fs, 0)?.map(|e| e.stage), Some(Stage::Retired));
    assert_eq!(directory::reserve(&mut fs, [9; 12])?.0.slot, 0);
    Ok(())
}

#[test]
fn v1_template_name_is_bounded_length_prefixed_utf8() -> Result<()> {
    let mut fs = Fs::new(RamStorage::new());
    let mut record = vec![1, 3, 1, 0, 0, 0];
    record.extend([7; 16]);
    record.push(64);
    record.extend([b'a'; 64]);
    record.extend([0; 4]);
    assert_eq!(record.len(), MAX_RECORD);
    checked_write(&mut fs, FIRST, &mut record)?;
    assert_eq!(entry(&mut fs, 0)?.map(|e| e.stage), Some(Stage::Authorized));
    for (length, byte) in [(63, b'a'), (64, 0xff)] {
        *record.get_mut(22).ok_or(StoreError::Corrupt)? = length;
        *record.get_mut(23).ok_or(StoreError::Corrupt)? = byte;
        checked_write(&mut fs, FIRST, &mut record)?;
        assert!(matches!(entry(&mut fs, 0), Err(StoreError::Corrupt)));
    }
    Ok(())
}
