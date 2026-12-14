// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use rsk_fs::Storage;
use rsk_fs::storage::StorageState;

#[test]
fn small_flash_v2_import_keeps_legacy_biometric_and_credential_records() {
    let main = 0..896 * 1024;
    let counter = main.end..main.end + 128 * 1024;
    let flash = FlashFile::open(None, None).unwrap();
    let mut legacy = rsk_store::SeqStorage::new(
        flash.clone(),
        main.clone(),
        counter.clone(),
        Cache::new_uncached(),
        Cache::new_uncached(),
    );
    // Pre-v2 payloads, including a named template older than the directory.
    legacy
        .write(0xC200, &[1, 0, 7, 0, 0, 0, 191, 74, 73, 231])
        .unwrap();
    legacy.write(0xC201, &[1, 0, 190, 35, 194, 88]).unwrap();
    legacy
        .write(
            0xC213,
            &[
                1, 3, 5, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 6, 229,
                143, 179, 230, 137, 139, 12, 237, 34, 142,
            ],
        )
        .unwrap();
    legacy.write(0x1092, &[1, 2, 253]).unwrap();
    legacy.write(0xCF00, b"credential slot").unwrap();
    let count = rsk_fs::counter::EF_COUNTER.get();
    legacy.write(count, &71_u32.to_le_bytes()).unwrap();
    drop(legacy);

    for epoch in [1, 2] {
        let source = rsk_store::authenticated::KeySource::new(
            rsk_crypto::sha256(b"RSKEMU01"),
            blank_root,
            false,
        );
        let mut store = EmuStore::new_unmounted(
            flash.clone(),
            main.clone(),
            counter.clone(),
            source,
            main_cache,
        );
        store.boot([epoch; 16]).unwrap();
        assert_eq!(store.state(), StorageState::Ready);
        let mut fs = rsk_fs::Fs::new(store);
        fs.scan();
        assert_eq!(rsk_bio::configured(&mut fs), Ok(true));
        assert_eq!(rsk_bio::retries(&mut fs), Ok(Some(2)));
        let mut credential = [0; 15];
        assert_eq!(fs.read(0xCF00, &mut credential), Some(15));
        assert_eq!(&credential, b"credential slot");
        let mut counter_bytes = [0; 4];
        assert_eq!(fs.read(count, &mut counter_bytes), Some(4));
        assert_eq!(u32::from_le_bytes(counter_bytes), 71);
    }
}

#[test]
fn existing_legacy_image_migrates_on_open_and_keeps_its_geometry_and_values() {
    let path = std::env::temp_dir().join(format!("rsk-auto-legacy-{}.store", std::process::id()));
    assert!(!path.exists());
    let flash = FlashFile::open(Some(path.clone()), None).unwrap();
    let mut legacy = rsk_store::SeqStorage::new(
        flash,
        MAIN_RANGE,
        COUNTER_RANGE,
        Cache::new_uncached(),
        Cache::new_uncached(),
    );
    legacy.write(0xB000, b"existing owner").unwrap();
    let counter = rsk_fs::counter::COUNTER_FIDS[0].get();
    legacy.write(counter, &1234_u32.to_le_bytes()).unwrap();
    drop(legacy);
    let mut store = open(Some(path.clone()), None, b"RSKEMU01").unwrap();
    assert_eq!(store.state(), StorageState::Ready);
    let mut out = [0; 16];
    assert_eq!(store.read(0xB000, &mut out), Some(14));
    assert_eq!(&out[..14], b"existing owner");
    assert_eq!(store.read(counter, &mut out), Some(4));
    assert_eq!(&out[..4], &1234_u32.to_le_bytes());
    let medium = fs::read(&path).unwrap();
    assert_eq!(medium.len(), MAGIC.len() + PAGES * WORD * PAGE_WORDS);
    assert_eq!(&medium[..MAGIC.len()], MAGIC);
    drop(store);
    let mut reboot = open(Some(path.clone()), None, b"RSKEMU01").unwrap();
    assert_eq!(reboot.read(0xB000, &mut out), Some(14));
    assert_eq!(fs::read(&path).unwrap(), medium);
    let refused = open(Some(path.clone()), None, b"DIFFERNT").unwrap();
    assert_eq!(refused.state(), StorageState::Recovery);
    assert_eq!(fs::read(&path).unwrap(), medium);
    fs::remove_file(path).unwrap();
}

#[test]
fn existing_wholly_erased_image_initializes_without_a_setup_command() {
    let path = std::env::temp_dir().join(format!("rsk-auto-blank-{}.store", std::process::id()));
    assert!(!path.exists());
    let mut bytes = MAGIC.to_vec();
    bytes.resize(MAGIC.len() + PAGES * WORD * PAGE_WORDS, 0xFF);
    fs::write(&path, bytes).unwrap();
    let mut store = open(Some(path.clone()), None, b"RSKEMU01").unwrap();
    assert_eq!(store.state(), StorageState::Ready);
    assert_eq!(store.read(0xB000, &mut []), None);
    assert!(!store.last_error());
    fs::remove_file(path).unwrap();
}
