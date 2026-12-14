// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use crate::records::{FIRST, HEAD, RESET, UV_STATE};
use rsk_fs::storage::{faults::Silent, ram::RamStorage};
use rsk_fs::{Fs, Storage};

type TestResult<T = ()> = Result<T, Error<()>>;

fn saved<S: Storage>(fs: &mut Fs<S>) -> TestResult<(Pending, Receipt)> {
    let mut service = scripted([
        Reading::Inventory(0),
        Reading::Saved(0),
        Reading::Inventory(1),
    ]);
    let pending = service.begin_enrollment(fs, HID, [9; 12], 0, 10)?;
    assert_eq!(service.poll(fs, HID, 1)?, None);
    assert_eq!(service.poll(fs, HID, 2)?, None);
    let Some(Event::Stored(receipt)) = service.poll(fs, HID, 3)? else {
        return Err(Error::Unexpected);
    };
    Ok((pending, receipt))
}

fn enrolled<S: Storage>(fs: &mut Fs<S>) -> TestResult {
    let (pending, receipt) = saved(fs)?;
    pending.publish(fs, receipt).map_err(Error::Store)
}

impl ManagedSensor for Fake {
    fn remove(&mut self, slot: u16) -> Result<(), ()> {
        assert_eq!(slot, 0);
        self.clear()
    }

    fn clear(&mut self) -> Result<(), ()> {
        if self.cancelled { Err(()) } else { Ok(()) }
    }
}

#[test]
fn borrowed_sensor_forwards_enrollment_and_cancellation() -> TestResult {
    let mut fs = Fs::new(RamStorage::new());
    let mut sensor = Fake {
        replies: [Reading::Inventory(0), Reading::Sample { remaining: 1 }].into(),
        ..Fake::default()
    };
    let mut service = Service::new(&mut sensor);
    let pending = service.begin_enrollment(&mut fs, HID, [7; 12], 0, 100)?;
    assert_eq!(service.poll(&mut fs, HID, 1)?, None);
    assert_eq!(
        service.poll(&mut fs, HID, 2)?,
        Some(Event::Sample { remaining: 1 })
    );
    service.cancel(HID, 3)?;
    assert!(service.sensor.cancelled);
    assert_eq!(
        service.sensor.commands,
        [Command::Inventory, Command::Capture { slot: 0, sample: 1 }]
    );
    assert_eq!(
        service.remove(&mut fs, pending.id()),
        Err(Error::Store(StoreError::Stale))
    );
    Ok(())
}

#[test]
fn failed_erase_revokes_before_sensor_io_and_can_be_retried_by_id() -> TestResult {
    let mut fs = Fs::new(RamStorage::new());
    let (pending, receipt) = saved(&mut fs)?;
    let id = *pending.id();
    pending.publish(&mut fs, receipt).map_err(Error::Store)?;
    let Some(Event::Matched(binding)) = attempt(&mut fs, HID, 1, Reading::Match(0))? else {
        return Err(Error::Unexpected);
    };
    let mut fake = Fake {
        cancelled: true,
        ..Fake::default()
    };
    let mut service = Service::new(&mut fake);
    assert_eq!(service.remove(&mut fs, &id), Err(Error::Sensor(())));
    let mut fs = Fs::new(fs.into_storage());
    assert_eq!(binding.check(&mut fs), Err(StoreError::Stale));
    assert_eq!(configured(&mut fs), Ok(false));
    service.sensor.cancelled = false;
    service.remove(&mut fs, &id)?;
    assert_eq!(
        records::entry(&mut fs, 0)
            .map_err(Error::Store)?
            .map(|e| e.stage),
        Some(records::Stage::Retired)
    );
    Ok(())
}

#[test]
fn a_failed_physical_reset_keeps_bindings_isolated_across_reboot() -> TestResult {
    let mut fs = Fs::new(RamStorage::new());
    enrolled(&mut fs)?;
    let mut fake = Fake {
        cancelled: true,
        ..Fake::default()
    };
    let mut service = Service::new(&mut fake);
    assert_eq!(service.reset(&mut fs), Err(Error::Sensor(())));
    let mut fs = Fs::new(fs.into_storage());
    assert_eq!(configured(&mut fs), Err(StoreError::Isolated));
    service.sensor.cancelled = false;
    service.reset(&mut fs)?;
    assert_eq!(configured(&mut fs), Err(StoreError::Isolated));
    Ok(())
}

fn attempt<S: Storage>(
    fs: &mut Fs<S>,
    channel: Channel,
    slots: u128,
    reply: Reading,
) -> TestResult<Option<Event>> {
    let mut service = scripted([Reading::Inventory(slots), reply]);
    service.verify(channel, 0, 100)?;
    assert_eq!(service.poll(fs, channel, 1)?, None);
    service.poll(fs, channel, 2)
}

#[test]
fn retries_survive_reboot_and_are_shared_but_not_consent() -> TestResult {
    let mut fs = Fs::new(RamStorage::new());
    enrolled(&mut fs)?;
    for n in (0..MAX_RETRIES).rev() {
        let channel = if n % 2 == 0 { HID } else { Channel::Ccid };
        let reply = if n % 2 == 0 {
            Reading::NoMatch
        } else {
            Reading::Match(12)
        };
        assert_eq!(attempt(&mut fs, channel, 1, reply)?, Some(Event::NoMatch));
        fs = Fs::new(fs.into_storage());
        assert_eq!(retries(&mut fs), Ok(Some(n)));
    }
    let mut service = scripted([Reading::Inventory(1), Reading::Match(0)]);
    service.verify(HID, 0, 10)?;
    assert_eq!(
        service.poll(&mut fs, HID, 1),
        Err(Error::Store(StoreError::Blocked))
    );
    assert_eq!(service.sensor.commands, [Command::Inventory]);
    restore_after_pin(&mut fs).map_err(Error::Store)?;
    service.sensor.replies = [Reading::Inventory(1), Reading::Match(0)].into();
    service.verify(HID, 3, 10)?;
    service.poll(&mut fs, HID, 4)?;
    assert_eq!(retries(&mut fs), Ok(Some(7)));
    assert_eq!(
        service.poll(&mut fs, Channel::Ccid, 5),
        Err(Error::WrongSession)
    );
    assert_eq!(
        service.poll(&mut fs, HID, 6)?,
        Some(Event::Matched(Reservation {
            slot: 0,
            generation: NonZeroU32::MIN
        }))
    );
    assert_eq!(retries(&mut fs), Ok(Some(8)));
    Ok(())
}

#[test]
fn interrupted_or_superseded_enrollment_has_no_authority() -> TestResult {
    let mut fs = Fs::new(RamStorage::new());
    let (old, receipt) = saved(&mut fs)?;
    assert_eq!(old.id(), &[9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 1, 0, 0, 0]);
    let store = fs.into_storage();
    let mut reboot = Fs::new(store.clone());
    let mut fs = Fs::new(store);
    assert_eq!(
        attempt(&mut reboot, HID, 1, Reading::Match(0)),
        Err(Error::Store(StoreError::Unconfigured))
    );
    assert_eq!(configured(&mut reboot), Ok(false));
    let (new, fresh) = saved(&mut fs)?;
    assert_ne!(new.id(), old.id());
    assert_eq!(old.publish(&mut fs, receipt), Err(StoreError::Stale));
    assert_eq!(configured(&mut fs), Ok(false));
    new.publish(&mut fs, fresh).map_err(Error::Store)?;
    assert_eq!(configured(&mut fs), Ok(true));
    Ok(())
}

#[test]
fn an_occupied_reservation_is_not_adopted_and_stale_receipts_are_not_portable() -> TestResult {
    let mut fs = Fs::new(RamStorage::new());
    let (_, receipt) = saved(&mut fs)?;
    let mut service = scripted([Reading::Inventory(1)]);
    let new = service.begin_enrollment(&mut fs, HID, [4; 12], 0, 10)?;
    assert_eq!(service.poll(&mut fs, HID, 1), Err(Error::InventoryChanged));
    assert_eq!(service.sensor.commands, [Command::Inventory]);
    assert_eq!(new.publish(&mut fs, receipt), Err(StoreError::Stale));
    assert_eq!(configured(&mut fs), Ok(false));
    assert_eq!(retries(&mut fs), Ok(Some(8)));
    Ok(())
}

#[test]
fn cancellation_spends_only_an_attempt_that_reached_identification() -> TestResult {
    let mut fs = Fs::new(RamStorage::new());
    enrolled(&mut fs)?;
    let mut service = scripted([]);
    service.verify(HID, 0, 10)?;
    service.cancel(HID, 1)?;
    assert_eq!(retries(&mut fs), Ok(Some(8)));
    service.sensor.replies = [Reading::Inventory(1), Reading::Match(0)].into();
    service.verify(HID, 2, 10)?;
    service.poll(&mut fs, HID, 3)?;
    service.cancel(HID, 4)?;
    assert_eq!(service.poll(&mut fs, HID, 5), Err(Error::WrongSession));
    assert_eq!(retries(&mut Fs::new(fs.into_storage())), Ok(Some(7)));
    Ok(())
}

#[test]
fn a_lost_write_never_starts_a_match_or_returns_success() -> TestResult {
    let (store, medium) = Silent::new();
    let mut fs = Fs::new(store);
    let (pending, receipt) = saved(&mut fs)?;
    medium.arm_once(FIRST);
    assert_eq!(pending.publish(&mut fs, receipt), Err(StoreError::Io));
    assert_eq!(configured(&mut fs), Ok(false));
    enrolled(&mut fs)?;
    let mut service = scripted([Reading::Inventory(1)]);
    medium.arm_once(UV_STATE);
    service.verify(HID, 0, 10)?;
    assert_eq!(
        service.poll(&mut fs, HID, 1),
        Err(Error::Store(StoreError::Io))
    );
    assert_eq!(service.sensor.commands, [Command::Inventory]);
    let mut service = scripted([Reading::Inventory(1), Reading::Match(0)]);
    service.verify(HID, 2, 10)?;
    service.poll(&mut fs, HID, 3)?;
    medium.arm_once(UV_STATE);
    assert_eq!(
        service.poll(&mut fs, HID, 4),
        Err(Error::Store(StoreError::Io))
    );
    assert_eq!(retries(&mut fs), Ok(Some(7)));
    assert_eq!(medium.attempts(), 3);
    Ok(())
}

#[test]
fn disappearance_and_unknown_occupancy_survive_reboot() -> TestResult {
    for (slots, reason) in [
        (0, StoreError::Stale),
        (1 | (1 << 99), StoreError::Isolated),
    ] {
        let mut fs = Fs::new(RamStorage::new());
        enrolled(&mut fs)?;
        assert_eq!(
            attempt(&mut fs, HID, slots, Reading::Match(0)),
            Err(Error::Store(reason))
        );
        let mut fs = Fs::new(fs.into_storage());
        let blocked = if slots == 0 {
            StoreError::Unconfigured
        } else {
            StoreError::Isolated
        };
        assert_eq!(
            attempt(&mut fs, HID, 1, Reading::Match(0)),
            Err(Error::Store(blocked))
        );
        assert_eq!(retries(&mut fs), Ok(Some(8)));
    }
    Ok(())
}

#[test]
fn a_changed_directory_or_failed_read_cannot_restore_retries() -> TestResult {
    let (store, medium) = Silent::new();
    let mut fs = Fs::new(store);
    enrolled(&mut fs)?;
    let mut service = scripted([Reading::Inventory(1), Reading::Match(0)]);
    service.verify(HID, 0, 100)?;
    service.poll(&mut fs, HID, 1)?;
    records::write_head(&mut fs, 2, false).map_err(Error::Store)?;
    assert_eq!(
        service.poll(&mut fs, HID, 2),
        Err(Error::Store(StoreError::Stale))
    );
    medium.fault_read(Some(FIRST));
    assert_eq!(
        attempt(&mut fs, HID, 1, Reading::Match(0)),
        Err(Error::Store(StoreError::Io))
    );
    assert_eq!(retries(&mut fs), Ok(Some(7)));
    Ok(())
}

// Independent v1 fixture: head generation 7, slot 3 from generation 5, name “右手”.
const LEGACY: &[u8] = &[
    1, 3, 5, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 6, 229, 143, 179, 230,
    137, 139, 12, 237, 34, 142,
];

fn legacy() -> TestResult<Fs<RamStorage>> {
    let mut fs = Fs::new(RamStorage::new());
    for (fid, value) in [
        (0xC200, &[1, 0, 7, 0, 0, 0, 191, 74, 73, 231][..]),
        (0xC201, &[1, 0, 190, 35, 194, 88]),
        (0xC213, LEGACY),
        (0x1092, &[1, 2, 253]),
    ] {
        fs.put(fid, value)
            .map_err(|_| Error::Store(StoreError::Io))?;
    }
    Ok(fs)
}

#[test]
fn legacy_named_template_keeps_its_existing_budget() -> TestResult {
    let mut fs = legacy()?;
    assert_eq!(retries(&mut fs), Ok(Some(2)));
    assert_eq!(
        attempt(&mut fs, HID, 8, Reading::NoMatch)?,
        Some(Event::NoMatch)
    );
    assert_eq!(retries(&mut fs), Ok(Some(1)));
    let Some(Event::Matched(binding)) = attempt(&mut fs, HID, 8, Reading::Match(3))? else {
        return Err(Error::Unexpected);
    };
    assert_eq!(binding.generation.get(), 7);
    assert_eq!(binding.check(&mut fs), Ok(()));
    assert_eq!(retries(&mut fs), Ok(Some(8)));
    assert_eq!(
        records::read(&mut fs, FIRST + 3, &mut [0; 91]),
        Ok(Some(LEGACY))
    );
    Ok(())
}

#[test]
fn reset_corruption_and_missing_counters_are_not_a_blank_device() -> TestResult {
    for (fid, bad) in [
        (HEAD, &[1, 0, 8, 0, 0, 0, 191, 74, 73, 231][..]),
        (RESET, &[1, 1, 40, 19, 197, 47]),
        (FIRST, LEGACY),
        (FIRST + MAX_TEMPLATES, &[]),
        (UV_STATE, &[1, 9, 246]),
        (UV_STATE, &[1, 1, 255]),
        (UV_STATE, &[1, 1, 254, 0]),
    ] {
        let mut fs = legacy()?;
        fs.put(fid, bad).map_err(|_| Error::Unexpected)?;
        let reason = if fid == RESET {
            StoreError::Isolated
        } else {
            StoreError::Corrupt
        };
        assert_eq!(
            attempt(&mut fs, HID, 8, Reading::Match(3)),
            Err(Error::Store(reason))
        );
    }
    let mut fs = legacy()?;
    fs.delete(UV_STATE).map_err(|_| Error::Unexpected)?;
    let mut service = scripted([]);
    assert_eq!(
        service.begin_enrollment(&mut fs, HID, [1; 12], 0, 10),
        Err(Error::Store(StoreError::Corrupt))
    );
    restore_after_pin(&mut fs).map_err(Error::Store)?;
    assert_eq!(retries(&mut fs), Ok(None));
    Ok(())
}
