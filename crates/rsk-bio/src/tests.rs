// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use std::collections::VecDeque;

#[path = "bindings_tests.rs"]
mod persistence;

const HID: Channel = Channel::Hid(NonZeroU32::MIN);
const BINDING: Reservation = Reservation {
    slot: 2,
    generation: NonZeroU32::MIN,
};

#[derive(Default)]
struct Fake {
    commands: Vec<Command>,
    replies: VecDeque<Reading>,
    cancelled: bool,
}

impl Sensor for Fake {
    type Error = ();
    fn samples(&self) -> u8 {
        2
    }
    fn start(&mut self, command: Command, _now_ms: u64, _deadline_ms: u64) -> Result<(), ()> {
        self.commands.push(command);
        Ok(())
    }
    fn poll(&mut self, _now_ms: u64) -> Result<Option<Reading>, ()> {
        Ok(self.replies.pop_front())
    }
    fn cancel(&mut self, _now_ms: u64) {
        self.cancelled = true;
        self.replies.clear();
    }
}

fn scripted(replies: impl IntoIterator<Item = Reading>) -> Service<Fake> {
    Service::new(Fake {
        replies: replies.into_iter().collect(),
        ..Fake::default()
    })
}

#[test]
fn samples_belong_to_one_channel_slot_and_generation() -> Result<(), Error<()>> {
    let mut service = scripted([
        Reading::Inventory(1),
        Reading::Sample { remaining: 1 },
        Reading::Saved(2),
        Reading::Inventory(5),
    ]);
    service.enroll(HID, BINDING, 1, 0, 100)?;
    assert_eq!(
        service.poll_sensor(Channel::Ccid, 1),
        Err(Error::WrongSession)
    );
    assert_eq!(service.poll_sensor(HID, 1)?, None);
    assert_eq!(
        service.poll_sensor(HID, 2)?,
        Some(Observation::Sample { remaining: 1 })
    );
    assert!(service.idle().is_none());
    assert_eq!(service.poll_sensor(HID, 3), Err(Error::WrongSession));
    assert_eq!(
        service.identify(Channel::Ccid, 1, NonZeroU32::MIN, 3, 100),
        Err(Error::Busy)
    );
    assert_eq!(
        service.next_sample(Channel::Ccid, BINDING, 4, 100),
        Err(Error::WrongSession)
    );
    let stale = Reservation {
        generation: NonZeroU32::MAX,
        ..BINDING
    };
    assert_eq!(
        service.next_sample(HID, stale, 5, 100),
        Err(Error::WrongSession)
    );
    service.next_sample(HID, BINDING, 6, 100)?;
    assert_eq!(service.poll_sensor(HID, 7)?, None);
    assert_eq!(
        service.poll_sensor(HID, 8)?,
        Some(Observation::Stored(BINDING))
    );
    assert!(service.idle().is_some());
    assert_eq!(
        service.sensor.commands,
        [
            Command::Inventory,
            Command::Capture { slot: 2, sample: 1 },
            Command::Capture { slot: 2, sample: 2 },
            Command::Inventory
        ]
    );
    Ok(())
}

#[test]
fn only_the_reserved_slot_can_change_during_enrollment() -> Result<(), Error<()>> {
    let mut service = scripted([Reading::Inventory(1 << 99)]);
    assert_eq!(
        service.enroll(HID, BINDING, 4, 0, 10),
        Err(Error::InventoryChanged)
    );
    let outside = Reservation {
        slot: MAX_TEMPLATES,
        ..BINDING
    };
    assert_eq!(
        service.enroll(HID, outside, 0, 0, 10),
        Err(Error::InventoryChanged)
    );
    service.enroll(HID, BINDING, 0, 0, 10)?;
    assert_eq!(
        service.poll_sensor(HID, 1)?,
        Some(Observation::Conflict(1 << 99))
    );
    assert_eq!(service.sensor.commands, [Command::Inventory]);
    for after in [0, 1, 4, 5 | (1 << 99)] {
        let mut service = scripted([
            Reading::Inventory(1),
            Reading::Saved(2),
            Reading::Inventory(after),
        ]);
        service.enroll(HID, BINDING, 1, 0, 10)?;
        service.poll_sensor(HID, 1)?;
        service.poll_sensor(HID, 2)?;
        assert_eq!(
            service.poll_sensor(HID, 3)?,
            Some(Observation::Conflict(after))
        );
        assert_eq!(service.poll_sensor(HID, 4), Err(Error::WrongSession));
    }
    Ok(())
}

#[test]
fn bogus_capture_progress_never_completes_enrollment() -> Result<(), Error<()>> {
    for reply in [
        Reading::Sample { remaining: 0 },
        Reading::Sample { remaining: 2 },
        Reading::Saved(1),
        Reading::Match(2),
    ] {
        let mut service = scripted([Reading::Inventory(0), reply]);
        service.enroll(HID, BINDING, 0, 0, 10)?;
        service.poll_sensor(HID, 1)?;
        assert_eq!(service.poll_sensor(HID, 2), Err(Error::Unexpected));
        assert!(service.idle().is_some());
    }
    Ok(())
}

#[test]
fn candidate_requires_a_fresh_match_in_the_authorized_set() -> Result<(), Error<()>> {
    let mut service = scripted([
        Reading::Match(2),
        Reading::NoMatch,
        Reading::Match(3),
        Reading::Match(16),
        Reading::Match(15),
    ]);
    let generation = NonZeroU32::MAX;
    assert_eq!(
        service.identify(HID, 0, generation, 0, 10),
        Err(Error::InventoryChanged)
    );
    assert_eq!(
        service.identify(HID, 1, generation, 0, 0),
        Err(Error::Timeout)
    );
    for expected in [
        Observation::Candidate {
            slot: 2,
            generation,
        },
        Observation::NoMatch,
        Observation::NoMatch,
        Observation::NoMatch,
        Observation::Candidate {
            slot: 15,
            generation,
        },
    ] {
        service.identify(HID, 0x8004, generation, 1, 5)?;
        assert_eq!(
            service.poll_sensor(Channel::Ccid, 2),
            Err(Error::WrongSession)
        );
        assert_eq!(service.poll_sensor(HID, 2)?, Some(expected));
        assert_eq!(service.poll_sensor(HID, 3), Err(Error::WrongSession));
    }
    assert_eq!(service.sensor.commands, [Command::Identify; 5]);
    Ok(())
}

#[test]
fn cancellation_and_expiry_retire_unread_results() -> Result<(), Error<()>> {
    for end in [1, 10, 30002] {
        let mut service = scripted([Reading::Match(2)]);
        service.identify(
            HID,
            4,
            BINDING.generation,
            2,
            if end == 30002 { u64::MAX } else { 10 },
        )?;
        assert_eq!(service.poll_sensor(HID, end), Err(Error::Timeout));
        assert!(service.sensor.cancelled);
        assert_eq!(service.poll_sensor(HID, end), Err(Error::WrongSession));
    }
    let mut service = scripted([Reading::Match(2)]);
    service.identify(HID, 4, BINDING.generation, 2, 100)?;
    assert_eq!(service.cancel(Channel::Ccid, 3), Err(Error::WrongSession));
    assert!(!service.sensor.cancelled);
    service.cancel(HID, 4)?;
    service.identify(Channel::Ccid, 4, BINDING.generation, 5, 100)?;
    assert_eq!(service.poll_sensor(Channel::Ccid, 6)?, None);
    Ok(())
}

#[test]
fn waiting_for_another_sample_has_its_own_bounded_hold() -> Result<(), Error<()>> {
    let mut service = scripted([Reading::Inventory(0), Reading::Sample { remaining: 1 }]);
    service.enroll(HID, BINDING, 0, 0, 100)?;
    service.poll_sensor(HID, 1)?;
    service.poll_sensor(HID, 2)?;
    service.expire(30_001)?;
    assert_eq!(service.expire(30_002), Err(Error::Timeout));
    assert!(service.idle().is_some());
    assert_eq!(
        service.next_sample(HID, BINDING, 30_003, 30_500),
        Err(Error::WrongSession)
    );
    Ok(())
}
