// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Only this adapter knows the module's commands, sample count and slot type.

use crate::{Command, Reading, Sensor};
use rsk_fpm583f::operation::{Failure, Observation, Operation};
use rsk_fpm583f::uart::power::{Sensor as Module, SwitchedUart};
use rsk_fpm583f::{ENROLL_SAMPLES, Slot};

impl<U: SwitchedUart> Sensor for Module<U> {
    type Error = Failure;
    fn samples(&self) -> u8 {
        ENROLL_SAMPLES
    }

    fn start(&mut self, command: Command, now_ms: u64, deadline_ms: u64) -> Result<(), Failure> {
        let operation = match command {
            Command::Inventory => Operation::inventory(now_ms, deadline_ms),
            Command::Capture { slot, sample } => {
                let slot = Slot::new(slot).map_err(Failure::Protocol)?;
                Operation::capture(slot, sample, now_ms, deadline_ms).map_err(Failure::Protocol)?
            }
            Command::Identify => Operation::verify(now_ms, deadline_ms),
        };
        Module::start(self, operation)
    }

    fn poll(&mut self, now_ms: u64) -> Result<Option<Reading>, Failure> {
        Ok(Module::poll(self, now_ms)?.map(|value| match value {
            Observation::Inventory(slots) => Reading::Inventory(slots.mask()),
            Observation::Sample { remaining } => Reading::Sample { remaining },
            Observation::Saved(slot) => Reading::Saved(slot.id()),
            Observation::Matched { slot, .. } => Reading::Match(slot.id()),
            Observation::NoMatch => Reading::NoMatch,
        }))
    }

    fn cancel(&mut self, now_ms: u64) {
        Module::cancel(self, now_ms);
    }
}

#[cfg(test)]
#[path = "fpm583f_tests.rs"]
mod tests;
