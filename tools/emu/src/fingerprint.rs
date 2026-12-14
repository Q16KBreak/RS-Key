// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! A line entered after a prompt represents one press and release. Neither
//! the socket client nor a queued line can provide a future touch.

use crate::signals::Signals;
use rsk_bio::{Command, Reading, Sensor};
use rsk_fido::CtapError;
use rsk_fido::fingerprint::{Interaction, Reader};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

const SAMPLES: u8 = 2;

pub fn reader(lines: Receiver<String>, signals: Arc<Signals>, attach: Rc<Cell<Instant>>) -> Reader {
    // Device-lifetime allocations, as for the flash and RNG in device::run.
    let io = Box::leak(Box::new(Clock { signals, attach }));
    let sensor = Box::leak(Box::new(Fingers {
        lines,
        io,
        slots: BTreeMap::new(),
        active: None,
        first: None,
    }));
    Reader::new(sensor, io)
}

struct Clock {
    signals: Arc<Signals>,
    attach: Rc<Cell<Instant>>,
}

impl Interaction for Clock {
    fn now_ms(&self) -> u64 {
        self.attach.get().elapsed().as_millis() as u64
    }
    fn cancelled(&self) -> bool {
        self.signals.cancelled()
    }
    fn wait(&self) {
        std::thread::park_timeout(Duration::from_millis(1));
    }
}

struct Fingers {
    lines: Receiver<String>,
    io: &'static Clock,
    slots: BTreeMap<u16, String>,
    active: Option<Command>,
    first: Option<String>,
}

impl rsk_bio::ManagedSensor for Fingers {
    fn remove(&mut self, slot: u16) -> Result<(), CtapError> {
        self.slots.remove(&slot);
        Ok(())
    }

    fn clear(&mut self) -> Result<(), CtapError> {
        self.slots.clear();
        self.first = None;
        Ok(())
    }
}

impl Sensor for Fingers {
    type Error = CtapError;

    fn samples(&self) -> u8 {
        SAMPLES
    }

    fn start(&mut self, command: Command, _: u64, _: u64) -> Result<(), CtapError> {
        self.active = Some(command);
        if command != Command::Inventory {
            self.lines.try_iter().for_each(drop);
            self.io.signals.set_up_pending(true);
            match command {
                Command::Capture { sample, .. } => {
                    eprintln!("fingerprint: sample {sample}/{SAMPLES}")
                }
                Command::Identify => eprintln!("fingerprint: identify"),
                Command::Inventory => unreachable!(),
            }
        }
        Ok(())
    }

    fn poll(&mut self, now_ms: u64) -> Result<Option<Reading>, CtapError> {
        let command = self.active.ok_or(CtapError::NotAllowed)?;
        if command == Command::Inventory {
            self.active = None;
            let mask = self.slots.keys().fold(0_u128, |mask, i| mask | (1 << i));
            return Ok(Some(Reading::Inventory(mask)));
        }
        let finger = match self.lines.try_recv() {
            Ok(line) if !line.trim().is_empty() => line,
            Ok(_) | Err(TryRecvError::Empty) => return Ok(None),
            Err(TryRecvError::Disconnected) => {
                self.cancel(now_ms);
                return Err(CtapError::KeepAliveCancel);
            }
        };
        self.io.signals.set_up_pending(false);
        self.active = None;
        Ok(Some(match command {
            Command::Capture { sample: 1, .. } => {
                if self.slots.values().any(|known| *known == finger) {
                    return Err(CtapError::InvalidParameter);
                }
                self.first = Some(finger);
                Reading::Sample {
                    remaining: SAMPLES - 1,
                }
            }
            Command::Capture { slot, .. } => {
                if self.first.take().as_ref() != Some(&finger) {
                    return Err(CtapError::UvInvalid);
                }
                self.slots.insert(slot, finger);
                Reading::Saved(slot)
            }
            Command::Identify => self
                .slots
                .iter()
                .find_map(|(&slot, known)| (known == &finger).then_some(Reading::Match(slot)))
                .unwrap_or(Reading::NoMatch),
            Command::Inventory => unreachable!(),
        }))
    }

    fn cancel(&mut self, _: u64) {
        self.io.signals.set_up_pending(false);
        self.first = None;
        self.active = None;
    }
}
