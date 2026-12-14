// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Only this adapter knows the module's commands, sample count and slot type.

use crate::{Command, ManagedSensor, Reading, SESSION_MS, Sensor};
use rsk_fpm583f::operation::{Failure, Observation, Operation};
use rsk_fpm583f::uart::power::{Phase, Sensor as Module, SwitchedUart};
use rsk_fpm583f::{ENROLL_SAMPLES, Slot};

/// The board owns the monotonic clock, USB cancellation and applet error mapping.
pub trait Runtime {
    type Error;
    fn now_ms(&self) -> u64;
    fn wait(&self) -> Result<(), Self::Error>;
    fn fault(error: Failure) -> Self::Error;
    fn touch(&self) -> Option<&dyn Touch<Self::Error>> {
        None
    }
}

/// Only a new interrupt during `wait_for_rise` is evidence of presence.
pub trait Touch<E> {
    fn timeout_ms(&self) -> u32;
    fn state(&self) -> TouchState;
    fn wait_for_rise(&self, deadline_ms: u64) -> Result<(), E>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TouchState {
    Quiet,
    Held,
    /// A pulse outside the current request exhausted the module's one-shot wake.
    Stale,
}

// User-visible completions never wait for release or initiate a power cycle.
const WARM_MS: u64 = 5_000;

pub struct Backend<U, R> {
    module: Module<U>,
    runtime: R,
    warm_until: u64,
    feedback: Option<bool>,
    primed: bool,
}

impl<U: SwitchedUart, R: Runtime> Backend<U, R> {
    pub fn new(uart: U, runtime: R) -> Self {
        Self {
            module: Module::new(uart),
            runtime,
            warm_until: 0,
            feedback: None,
            primed: false,
        }
    }

    fn begin(&mut self, operation: Operation, deadline_ms: u64) -> Result<(), R::Error> {
        // A new request supersedes an unsent indication, never an in-flight frame.
        self.feedback = None;
        while !self.module.ready() {
            let now = self.runtime.now_ms();
            if now >= deadline_ms {
                return Err(R::fault(Failure::Timeout));
            }
            match self.module.wake(now) {
                // A sleep exchange may already be on the wire: finish before rearming.
                Ok(()) | Err(Failure::Busy) => (),
                Err(e) => return Err(R::fault(e)),
            }
            if self.module.ready() {
                break;
            }
            self.module.poll(now).map_err(R::fault)?;
            self.runtime.wait()?;
        }
        self.module.start(operation).map_err(R::fault)
    }

    fn presence(&mut self, deadline: u64) -> Result<(), R::Error> {
        loop {
            self.runtime.wait()?;
            let now = self.runtime.now_ms();
            if now >= deadline {
                return Err(R::fault(Failure::Timeout));
            }
            // A blocking UP request owns the worker; advance any pending drain
            // and ordinary sleep here instead of waiting for the idle task.
            self.warm_until = 0;
            self.maintain(now)?;
            if self.module.phase() == Phase::Off && self.primed {
                let touch = self
                    .runtime
                    .touch()
                    .ok_or_else(|| R::fault(Failure::Unavailable))?;
                if touch.state() == TouchState::Quiet {
                    touch.wait_for_rise(deadline)?;
                    self.primed = false;
                    return Ok(());
                }
            }
        }
    }

    fn erase(&mut self, op: impl FnOnce(u64, u64) -> Operation) -> Result<(), R::Error> {
        let now = self.runtime.now_ms();
        let deadline = now.saturating_add(SESSION_MS);
        self.begin(op(now, deadline), deadline)?;
        loop {
            let now = self.runtime.now_ms();
            match self.module.poll(now).map_err(R::fault)? {
                Some(Observation::Erased) => {
                    self.warm_until = now.saturating_add(WARM_MS);
                    return Ok(());
                }
                Some(_) => return Err(R::fault(Failure::Unexpected)),
                None => {
                    if let Err(error) = self.runtime.wait() {
                        self.module.cancel(now);
                        return Err(error);
                    }
                }
            }
        }
    }
}

impl<U: SwitchedUart, R: Runtime> ManagedSensor for Backend<U, R> {
    fn wait_touch(&mut self) -> Option<Result<(), R::Error>> {
        let timeout = self.runtime.touch()?.timeout_ms();
        Some(self.presence(self.runtime.now_ms().saturating_add(u64::from(timeout))))
    }

    fn remove(&mut self, slot: u16) -> Result<(), R::Error> {
        let slot = Slot::new(slot).map_err(|e| R::fault(Failure::Protocol(e)))?;
        self.erase(|now, deadline| Operation::remove(slot, now, deadline))
    }

    fn clear(&mut self) -> Result<(), R::Error> {
        self.erase(Operation::clear)
    }

    fn feedback(&mut self, success: bool) {
        self.feedback = Some(success);
    }

    fn maintain(&mut self, now_ms: u64) -> Result<(), R::Error> {
        if self.module.phase() == Phase::Off {
            if let Some(touch) = self.runtime.touch() {
                let input = touch.state();
                if input != TouchState::Held && (!self.primed || input == TouchState::Stale) {
                    self.module.wake(now_ms).map_err(R::fault)?;
                }
            }
            return Ok(());
        }
        if self.module.ready() {
            if let Some(success) = self.feedback.take() {
                self.warm_until = now_ms.saturating_add(WARM_MS);
                self.module
                    .start(Operation::feedback(success, now_ms, self.warm_until))
                    .map_err(R::fault)?;
            } else {
                if now_ms >= self.warm_until {
                    self.module.sleep(now_ms).map_err(R::fault)?;
                }
                return Ok(());
            }
        }
        self.module.poll(now_ms).map_err(R::fault)?;
        self.primed = self.module.phase() == Phase::Off;
        Ok(())
    }
}

impl<U: SwitchedUart, R: Runtime> Sensor for Backend<U, R> {
    type Error = R::Error;
    fn samples(&self) -> u8 {
        ENROLL_SAMPLES
    }

    fn start(&mut self, command: Command, now_ms: u64, deadline_ms: u64) -> Result<(), R::Error> {
        let operation = match command {
            Command::Inventory => Operation::inventory(now_ms, deadline_ms),
            Command::Capture { slot, sample } => {
                let slot = Slot::new(slot).map_err(|e| R::fault(Failure::Protocol(e)))?;
                Operation::capture(slot, sample, now_ms, deadline_ms)
                    .map_err(|e| R::fault(Failure::Protocol(e)))?
            }
            Command::Identify => Operation::verify(now_ms, deadline_ms),
        };
        self.begin(operation, deadline_ms)
    }

    fn poll(&mut self, now_ms: u64) -> Result<Option<Reading>, R::Error> {
        let Some(value) = self.module.poll(now_ms).map_err(R::fault)? else {
            return Ok(None);
        };
        self.warm_until = now_ms.saturating_add(WARM_MS);
        Ok(Some(match value {
            Observation::Inventory(slots) => Reading::Inventory(slots.mask()),
            Observation::Sample { remaining } => Reading::Sample { remaining },
            Observation::Saved(slot) => Reading::Saved(slot.id()),
            Observation::Matched { slot, .. } => Reading::Match(slot.id()),
            Observation::NoMatch => Reading::NoMatch,
            Observation::Erased | Observation::FeedbackComplete => {
                return Err(R::fault(Failure::Unexpected));
            }
        }))
    }

    fn cancel(&mut self, now_ms: u64) {
        self.module.cancel(now_ms);
        self.feedback(false);
    }
}

#[cfg(test)]
#[path = "fpm583f_tests.rs"]
mod tests;
