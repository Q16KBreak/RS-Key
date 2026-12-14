// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Switched VCC. Only the service knows when the last enrollment or token
//! hold ends. Returning a match never initiates or waits for shutdown.

use super::{Driver, IoError, State, Uart};
use crate::exchange::{Exchange, quiet};
use crate::operation::{Failure, Observation, Operation, QUERY_INTERVAL_MS};
use crate::{Reply, Request};

const RAMP_MS: u64 = 200;
const BOOT_MS: u64 = 3_000;
const RELEASE_MS: u64 = 30_000;
const SLEEP_MS: u64 = 3_000;
// TOUCHOUT may pulse for about 3.1 s after the ordinary-sleep acknowledgement.
const TOUCH_LOW_MS: u64 = 4_000;

pub trait SwitchedUart: Uart {
    /// Leave TX and RX disconnected during the supply ramp.
    fn power_on(&mut self) -> Result<(), IoError>;
    fn enable_uart(&mut self) -> Result<(), IoError>;
    /// Return false while TOUCHOUT is high. Otherwise disconnect both UART
    /// pins before cutting VCC, and return true only once power is off.
    fn try_power_off(&mut self) -> Result<bool, IoError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Off,
    Ramp,
    Probe,
    Running,
    Release,
    Sleep,
    Rearm,
    Fault,
}

pub struct Sensor<U> {
    driver: Driver<U>,
    phase: Phase,
    due_ms: u64,
    deadline_ms: u64,
}

impl<U: SwitchedUart> Sensor<U> {
    /// The board must start with the switched rail off and the UART disabled.
    pub fn new(uart: U) -> Self {
        Self {
            driver: Driver::new(uart),
            phase: Phase::Off,
            due_ms: 0,
            deadline_ms: 0,
        }
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    pub fn ready(&self) -> bool {
        self.phase == Phase::Running && self.driver.ready()
    }

    fn check_time(&mut self, now_ms: u64) -> Result<(), Failure> {
        if self.phase == Phase::Fault {
            return Err(Failure::Unavailable);
        }
        if self.driver.check_time(now_ms).is_err()
            || (!matches!(self.phase, Phase::Running | Phase::Off) && now_ms >= self.deadline_ms)
        {
            self.phase = Phase::Fault;
            return Err(Failure::Timeout);
        }
        Ok(())
    }

    /// A new hold can reclaim a warm module until a sleep command is sent.
    pub fn wake(&mut self, now_ms: u64) -> Result<(), Failure> {
        self.check_time(now_ms)?;
        match self.phase {
            Phase::Off => {
                self.phase = Phase::Fault;
                self.driver.uart.power_on()?;
                self.phase = Phase::Ramp;
                self.due_ms = now_ms.saturating_add(RAMP_MS);
                self.deadline_ms = now_ms.saturating_add(BOOT_MS);
            }
            Phase::Release | Phase::Sleep if self.driver.wire.is_none() => {
                self.phase = Phase::Running;
            }
            Phase::Running | Phase::Ramp | Phase::Probe => (),
            _ => return Err(Failure::Busy),
        }
        Ok(())
    }

    /// Only after the last service hold ends and cancellation has drained.
    pub fn sleep(&mut self, now_ms: u64) -> Result<(), Failure> {
        self.check_time(now_ms)?;
        if !self.ready() {
            return Err(Failure::Busy);
        }
        self.phase = Phase::Release;
        self.due_ms = now_ms;
        self.deadline_ms = now_ms.saturating_add(RELEASE_MS);
        Ok(())
    }

    pub fn start(&mut self, op: Operation) -> Result<(), Failure> {
        match self.phase {
            Phase::Running => self.driver.start(op),
            Phase::Fault => Err(Failure::Unavailable),
            _ => Err(Failure::Busy),
        }
    }

    pub fn cancel(&mut self, now_ms: u64) {
        self.driver.cancel(now_ms);
    }

    pub fn poll(&mut self, now_ms: u64) -> Result<Option<Observation>, Failure> {
        self.check_time(now_ms)?;
        if self.phase == Phase::Running {
            let result = self.driver.step(now_ms);
            if matches!(self.driver.state, State::Fault) {
                self.phase = Phase::Fault;
            }
            return result;
        }
        if now_ms >= self.due_ms
            && let Err(error) = self.maintain(now_ms)
        {
            self.phase = Phase::Fault;
            return Err(error);
        }
        Ok(None)
    }

    fn maintain(&mut self, now_ms: u64) -> Result<(), Failure> {
        let request = match self.phase {
            Phase::Off => return Ok(()),
            Phase::Ramp => {
                self.driver.uart.enable_uart()?;
                self.phase = Phase::Probe;
                Request::Count
            }
            Phase::Probe => Request::Count,
            Phase::Release => Request::Finger,
            Phase::Sleep => Request::Sleep,
            Phase::Rearm => {
                let uart = &mut self.driver.uart;
                quiet(uart)?;
                if uart.tx_idle()? && uart.try_power_off()? {
                    self.phase = Phase::Off;
                }
                return Ok(());
            }
            Phase::Fault | Phase::Running => return Err(Failure::Unexpected),
        };
        let wire = match &mut self.driver.wire {
            Some(wire) => wire,
            None => self.driver.wire.insert(Exchange::new(request, now_ms)?),
        };
        let Some(reply) = wire.poll(&mut self.driver.uart, now_ms)? else {
            return Ok(());
        };
        self.driver.wire = None;
        match (self.phase, reply) {
            (Phase::Probe, Reply::Count(_)) => self.phase = Phase::Running,
            (Phase::Probe | Phase::Release, Reply::Busy)
            | (Phase::Release, Reply::Finger(true)) => {
                self.due_ms = now_ms.saturating_add(QUERY_INTERVAL_MS);
            }
            (Phase::Release, Reply::Finger(false)) => {
                self.phase = Phase::Sleep;
                self.deadline_ms = now_ms.saturating_add(SLEEP_MS);
            }
            (Phase::Sleep, Reply::Ack) => {
                self.phase = Phase::Rearm;
                self.deadline_ms = now_ms.saturating_add(TOUCH_LOW_MS);
            }
            _ => return Err(Failure::Unexpected),
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "power_tests.rs"]
mod tests;
