// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Exclusive owner of the module UART. Keep polling after cancellation until
//! ready; a transport fault requires a fresh, synchronized hardware session.

use crate::exchange::Exchange;
use crate::operation::{Failure, Observation, Operation, QUERY_INTERVAL_MS};
use crate::{Error, Reply, Request};

#[path = "power.rs"]
pub mod power;

const DRAIN_MS: u64 = 5_000;
const INTERRUPTED: u32 = 0x15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoError {
    Overrun,
    Framing,
    Parity,
    Break,
    Unavailable,
    InvalidCount,
    UnexpectedInput,
    TxTimeout,
    RxTimeout,
}

impl From<IoError> for Failure {
    fn from(error: IoError) -> Self {
        Self::Io(error)
    }
}

/// Nonblocking. Zero bytes means would-block, never EOF. TX is idle only
/// after the software queue, FIFO and shift register are all empty.
pub trait Uart {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, IoError>;
    fn tx_idle(&mut self) -> Result<bool, IoError>;
    fn read(&mut self, bytes: &mut [u8]) -> Result<usize, IoError>;
}

enum State {
    Idle,
    Active(Operation),
    Draining {
        step: Drain,
        due_ms: u64,
        deadline_ms: u64,
    },
    Fault,
}

#[derive(Clone, Copy)]
enum Drain {
    Finish,
    Cancel(Request),
    Discard(Request),
}

impl Drain {
    fn pending(request: Request) -> Option<Self> {
        match request {
            Request::MatchResult | Request::CaptureResult => Some(Self::Cancel(request)),
            // A save or erase accepted by the module cannot be undone by Cancel.
            Request::SaveResult(_) | Request::DeleteResult => Some(Self::Discard(request)),
            _ => None,
        }
    }

    fn after(self, request: Request, reply: Reply) -> Result<Option<Self>, Failure> {
        match (self, request, reply) {
            (Self::Finish, Request::Match, Reply::Ack) => Ok(Self::pending(Request::MatchResult)),
            (Self::Finish, Request::Capture(_), Reply::Ack) => {
                Ok(Self::pending(Request::CaptureResult))
            }
            (Self::Finish, Request::Save(slot), Reply::Ack) => {
                Ok(Self::pending(Request::SaveResult(slot)))
            }
            (Self::Finish, Request::Delete(_) | Request::Clear, Reply::Ack) => {
                Ok(Self::pending(Request::DeleteResult))
            }
            (
                Self::Finish,
                Request::Match
                | Request::Capture(_)
                | Request::Save(_)
                | Request::Delete(_)
                | Request::Clear,
                Reply::Busy,
            ) => Err(Failure::Unexpected),
            (Self::Finish, _, Reply::Busy) => Ok(Self::pending(request)),
            (Self::Finish, _, _) => Ok(None),
            (Self::Cancel(result), Request::Cancel, Reply::Ack) => Ok(Some(Self::Discard(result))),
            (Self::Cancel(_), _, _) => Err(Failure::Unexpected),
            (Self::Discard(_), _, Reply::Busy) => Ok(Some(self)),
            (Self::Discard(_), _, _) => Ok(None),
        }
    }
}

pub struct Driver<U> {
    uart: U,
    state: State,
    wire: Option<Exchange>,
    last_ms: u64,
}

impl<U: Uart> Driver<U> {
    pub fn new(uart: U) -> Self {
        Self {
            uart,
            state: State::Idle,
            wire: None,
            last_ms: 0,
        }
    }

    pub fn ready(&self) -> bool {
        matches!(self.state, State::Idle)
    }

    pub fn start(&mut self, operation: Operation) -> Result<(), Failure> {
        match self.state {
            State::Fault => return Err(Failure::Unavailable),
            State::Idle => (),
            _ => return Err(Failure::Busy),
        }
        if !operation.fresh() {
            return Err(Failure::Unexpected);
        }
        self.state = State::Active(operation);
        Ok(())
    }

    pub fn cancel(&mut self, now_ms: u64) {
        if let State::Active(op) = &self.state {
            self.abort(now_ms, op.pending());
        }
    }

    fn abort(&mut self, now_ms: u64, pending: Option<Request>) {
        let step = if self.wire.as_ref().is_some_and(Exchange::started) {
            Some(Drain::Finish)
        } else {
            self.wire = None;
            pending.and_then(Drain::pending)
        };
        self.state = match step {
            None => State::Idle,
            Some(step) => State::Draining {
                step,
                due_ms: now_ms,
                deadline_ms: now_ms.saturating_add(DRAIN_MS),
            },
        };
    }

    /// At most one write and one reply per poll, including during cleanup.
    pub fn poll(&mut self, now_ms: u64) -> Result<Option<Observation>, Failure> {
        self.check_time(now_ms)?;
        self.step(now_ms)
    }

    fn check_time(&mut self, now_ms: u64) -> Result<(), Failure> {
        if now_ms < self.last_ms {
            self.state = State::Fault;
            return Err(Failure::Timeout);
        }
        self.last_ms = now_ms;
        Ok(())
    }

    fn step(&mut self, now_ms: u64) -> Result<Option<Observation>, Failure> {
        // Any early exit with an ambiguous wire boundary stays closed.
        match core::mem::replace(&mut self.state, State::Fault) {
            State::Idle => self.state = State::Idle,
            State::Fault => return Err(Failure::Unavailable),
            State::Active(op) => return self.run(op, now_ms),
            State::Draining {
                step,
                due_ms,
                deadline_ms,
            } => self.drain(step, due_ms, deadline_ms, now_ms)?,
        }
        Ok(None)
    }

    fn run(&mut self, mut op: Operation, now_ms: u64) -> Result<Option<Observation>, Failure> {
        let pending = op.pending();
        match op.next_request(now_ms) {
            Err(error) => {
                self.abort(now_ms, pending);
                return Err(error);
            }
            Ok(Some(request)) => self.wire = Some(Exchange::new(request, now_ms)?),
            Ok(None) => (),
        }
        if let Some(exchange) = &mut self.wire {
            let request = exchange.request;
            let reply = match exchange.poll(&mut self.uart, now_ms) {
                Err(error @ Failure::Protocol(Error::Module(_))) => {
                    self.wire = None;
                    self.state = State::Idle;
                    return Err(error);
                }
                other => other?,
            };
            if let Some(reply) = reply {
                self.wire = None;
                match op.advance(now_ms, request, reply) {
                    Ok(None) => (),
                    Err(Failure::Unexpected) => return Err(Failure::Unexpected),
                    result => {
                        self.state = State::Idle;
                        return result;
                    }
                }
            }
        }
        self.state = State::Active(op);
        Ok(None)
    }

    fn drain(
        &mut self,
        step: Drain,
        due_ms: u64,
        deadline_ms: u64,
        now_ms: u64,
    ) -> Result<(), Failure> {
        if now_ms >= deadline_ms {
            return Err(Failure::Timeout);
        }
        let waiting = State::Draining {
            step,
            due_ms,
            deadline_ms,
        };
        if now_ms < due_ms {
            self.state = waiting;
            return Ok(());
        }
        let wire = match &mut self.wire {
            Some(wire) => wire,
            None => {
                let request = match step {
                    Drain::Finish => return Err(Failure::Unexpected),
                    Drain::Cancel(_) => Request::Cancel,
                    Drain::Discard(result) => result,
                };
                self.wire.insert(Exchange::new(request, now_ms)?)
            }
        };
        let next = match wire.poll(&mut self.uart, now_ms) {
            Ok(None) => {
                self.state = waiting;
                return Ok(());
            }
            Ok(Some(reply)) => step.after(wire.request, reply)?,
            Err(Failure::Protocol(Error::Module(INTERRUPTED)))
                if matches!(wire.request, Request::MatchResult | Request::CaptureResult) =>
            {
                None
            }
            Err(error) => return Err(error),
        };
        self.wire = None;
        let retry = matches!(step, Drain::Discard(_));
        self.state = match next {
            None => State::Idle,
            Some(step) => State::Draining {
                step,
                due_ms: if retry {
                    now_ms.saturating_add(QUERY_INTERVAL_MS)
                } else {
                    now_ms
                },
                deadline_ms,
            },
        };
        Ok(())
    }
}

#[cfg(test)]
#[path = "uart_tests.rs"]
mod tests;
