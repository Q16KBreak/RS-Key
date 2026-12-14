// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! One match or one enrollment sample. The UART owner serializes exchanges
//! and must drain a cancelled or timed-out transaction before starting another.

use crate::{ENROLL_SAMPLES, Error, Reply, Request, Slot};

const QUERY_INTERVAL_MS: u64 = 200;

#[derive(Debug, PartialEq, Eq)]
pub enum Observation {
    Matched { slot: Slot, score: u16 },
    NoMatch,
    Sample { remaining: u8 },
    Saved(Slot),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Timeout,
    Closed,
    Unexpected,
    Incomplete,
    Protocol(Error),
}

#[derive(Clone, Copy)]
enum Goal {
    Match,
    Capture { slot: Slot, sample: u8 },
}

#[derive(Clone, Copy)]
enum Phase {
    Ready { request: Request, due_ms: u64 },
    Waiting(Request),
    Closed,
}

pub struct Operation {
    goal: Goal,
    phase: Phase,
    last_ms: u64,
    deadline_ms: u64,
}

impl Operation {
    pub fn verify(now_ms: u64, deadline_ms: u64) -> Self {
        Self::new(Goal::Match, now_ms, deadline_ms)
    }

    /// The service selects an unused slot and numbers successive samples from 1.
    pub fn capture(slot: Slot, sample: u8, now_ms: u64, deadline_ms: u64) -> Result<Self, Error> {
        if !(1..=ENROLL_SAMPLES).contains(&sample) {
            return Err(Error::Parameter);
        }
        Ok(Self::new(
            Goal::Capture { slot, sample },
            now_ms,
            deadline_ms,
        ))
    }

    fn new(goal: Goal, now_ms: u64, deadline_ms: u64) -> Self {
        Self {
            goal,
            phase: Phase::Ready {
                request: Request::Finger,
                due_ms: now_ms,
            },
            last_ms: now_ms,
            deadline_ms,
        }
    }

    pub fn cancel(&mut self) {
        self.phase = Phase::Closed;
    }

    fn check_time(&mut self, now_ms: u64) -> Result<(), Failure> {
        if matches!(self.phase, Phase::Closed) {
            return Err(Failure::Closed);
        }
        if now_ms < self.last_ms || now_ms >= self.deadline_ms {
            self.phase = Phase::Closed;
            return Err(Failure::Timeout);
        }
        self.last_ms = now_ms;
        Ok(())
    }

    /// Take each command once, even if the transport needs several polls.
    pub fn next_request(&mut self, now_ms: u64) -> Result<Option<Request>, Failure> {
        self.check_time(now_ms)?;
        if let Phase::Ready { request, due_ms } = self.phase
            && now_ms >= due_ms
        {
            self.phase = Phase::Waiting(request);
            return Ok(Some(request));
        }
        Ok(None)
    }

    /// Pass the accumulated response, not just its last fragment. Reset the
    /// transport buffer only when taking a new request.
    pub fn receive(&mut self, now_ms: u64, bytes: &[u8]) -> Result<Option<Observation>, Failure> {
        self.check_time(now_ms)?;
        let Phase::Waiting(request) = core::mem::replace(&mut self.phase, Phase::Closed) else {
            return Err(Failure::Unexpected);
        };
        let Some(reply) = request.decode(bytes).map_err(Failure::Protocol)? else {
            self.phase = Phase::Waiting(request);
            return Ok(None);
        };
        let next = match (request, reply) {
            (Request::Finger, Reply::Finger(true))
            | (
                Request::Finger
                | Request::MatchResult
                | Request::CaptureResult
                | Request::SaveResult(_),
                Reply::Busy,
            ) => {
                self.phase = Phase::Ready {
                    request,
                    due_ms: now_ms.saturating_add(QUERY_INTERVAL_MS),
                };
                return Ok(None);
            }
            (Request::Finger, Reply::Finger(false)) => match self.goal {
                Goal::Match => Request::Match,
                Goal::Capture { sample, .. } => Request::Capture(sample),
            },
            (Request::Match, Reply::Ack) => Request::MatchResult,
            (Request::MatchResult, Reply::NoMatch) => return Ok(Some(Observation::NoMatch)),
            (Request::MatchResult, Reply::Matched { slot, score }) => {
                return Ok(Some(Observation::Matched { slot, score }));
            }
            (Request::Capture(_), Reply::Ack) => Request::CaptureResult,
            (Request::CaptureResult, Reply::Captured { progress, .. }) => {
                let Goal::Capture { slot, sample } = self.goal else {
                    return Err(Failure::Unexpected);
                };
                // The module suggests a free ID; only the service chooses the destination.
                if progress < 100 {
                    if sample == ENROLL_SAMPLES {
                        return Err(Failure::Incomplete);
                    }
                    return Ok(Some(Observation::Sample {
                        remaining: ENROLL_SAMPLES - sample,
                    }));
                }
                Request::Save(slot)
            }
            (Request::Save(slot), Reply::Ack) => Request::SaveResult(slot),
            (Request::SaveResult(_), Reply::Saved(slot)) => {
                return Ok(Some(Observation::Saved(slot)));
            }
            _ => return Err(Failure::Unexpected),
        };
        self.phase = Phase::Ready {
            request: next,
            due_ms: now_ms,
        };
        Ok(None)
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    reason = "a malformed test fixture must fail the test"
)]
#[path = "operation_tests.rs"]
mod tests;
