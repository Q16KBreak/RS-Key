// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! One match, enrollment sample or inventory. The UART owner serializes exchanges
//! and must drain a cancelled or timed-out transaction before starting another.

use crate::{ENROLL_SAMPLES, Error, Reply, Request, SLOT_COUNT, Slot};

pub(crate) const QUERY_INTERVAL_MS: u64 = 200;

/// Occupancy only; the UART protocol cannot identify a replacement in the same slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inventory(u128);

impl Inventory {
    /// Bit n is set exactly when physical slot n was occupied during the scan.
    pub fn mask(self) -> u128 {
        self.0
    }

    pub fn contains(self, slot: Slot) -> bool {
        self.0 & (1 << slot.id()) != 0
    }

    pub fn first_free(self) -> Option<Slot> {
        (0..SLOT_COUNT).map(Slot).find(|slot| !self.contains(*slot))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Observation {
    Matched { slot: Slot, score: u16 },
    NoMatch,
    Sample { remaining: u8 },
    Saved(Slot),
    Inventory(Inventory),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Busy,
    Unavailable,
    Io(crate::uart::IoError),
    Timeout,
    Closed,
    Unexpected,
    Incomplete,
    InconsistentInventory,
    Protocol(Error),
}

#[derive(Clone, Copy)]
enum Goal {
    Match,
    Capture { slot: Slot, sample: u8 },
    Count,
    Scan { before: u16, slots: Inventory },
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

    /// Until the bitmap command is validated, bracket every slot scan with counts.
    pub fn inventory(now_ms: u64, deadline_ms: u64) -> Self {
        Self::new(Goal::Count, now_ms, deadline_ms)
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
                request: if matches!(goal, Goal::Count) {
                    Request::Count
                } else {
                    Request::Finger
                },
                due_ms: now_ms,
            },
            last_ms: now_ms,
            deadline_ms,
        }
    }

    pub fn cancel(&mut self) {
        self.phase = Phase::Closed;
    }

    pub(crate) fn fresh(&self) -> bool {
        matches!(
            (self.goal, self.phase),
            (
                Goal::Count,
                Phase::Ready {
                    request: Request::Count,
                    ..
                }
            ) | (
                Goal::Capture { .. } | Goal::Match,
                Phase::Ready {
                    request: Request::Finger,
                    ..
                }
            )
        )
    }

    pub(crate) fn pending(&self) -> Option<Request> {
        match self.phase {
            Phase::Ready { request, .. } | Phase::Waiting(request) => Some(request),
            Phase::Closed => None,
        }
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
        self.advance(now_ms, request, reply)
    }

    pub(crate) fn advance(
        &mut self,
        now_ms: u64,
        request: Request,
        reply: Reply,
    ) -> Result<Option<Observation>, Failure> {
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
                Goal::Scan { .. } | Goal::Count => return Err(Failure::Unexpected),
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
            (Request::Count, Reply::Count(count)) => match self.goal {
                Goal::Count => {
                    self.goal = Goal::Scan {
                        before: count,
                        slots: Inventory(0),
                    };
                    Request::Occupied(Slot(0))
                }
                Goal::Scan { before, slots } => {
                    if count != before || u32::from(count) != slots.0.count_ones() {
                        return Err(Failure::InconsistentInventory);
                    }
                    return Ok(Some(Observation::Inventory(slots)));
                }
                _ => return Err(Failure::Unexpected),
            },
            (Request::Occupied(slot), Reply::Occupied(present)) => {
                let Goal::Scan { slots, .. } = &mut self.goal else {
                    return Err(Failure::Unexpected);
                };
                if present {
                    slots.0 |= 1 << slot.id();
                }
                let next = slot.id() + 1;
                if next == SLOT_COUNT {
                    Request::Count
                } else {
                    Request::Occupied(Slot(next))
                }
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
#[path = "operation_tests.rs"]
mod tests;
