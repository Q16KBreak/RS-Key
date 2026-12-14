// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! One match, enrollment sample, erase or inventory. The UART owner serializes exchanges
//! and must drain a cancelled or timed-out transaction before starting another.

use crate::{ENROLL_SAMPLES, Error, Light, Reply, Request, SLOT_COUNT, Slot};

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
    FeedbackComplete,
    Matched { slot: Slot, score: u16 },
    NoMatch,
    Sample { remaining: u8 },
    Saved(Slot),
    Erased,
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
    Feedback(Light),
    Match,
    AwaitPress,
    Capture { slot: Slot, sample: u8 },
    Check(Slot),
    Erasing(Slot),
    Clear,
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
    pub fn feedback(success: bool, now_ms: u64, deadline_ms: u64) -> Self {
        let light = if success {
            Light::Success
        } else {
            Light::Failure
        };
        Self::new(Goal::Feedback(light), now_ms, deadline_ms)
    }

    pub fn verify(now_ms: u64, deadline_ms: u64) -> Self {
        Self::new(Goal::Match, now_ms, deadline_ms)
    }

    /// Until the bitmap command is validated, bracket every slot scan with counts.
    pub fn inventory(now_ms: u64, deadline_ms: u64) -> Self {
        Self::new(Goal::Count, now_ms, deadline_ms)
    }

    /// A retried removal may already have reached the module before a reset.
    pub fn remove(slot: Slot, now_ms: u64, deadline_ms: u64) -> Self {
        Self::new(Goal::Check(slot), now_ms, deadline_ms)
    }

    pub fn clear(now_ms: u64, deadline_ms: u64) -> Self {
        Self::new(Goal::Clear, now_ms, deadline_ms)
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
                request: match goal {
                    Goal::Feedback(light) => Request::Light(light),
                    Goal::Count | Goal::Scan { .. } => Request::Count,
                    Goal::Match | Goal::AwaitPress | Goal::Capture { .. } => Request::Finger,
                    Goal::Check(slot) | Goal::Erasing(slot) => Request::Occupied(slot),
                    Goal::Clear => Request::Clear,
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
        let Phase::Ready { request, .. } = self.phase else {
            return false;
        };
        matches!(
            (self.goal, request),
            (Goal::Count, Request::Count)
                | (Goal::Feedback(_), Request::Light(_))
                | (Goal::Capture { .. } | Goal::Match, Request::Finger)
                | (Goal::Check(_), Request::Occupied(_))
                | (Goal::Clear, Request::Clear)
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
            // The module's capture window can close before the host's deadline.
            // Resume only after a press, without another inventory or UV attempt.
            (Request::MatchResult, Reply::NoFinger) => {
                self.goal = Goal::AwaitPress;
                self.repoll(Request::Finger, now_ms);
                return Ok(None);
            }
            // Do not invite a press until the previous finger has lifted.
            (Request::Light(Light::Waiting), Reply::Ack | Reply::LightRejected) => {
                match self.goal {
                    Goal::Match => Request::Match,
                    Goal::Capture { sample, .. } => Request::Capture(sample),
                    _ => return Err(Failure::Unexpected),
                }
            }
            (
                Request::Light(Light::Success | Light::Failure),
                Reply::Ack | Reply::LightRejected,
            ) => {
                return Ok(Some(Observation::FeedbackComplete));
            }
            (Request::Finger, Reply::Finger(present)) => match (self.goal, present) {
                (Goal::Match | Goal::Capture { .. }, false) => Request::Light(Light::Waiting),
                (Goal::AwaitPress, true) => Request::Match,
                (Goal::Match | Goal::Capture { .. }, true) | (Goal::AwaitPress, false) => {
                    self.repoll(request, now_ms);
                    return Ok(None);
                }
                _ => return Err(Failure::Unexpected),
            },
            (
                Request::Finger
                | Request::MatchResult
                | Request::CaptureResult
                | Request::DeleteResult
                | Request::SaveResult(_),
                Reply::Busy,
            ) => {
                self.repoll(request, now_ms);
                return Ok(None);
            }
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
            (Request::Delete(_) | Request::Clear, Reply::Ack) => Request::DeleteResult,
            (Request::DeleteResult, Reply::Ack) => match self.goal {
                Goal::Erasing(slot) => Request::Occupied(slot),
                Goal::Clear => Request::Count,
                _ => return Err(Failure::Unexpected),
            },
            (Request::Count, Reply::Count(count)) => match self.goal {
                Goal::Clear => return Self::confirm_empty(count != 0),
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
                if let Goal::Check(target) = self.goal {
                    if !present {
                        return Ok(Some(Observation::Erased));
                    }
                    self.goal = Goal::Erasing(target);
                    Request::Delete(target)
                } else if let Goal::Erasing(_) = self.goal {
                    return Self::confirm_empty(present);
                } else {
                    self.record_slot(slot, present)?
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

    fn repoll(&mut self, request: Request, now_ms: u64) {
        self.phase = Phase::Ready {
            request,
            due_ms: now_ms.saturating_add(QUERY_INTERVAL_MS),
        };
    }

    fn confirm_empty(occupied: bool) -> Result<Option<Observation>, Failure> {
        if occupied {
            Err(Failure::InconsistentInventory)
        } else {
            Ok(Some(Observation::Erased))
        }
    }

    fn record_slot(&mut self, slot: Slot, present: bool) -> Result<Request, Failure> {
        let Goal::Scan { slots, .. } = &mut self.goal else {
            return Err(Failure::Unexpected);
        };
        if present {
            slots.0 |= 1 << slot.id();
        }
        let next = slot.id() + 1;
        Ok(if next == SLOT_COUNT {
            Request::Count
        } else {
            Request::Occupied(Slot(next))
        })
    }
}

#[cfg(test)]
#[path = "operation_tests.rs"]
mod tests;
