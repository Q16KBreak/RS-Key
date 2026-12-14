// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! FIDO checks the enrollment token before beginning and again before
//! publishing. Completion of a sensor operation alone cannot bind a template.

use crate::{
    Channel, Command, Error, Observation, Reservation, Sensor, Service, Step, StoreError, directory,
};
use rsk_fs::{Fs, Storage};

#[derive(Debug, PartialEq, Eq)]
pub struct Pending {
    reservation: Reservation,
    id: [u8; 16],
}

#[derive(Debug, PartialEq, Eq)]
pub struct Receipt(Reservation);

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Sample { remaining: u8 },
    Stored(Receipt),
    Matched(Reservation),
    NoMatch,
}

impl Pending {
    pub fn id(&self) -> &[u8; 16] {
        &self.id
    }

    pub fn reservation(&self) -> Reservation {
        self.reservation
    }

    /// Only the still-live enrollment session can spend this receipt.
    pub fn publish<F: Storage>(self, fs: &mut Fs<F>, receipt: Receipt) -> Result<(), StoreError> {
        if self.reservation != receipt.0 {
            return Err(StoreError::Stale);
        }
        directory::publish(fs, self.reservation, self.id)
    }
}

impl<S: Sensor> Service<S> {
    pub fn begin_enrollment<F: Storage>(
        &mut self,
        fs: &mut Fs<F>,
        channel: Channel,
        nonce: [u8; 12],
        now_ms: u64,
        deadline_ms: u64,
    ) -> Result<Pending, Error<S::Error>> {
        let deadline_ms = self.prepare(now_ms, deadline_ms)?;
        let (reservation, id, inventory) = directory::reserve(fs, nonce).map_err(Error::Store)?;
        self.enroll(channel, reservation, inventory, now_ms, deadline_ms)?;
        Ok(Pending { reservation, id })
    }

    pub fn verify(
        &mut self,
        channel: Channel,
        now_ms: u64,
        deadline_ms: u64,
    ) -> Result<(), Error<S::Error>> {
        let deadline_ms = self.prepare(now_ms, deadline_ms)?;
        self.start(
            channel,
            Step::Reconcile,
            Command::Inventory,
            now_ms,
            deadline_ms,
        )
    }

    /// A successful match is evidence for the caller's active ceremony only.
    /// PIN status, cancellation and response deadlines still belong to FIDO.
    pub fn poll<F: Storage>(
        &mut self,
        fs: &mut Fs<F>,
        channel: Channel,
        now_ms: u64,
    ) -> Result<Option<Event>, Error<S::Error>> {
        let Some(reading) = self.poll_sensor(channel, now_ms)? else {
            return Ok(None);
        };
        Ok(match reading {
            Observation::Conflict(slots) => {
                directory::reconcile(fs, slots).map_err(Error::Store)?;
                return Err(Error::InventoryChanged);
            }
            Observation::Inventory { slots, deadline_ms } => {
                let (authorized, generation) = directory::spend(fs, slots).map_err(Error::Store)?;
                self.identify(channel, authorized, generation, now_ms, deadline_ms)?;
                None
            }
            Observation::Sample { remaining } => Some(Event::Sample { remaining }),
            Observation::Stored(reservation) => Some(Event::Stored(Receipt(reservation))),
            Observation::Candidate { slot, generation } => {
                let binding = Reservation { slot, generation };
                directory::accept(fs, binding).map_err(Error::Store)?;
                Some(Event::Matched(binding))
            }
            Observation::NoMatch => Some(Event::NoMatch),
        })
    }
}
