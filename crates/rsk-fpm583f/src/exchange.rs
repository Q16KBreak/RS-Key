// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! One exchange on a powered, synchronized UART. No frame resynchronization:
//! this protocol has no transaction ID with which to disambiguate a stale reply.

use crate::operation::Failure;
use crate::uart::{IoError, Uart};
use crate::{MAX_REPLY, MAX_REQUEST, Reply, Request};

const TX_MS: u64 = 1_000;
const RX_MS: u64 = 2_000;

pub(crate) fn quiet(uart: &mut impl Uart) -> Result<(), Failure> {
    match uart.read(&mut [0])? {
        0 => Ok(()),
        _ => Err(Failure::Io(IoError::UnexpectedInput)),
    }
}

enum Phase {
    Sending { sent: usize, len: usize },
    Receiving { used: usize },
}

pub(crate) struct Exchange {
    pub(crate) request: Request,
    phase: Phase,
    deadline_ms: u64,
    tx: [u8; MAX_REQUEST],
    rx: [u8; MAX_REPLY],
}

impl Exchange {
    pub(crate) fn new(request: Request, now_ms: u64) -> Result<Self, Failure> {
        let mut tx = [0; MAX_REQUEST];
        let len = request.encode(&mut tx).map_err(Failure::Protocol)?.len();
        Ok(Self {
            request,
            phase: Phase::Sending { sent: 0, len },
            deadline_ms: now_ms.saturating_add(TX_MS),
            tx,
            rx: [0; MAX_REPLY],
        })
    }

    pub(crate) fn started(&self) -> bool {
        !matches!(self.phase, Phase::Sending { sent: 0, .. })
    }

    pub(crate) fn poll(
        &mut self,
        uart: &mut impl Uart,
        now_ms: u64,
    ) -> Result<Option<Reply>, Failure> {
        if let Phase::Sending { sent, len } = &mut self.phase {
            if now_ms >= self.deadline_ms {
                return Err(Failure::Io(IoError::TxTimeout));
            }
            if *sent < *len {
                quiet(uart)?;
                let bytes = self.tx.get(*sent..*len).ok_or(IoError::InvalidCount)?;
                let n = uart.write(bytes)?;
                if n > bytes.len() {
                    return Err(Failure::Io(IoError::InvalidCount));
                }
                *sent += n;
            }
            if *sent < *len || !uart.tx_idle()? {
                return Ok(None);
            }
            self.deadline_ms = now_ms.saturating_add(RX_MS);
            self.phase = Phase::Receiving { used: 0 };
        }
        let Phase::Receiving { used } = &mut self.phase else {
            return Err(Failure::Unexpected);
        };
        if now_ms >= self.deadline_ms {
            return Err(Failure::Io(IoError::RxTimeout));
        }
        let tail = self.rx.get_mut(*used..).ok_or(IoError::InvalidCount)?;
        let n = uart.read(tail)?;
        if n == 0 {
            return Ok(None);
        }
        if n > tail.len() {
            return Err(Failure::Io(IoError::InvalidCount));
        }
        *used += n;
        let bytes = self.rx.get(..*used).ok_or(IoError::InvalidCount)?;
        let reply = self.request.decode(bytes).map_err(Failure::Protocol);
        if !matches!(reply, Ok(None)) {
            quiet(uart)?;
        }
        reply
    }
}
