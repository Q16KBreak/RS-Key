// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use crate::tests::response;
use crate::{Light, MAX_REQUEST, Slot};
use std::collections::VecDeque;

pub(super) struct Port {
    sent: Vec<u8>,
    pub(super) incoming: VecDeque<u8>,
    pub(super) write_limit: usize,
    read_limit: usize,
    pub(super) shifting: bool,
    fault: Option<IoError>,
    pub(super) high: bool,
    pub(super) events: Vec<&'static str>,
}

impl Default for Port {
    fn default() -> Self {
        Self {
            sent: Vec::new(),
            incoming: VecDeque::new(),
            write_limit: usize::MAX,
            read_limit: usize::MAX,
            shifting: false,
            fault: None,
            high: false,
            events: Vec::new(),
        }
    }
}

impl Uart for Port {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, IoError> {
        let n = bytes.len().min(self.write_limit);
        self.sent.extend(bytes.iter().take(n));
        Ok(n)
    }
    fn tx_idle(&mut self) -> Result<bool, IoError> {
        Ok(!self.shifting)
    }
    fn read(&mut self, bytes: &mut [u8]) -> Result<usize, IoError> {
        if let Some(error) = self.fault {
            return Err(error);
        }
        let n = bytes.len().min(self.read_limit).min(self.incoming.len());
        for (out, byte) in bytes.iter_mut().zip(self.incoming.drain(..n)) {
            *out = byte;
        }
        Ok(n)
    }
}

fn verify(deadline: u64) -> Result<Driver<Port>, Failure> {
    let mut driver = Driver::new(Port::default());
    driver.start(Operation::verify(0, deadline))?;
    Ok(driver)
}

pub(super) fn sent(driver: &mut Driver<Port>, request: Request) -> Result<(), Failure> {
    assert_eq!(
        core::mem::take(&mut driver.uart.sent),
        request
            .encode(&mut [0; MAX_REQUEST])
            .map_err(Failure::Protocol)?
    );
    Ok(())
}

fn exchange(
    driver: &mut Driver<Port>,
    now: u64,
    request: Request,
    code: u32,
    data: &[u8],
) -> Result<Option<Observation>, Failure> {
    assert_eq!(driver.poll(now)?, None);
    sent(driver, request)?;
    driver.uart.incoming.extend(response(request, code, data));
    driver.poll(now)
}

fn matching(deadline: u64) -> Result<Driver<Port>, Failure> {
    let mut driver = verify(deadline)?;
    exchange(&mut driver, 1, Request::Finger, 0, &[0])?;
    exchange(&mut driver, 1, Request::Light(Light::Waiting), 0, &[])?;
    exchange(&mut driver, 2, Request::Match, 0, &[])?;
    Ok(driver)
}

const HIT: [u8; 6] = [0, 1, 0, 99, 0, 3];

#[test]
fn a_refused_light_cannot_decide_or_repeat_a_match() -> Result<(), Failure> {
    let mut driver = verify(1000)?;
    exchange(&mut driver, 1, Request::Finger, 0, &[0])?;
    assert_eq!(
        exchange(&mut driver, 2, Request::Light(Light::Waiting), 1, &[])?,
        None
    );
    exchange(&mut driver, 3, Request::Match, 0, &[])?;
    assert_eq!(
        exchange(&mut driver, 4, Request::MatchResult, 0, &[0; 6])?,
        Some(Observation::NoMatch)
    );
    driver.start(Operation::feedback(false, 5, 100))?;
    assert_eq!(
        exchange(&mut driver, 5, Request::Light(Light::Failure), 4, &[])?,
        Some(Observation::FeedbackComplete)
    );
    assert!(driver.ready());
    Ok(())
}

#[test]
fn no_finger_waits_for_a_press_inside_the_same_verification() -> Result<(), Failure> {
    let mut driver = matching(10_000)?;
    exchange(&mut driver, 3, Request::MatchResult, 4, &[])?;
    assert_eq!(
        exchange(&mut driver, 1_000, Request::MatchResult, 8, &[])?,
        None
    );
    for now in (1_200..3_200).step_by(200) {
        driver.poll(now - 1)?;
        assert!(driver.uart.sent.is_empty());
        exchange(&mut driver, now, Request::Finger, 0, &[0])?;
    }
    exchange(&mut driver, 3_200, Request::Finger, 0, &[1])?;
    exchange(&mut driver, 3_201, Request::Match, 0, &[])?;
    assert_eq!(
        exchange(&mut driver, 3_202, Request::MatchResult, 0, &HIT)?,
        Some(Observation::Matched {
            slot: Slot::new(3).map_err(Failure::Protocol)?,
            score: 99
        })
    );
    assert!(driver.ready());
    Ok(())
}

#[test]
fn waiting_after_no_finger_honors_cancel_and_the_original_deadline() -> Result<(), Failure> {
    for cancel in [true, false] {
        let mut driver = matching(300)?;
        // Ignore even a stale-looking match payload on a non-success completion.
        assert_eq!(
            exchange(&mut driver, 3, Request::MatchResult, 8, &HIT)?,
            None
        );
        exchange(&mut driver, 203, Request::Finger, 0, &[0])?;
        if cancel {
            driver.cancel(204);
        } else {
            assert_eq!(driver.poll(300), Err(Failure::Timeout));
        }
        assert!(driver.ready());
        assert!(driver.uart.sent.is_empty());
    }
    Ok(())
}

#[test]
fn cannot_adopt_a_response_or_replace_an_active_operation() -> Result<(), Failure> {
    let mut op = Operation::verify(0, 100);
    op.next_request(0)?;
    op.receive(1, &response(Request::Finger, 0, &[0]))?;
    let mut driver = Driver::new(Port::default());
    assert_eq!(driver.start(op), Err(Failure::Unexpected));
    driver.start(Operation::verify(1, 100))?;
    assert_eq!(
        driver.start(Operation::inventory(1, 100)),
        Err(Failure::Busy)
    );
    driver.cancel(2);
    assert!(driver.ready());
    assert!(driver.uart.sent.is_empty());
    Ok(())
}

#[test]
fn cleanup_cannot_extend_its_own_deadline() -> Result<(), Failure> {
    let mut driver = matching(1000)?;
    driver.cancel(3);
    exchange(&mut driver, 4, Request::Cancel, 0, &[])?;
    exchange(&mut driver, 5, Request::MatchResult, 4, &[])?;
    driver.cancel(100);
    assert_eq!(driver.poll(3 + DRAIN_MS), Err(Failure::Timeout));
    assert_eq!(
        driver.start(Operation::inventory(6000, 8000)),
        Err(Failure::Unavailable)
    );
    Ok(())
}

#[test]
fn a_terminal_module_error_is_not_a_transport_failure() -> Result<(), Failure> {
    let mut driver = matching(100)?;
    assert_eq!(
        exchange(&mut driver, 3, Request::MatchResult, 0x0a, &HIT),
        Err(Failure::Protocol(Error::Module(0x0a)))
    );
    driver.start(Operation::verify(4, 100))?;
    driver.poll(4)?;
    sent(&mut driver, Request::Finger)?;
    assert_eq!(driver.poll(3), Err(Failure::Timeout));
    assert!(!driver.ready());
    Ok(())
}

#[test]
fn fragmented_writes_and_reads_wait_for_the_last_stop_bit() -> Result<(), Failure> {
    let mut driver = verify(3000)?;
    driver.uart.write_limit = 2;
    driver.uart.shifting = true;
    for now in 0..10 {
        assert_eq!(driver.poll(now)?, None);
    }
    sent(&mut driver, Request::Finger)?;
    driver
        .uart
        .incoming
        .extend(response(Request::Finger, 0, &[0]));
    driver.poll(100)?;
    let n = driver.uart.incoming.len();
    assert_eq!(n, 23);
    driver.uart.shifting = false;
    driver.uart.read_limit = 1;
    for _ in 0..n {
        assert_eq!(driver.poll(101)?, None);
    }
    driver.uart.write_limit = usize::MAX;
    driver.uart.read_limit = usize::MAX;
    exchange(&mut driver, 101, Request::Light(Light::Waiting), 0, &[])?;
    exchange(&mut driver, 101, Request::Match, 0, &[])?;
    let result = exchange(&mut driver, 101, Request::MatchResult, 0, &HIT)?;
    assert_eq!(
        result,
        Some(Observation::Matched {
            slot: Slot(3),
            score: 99
        })
    );
    assert!(driver.ready());
    assert_eq!(driver.poll(102)?, None);
    Ok(())
}

#[test]
fn a_timeout_or_a_broken_uart_requires_resynchronization() -> Result<(), Failure> {
    let mut driver = verify(5000)?;
    driver.uart.write_limit = 0;
    driver.poll(0)?;
    driver.poll(999)?;
    assert_eq!(driver.poll(1000), Err(Failure::Io(IoError::TxTimeout)));
    assert!(driver.uart.sent.is_empty());
    let mut driver = matching(5000)?;
    driver.poll(3)?;
    driver.poll(2002)?;
    driver
        .uart
        .incoming
        .extend(response(Request::MatchResult, 0, &HIT));
    assert_eq!(driver.poll(2003), Err(Failure::Io(IoError::RxTimeout)));
    assert_eq!(
        driver.start(Operation::verify(2004, 3000)),
        Err(Failure::Unavailable)
    );
    assert_eq!(driver.poll(2004), Err(Failure::Unavailable));
    let mut driver = verify(5000)?;
    driver.poll(0)?;
    driver.uart.fault = Some(IoError::Overrun);
    assert_eq!(driver.poll(1), Err(Failure::Io(IoError::Overrun)));
    assert!(!driver.ready());
    Ok(())
}

#[test]
fn queued_or_trailing_input_cannot_start_or_complete_a_match() -> Result<(), Failure> {
    let mut driver = verify(100)?;
    driver
        .uart
        .incoming
        .extend(response(Request::Finger, 0, &[0]));
    assert_eq!(driver.poll(0), Err(Failure::Io(IoError::UnexpectedInput)));
    assert!(driver.uart.sent.is_empty());
    let mut driver = matching(100)?;
    driver.poll(3)?;
    driver
        .uart
        .incoming
        .extend(response(Request::MatchResult, 0, &HIT));
    driver.uart.incoming.push_back(0xff);
    assert_eq!(driver.poll(4), Err(Failure::Io(IoError::UnexpectedInput)));
    assert!(!driver.ready());
    Ok(())
}

#[test]
fn cancellation_and_deadline_discard_an_in_flight_hit_before_reuse() -> Result<(), Failure> {
    for cancel in [true, false] {
        let mut driver = matching(10)?;
        driver.poll(3)?;
        sent(&mut driver, Request::MatchResult)?;
        driver
            .uart
            .incoming
            .extend(response(Request::MatchResult, 0, &HIT));
        if cancel {
            driver.cancel(4);
        } else {
            assert_eq!(driver.poll(10), Err(Failure::Timeout));
        }
        assert_eq!(driver.start(Operation::verify(10, 20)), Err(Failure::Busy));
        assert_eq!(driver.poll(11)?, None);
        assert!(driver.ready());
        driver.start(Operation::verify(12, 90))?;
        exchange(&mut driver, 12, Request::Finger, 0, &[0])?;
        exchange(&mut driver, 12, Request::Light(Light::Waiting), 0, &[])?;
        exchange(&mut driver, 13, Request::Match, 0, &[])?;
        assert_eq!(
            exchange(&mut driver, 14, Request::MatchResult, 0, &[0; 6])?,
            Some(Observation::NoMatch)
        );
    }
    Ok(())
}

#[test]
fn abort_after_busy_interrupts_once_and_drains_the_result() -> Result<(), Failure> {
    let mut driver = matching(1000)?;
    exchange(&mut driver, 3, Request::MatchResult, 4, &[])?;
    driver.cancel(4);
    driver.cancel(5);
    exchange(&mut driver, 6, Request::Cancel, 0, &[])?;
    exchange(&mut driver, 7, Request::MatchResult, 4, &[])?;
    assert_eq!(driver.poll(206)?, None);
    assert!(driver.uart.sent.is_empty());
    assert_eq!(
        exchange(&mut driver, 207, Request::MatchResult, INTERRUPTED, &[])?,
        None
    );
    assert!(driver.ready());
    Ok(())
}

#[test]
fn interrupted_is_not_an_acknowledgement_of_cancel() -> Result<(), Failure> {
    let mut driver = matching(1000)?;
    driver.cancel(3);
    assert_eq!(
        exchange(&mut driver, 4, Request::Cancel, INTERRUPTED, &[]),
        Err(Failure::Protocol(Error::Module(INTERRUPTED)))
    );
    assert_eq!(driver.poll(5), Err(Failure::Unavailable));
    Ok(())
}

#[test]
fn partial_capture_drains_but_unsent_save_is_never_started() -> Result<(), Failure> {
    let mut driver = Driver::new(Port::default());
    for partial in [true, false] {
        driver.start(Operation::capture(Slot(3), 1, 0, 1000).map_err(Failure::Protocol)?)?;
        exchange(&mut driver, 10, Request::Finger, 0, &[0])?;
        exchange(&mut driver, 10, Request::Light(Light::Waiting), 0, &[])?;
        if partial {
            driver.uart.write_limit = 1;
            driver.poll(10)?;
            driver.cancel(10);
            driver.uart.write_limit = usize::MAX;
            exchange(&mut driver, 10, Request::Capture(1), 0, &[])?;
            exchange(&mut driver, 10, Request::Cancel, 0, &[])?;
            assert_eq!(
                exchange(&mut driver, 10, Request::CaptureResult, 0, &[0, 3, 100])?,
                None
            );
        } else {
            exchange(&mut driver, 10, Request::Capture(1), 0, &[])?;
            exchange(&mut driver, 10, Request::CaptureResult, 0, &[0, 3, 100])?;
            driver.uart.write_limit = 0;
            driver.poll(10)?;
            driver.cancel(10);
        }
        assert!(driver.ready());
        assert!(driver.uart.sent.is_empty());
    }
    Ok(())
}

#[test]
fn cancelled_clear_finishes_the_wire_without_reissuing_or_claiming_success() -> Result<(), Failure>
{
    let mut driver = Driver::new(Port::default());
    driver.start(Operation::clear(0, 1000))?;
    driver.poll(1)?;
    sent(&mut driver, Request::Clear)?;
    driver.cancel(2);
    driver
        .uart
        .incoming
        .extend(response(Request::Clear, 0, &[]));
    assert_eq!(driver.poll(3)?, None);
    assert!(!driver.ready());
    assert_eq!(
        exchange(&mut driver, 210, Request::DeleteResult, 4, &[])?,
        None
    );
    assert_eq!(
        exchange(&mut driver, 411, Request::DeleteResult, 0, &[])?,
        None
    );
    assert!(driver.ready());
    Ok(())
}

#[test]
fn accepted_save_is_polled_to_completion_without_releasing_a_binding() -> Result<(), Failure> {
    let mut driver = Driver::new(Port::default());
    driver.start(Operation::capture(Slot(3), 1, 0, 1000).map_err(Failure::Protocol)?)?;
    exchange(&mut driver, 1, Request::Finger, 0, &[0])?;
    exchange(&mut driver, 1, Request::Light(Light::Waiting), 0, &[])?;
    exchange(&mut driver, 2, Request::Capture(1), 0, &[])?;
    exchange(&mut driver, 3, Request::CaptureResult, 0, &[0, 3, 100])?;
    exchange(&mut driver, 4, Request::Save(Slot(3)), 0, &[])?;
    driver.cancel(5);
    assert_eq!(
        exchange(&mut driver, 6, Request::SaveResult(Slot(3)), 0, &[0, 3])?,
        None
    );
    assert!(driver.ready());
    Ok(())
}
