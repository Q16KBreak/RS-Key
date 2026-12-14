// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use crate::tests::response;
use crate::uart::tests::{Port, sent};
use crate::{Light, Slot};

impl SwitchedUart for Port {
    fn power_on(&mut self) -> Result<(), IoError> {
        self.events.push("on");
        Ok(())
    }
    fn enable_uart(&mut self) -> Result<(), IoError> {
        self.events.push("uart");
        Ok(())
    }
    fn try_power_off(&mut self) -> Result<bool, IoError> {
        if self.high {
            return Ok(false);
        }
        self.events.push("off");
        Ok(true)
    }
}

fn exchange(
    sensor: &mut Sensor<Port>,
    now: u64,
    request: Request,
    status: u32,
    data: &[u8],
) -> Result<Option<Observation>, Failure> {
    assert_eq!(sensor.poll(now)?, None);
    sent(&mut sensor.driver, request)?;
    sensor
        .driver
        .uart
        .incoming
        .extend(response(request, status, data));
    sensor.poll(now)
}

fn running() -> Result<Sensor<Port>, Failure> {
    let mut sensor = Sensor::new(Port::default());
    sensor.wake(0)?;
    exchange(&mut sensor, 200, Request::Count, 0, &[0, 1])?;
    assert!(sensor.ready());
    Ok(sensor)
}

fn sleeping() -> Result<Sensor<Port>, Failure> {
    let mut sensor = running()?;
    sensor.sleep(201)?;
    exchange(&mut sensor, 201, Request::Finger, 0, &[0])?;
    exchange(&mut sensor, 202, Request::Sleep, 0, &[])?;
    assert_eq!(sensor.phase(), Phase::Rearm);
    Ok(sensor)
}

#[test]
fn ramp_precedes_uart_and_busy_probe_never_restarts_the_rail() -> Result<(), Failure> {
    let mut sensor = Sensor::new(Port::default());
    assert_eq!(sensor.start(Operation::verify(0, 1000)), Err(Failure::Busy));
    sensor.wake(0)?;
    sensor.wake(100)?;
    sensor.poll(199)?;
    assert_eq!(sensor.driver.uart.events, ["on"]);
    exchange(&mut sensor, 200, Request::Count, 4, &[])?;
    sensor.poll(399)?;
    assert!(!sensor.ready());
    exchange(&mut sensor, 400, Request::Count, 0, &[0, 3])?;
    assert_eq!(sensor.driver.uart.events, ["on", "uart"]);
    assert!(sensor.ready());
    Ok(())
}

#[test]
fn two_warm_matches_are_returned_before_any_sleep_work() -> Result<(), Failure> {
    let mut sensor = running()?;
    for now in [201, 202] {
        sensor.start(Operation::verify(now, now + 1000))?;
        exchange(&mut sensor, now, Request::Finger, 0, &[0])?;
        exchange(&mut sensor, now, Request::Light(Light::Waiting), 0, &[])?;
        exchange(&mut sensor, now, Request::Match, 0, &[])?;
        let hit = exchange(
            &mut sensor,
            now,
            Request::MatchResult,
            0,
            &[0, 1, 0, 99, 0, 3],
        )?;
        assert_eq!(
            hit,
            Some(Observation::Matched {
                slot: Slot(3),
                score: 99
            })
        );
        assert!(sensor.ready());
        sensor.poll(now)?;
    }
    assert_eq!(sensor.driver.uart.events, ["on", "uart"]);
    Ok(())
}

#[test]
fn a_new_hold_can_reclaim_the_rail_while_waiting_for_release() -> Result<(), Failure> {
    let mut sensor = running()?;
    sensor.sleep(201)?;
    exchange(&mut sensor, 201, Request::Finger, 0, &[1])?;
    sensor.poll(400)?;
    assert_eq!(sensor.phase(), Phase::Release);
    sensor.wake(400)?;
    assert!(sensor.ready());
    sensor.start(Operation::verify(401, 500))?;
    exchange(&mut sensor, 401, Request::Finger, 0, &[0])?;
    assert_eq!(sensor.driver.uart.events, ["on", "uart"]);
    Ok(())
}

#[test]
fn shutdown_needs_release_sleep_ack_and_a_low_after_the_ack() -> Result<(), Failure> {
    let mut sensor = running()?;
    sensor.sleep(201)?;
    exchange(&mut sensor, 201, Request::Finger, 0, &[1])?;
    exchange(&mut sensor, 401, Request::Finger, 4, &[])?;
    exchange(&mut sensor, 601, Request::Finger, 0, &[0])?;
    sensor.poll(602)?;
    sent(&mut sensor.driver, Request::Sleep)?;
    assert_eq!(sensor.wake(602), Err(Failure::Busy));
    sensor.driver.uart.high = true;
    sensor
        .driver
        .uart
        .incoming
        .extend(response(Request::Sleep, 0, &[]));
    sensor.poll(603)?;
    sensor.poll(3703)?;
    assert_eq!(sensor.phase(), Phase::Rearm);
    assert_eq!(sensor.driver.uart.events, ["on", "uart"]);
    sensor.driver.uart.high = false;
    sensor.driver.uart.shifting = true;
    sensor.poll(3704)?;
    assert_eq!(sensor.phase(), Phase::Rearm);
    sensor.driver.uart.shifting = false;
    sensor.poll(3705)?;
    assert_eq!(sensor.phase(), Phase::Off);
    sensor.wake(3706)?;
    exchange(&mut sensor, 3906, Request::Count, 0, &[0, 1])?;
    assert_eq!(
        sensor.driver.uart.events,
        ["on", "uart", "off", "on", "uart"]
    );
    Ok(())
}

#[test]
fn stuck_touch_or_unexpected_input_never_cuts_power() -> Result<(), Failure> {
    let mut sensor = sleeping()?;
    sensor.driver.uart.high = true;
    sensor.poll(4201)?;
    assert_eq!(sensor.poll(4202), Err(Failure::Timeout));
    sensor.driver.uart.high = false;
    assert_eq!(sensor.poll(4203), Err(Failure::Unavailable));
    assert_eq!(sensor.driver.uart.events, ["on", "uart"]);
    let mut sensor = sleeping()?;
    sensor.driver.uart.incoming.push_back(1);
    assert_eq!(sensor.poll(203), Err(Failure::Io(IoError::UnexpectedInput)));
    assert_eq!(sensor.driver.uart.events, ["on", "uart"]);
    Ok(())
}

#[test]
fn a_fault_or_lost_clock_cannot_be_read_as_finger_absence() -> Result<(), Failure> {
    let mut sensor = running()?;
    sensor.sleep(201)?;
    assert_eq!(
        exchange(&mut sensor, 201, Request::Finger, 0, &[2]),
        Err(Failure::Protocol(crate::Error::Parameter))
    );
    assert_eq!(sensor.phase(), Phase::Fault);
    assert_eq!(sensor.driver.uart.events, ["on", "uart"]);
    let mut sensor = running()?;
    sensor.sleep(201)?;
    exchange(&mut sensor, 201, Request::Finger, 0, &[1])?;
    assert_eq!(sensor.poll(30201), Err(Failure::Timeout));
    assert_eq!(sensor.driver.uart.events, ["on", "uart"]);
    let mut sensor = sleeping()?;
    assert_eq!(sensor.poll(201), Err(Failure::Timeout));
    assert_eq!(sensor.driver.uart.events, ["on", "uart"]);
    Ok(())
}

#[test]
fn a_draining_command_keeps_the_rail_until_the_result_is_consumed() -> Result<(), Failure> {
    let mut sensor = running()?;
    sensor.start(Operation::verify(201, 1000))?;
    exchange(&mut sensor, 201, Request::Finger, 0, &[0])?;
    exchange(&mut sensor, 201, Request::Light(Light::Waiting), 0, &[])?;
    exchange(&mut sensor, 202, Request::Match, 0, &[])?;
    assert_eq!(sensor.sleep(203), Err(Failure::Busy));
    sensor.cancel(204);
    assert_eq!(sensor.sleep(205), Err(Failure::Busy));
    exchange(&mut sensor, 206, Request::Cancel, 0, &[])?;
    assert_eq!(sensor.sleep(207), Err(Failure::Busy));
    assert_eq!(
        exchange(
            &mut sensor,
            208,
            Request::MatchResult,
            super::super::INTERRUPTED,
            &[]
        )?,
        None
    );
    sensor.sleep(209)?;
    assert_eq!(sensor.phase(), Phase::Release);
    Ok(())
}

#[test]
fn boot_and_sleep_timeouts_never_start_a_second_cycle() -> Result<(), Failure> {
    let mut sensor = Sensor::new(Port::default());
    sensor.wake(0)?;
    exchange(&mut sensor, 200, Request::Count, 4, &[])?;
    sensor.wake(2999)?;
    assert_eq!(sensor.poll(3000), Err(Failure::Timeout));
    assert_eq!(sensor.wake(3001), Err(Failure::Unavailable));
    assert_eq!(sensor.driver.uart.events, ["on", "uart"]);

    let mut sensor = running()?;
    sensor.sleep(201)?;
    exchange(&mut sensor, 201, Request::Finger, 0, &[0])?;
    sensor.poll(202)?;
    sent(&mut sensor.driver, Request::Sleep)?;
    assert_eq!(sensor.poll(2202), Err(Failure::Io(IoError::RxTimeout)));
    assert_eq!(sensor.phase(), Phase::Fault);
    assert_eq!(sensor.driver.uart.events, ["on", "uart"]);
    Ok(())
}

#[test]
fn an_active_wire_failure_prevents_further_power_transitions() -> Result<(), Failure> {
    let mut sensor = running()?;
    sensor.start(Operation::verify(201, 5000))?;
    sensor.poll(201)?;
    sent(&mut sensor.driver, Request::Finger)?;
    assert_eq!(sensor.poll(2201), Err(Failure::Io(IoError::RxTimeout)));
    assert_eq!(sensor.phase(), Phase::Fault);
    assert_eq!(sensor.sleep(2202), Err(Failure::Unavailable));
    assert_eq!(
        sensor.start(Operation::verify(2203, 5000)),
        Err(Failure::Unavailable)
    );
    assert_eq!(sensor.driver.uart.events, ["on", "uart"]);
    Ok(())
}

#[test]
fn cancellation_before_the_first_byte_leaves_no_work_for_shutdown() -> Result<(), Failure> {
    let mut sensor = running()?;
    sensor.start(Operation::verify(201, 1000))?;
    sensor.driver.uart.write_limit = 0;
    assert_eq!(sensor.poll(201)?, None);
    sensor.cancel(202);
    assert!(sensor.ready());
    sensor.driver.uart.write_limit = usize::MAX;
    sensor.sleep(203)?;
    exchange(&mut sensor, 203, Request::Finger, 0, &[0])?;
    assert_eq!(sensor.phase(), Phase::Sleep);
    Ok(())
}

#[test]
fn interrupted_on_cancel_itself_does_not_prove_a_drained_result() -> Result<(), Failure> {
    let mut sensor = running()?;
    sensor.start(Operation::verify(201, 1000))?;
    exchange(&mut sensor, 201, Request::Finger, 0, &[0])?;
    exchange(&mut sensor, 201, Request::Light(Light::Waiting), 0, &[])?;
    exchange(&mut sensor, 202, Request::Match, 0, &[])?;
    sensor.cancel(203);
    let code = super::super::INTERRUPTED;
    assert_eq!(
        exchange(&mut sensor, 204, Request::Cancel, code, &[]),
        Err(Failure::Protocol(crate::Error::Module(code)))
    );
    assert_eq!(sensor.phase(), Phase::Fault);
    assert_eq!(sensor.sleep(205), Err(Failure::Unavailable));
    assert_eq!(sensor.driver.uart.events, ["on", "uart"]);
    Ok(())
}
