// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use crate::{Channel, Event, Service};
use core::num::NonZeroU32;
use rsk_fpm583f::uart::{IoError, Uart};
use rsk_fs::{Fs, storage::ram::RamStorage};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

#[derive(Default)]
struct Port {
    reply: VecDeque<u8>,
    saved: bool,
    held: bool,
    samples: u8,
    commands: Rc<RefCell<Vec<u16>>>,
    lights: Rc<RefCell<Vec<[u8; 5]>>>,
    cycles: Rc<Cell<u32>>,
}

fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0, |sum, b| sum.wrapping_sub(*b))
}

impl Uart for Port {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, IoError> {
        let (header, body) = bytes.split_first_chunk::<11>().ok_or(IoError::Framing)?;
        let [0, 0, 0, 0, a, b, args @ .., _] = body else {
            return Err(IoError::Framing);
        };
        self.commands
            .borrow_mut()
            .push(u16::from_be_bytes([*a, *b]));
        let data: &[u8] = match (*a, *b, args) {
            (2, 0x0f, params) => {
                self.lights
                    .borrow_mut()
                    .push(params.try_into().map_err(|_| IoError::Framing)?);
                &[]
            }
            (2, 3, []) => &[0, u8::from(self.saved)],
            (1, 0x33, [0, slot]) => &[u8::from(self.saved && *slot == 0), 0, *slot],
            (1, 0x35, []) => &[u8::from(core::mem::take(&mut self.held))],
            (1, 0x11, [n]) if *n == self.samples + 1 && !self.held => {
                self.samples = *n;
                self.held = true;
                &[]
            }
            (1, 0x12, []) => &[0, 9, if self.samples == 2 { 100 } else { 50 }],
            (1, 0x13, [0, 0]) => {
                self.saved = true;
                &[]
            }
            (1, 0x14, []) => &[0, 0],
            (1, 0x21, []) if self.saved && !self.held => {
                self.held = true;
                &[]
            }
            (1, 0x22, []) => &[0, 1, 0, 42, 0, 0],
            (1, 0x31, [0, 0, 0] | [1, 0, 1]) => {
                self.saved = false;
                &[]
            }
            (1, 0x32, []) | (2, 0x0c, [0]) => &[],
            _ => return Err(IoError::Framing),
        };
        let mut app = vec![0, 0, 0, 0, *a, *b, 0, 0, 0, 0];
        app.extend_from_slice(data);
        app.push(checksum(&app));
        let mut link = header.first_chunk::<8>().ok_or(IoError::Framing)?.to_vec();
        link.push(0);
        link.push(u8::try_from(app.len()).map_err(|_| IoError::Framing)?);
        link.push(checksum(&link));
        self.reply.extend(link);
        self.reply.extend(app);
        Ok(bytes.len())
    }

    fn read(&mut self, bytes: &mut [u8]) -> Result<usize, IoError> {
        let n = self.reply.len().min(bytes.len());
        for (out, byte) in bytes.iter_mut().zip(self.reply.drain(..n)) {
            *out = byte;
        }
        Ok(n)
    }

    fn tx_idle(&mut self) -> Result<bool, IoError> {
        Ok(true)
    }
}

impl SwitchedUart for Port {
    fn power_on(&mut self) -> Result<(), IoError> {
        self.cycles.set(self.cycles.get() + 1);
        Ok(())
    }
    fn enable_uart(&mut self) -> Result<(), IoError> {
        Ok(())
    }
    fn try_power_off(&mut self) -> Result<bool, IoError> {
        Ok(!self.held)
    }
}

const HID: Channel = Channel::Hid(NonZeroU32::MIN);

#[derive(Default)]
struct Clock(Cell<u64>);

impl Runtime for &Clock {
    type Error = Failure;
    fn now_ms(&self) -> u64 {
        self.0.get()
    }
    fn wait(&self) -> Result<(), Failure> {
        self.0.set(self.0.get() + 1);
        Ok(())
    }
    fn fault(error: Failure) -> Failure {
        error
    }
}

fn run(
    service: &mut Service<&mut Backend<Port, &Clock>>,
    fs: &mut Fs<RamStorage>,
    now: &Cell<u64>,
) -> Result<Event, crate::Error<Failure>> {
    loop {
        now.set(now.get() + 1);
        if let Some(result) = service.poll(fs, HID, now.get())? {
            return Ok(result);
        }
    }
}

#[test]
fn cancelling_an_unsent_inventory_releases_the_module() -> Result<(), Failure> {
    let clock = Clock::default();
    let mut backend = Backend::new(Port::default(), &clock);
    backend.start(Command::Inventory, 0, 5000)?;
    assert!(!backend.module.ready());
    backend.cancel(clock.0.get());
    assert!(backend.module.ready());
    Ok(())
}

#[test]
fn enroll_and_match_twice_through_the_uart_adapter() -> Result<(), crate::Error<Failure>> {
    let port = Port::default();
    let commands = Rc::clone(&port.commands);
    let cycles = Rc::clone(&port.cycles);
    let clock = Clock::default();
    let now = &clock.0;
    let mut module = Backend::new(port, &clock);
    let mut service = Service::new(&mut module);
    let mut fs = Fs::new(RamStorage::new());
    let pending = service.begin_enrollment(&mut fs, HID, [7; 12], now.get(), 5000)?;
    let id = *pending.id();
    assert_eq!(
        run(&mut service, &mut fs, now)?,
        Event::Sample {
            remaining: ENROLL_SAMPLES - 1
        }
    );
    service.next_sample(HID, pending.reservation(), now.get(), 5000)?;
    let Event::Stored(receipt) = run(&mut service, &mut fs, now)? else {
        return Err(crate::Error::Unexpected);
    };
    assert_eq!(crate::configured(&mut fs), Ok(false));
    pending
        .publish(&mut fs, receipt)
        .map_err(crate::Error::Store)?;
    let mut fs = Fs::new(fs.into_storage());
    assert_eq!(crate::configured(&mut fs), Ok(true));
    for _ in 0..2 {
        commands.borrow_mut().clear();
        service.verify(HID, now.get(), 5000)?;
        assert_eq!(
            run(&mut service, &mut fs, now)?,
            Event::Matched(crate::Reservation {
                slot: 0,
                generation: NonZeroU32::MIN
            })
        );
        // One preflight scan, then held, released, start, result. No scan after the match.
        assert_eq!(
            commands.borrow().iter().filter(|&&c| c == 0x0133).count(),
            100
        );
        assert!(
            commands
                .borrow()
                .ends_with(&[0x0135, 0x0135, 0x020f, 0x0121, 0x0122])
        );
        assert_eq!(crate::retries(&mut fs), Ok(Some(crate::MAX_RETRIES)));
    }
    assert_eq!(cycles.get(), 1);
    service.remove(&mut fs, &id)?;
    assert!(
        commands
            .borrow()
            .ends_with(&[0x0133, 0x0131, 0x0132, 0x0133])
    );
    assert_eq!(crate::configured(&mut fs), Ok(false));
    service.reset(&mut fs)?;
    assert!(commands.borrow().ends_with(&[0x0131, 0x0132, 0x0203]));
    Ok(())
}

#[test]
fn result_pulses_are_deferred_and_do_not_hold_up_the_next_request() -> Result<(), Failure> {
    let port = Port::default();
    let lights = Rc::clone(&port.lights);
    let clock = Clock::default();
    let mut backend = Backend::new(port, &clock);
    backend.clear()?;
    for success in [true, false] {
        backend.feedback(success);
        let now = clock.0.get();
        backend.maintain(now)?;
        backend.maintain(now)?;
        // The pulse is timed by the module, not a blocking sleep on the worker.
        assert!(backend.module.ready());
        assert_eq!(clock.0.get(), now);
        backend.clear()?;
    }
    assert_eq!(*lights.borrow(), [[4, 1, 100, 1, 1], [4, 2, 100, 1, 1]]);
    Ok(())
}

#[test]
fn idle_release_rearms_after_the_warm_hold_and_next_reset_wakes_again() -> Result<(), Failure> {
    let port = Port::default();
    let cycles = Rc::clone(&port.cycles);
    let clock = Clock::default();
    let mut backend = Backend::new(port, &clock);
    backend.clear()?;
    let until = clock.0.get() + WARM_MS;
    backend.maintain(until - 1)?;
    assert!(backend.module.ready());
    for now in until..=until + 5 {
        backend.maintain(now)?;
    }
    assert_eq!(backend.module.phase(), Phase::Off);
    clock.0.set(until + 6);
    backend.clear()?;
    assert_eq!(cycles.get(), 2);
    Ok(())
}
