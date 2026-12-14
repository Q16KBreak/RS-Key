// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use crate::{Channel, Event, Service};
use core::num::NonZeroU32;
use rsk_fpm583f::uart::{IoError, Uart};
use rsk_fs::{Fs, storage::ram::RamStorage};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

#[derive(Default)]
struct Port {
    reply: VecDeque<u8>,
    saved: bool,
    held: bool,
    samples: u8,
    commands: Rc<RefCell<Vec<u16>>>,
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

fn run(
    service: &mut Service<Module<Port>>,
    fs: &mut Fs<RamStorage>,
    now: &mut u64,
) -> Result<Event, crate::Error<Failure>> {
    loop {
        *now += 1;
        if let Some(result) = service.poll(fs, HID, *now)? {
            return Ok(result);
        }
    }
}

#[test]
fn cancelling_an_unsent_inventory_releases_the_module() -> Result<(), Failure> {
    let mut module = Module::new(Port::default());
    module.wake(0)?;
    module.poll(200)?;
    Sensor::start(&mut module, Command::Inventory, 200, 5000)?;
    assert!(!module.ready());
    Sensor::cancel(&mut module, 201);
    assert!(module.ready());
    Ok(())
}

#[test]
fn enroll_and_match_twice_through_the_uart_adapter() -> Result<(), crate::Error<Failure>> {
    let port = Port::default();
    let commands = Rc::clone(&port.commands);
    let mut module = Module::new(port);
    module.wake(0).map_err(crate::Error::Sensor)?;
    let mut now = 200;
    module.poll(now).map_err(crate::Error::Sensor)?;
    let mut service = Service::new(module);
    let mut fs = Fs::new(RamStorage::new());
    let pending = service.begin_enrollment(&mut fs, HID, [7; 12], now, 5000)?;
    assert_eq!(
        run(&mut service, &mut fs, &mut now)?,
        Event::Sample {
            remaining: ENROLL_SAMPLES - 1
        }
    );
    service.next_sample(HID, pending.reservation(), now, 5000)?;
    let Event::Stored(receipt) = run(&mut service, &mut fs, &mut now)? else {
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
        service.verify(HID, now, 5000)?;
        assert_eq!(
            run(&mut service, &mut fs, &mut now)?,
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
                .ends_with(&[0x0135, 0x0135, 0x0121, 0x0122])
        );
        assert_eq!(crate::retries(&mut fs), Ok(Some(crate::MAX_RETRIES)));
    }
    Ok(())
}
