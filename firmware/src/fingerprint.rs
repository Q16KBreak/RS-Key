// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Secure UART0 and switched reader power. The non-secure USB side sees CTAP only.

use crate::reader_owns;
use core::cell::RefCell;
use embassy_rp::Peri;
use embassy_rp::gpio::{Input, Level, Output, Pull};
use embassy_rp::peripherals::{PIN_0, PIN_1, PIN_2, PIN_3, UART0};
use embassy_time::{Duration, Timer, block_for};
use rsk_bio::fpm583f::{Backend, Runtime};
use rsk_fido::fingerprint::{Interaction, Reader};
use rsk_fido::{CtapError, FidoState};
use rsk_fpm583f::operation::Failure;
use rsk_fpm583f::uart::{IoError, Uart, power::SwitchedUart};
use static_cell::StaticCell;

const BAUD: u32 = 57_600;
const _: () = {
    #[cfg(not(led_kind = "none"))]
    {
        assert!(
            !reader_owns(crate::BUILD_LED_PIN),
            "LED_PIN overlaps FPM583F GP0..3"
        );
        assert!(
            !crate::BUILD_LED_POWER_ENABLED || !reader_owns(crate::BUILD_LED_POWER_PIN),
            "LED_POWER_PIN overlaps FPM583F GP0..3"
        );
    }
    #[cfg(not(feature = "display"))]
    assert!(
        !crate::BUILD_PRESENCE_IS_GPIO || !reader_owns(crate::BUILD_PRESENCE_PIN),
        "PRESENCE_PIN overlaps FPM583F GP0..3"
    );
    assert!(
        !crate::BUILD_USR_LED_ENABLED || !reader_owns(crate::BUILD_USR_LED_PIN),
        "USR_LED_PIN overlaps FPM583F GP0..3"
    );
};

struct Port {
    uart: Peri<'static, UART0>,
    tx: Peri<'static, PIN_0>,
    rx: Peri<'static, PIN_1>,
    touch: Input<'static>,
    power: Output<'static>,
}

impl Uart for Port {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, IoError> {
        for (n, &byte) in bytes.iter().enumerate() {
            if rp_pac::UART0.uartfr().read().txff() {
                return Ok(n);
            }
            rp_pac::UART0.uartdr().write(|w| w.set_data(byte));
        }
        Ok(bytes.len())
    }

    fn tx_idle(&mut self) -> Result<bool, IoError> {
        let flags = rp_pac::UART0.uartfr().read();
        Ok(flags.txfe() && !flags.busy())
    }

    fn read(&mut self, bytes: &mut [u8]) -> Result<usize, IoError> {
        for (n, byte) in bytes.iter_mut().enumerate() {
            if rp_pac::UART0.uartfr().read().rxfe() {
                return Ok(n);
            }
            let dr = rp_pac::UART0.uartdr().read();
            if dr.oe() {
                return Err(IoError::Overrun);
            }
            if dr.be() {
                return Err(IoError::Break);
            }
            if dr.pe() {
                return Err(IoError::Parity);
            }
            if dr.fe() {
                return Err(IoError::Framing);
            }
            *byte = dr.data();
        }
        Ok(bytes.len())
    }
}

impl SwitchedUart for Port {
    fn power_on(&mut self) -> Result<(), IoError> {
        self.power.set_low();
        Ok(())
    }

    fn enable_uart(&mut self) -> Result<(), IoError> {
        let mut config = embassy_rp::uart::Config::default();
        config.baudrate = BAUD;
        // Embassy configures the pads, divisors and FIFOs. No DMA or interrupts;
        // the port retains all three tokens and only polls the hardware FIFOs.
        let _uart = embassy_rp::uart::Uart::new_blocking(
            self.uart.reborrow(),
            self.tx.reborrow(),
            self.rx.reborrow(),
            config,
        );
        Ok(())
    }

    fn try_power_off(&mut self) -> Result<bool, IoError> {
        if self.touch.is_high() {
            return Ok(false);
        }
        rp_pac::UART0.uartcr().write(|w| w.set_uarten(false));
        let _tx = Input::new(self.tx.reborrow(), Pull::None);
        let _rx = Input::new(self.rx.reborrow(), Pull::None);
        self.power.set_high();
        Ok(true)
    }
}

struct Clock;

impl Interaction for Clock {
    fn now_ms(&self) -> u64 {
        crate::usb_attach::elapsed_ms()
    }
    fn cancelled(&self) -> bool {
        crate::presence::cancel_requested()
    }
    fn wait(&self) {
        // Less than one 8N1 character; USB interrupts can preempt the worker.
        block_for(Duration::from_micros(100));
    }
    fn set_waiting(&self, waiting: bool) {
        crate::presence::set_up_pending(waiting);
    }
}

impl Runtime for Clock {
    type Error = CtapError;
    fn now_ms(&self) -> u64 {
        Interaction::now_ms(self)
    }
    fn wait(&self) -> Result<(), CtapError> {
        if self.cancelled() {
            return Err(CtapError::KeepAliveCancel);
        }
        Interaction::wait(self);
        Ok(())
    }
    fn fault(error: Failure) -> CtapError {
        match error {
            Failure::Timeout | Failure::Protocol(rsk_fpm583f::Error::Module(8)) => {
                CtapError::UserActionTimeout
            }
            Failure::Busy | Failure::Unavailable => CtapError::NotAllowed,
            Failure::InconsistentInventory => CtapError::IntegrityFailure,
            _ => CtapError::Other,
        }
    }
}

pub fn init(
    uart: Peri<'static, UART0>,
    tx: Peri<'static, PIN_0>,
    rx: Peri<'static, PIN_1>,
    touch: Peri<'static, PIN_2>,
    power: Peri<'static, PIN_3>,
) -> Reader {
    static SENSOR: StaticCell<Backend<Port, Clock>> = StaticCell::new();
    let port = Port {
        power: Output::new(power, Level::High),
        touch: Input::new(touch, Pull::None),
        uart,
        tx,
        rx,
    };
    Reader::new(SENSOR.init(Backend::new(port, Clock)), &Clock)
}

/// Same thread executor as the worker; neither holds the borrow across await.
#[embassy_executor::task]
pub async fn idle(state: &'static RefCell<FidoState>) {
    loop {
        Timer::after_millis(20).await;
        if let Some(reader) = &mut state.borrow_mut().fingerprint
            && reader.maintain().is_err()
        {
            // A latched transport fault must not force a cut or replay a command.
            return;
        }
    }
}
