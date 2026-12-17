//! PIO gSPI + DMA transport for the TinyCYW43 core on RP2040 / RP2350
//! (Raspberry Pi Pico W, Pico 2 W).
//!
//! Layers, from the core outwards:
//!
//! * [`plan`]: turns a core [`tinycyw43::gspi::Op`] into the exact gSPI word
//!   stream (command, response-delay, data, status) — pure, host-tested.
//! * [`lease`]: DMA buffer ownership: a generation-stamped lease that is
//!   armed before a DMA transfer, completed only by the matching ticket, and
//!   distinguishes "stop requested" from "quiesced" — pure, host-tested.
//! * [`engine`]: executes plans against a [`hw::Hw`] with bounded waits,
//!   timeout → abort → quiescence, and implements the core's
//!   [`tinycyw43::adapter::Transport`] and
//!   [`tinycyw43::adapter::BlockingBus`]. Generic, host-tested with a model.
//! * [`pio`]: the gSPI PIO programs (after Embassy `cyw43-pio`, after the
//!   pico-sdk `cyw43_bus_pio_spi.pio`) as instruction words.
//! * `rp` (features `rp2040` / `rp235x`): the register backend. All
//!   `unsafe` of this crate is in `rp` and at the two DMA call sites of
//!   [`engine`]; every site states its safety argument.
#![no_std]

pub mod engine;
pub mod hw;
pub mod lease;
pub mod pio;
pub mod plan;
#[cfg(any(feature = "rp2040", feature = "rp235x"))]
pub mod rp;
