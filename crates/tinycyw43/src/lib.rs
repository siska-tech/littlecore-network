//! TinyCYW43 driver core.
//!
//! A sans-I/O, executor-independent host driver core for the Infineon
//! CYW43439 (Raspberry Pi Pico W / Pico 2 W). The core owns no buffers and
//! performs no I/O: it validates and builds bus frames *in place* inside
//! caller-owned memory, and drives the chip through explicit state machines
//! that emit bus operations ([`gspi::Op`]) for a transport adapter to carry
//! out. Time is supplied by the caller ([`time::Instant`]); every wait has a
//! deadline.
//!
//! Modules:
//! - [`pool`]: caller-owned frame pool with per-class reservations and
//!   generation-checked handles (Wi-Fi / Bluetooth / control never starve
//!   each other).
//! - [`sdpcm`]: SDPCM / CDC / BDC headers, parsed and sealed in place.
//! - [`credit`]: SDPCM sequence / credit window.
//! - [`ioctl`]: the control (CDC ioctl / iovar) state machine with
//!   timeouts, cancellation and stale-response rejection.
//! - [`event`]: firmware event parsing and the link-state machine.
//! - [`scan`]: streaming scan results (no result list in RAM).
//! - [`fw`]: firmware / NVRAM / CLM / Bluetooth patch streaming from XIP.
//! - [`init`]: the bus / chip bring-up state machine.
//! - [`bt`]: the Bluetooth HCI shared-memory ring and borrowed HCI packets.
//! - [`adapter`]: an executor-agnostic async driver loop over the core.
//!
//! The crate contains no `unsafe` code and, in release builds for
//! `thumbv6m-none-eabi` / `thumbv8m.main-none-eabihf`, links against a panic
//! handler that does not exist (see `probes/`): no panic path is reachable.

#![no_std]
#![forbid(unsafe_code)]

pub mod adapter;
pub mod bt;
pub mod bytes;
pub mod consts;
pub mod credit;
pub mod ctl;
pub mod event;
pub mod fw;
pub mod gspi;
pub mod init;
pub mod ioctl;
pub mod pool;
pub mod runner;
pub mod scan;
pub mod sdpcm;
pub mod time;

#[cfg(any(test, feature = "mock"))]
pub mod mock;
