//! TinyBLE host core (TB1).
//!
//! A controller-independent, sans-I/O Bluetooth Low Energy host core that
//! speaks only standard HCI. It owns no buffers: received packets are
//! *borrowed* from the transport (for TinyCYW43: a frame-pool slot the
//! controller DMA'd into), outgoing packets are built *in* a buffer the
//! transport lends. Attribute tables live in Flash as `static` data.
//!
//! Modules:
//! - [`hci`]: HCI packet views, command encoders and event decoders.
//! - [`io`]: the borrowed HCI interface between a host and any controller
//!   transport (TinyCYW43 shared-memory rings, H4 UART, ...).
//! - [`flow`]: command and ACL flow control with per-connection fairness
//!   and generation-checked reset.
//! - [`adv`]: streaming advertising-report and AD-structure parsing.
//! - [`l2cap`]: B-frame parsing, bounded reassembly, fragmentation plans.
//! - [`gatt`]: Flash-resident attribute table and an in-place ATT server.
//! - [`gattc`]: GATT client encoders/decoders and a bounded discovery walk.
//! - [`gap`]: connection lifecycle (central / peripheral), encryption,
//!   disconnection and reset with generation-checked link ids.
//! - [`smp`] / [`crypto`]: LE Secure Connections pairing on RustCrypto.
//! - [`bond`]: bonding over a caller-owned storage contract.
//! - [`coc`]: L2CAP LE credit-based connection-oriented channels.

#![no_std]
#![forbid(unsafe_code)]

pub mod adv;
pub mod bond;
pub mod bytes;
pub mod coc;
pub mod crypto;
pub mod flow;
pub mod gap;
pub mod gatt;
pub mod gattc;
pub mod hci;
pub mod io;
pub mod l2cap;
pub mod smp;

#[cfg(test)]
extern crate self as tinyble;
#[cfg(test)]
extern crate std;
#[cfg(test)]
#[path = "../tests/smp.rs"]
mod smp_tests;
#[cfg(test)]
#[path = "../tests/audit_tb2.rs"]
mod audit_tests;
