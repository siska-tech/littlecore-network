//! TinyDHCP — DHCPv4 client (RFC 2131) with a strict codec (RFC 2132).
//!
//! * [`message`] — BOOTP/DHCP parse and write; known options are length
//!   checked, duplicated known options and missing END are rejected.
//! * [`client`] — [`client::DhcpClient`]: INIT → SELECTING → REQUESTING →
//!   BOUND → RENEWING → REBINDING, lease/T1/T2 timers in seconds (leases of
//!   any length, including infinite), exponential retransmission backoff
//!   with jitter, server-identifier checks, address/mask/router sanity.
//!
//! Every new transaction ID is drawn from [`littlecore_rng::QualifiedRng`] inside
//! [`client::DhcpClient::poll`]; the `*_with_test_rng` twin exists only
//! with feature `test-rng`.
//!
//! Not implemented (documented): INIT-REBOOT, DHCPINFORM, DHCPRELEASE,
//! DHCPDECLINE with ARP probing (RFC 5227), relay agents, option overload
//! (52) and RFC 3396 long-option concatenation.
//!
//! Contract: `no_std`, no allocation, `forbid(unsafe_code)`, no panics.
//!
//! RNG boundary (`check-no-test-rng`, LN2): every entry point that draws
//! randomness accepts any `QualifiedRng`, and rejects the deterministic test
//! generator with E0277 even when `test-rng` makes that type available.
//!
//! ```
//! use littlecore_dhcp::DhcpClient;
//! # use littlecore_net::Instant;
//! fn product<R: littlecore_rng::QualifiedRng>(s: &mut DhcpClient<2>, r: &mut R) {
//!     let _ = s.poll(Instant(0), r);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! use littlecore_dhcp::DhcpClient;
//! # use littlecore_net::Instant;
//! fn product(s: &mut DhcpClient<2>, r: &mut littlecore_rng::test::DeterministicRng) {
//!     let _ = s.poll(Instant(0), r);
//! }
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

pub mod client;
pub mod message;

pub use client::{DhcpClient, DhcpConfig, DhcpEvent, DhcpState, Lease};

/// DHCP failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DhcpError {
    /// Message shorter than the fixed header.
    Truncated,
    /// Invalid option structure or values.
    Malformed,
    /// Not Ethernet / not BOOTP.
    Unsupported,
    /// Output buffer too small.
    BufferFull,
}

impl From<littlecore_wire::WireError> for DhcpError {
    fn from(e: littlecore_wire::WireError) -> Self {
        match e {
            littlecore_wire::WireError::BufferFull => DhcpError::BufferFull,
            _ => DhcpError::Truncated,
        }
    }
}

#[cfg(all(test, feature = "test-rng"))]
mod tests;
