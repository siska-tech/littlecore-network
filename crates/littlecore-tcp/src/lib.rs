//! TinyTCP — an allocation-free TCP (RFC 9293) for IPv4 over caller-owned
//! buffers.
//!
//! The state machine is synchronous and driven entirely by the caller:
//! [`TcpSocket::process`] consumes one received segment,
//! [`TcpSocket::dispatch`] produces at most one segment, and
//! [`TcpSocket::poll_at`] says when to call again. No call waits, reads a
//! clock or allocates.
//!
//! Supported: the RFC 9293 state machine; RFC 5961 blind-attack defences
//! (RST and SYN challenge ACKs, ACK range check); RFC 6298 retransmission
//! timer with Karn's rule; RFC 5681 slow start / congestion avoidance with
//! fast retransmit and NewReno-style recovery (RFC 6582, simplified);
//! zero-window probing; sender and receiver silly-window avoidance; Nagle
//! (configurable); out-of-order reassembly into the receive buffer
//! (`OOO` ranges); full 32-bit sequence wraparound; MSS option.
//!
//! Not supported (documented): window scaling, SACK, timestamps/PAWS
//! (so throughput is bounded by 64 KiB per RTT and sequence wrap protection
//! relies on the 2^31 window, adequate below ~1 Gbit/s), urgent data (treated
//! as inline data, RFC 6093), keepalive (application protocols keep alive),
//! data carried on SYN (not acknowledged; the peer retransmits it), TCP
//! Fast Open, ECN. ICMP errors are not delivered (RFC 5927 hardening).
//!
//! Deviations: the ISN is drawn per connection from [`littlecore_rng::QualifiedRng`]
//! rather than RFC 6528's hash construction (which would require a
//! home-made keyed hash); a passive SYN-RECEIVED connection reset by the
//! peer goes to CLOSED instead of LISTEN, because the listener's ISN is
//! single-use (the application listens again).
//!
//! Randomness: [`TcpSocket::connect`] and [`TcpSocket::listen`] require
//! `QualifiedRng`. The `*_with_test_rng` twins exist only with feature
//! `test-rng`.
//!
//! Contract: `no_std`, no allocation, `forbid(unsafe_code)`, no panics.
//!
//! RNG boundary (`check-no-test-rng`, LN2): every entry point that draws
//! randomness accepts any `QualifiedRng`, and rejects the deterministic test
//! generator with E0277 even when `test-rng` makes that type available.
//!
//! ```
//! use littlecore_tcp::{TcpConfig, TcpSocket};
//! # use littlecore_net::{Endpoint, Instant};
//! fn product<R: littlecore_rng::QualifiedRng>(s: &mut TcpSocket<'_, 2>, r: &mut R) {
//!     let _ = s.connect(Instant(0), &TcpConfig::default(), Endpoint::default(), Endpoint::default(), r);
//!     let _ = s.listen(Endpoint::default(), r);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! use littlecore_tcp::{TcpConfig, TcpSocket};
//! # use littlecore_net::{Endpoint, Instant};
//! fn product(s: &mut TcpSocket<'_, 2>, r: &mut littlecore_rng::test::DeterministicRng) {
//!     let _ = s.connect(Instant(0), &TcpConfig::default(), Endpoint::default(), Endpoint::default(), r);
//!     let _ = s.listen(Endpoint::default(), r);
//! }
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

mod assembler;
mod ring;
pub mod segment;
pub mod seq;
mod socket;

pub use segment::{TcpRepr, reset_for};
pub use seq::SeqNum;
pub use socket::{PollAt, State, TcpSocket};

use littlecore_net::io::IoError;

/// Timer and segment-size configuration shared by sockets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpConfig {
    /// MSS we advertise and the largest segment we send (≤ 1460 on
    /// Ethernet).
    pub mss: u16,
    /// Initial RTO (RFC 6298: 1 s).
    pub rto_initial_ms: u32,
    /// Lower RTO bound (RFC 6298 recommends 1 s).
    pub rto_min_ms: u32,
    /// Upper RTO bound (≥ 60 s).
    pub rto_max_ms: u32,
    /// SYN / SYN-ACK retransmissions before giving up.
    pub syn_retries: u8,
    /// Data retransmissions without progress before aborting.
    pub data_retries: u8,
    /// TIME-WAIT duration (2·MSL). Shortened from 4 min: ISNs and ephemeral
    /// ports are random, so old-duplicate confusion is already improbable.
    pub time_wait_ms: u32,
    /// Nagle's algorithm.
    pub nagle: bool,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            mss: 1460,
            rto_initial_ms: 1000,
            rto_min_ms: 1000,
            rto_max_ms: 60_000,
            syn_retries: 5,
            data_retries: 8,
            time_wait_ms: 10_000,
            nagle: true,
        }
    }
}

/// Why a connection ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CloseReason {
    /// Orderly close.
    Normal,
    /// The peer refused the connection (RST to SYN).
    Refused,
    /// The peer reset the connection.
    Reset,
    /// Retransmission limit reached.
    TimedOut,
    /// Aborted locally.
    Aborted,
}

/// Socket API error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpError {
    /// Operation not valid in the current state.
    InvalidState,
    /// Port 0 or a non-unicast address.
    InvalidEndpoint,
    /// The qualified random generator failed (no fallback).
    Rng,
    /// The peer closed and all data was read.
    Finished,
    /// The connection is closed.
    Closed(CloseReason),
}

impl From<TcpError> for IoError {
    fn from(e: TcpError) -> Self {
        match e {
            TcpError::Finished => IoError::Finished,
            TcpError::Closed(CloseReason::Reset | CloseReason::Refused) => IoError::Reset,
            TcpError::Closed(CloseReason::TimedOut) => IoError::TimedOut,
            _ => IoError::InvalidState,
        }
    }
}

#[cfg(all(test, feature = "test-rng"))]
mod tests;
