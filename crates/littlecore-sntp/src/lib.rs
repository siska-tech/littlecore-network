//! TinySNTP — an allocation-free SNTPv4 client (RFC 4330, RFC 5905).
//!
//! * [`packet`] — request writer and the server header fields used here.
//! * [`client`] — [`SntpClient`]: one round at a time, server rotation and
//!   retransmission, strict response matching, validation, kiss-o'-death,
//!   and confirmation of steps by independent servers.
//!
//! Response matching: the answer must come from the server address and
//! port 123 the attempt was sent to, arrive on the attempt's random source
//! port, and echo the attempt's random 64-bit transmit timestamp as its
//! origin timestamp (the request carries no other clock data). Both are
//! drawn from [`littlecore_rng::QualifiedRng`] for every attempt when the round
//! starts. Late answers to earlier attempts and duplicates are ignored.
//!
//! Validation: mode 4, version 3 or 4, leap indicator not 3, stratum 1–15
//! (stratum 0 is a kiss-o'-death: the server is skipped for the rest of the
//! round), non-zero receive and transmit timestamps, server processing time
//! not negative and not longer than the round trip, round trip and root
//! distance under configured limits, and the time inside
//! `[floor, floor + 2^31 s)`, where the floor (for example the firmware
//! build time) also selects the NTP era.
//!
//! Jumps: once a clock exists, a sample farther than
//! [`SntpConfig::max_step_ms`] from it is accepted only after
//! [`SntpConfig::step_confirm`] agreeing samples from distinct servers; the
//! first synchronization needs [`SntpConfig::initial_confirm`].
//!
//! **Trust.** SNTP is not authenticated (no NTS, no symmetric MAC): an
//! on-path attacker can set the estimate within the configured bounds. The
//! result is an [`Estimate`] whose fields say *unauthenticated*; this crate
//! does not depend on TinyTLS and offers no conversion to
//! the trusted time type of TinyTLS. A caller may narrow a clock it already trusts
//! with [`Estimate::corroborated_by`]; using SNTP alone as WebPKI time is a
//! product decision outside this crate.
//!
//! Contract: `no_std`, no allocation, `forbid(unsafe_code)`, no panics.
//!
//! RNG boundary: the entry point that draws
//! randomness accepts any `QualifiedRng` and rejects the deterministic test
//! generator with E0277.
//!
//! ```
//! fn product<R: littlecore_rng::QualifiedRng>(c: &mut littlecore_sntp::SntpClient, r: &mut R) {
//!     let _ = c.start(r);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! fn product(c: &mut littlecore_sntp::SntpClient, r: &mut littlecore_rng::test::DeterministicRng) {
//!     let _ = c.start(r);
//! }
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::indexing_slicing, clippy::arithmetic_side_effects))]

pub mod client;
pub mod packet;

pub use client::{Accept, Estimate, Reject, SntpClient, SntpConfig};

/// Round failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SntpError {
    /// No server configured.
    NoServer,
    /// Every attempt timed out or was rejected.
    TimedOut,
    /// The last server answered with this kiss-o'-death code and no other
    /// server produced a sample.
    KissOfDeath([u8; 4]),
    /// A step away from the running clock was not confirmed by enough
    /// independent servers.
    StepUnconfirmed,
    /// A round is already running.
    InvalidState,
    /// The qualified random generator failed.
    Rng,
}

#[cfg(all(test, feature = "test-rng"))]
mod tests;
