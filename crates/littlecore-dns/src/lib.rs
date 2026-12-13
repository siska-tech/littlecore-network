//! TinyDNS — DNS message codec and an A-record stub resolver.
//!
//! * [`message`] — header, name encoding, compression-safe name walking,
//!   record parsing, query writing.
//! * [`client`] — [`client::DnsClient`]: one outstanding query, retries
//!   across servers, strict response matching (server address and port,
//!   our random source port, random ID, question name/type/class), CNAME
//!   chains inside one response, TTL, and a rebinding policy that rejects
//!   non-public addresses unless allowed.
//! * [`tcp`] — the TCP fallback boundary: a truncated UDP answer ends the
//!   query with [`DnsError::Truncated`]; the application then carries
//!   [`client::DnsClient::write_tcp_query`] over any `NbStream` and hands
//!   the reassembled reply to [`client::DnsClient::accept_tcp`].
//!
//! Randomness (RFC 5452): every attempt uses a fresh 16-bit ID and a fresh
//! source port in 49152–65535, all drawn from [`littlecore_rng::QualifiedRng`] when
//! the query starts. EDNS(0), DNSSEC validation, AAAA and 0x20 case
//! randomisation are not implemented (documented).
//!
//! Contract: `no_std`, no allocation, `forbid(unsafe_code)`, no panics.
//!
//! RNG boundary (`check-no-test-rng`, LN2): every entry point that draws
//! randomness accepts any `QualifiedRng`, and rejects the deterministic test
//! generator with E0277 even when `test-rng` makes that type available.
//!
//! ```
//! use littlecore_dns::DnsClient;
//! fn product<R: littlecore_rng::QualifiedRng>(s: &mut DnsClient<64, 2>, r: &mut R) {
//!     let _ = s.start("example.net", r);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! use littlecore_dns::DnsClient;
//! fn product(s: &mut DnsClient<64, 2>, r: &mut littlecore_rng::test::DeterministicRng) {
//!     let _ = s.start("example.net", r);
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
pub mod tcp;

pub use client::{DnsClient, DnsConfig, RebindPolicy, Resolution};

/// DNS failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsError {
    /// Message shorter than its structure.
    Truncated,
    /// Invalid structure (label type, counts).
    Malformed,
    /// Compression pointer not strictly backwards, or too many hops.
    BadPointer,
    /// Name longer than 255 bytes.
    NameTooLong,
    /// Host name not acceptable for a query.
    InvalidName,
    /// Internal: name comparison mismatch.
    Mismatch,
    /// Output buffer too small.
    BufferFull,
    /// A query is already running / no query running.
    InvalidState,
    /// No server configured.
    NoServer,
    /// All attempts timed out.
    TimedOut,
    /// NXDOMAIN.
    NotFound,
    /// The name exists but has no acceptable A record.
    NoAddress,
    /// Every address was rejected by the rebinding policy.
    Rebinding,
    /// The UDP answer was truncated (TC): retry over TCP.
    UseTcp,
    /// Server returned this RCODE (FORMERR, NOTIMP, …).
    ServerError(u8),
    /// The qualified random generator failed.
    Rng,
}

impl From<littlecore_wire::WireError> for DnsError {
    fn from(e: littlecore_wire::WireError) -> Self {
        match e {
            littlecore_wire::WireError::BufferFull => DnsError::BufferFull,
            _ => DnsError::Truncated,
        }
    }
}

#[cfg(all(test, feature = "test-rng"))]
mod tests;
