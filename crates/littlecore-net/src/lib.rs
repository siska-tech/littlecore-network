//! TinyNet — the common IPv4 network layer of LittleCore-Network.
//!
//! * [`addr`] — IPv4/MAC addresses, endpoints, prefixes.
//! * [`time`] — [`Instant`], a wrapping millisecond clock supplied by the
//!   caller. Nothing in this crate reads a clock or waits.
//! * [`checksum`] — RFC 1071 Internet checksum and the IPv4 pseudo header.
//! * [`eth`], [`arp`], [`ipv4`], [`icmp`], [`udp`] — borrowing codecs.
//! * [`iface`] — [`iface::Interface`]: ingress classification, ARP
//!   resolution with a fixed-size cache, ICMP echo, frame assembly.
//! * [`io`] — the non-blocking stream / datagram traits that TinyTLS (LN3)
//!   and TinyHTTP/TinyMQTT (LN4) are written against.
//!
//! Profile (documented restrictions): IPv4 only; fragments are rejected
//! (MF set or non-zero offset → [`NetError::Fragment`]); outgoing packets
//! carry DF=1 and ID=0 (RFC 6864 atomic datagrams); IP options are skipped
//! on receive and never sent; VLAN tags and multicast are not supported;
//! only ICMP echo is answered.
//!
//! Contract: `no_std`, no allocation, `forbid(unsafe_code)`, no panics.

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

pub mod addr;
pub mod arp;
pub mod checksum;
pub mod eth;
pub mod icmp;
pub mod iface;
pub mod io;
pub mod ipv4;
pub mod time;
pub mod udp;

pub use addr::{Endpoint, Ipv4Addr, Ipv4Cidr, Mac};
pub use time::Instant;

/// Codec failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetError {
    /// Input shorter than its headers or length fields claim.
    Truncated,
    /// A field has an invalid value.
    Malformed,
    /// Checksum mismatch.
    Checksum,
    /// Valid but outside the supported profile (VLAN, non-Ethernet ARP, …).
    Unsupported,
    /// IPv4 fragment (rejected by profile).
    Fragment,
    /// Output buffer too small.
    BufferFull,
}

impl From<littlecore_wire::WireError> for NetError {
    fn from(e: littlecore_wire::WireError) -> Self {
        match e {
            littlecore_wire::WireError::BufferFull => NetError::BufferFull,
            _ => NetError::Truncated,
        }
    }
}

/// Write `v` big-endian at `at` (no-op if out of range; callers size-check
/// first).
#[inline]
pub(crate) fn put16(buf: &mut [u8], at: usize, v: u16) {
    if let Some(d) = at.checked_add(2).and_then(|end| buf.get_mut(at..end)) {
        littlecore_wire::copy(d, &v.to_be_bytes());
    }
}

/// Read big-endian `u16` at `at` (0 if out of range).
#[inline]
pub(crate) fn get16(buf: &[u8], at: usize) -> u16 {
    match at.checked_add(2).and_then(|end| buf.get(at..end)) {
        Some(&[a, b]) => u16::from_be_bytes([a, b]),
        _ => 0,
    }
}
