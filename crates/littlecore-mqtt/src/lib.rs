//! TinyMQTT — an allocation-free MQTT client.
//!
//! MQTT 3.1.1 (protocol level 4) is the primary target; the `v5` feature
//! adds an MQTT 5.0 (level 5) subset: CONNECT/CONNACK properties
//! (session expiry, receive maximum, maximum packet size, maximum QoS,
//! retain available, server keep alive), reason codes on acknowledgements,
//! subscription options and server DISCONNECT. Not supported in 5.0: topic
//! aliases (maximum 0 is advertised; a received alias is a protocol error),
//! enhanced authentication (AUTH), outgoing properties other than the
//! CONNECT ones, and request/response properties.
//!
//! * [`codec`] — strict encoder/decoder for every client-side packet.
//! * [`io`] — [`PacketReader`] frames packets in a caller-owned receive
//!   buffer (payloads are borrowed, never copied) and discards PUBLISH
//!   packets larger than the buffer; [`Outbox`] buffers outbound packets
//!   for a non-blocking stream (TinyTCP or TinyTLS).
//! * [`session`] — [`Session`]: CONNECT/CONNACK, QoS 0/1/2 in both
//!   directions with a fixed-capacity in-flight table and incoming QoS 2
//!   dedupe table, SUBSCRIBE/UNSUBSCRIBE tracking, keep-alive with a
//!   PINGRESP deadline, resend after reconnect (MQTT §4.4).
//! * [`lite`] — [`Subscriber`]: a much smaller subscribe-only client at
//!   QoS 0 (MQTT 3.1.1) that does not link the session tables or the
//!   all-packet decoder (LN5).
//! * [`topic`] — topic name/filter validation and matching.
//! * [`Backoff`] — reconnect delay with jitter from a qualified RNG.
//!
//! The session is sans-I/O: it writes into an [`Outbox`] and consumes
//! [`io::Frame`]s; the caller owns the stream, the buffers, and the clock.
//!
//! Contract: `no_std`, no allocation, `forbid(unsafe_code)`, no panics.
//!
//! RNG boundary:
//!
//! ```
//! fn product<R: littlecore_rng::QualifiedRng>(b: &mut littlecore_mqtt::Backoff, r: &mut R) {
//!     let _ = b.next_delay_ms(r);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! fn product(b: &mut littlecore_mqtt::Backoff, r: &mut littlecore_rng::test::DeterministicRng) {
//!     let _ = b.next_delay_ms(r);
//! }
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::indexing_slicing, clippy::arithmetic_side_effects))]

pub mod codec;
pub mod io;
pub mod lite;
pub mod session;
pub mod topic;

use littlecore_rng::{QualifiedRng, Randomness};

pub use codec::{Connect, SubOptions, Will};
pub use io::{Frame, Outbox, PacketReader};
pub use lite::{LiteConnect, LiteEvent, LiteOutbox, LiteReader, Subscriber};
pub use session::{Event, Session, Timing};

/// Quality of service.
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub enum QoS {
    /// At most once.
    AtMostOnce = 0,
    /// At least once.
    AtLeastOnce = 1,
    /// Exactly once.
    ExactlyOnce = 2,
}

impl QoS {
    /// From the two-bit field.
    pub const fn from_bits(b: u8) -> Option<QoS> {
        match b {
            0 => Some(QoS::AtMostOnce),
            1 => Some(QoS::AtLeastOnce),
            2 => Some(QoS::ExactlyOnce),
            _ => None,
        }
    }
}

/// Protocol version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Version {
    /// MQTT 3.1.1 (level 4).
    V3,
    /// MQTT 5.0 (level 5; feature `v5` enables decoding its packets in the
    /// session).
    #[cfg(feature = "v5")]
    V5,
}

impl Version {
    /// True for MQTT 5.0 (always false without the `v5` feature, so the
    /// 5.0 paths are removed at compile time).
    pub const fn is_v5(self) -> bool {
        #[cfg(feature = "v5")]
        {
            matches!(self, Version::V5)
        }
        #[cfg(not(feature = "v5"))]
        {
            false
        }
    }
}

/// Errors. Unless noted, an error from [`Session::handle`] or
/// [`PacketReader::next`] ends the connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MqttError {
    /// The output buffer is too small.
    BufferFull,
    /// The outbox has no room now: flush and retry (not fatal).
    Busy,
    /// A field or packet is too long to encode.
    TooLong,
    /// A packet exceeds the buffer or the peer's maximum packet size.
    PacketTooLarge,
    /// Invalid argument.
    InvalidArgument,
    /// Invalid topic name or filter.
    InvalidTopic,
    /// Malformed packet.
    Malformed,
    /// Packet not allowed in this state or unsupported (AUTH, alias).
    ProtocolError,
    /// CONNACK refused the connection with this code.
    Refused(u8),
    /// Not connected.
    NotConnected,
    /// Call out of order.
    InvalidState,
    /// The in-flight or pending table is full (not fatal).
    InflightFull,
    /// The server's maximum QoS is lower (not fatal).
    QosNotSupported,
    /// The server does not support retained messages (not fatal).
    RetainNotSupported,
    /// The stream ended.
    Closed,
    /// No CONNACK in time.
    TimedOut,
    /// No PINGRESP in time.
    KeepAliveTimeout,
    /// Stream error.
    Io(littlecore_net::io::IoError),
    /// The qualified random generator failed.
    Rng,
}

/// Reconnect delay: exponential from `min_ms` to `max_ms`, each delay drawn
/// uniformly from its upper half so that clients spread out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Backoff {
    /// First delay (ms).
    pub min_ms: u32,
    /// Largest delay (ms).
    pub max_ms: u32,
    attempt: u8,
}

impl Backoff {
    /// New backoff.
    pub const fn new(min_ms: u32, max_ms: u32) -> Self {
        Self { min_ms, max_ms, attempt: 0 }
    }

    /// After a successful CONNACK.
    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    /// Delay before the next attempt.
    pub fn next_delay_ms<R: QualifiedRng>(&mut self, rng: &mut R) -> Result<u32, MqttError> {
        self.next(rng)
    }

    /// [`Backoff::next_delay_ms`] with the deterministic test generator.
    #[cfg(feature = "test-rng")]
    pub fn next_delay_ms_with_test_rng(&mut self, rng: &mut littlecore_rng::test::DeterministicRng) -> Result<u32, MqttError> {
        self.next(rng)
    }

    fn next<R: Randomness>(&mut self, rng: &mut R) -> Result<u32, MqttError> {
        let ceiling = self.min_ms.max(1).checked_shl(u32::from(self.attempt)).unwrap_or(u32::MAX).min(self.max_ms.max(self.min_ms));
        if ceiling < self.max_ms {
            self.attempt = self.attempt.saturating_add(1).min(31);
        }
        let mut r = [0u8; 4];
        rng.try_fill(&mut r).map_err(|_| MqttError::Rng)?;
        let half = ceiling / 2;
        let span = ceiling.saturating_sub(half).saturating_add(1);
        Ok(half.saturating_add(u32::from_le_bytes(r).checked_rem(span).unwrap_or(0)))
    }
}

#[cfg(all(test, feature = "test-rng"))]
mod tests;
