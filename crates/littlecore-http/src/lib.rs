//! TinyHTTP — an allocation-free HTTP/1.1 client.
//!
//! * [`request`] — `GET`/`POST` request heads from a TinyURI reference and
//!   policy ([`Request`]); caller fields are validated and may not
//!   override framing or connection fields.
//! * [`response`] — [`ResponseDecoder`]: incremental (input may be split
//!   at any byte), head bounded by the caller's buffer, body by
//!   [`Limits::max_body`], `Content-Length` / `chunked` / close-delimited
//!   framing with the RFC 9112 §6.3 ambiguity rules enforced as errors,
//!   interim 1xx responses skipped, body slices borrowed from the input.
//! * [`exchange`] — [`Exchange`]: drives one exchange over any
//!   [`littlecore_net::io::NbStream`] (TinyTCP plaintext or TinyTLS), with a
//!   deadline and keep-alive reuse.
//! * `json` (feature) — feeds body chunks into a `littlecore_json::Decoder`.
//!
//! Not supported (errors, not silent fallbacks): HTTP/0.9 and 2, `101`
//! upgrades, transfer codings other than `chunked`, content codings
//! (`Content-Encoding` is reported, not decoded), pipelining, redirects
//! (the caller sees 3xx and decides), cookies, authentication.
//!
//! A TLS failure is never retried over plaintext by this crate: the stream
//! is the caller's, and an `https` request only carries the origin.
//!
//! Contract: `no_std`, no allocation, `forbid(unsafe_code)`, no panics.

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::indexing_slicing, clippy::arithmetic_side_effects))]

pub mod exchange;
#[cfg(feature = "json")]
pub mod json;
pub mod request;
pub mod response;

pub use exchange::Exchange;
pub use request::{Header, Method, Request};
pub use response::{Event, Framing, Head, Limits, ResponseDecoder};

/// Errors. Decoder and exchange errors are latched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpError {
    /// Output buffer too small for the request head.
    BufferFull,
    /// Invalid request (path, managed or malformed field, GET with body).
    InvalidRequest,
    /// Scheme other than `http` / `https`.
    UnsupportedScheme,
    /// The URI was refused by the TinyURI policy.
    Policy(littlecore_uri::policy::PolicyError),
    /// Response head larger than the head buffer.
    HeadTooLarge,
    /// Bare CR or LF in the head.
    BadHead,
    /// Malformed status line.
    BadStatusLine,
    /// HTTP version other than 1.0 / 1.1.
    BadVersion,
    /// Malformed field line.
    BadHeader,
    /// Obsolete line folding.
    ObsoleteFold,
    /// Ambiguous or invalid message framing.
    BadFraming,
    /// Transfer coding other than `chunked`.
    UnsupportedCoding,
    /// `101 Switching Protocols` or too many interim responses.
    Unsupported,
    /// Body above [`Limits::max_body`].
    BodyTooLarge,
    /// Malformed chunk framing.
    BadChunk,
    /// Malformed or oversized trailer section.
    BadTrailer,
    /// The stream ended before the message was complete.
    Truncated,
    /// Bytes followed the complete response.
    TrailingData,
    /// The deadline passed.
    TimedOut,
    /// Call out of order.
    InvalidState,
    /// Stream error.
    Io(littlecore_net::io::IoError),
}

#[cfg(test)]
mod tests;
