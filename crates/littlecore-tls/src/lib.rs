//! TinyTLS — an allocation-free TLS 1.3 client (RFC 8446) over caller-owned
//! buffers.
//!
//! The client is sans-I/O: the caller moves bytes between the network and
//! [`Client::rx_space`]/[`Client::receive`] and [`Client::pending_tx`], and
//! calls [`Client::process`]. Nothing waits, reads a clock or allocates.
//!
//! Profile (LN3, approved 2026-12-14):
//!
//! - TLS 1.3 only; cipher suite TLS_AES_128_GCM_SHA256; key exchange
//!   secp256r1 only; signature ecdsa_secp256r1_sha256 only.
//! - No PSK, resumption or 0-RTT; NewSessionTicket is parsed and discarded.
//!   No middlebox compatibility mode. A HelloRetryRequest fails the
//!   handshake (one group is offered, so a retry cannot succeed).
//! - Client certificates are not supported: a CertificateRequest is answered
//!   with an empty Certificate.
//! - KeyUpdate is honoured in both directions.
//!
//! Configurations (Cargo features; unused parts are compiled out):
//!
//! | configuration | features | trust | records |
//! |---|---|---|---|
//! | Nano | `nano` = `pin` + `record-limit` + `stream` | SPKI pin | reduced (RFC 8449) |
//! | Micro | `micro` = `pin` + `webpki` + `record-limit` + `stream` | pin or WebPKI, per connection | reduced |
//! | Standard | `standard` = `webpki` + `stream` | WebPKI | standard |
//!
//! Trust is a single [`Trust`] per connection. A failed verification fails
//! the handshake; there is no fallback from one method to the other.
//!
//! - Pinned: the SHA-256 of the leaf certificate's SubjectPublicKeyInfo
//!   must match a configured pin. Chains, names and validity periods are not
//!   examined (the pin authenticates the key).
//! - WebPKI: chain to a configured anchor (P-256 / ecdsa-with-SHA256 only),
//!   signatures, host name (subjectAltName dNSName, no CN fallback),
//!   validity at a caller-supplied trusted time, basicConstraints, keyUsage,
//!   extendedKeyUsage, nameConstraints (dNSName; other forms fail closed).
//!   No revocation checking.
//! - record_size_limit (feature `record-limit`) may be offered to bound the
//!   receive buffer. A server that ignores it and sends a larger record
//!   fails the connection with `record_overflow`; there is no silent
//!   fallback.
//!
//! Cryptography is RustCrypto (R8): `hkdf`/`hmac`/`sha2` for the key
//! schedule, `aes-gcm` for records, `p256` for ECDHE and ECDSA. This crate
//! implements only the protocol around them.
//!
//! Randomness: [`Client::start`] requires `QualifiedRng` (client random and
//! the ephemeral key). The `start_with_test_rng` twin exists only with
//! feature `test-rng`.
//!
//! Contract: `no_std`, no allocation, `forbid(unsafe_code)`, no panics in
//! this crate's code (deny-lints below). Panic paths inside the RustCrypto
//! primitives remain in the link; none is reachable from external input
//! (LN3-TLS §6), but link-time panic freedom is not yet proven (LN5).
//! Secrets are zeroized on drop and on failure; the caller's receive and
//! handshake buffers are wiped on failure and on drop.
//!
//! RNG boundary (`check-no-test-rng`): the only entry point that draws
//! randomness accepts any `QualifiedRng` and rejects the deterministic test
//! generator with E0277 even when `test-rng` makes that type available.
//!
//! ```
//! fn product<R: littlecore_rng::QualifiedRng>(c: &mut littlecore_tls::Client<'_>, r: &mut R) {
//!     let _ = c.start(r);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! fn product(c: &mut littlecore_tls::Client<'_>, r: &mut littlecore_rng::test::DeterministicRng) {
//!     let _ = c.start(r);
//! }
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
#![cfg_attr(
    test,
    allow(
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::unwrap_used
    )
)]

mod client;
mod codec;
mod error;
#[cfg(feature = "test-rng")]
#[doc(hidden)]
pub mod harness;
mod keys;
mod msg;
mod record;
#[cfg(feature = "stream")]
mod stream;
#[cfg(all(test, feature = "webpki"))]
mod testcert;
#[cfg(feature = "webpki")]
mod webpki;

#[cfg(not(any(feature = "pin", feature = "webpki")))]
compile_error!(
    "littlecore_tls needs a trust method: enable feature `pin` and/or `webpki` (or a profile: `nano`, `micro`, `standard`)"
);

pub use client::{Buffers, Client, Config, MIN_TX, State, Trust};
pub use error::Error;
pub use msg::MAX_CERTS;
pub use record::{MAX_CIPHERTEXT, MAX_PLAINTEXT, MAX_RECORD, OVERHEAD};
#[cfg(feature = "stream")]
pub use stream::{StreamError, TlsStream};
#[cfg(feature = "webpki")]
pub use webpki::{MAX_PATH, TrustAnchor, TrustedTime, WebPki, verify_chain};
