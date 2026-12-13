//! TinyURI — strict, borrowing RFC 3986 URI handling in three layers.
//!
//! 1. **Syntax** — [`UriRef::parse`] validates a URI-reference against the
//!    RFC 3986 ABNF and records component boundaries as `u16` offsets into
//!    the caller's string (no copies). Hosts are classified as IPv4 (strict
//!    dotted-decimal), IPv6, IPvFuture or reg-name.
//! 2. **Transformation** — [`percent`] encoding/decoding, [`normalize`]
//!    (§6.2.2 syntax-based and §6.2.3 scheme-based) and [`resolve`] (§5.2),
//!    all writing into caller-owned buffers.
//! 3. **Policy** — [`policy`] turns a parsed URI into an [`policy::Origin`]
//!    only if it is unambiguous: no user-info, no percent-encoded or
//!    numeric-looking reg-names, canonical ports, and optional rejection of
//!    non-public IP literals. Syntax acceptance never implies policy
//!    acceptance.
//!
//! Deliberate, documented deviations from a literal RFC 3986 reading (each
//! removes an ambiguity; each is covered by tests):
//!
//! * a port above 65 535 is a parse error (the ABNF allows `*DIGIT`);
//! * dot segments are removed only from hierarchical (`/`-rooted) paths,
//!   so `mailto:a/../b` keeps its path type;
//! * a relative reference against an opaque base (`mailto:x`, `urn:a`) is
//!   [`resolve::ResolveError::OpaqueBase`] instead of an ambiguous merge;
//! * an output path that would start with `//` without an authority is
//!   written as `/.//…` so it cannot be re-read as an authority.
//!
//! Contract: `no_std`, no allocation, `forbid(unsafe_code)`, no panics, no
//! recursion. URIs are limited to 65 535 bytes.
//!
//! The policy layer generalizes KotoOS `koto-core::fetch::FetchOrigin` and
//! its IP release filter (MIT OR Apache-2.0, Siska-Tech Lab.).

#![no_std]
#![forbid(unsafe_code)]

pub mod host;
pub mod normalize;
mod parse;
pub mod percent;
pub mod policy;
pub mod resolve;

pub use host::Host;
pub use parse::{MAX_URI_LEN, ParseError, ParseErrorKind, UriRef};
