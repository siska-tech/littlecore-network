//! TinyJSON — bounded, allocation-free, incremental JSON (RFC 8259).
//!
//! * [`Decoder`] consumes input split at any byte boundary and emits
//!   [`Event`]s. Strings and numbers are decoded into a **caller-owned**
//!   scratch buffer; nothing else is retained, so the full document never has
//!   to be in memory. Nesting state is a 64-bit stack.
//! * [`Decoder::skip_value`] / [`Decoder::skip_rest`] skip the next value or
//!   the rest of a container
//!   with grammar validation but without storing tokens (long strings inside
//!   skipped values cost no scratch).
//! * With [`Limits::fragment_strings`], string *values* longer than scratch
//!   arrive as [`Event::StringPart`]s followed by a final [`Event::String`];
//!   fragments always end on a UTF-8 code point boundary.
//! * [`Selector`] matches a fixed path (`data.items[*].name`) against the
//!   event stream; [`Selector::advice`] tells the caller when to skip.
//! * [`number`] converts number tokens to integers, fixed-point decimals or
//!   `f64` with explicit errors.
//! * [`Encoder`] writes structurally valid JSON into a fixed buffer; each
//!   call is atomic, so a full buffer can be flushed and the call retried.
//!
//! Contract: `no_std`, no allocation, `forbid(unsafe_code)`, no panics; every
//! malformed or over-limit input yields an [`Error`] with its byte offset.
//!
//! Derived from the KotoOS `koto-core::json` decoder (KOTO-0246, MIT OR
//! Apache-2.0, Siska-Tech Lab.); see NOTICE.md.

#![no_std]
#![forbid(unsafe_code)]

mod decoder;
mod encoder;
pub mod number;
mod select;

pub use decoder::{
    DEFAULT_MAX_DEPTH, DEFAULT_MAX_NUMBER_BYTES, Decoder, Error, ErrorKind, Event, Limits,
    MAX_DEPTH_LIMIT, MIN_FRAGMENT_SCRATCH, ValueKind,
};
pub use encoder::{EncodeError, Encoder};
pub use select::{Advice, MAX_PATH, PathError, Segment, Selection, Selector};
