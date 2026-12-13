//! TinyDER — strict, borrowing DER (ITU-T X.690) reader.
//!
//! * [`Reader`] walks TLVs over caller-owned bytes. Only definite, minimally
//!   encoded lengths of at most 4 octets and low tag numbers are accepted;
//!   truncation, trailing data and every non-canonical form are explicit
//!   [`Error`]s carrying the absolute byte offset.
//! * [`types`] validates and decodes INTEGER, OBJECT IDENTIFIER, BIT STRING,
//!   BOOLEAN, NULL, OCTET STRING, UTCTime/GeneralizedTime and the common
//!   string types.
//! * [`x509`] parses SubjectPublicKeyInfo and the RFC 5280 certificate
//!   structure (fields, extensions, subjectAltName, basicConstraints,
//!   keyUsage) as borrowed views.
//! * [`validate_tree`] checks a whole DER tree iteratively with a depth limit.
//!
//! **Scope:** structure only. Signature verification, chain building,
//! name/time validation and trust decisions are LN3 (TinyTLS)
//! responsibilities and are deliberately absent.
//!
//! Contract: `no_std`, no allocation, `forbid(unsafe_code)`, no panics, no
//! recursion.
//!
//! The SPKI extraction path derives from KotoOS `koto-core::fetch`
//! (`extract_certificate_spki_der`, MIT OR Apache-2.0, Siska-Tech Lab.).

#![no_std]
#![forbid(unsafe_code)]

mod reader;
pub mod types;
pub mod x509;

pub use reader::{Error, ErrorKind, MAX_TREE_DEPTH, Reader, Tlv, tag, validate_tree};
