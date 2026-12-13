//! Percent-encoding (RFC 3986 §2.1, §2.4).

use crate::host::{hex_val, is_sub_delim, is_unreserved};
use littlecore_wire::Writer;

/// Percent-coding failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PercentError {
    /// Output buffer too small.
    BufferFull,
    /// `%` not followed by two hex digits.
    InvalidEncoding,
    /// Decoded bytes are not UTF-8 (string decoding only).
    InvalidUtf8,
}

/// Which component an encoded string is destined for; decides which bytes
/// may stay literal. `%` is always encoded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Component {
    /// A single path segment (`/` is encoded).
    PathSegment,
    /// A whole path (`/` stays literal).
    Path,
    /// Query.
    Query,
    /// Fragment.
    Fragment,
    /// User-info.
    Userinfo,
    /// Only unreserved characters stay literal (form values, keys).
    Unreserved,
}

const fn literal(b: u8, c: Component) -> bool {
    let pchar = is_unreserved(b) || is_sub_delim(b) || b == b':' || b == b'@';
    match c {
        Component::PathSegment => pchar,
        Component::Path => pchar || b == b'/',
        Component::Query | Component::Fragment => pchar || b == b'/' || b == b'?',
        Component::Userinfo => is_unreserved(b) || is_sub_delim(b) || b == b':',
        Component::Unreserved => is_unreserved(b),
    }
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Write `b` as `%XY` (uppercase hex).
pub(crate) fn put_escaped(w: &mut Writer<'_>, b: u8) -> Result<(), PercentError> {
    let hi = HEX_UPPER.get(usize::from(b >> 4)).copied().unwrap_or(b'0');
    let lo = HEX_UPPER.get(usize::from(b & 0xf)).copied().unwrap_or(b'0');
    w.put(&[b'%', hi, lo]).map_err(|_| PercentError::BufferFull)
}

/// Encode raw bytes for `component` into `out`.
pub fn encode<'o>(input: &[u8], component: Component, out: &'o mut [u8]) -> Result<&'o str, PercentError> {
    let mut w = Writer::new(out);
    for &b in input {
        if literal(b, component) {
            w.u8(b).map_err(|_| PercentError::BufferFull)?;
        } else {
            put_escaped(&mut w, b)?;
        }
    }
    core::str::from_utf8(w.into_written()).map_err(|_| PercentError::InvalidUtf8)
}

/// Decode every `%XY` into `out` (other bytes copied). The result may be any
/// byte string; use [`decode_str`] when UTF-8 is required.
pub fn decode<'o>(input: &[u8], out: &'o mut [u8]) -> Result<&'o [u8], PercentError> {
    let mut w = Writer::new(out);
    let mut i = 0usize;
    while let Some(&b) = input.get(i) {
        if b == b'%' {
            let hi = input.get(i + 1).and_then(|&h| hex_val(h)).ok_or(PercentError::InvalidEncoding)?;
            let lo = input.get(i + 2).and_then(|&h| hex_val(h)).ok_or(PercentError::InvalidEncoding)?;
            w.u8((hi << 4) | lo).map_err(|_| PercentError::BufferFull)?;
            i += 3;
        } else {
            w.u8(b).map_err(|_| PercentError::BufferFull)?;
            i += 1;
        }
    }
    Ok(w.into_written())
}

/// [`decode`] and require UTF-8.
pub fn decode_str<'o>(input: &[u8], out: &'o mut [u8]) -> Result<&'o str, PercentError> {
    core::str::from_utf8(decode(input, out)?).map_err(|_| PercentError::InvalidUtf8)
}

/// Copy a validated component applying §6.2.2.1/§6.2.2.2: uppercase hex in
/// escapes, decode escapes of unreserved characters, optionally lowercase
/// letters (hosts).
pub(crate) fn normalize_into(input: &[u8], w: &mut Writer<'_>, lowercase: bool) -> Result<(), PercentError> {
    let mut i = 0usize;
    while let Some(&b) = input.get(i) {
        if b == b'%' {
            let hi = input.get(i + 1).and_then(|&h| hex_val(h)).ok_or(PercentError::InvalidEncoding)?;
            let lo = input.get(i + 2).and_then(|&h| hex_val(h)).ok_or(PercentError::InvalidEncoding)?;
            let v = (hi << 4) | lo;
            if is_unreserved(v) {
                let v = if lowercase { v.to_ascii_lowercase() } else { v };
                w.u8(v).map_err(|_| PercentError::BufferFull)?;
            } else {
                put_escaped(w, v)?;
            }
            i += 3;
        } else {
            let v = if lowercase { b.to_ascii_lowercase() } else { b };
            w.u8(v).map_err(|_| PercentError::BufferFull)?;
            i += 1;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_sets() {
        let mut buf = [0u8; 64];
        assert_eq!(encode("a b/c?d#é%".as_bytes(), Component::PathSegment, &mut buf), Ok("a%20b%2Fc%3Fd%23%C3%A9%25"));
        assert_eq!(encode(b"a b/c?d", Component::Query, &mut buf), Ok("a%20b/c?d"));
        assert_eq!(encode(b"u:p@h", Component::Userinfo, &mut buf), Ok("u:p%40h"));
        assert_eq!(encode(b"a=b&c", Component::Unreserved, &mut buf), Ok("a%3Db%26c"));
        let mut out = [0u8; 64];
        assert_eq!(decode_str(b"a%20b%2fc%C3%A9", &mut out), Ok("a b/c\u{e9}"));
        assert_eq!(decode(b"%ff", &mut out), Ok(&[0xff][..]));
        assert_eq!(decode_str(b"%ff", &mut out), Err(PercentError::InvalidUtf8));
        assert_eq!(decode(b"%f", &mut out), Err(PercentError::InvalidEncoding));
        assert_eq!(decode(b"%g0", &mut out), Err(PercentError::InvalidEncoding));
        let mut small = [0u8; 2];
        assert_eq!(encode(b" ", Component::Path, &mut small), Err(PercentError::BufferFull));
    }
}
