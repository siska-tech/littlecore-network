//! Fixed-capacity JSON encoder.

use crate::decoder::{MAX_DEPTH_LIMIT, is_valid_number};

/// Encoder failure. The call that failed wrote nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncodeError {
    /// The output buffer is full. Flush ([`Encoder::output`] then
    /// [`Encoder::clear_output`]) and retry the same call.
    BufferFull,
    /// The call is not valid here (for example a value where a key is
    /// required, or a close that does not match).
    InvalidState,
    /// Nesting would exceed the encoder's depth limit.
    DepthExceeded,
    /// A raw number is not RFC 8259 grammar, or a float is not finite.
    InvalidNumber,
    /// [`Encoder::finish`] before the top-level value was complete.
    Incomplete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    /// Expecting the top-level value.
    Root,
    /// Inside an object, expecting a key or `}`.
    KeyOrEnd,
    /// After a key, expecting its value.
    Value,
    /// Inside an array, expecting a value or `]`.
    ArrayValueOrEnd,
    /// Top-level value written.
    Done,
}

/// Writes JSON into a caller-owned buffer, tracking structure so the output
/// is always a valid prefix of a JSON text.
#[derive(Debug)]
pub struct Encoder<'b> {
    buf: &'b mut [u8],
    len: usize,
    stack: u64,
    depth: u8,
    max_depth: u8,
    state: State,
    first: bool,
}

impl<'b> Encoder<'b> {
    /// Encoder over `buf` with nesting limit `max_depth` (clamped to 64).
    pub fn new(buf: &'b mut [u8], max_depth: u8) -> Self {
        Self {
            buf,
            len: 0,
            stack: 0,
            depth: 0,
            max_depth: max_depth.min(MAX_DEPTH_LIMIT),
            state: State::Root,
            first: true,
        }
    }

    /// Bytes written since the last [`Encoder::clear_output`].
    pub fn output(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    /// Discard written output (after flushing it elsewhere), keeping the
    /// structural state so encoding can continue.
    pub fn clear_output(&mut self) {
        self.len = 0;
    }

    /// Require a complete top-level value and return the remaining output.
    pub fn finish(&self) -> Result<&[u8], EncodeError> {
        if self.state == State::Done { Ok(self.output()) } else { Err(EncodeError::Incomplete) }
    }

    fn put(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        let end = self.len.checked_add(bytes.len()).ok_or(EncodeError::BufferFull)?;
        crate::decoder::copy(self.buf.get_mut(self.len..end).ok_or(EncodeError::BufferFull)?, bytes);
        self.len = end;
        Ok(())
    }

    /// Run `f` atomically: on error the output length is restored.
    fn atomic(&mut self, f: impl FnOnce(&mut Self) -> Result<(), EncodeError>) -> Result<(), EncodeError> {
        let saved = self.len;
        let r = f(self);
        if r.is_err() {
            self.len = saved;
        }
        r
    }

    fn top_is_object(&self) -> bool {
        match self.depth.checked_sub(1) {
            Some(d) => (self.stack >> d) & 1 == 1,
            None => false,
        }
    }

    /// Write the separator a value needs here, or fail if no value may
    /// follow.
    fn value_prefix(&mut self) -> Result<(), EncodeError> {
        match self.state {
            State::Root | State::Value => Ok(()),
            State::ArrayValueOrEnd => {
                if self.first { Ok(()) } else { self.put(b",") }
            }
            State::KeyOrEnd | State::Done => Err(EncodeError::InvalidState),
        }
    }

    fn value_written(&mut self) {
        self.first = false;
        self.state = if self.depth == 0 {
            State::Done
        } else if self.top_is_object() {
            State::KeyOrEnd
        } else {
            State::ArrayValueOrEnd
        };
    }

    fn scalar(&mut self, f: impl FnOnce(&mut Self) -> Result<(), EncodeError>) -> Result<(), EncodeError> {
        self.atomic(|e| {
            e.value_prefix()?;
            f(e)
        })?;
        self.value_written();
        Ok(())
    }

    fn open(&mut self, object: bool) -> Result<(), EncodeError> {
        if self.depth >= self.max_depth {
            return Err(EncodeError::DepthExceeded);
        }
        self.atomic(|e| {
            e.value_prefix()?;
            e.put(if object { b"{" } else { b"[" })
        })?;
        let bit = 1u64 << self.depth;
        if object {
            self.stack |= bit;
        } else {
            self.stack &= !bit;
        }
        self.depth = self.depth.saturating_add(1);
        self.first = true;
        self.state = if object { State::KeyOrEnd } else { State::ArrayValueOrEnd };
        Ok(())
    }

    fn close(&mut self, object: bool) -> Result<(), EncodeError> {
        let ok_state = if object { State::KeyOrEnd } else { State::ArrayValueOrEnd };
        if self.depth == 0 || self.state != ok_state || self.top_is_object() != object {
            return Err(EncodeError::InvalidState);
        }
        self.put(if object { b"}" } else { b"]" })?;
        self.depth = self.depth.saturating_sub(1);
        self.value_written();
        Ok(())
    }

    /// `{`
    pub fn begin_object(&mut self) -> Result<(), EncodeError> {
        self.open(true)
    }

    /// `}`
    pub fn end_object(&mut self) -> Result<(), EncodeError> {
        self.close(true)
    }

    /// `[`
    pub fn begin_array(&mut self) -> Result<(), EncodeError> {
        self.open(false)
    }

    /// `]`
    pub fn end_array(&mut self) -> Result<(), EncodeError> {
        self.close(false)
    }

    /// Member name followed by `:`.
    pub fn key(&mut self, name: &str) -> Result<(), EncodeError> {
        if self.state != State::KeyOrEnd {
            return Err(EncodeError::InvalidState);
        }
        let first = self.first;
        self.atomic(|e| {
            if !first {
                e.put(b",")?;
            }
            e.escaped(name)?;
            e.put(b":")
        })?;
        self.state = State::Value;
        Ok(())
    }

    /// String value (escaped per RFC 8259 §7).
    pub fn string(&mut self, value: &str) -> Result<(), EncodeError> {
        self.scalar(|e| e.escaped(value))
    }

    /// Signed integer.
    pub fn number_i64(&mut self, v: i64) -> Result<(), EncodeError> {
        let mut digits = [0u8; 20];
        let n = fmt_u64(v.unsigned_abs(), &mut digits);
        let body = digits.get(digits.len().saturating_sub(n)..).unwrap_or(&[]);
        self.scalar(|e| {
            if v < 0 {
                e.put(b"-")?;
            }
            e.put(body)
        })
    }

    /// Unsigned integer.
    pub fn number_u64(&mut self, v: u64) -> Result<(), EncodeError> {
        let mut digits = [0u8; 20];
        let n = fmt_u64(v, &mut digits);
        let body = digits.get(digits.len().saturating_sub(n)..).unwrap_or(&[]);
        self.scalar(|e| e.put(body))
    }

    /// Pre-formatted number; must be exactly one RFC 8259 number.
    pub fn number_raw(&mut self, literal: &str) -> Result<(), EncodeError> {
        if !is_valid_number(literal.as_bytes()) {
            return Err(EncodeError::InvalidNumber);
        }
        self.scalar(|e| e.put(literal.as_bytes()))
    }

    /// Finite `f64` via `core::fmt` (shortest round-trip digits, no
    /// exponent). Non-finite values are [`EncodeError::InvalidNumber`].
    #[cfg(feature = "core-float-format")]
    pub fn number_f64(&mut self, v: f64) -> Result<(), EncodeError> {
        use core::fmt::Write;
        if !v.is_finite() {
            return Err(EncodeError::InvalidNumber);
        }
        struct Sink<'a, 'b>(&'a mut Encoder<'b>);
        impl Write for Sink<'_, '_> {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                self.0.put(s.as_bytes()).map_err(|_| core::fmt::Error)
            }
        }
        self.scalar(|e| write!(Sink(e), "{v}").map_err(|_| EncodeError::BufferFull))
    }

    /// `true` / `false`.
    pub fn bool(&mut self, v: bool) -> Result<(), EncodeError> {
        self.scalar(|e| e.put(if v { b"true" } else { b"false" }))
    }

    /// `null`.
    pub fn null(&mut self) -> Result<(), EncodeError> {
        self.scalar(|e| e.put(b"null"))
    }

    fn escaped(&mut self, s: &str) -> Result<(), EncodeError> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        self.put(b"\"")?;
        let bytes = s.as_bytes();
        let mut start = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            let esc: Option<&[u8]> = match b {
                b'"' => Some(b"\\\""),
                b'\\' => Some(b"\\\\"),
                b'\n' => Some(b"\\n"),
                b'\r' => Some(b"\\r"),
                b'\t' => Some(b"\\t"),
                0x08 => Some(b"\\b"),
                0x0c => Some(b"\\f"),
                0x00..=0x1f => None,
                _ => continue,
            };
            self.put(bytes.get(start..i).unwrap_or(&[]))?;
            match esc {
                Some(e) => self.put(e)?,
                None => {
                    let hi = HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0');
                    let lo = HEX.get(usize::from(b & 0xf)).copied().unwrap_or(b'0');
                    self.put(&[b'\\', b'u', b'0', b'0', hi, lo])?;
                }
            }
            start = i.saturating_add(1);
        }
        self.put(bytes.get(start..).unwrap_or(&[]))?;
        self.put(b"\"")
    }
}

/// Right-aligned decimal digits; returns the digit count.
fn fmt_u64(mut v: u64, out: &mut [u8; 20]) -> usize {
    let mut n = 0usize;
    for slot in out.iter_mut().rev() {
        *slot = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
        if v == 0 {
            break;
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_valid_structure() {
        let mut buf = [0u8; 128];
        let mut e = Encoder::new(&mut buf, 8);
        e.begin_object().unwrap();
        e.key("a").unwrap();
        e.number_i64(-12).unwrap();
        e.key("b\"").unwrap();
        e.begin_array().unwrap();
        e.bool(true).unwrap();
        e.null().unwrap();
        e.string("x\u{1}\n\u{e9}").unwrap();
        e.number_u64(u64::MAX).unwrap();
        e.number_i64(i64::MIN).unwrap();
        e.number_raw("1.5e-3").unwrap();
        e.end_array().unwrap();
        e.end_object().unwrap();
        assert_eq!(
            core::str::from_utf8(e.finish().unwrap()).unwrap(),
            "{\"a\":-12,\"b\\\"\":[true,null,\"x\\u0001\\n\u{e9}\",18446744073709551615,-9223372036854775808,1.5e-3]}"
        );
    }

    #[test]
    fn rejects_invalid_order_and_numbers() {
        let mut buf = [0u8; 32];
        let mut e = Encoder::new(&mut buf, 2);
        assert_eq!(e.key("k"), Err(EncodeError::InvalidState));
        assert_eq!(e.end_array(), Err(EncodeError::InvalidState));
        e.begin_object().unwrap();
        assert_eq!(e.number_i64(1), Err(EncodeError::InvalidState));
        assert_eq!(e.end_array(), Err(EncodeError::InvalidState));
        e.key("k").unwrap();
        assert_eq!(e.key("k2"), Err(EncodeError::InvalidState));
        assert_eq!(e.end_object(), Err(EncodeError::InvalidState));
        assert_eq!(e.number_raw("01"), Err(EncodeError::InvalidNumber));
        assert_eq!(e.number_raw("1."), Err(EncodeError::InvalidNumber));
        e.begin_array().unwrap();
        assert_eq!(e.begin_array(), Err(EncodeError::DepthExceeded));
        assert_eq!(e.finish(), Err(EncodeError::Incomplete));
        e.end_array().unwrap();
        e.end_object().unwrap();
        assert_eq!(e.null(), Err(EncodeError::InvalidState));
        assert_eq!(e.finish().unwrap(), b"{\"k\":[]}");
    }

    #[test]
    fn full_buffer_is_atomic_and_retryable() {
        let mut buf = [0u8; 8];
        let mut e = Encoder::new(&mut buf, 4);
        let mut out = [0u8; 64];
        let mut n = 0;
        let mut flush = |e: &mut Encoder<'_>| {
            let o = e.output();
            out[n..n + o.len()].copy_from_slice(o);
            n += o.len();
            e.clear_output();
        };
        e.begin_array().unwrap();
        e.string("abc").unwrap();
        assert_eq!(e.output(), b"[\"abc\"");
        assert_eq!(e.string("defg"), Err(EncodeError::BufferFull));
        assert_eq!(e.output(), b"[\"abc\"");
        flush(&mut e);
        e.string("defg").unwrap();
        flush(&mut e);
        e.end_array().unwrap();
        flush(&mut e);
        assert_eq!(&out[..n], b"[\"abc\",\"defg\"]");
    }
}
