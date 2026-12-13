//! Checked byte cursor and minimal endian codec.
//!
//! [`Reader`] borrows caller input and never reads past its end; every read is
//! a `Result`. [`Writer`] fills a caller-owned buffer and fails without a
//! partial write when the value does not fit. Only the integer widths network
//! protocols use (8/16/24/32/64-bit, big- and little-endian) are provided.
//!
//! Contract: `no_std`, no allocation, `forbid(unsafe_code)`, no panics.

#![no_std]
#![forbid(unsafe_code)]

/// Cursor or writer failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    /// Fewer bytes remained than the read required.
    Truncated,
    /// The destination buffer has no room for the write.
    BufferFull,
    /// Bytes remained after a reader was expected to be exhausted.
    TrailingData,
}

/// Forward-only reader over borrowed input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Reader positioned at the start of `input`.
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    /// Bytes consumed so far.
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Bytes not yet consumed.
    pub fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    /// True when every byte has been consumed.
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// The unconsumed input.
    pub fn rest(&self) -> &'a [u8] {
        self.input.get(self.pos..).unwrap_or(&[])
    }

    /// Fail with [`WireError::TrailingData`] unless the input is exhausted.
    pub fn finish(&self) -> Result<(), WireError> {
        if self.is_empty() { Ok(()) } else { Err(WireError::TrailingData) }
    }

    /// Next byte without consuming it.
    pub fn peek_u8(&self) -> Result<u8, WireError> {
        self.input.get(self.pos).copied().ok_or(WireError::Truncated)
    }

    /// Borrow the next `n` bytes and advance past them.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(n).ok_or(WireError::Truncated)?;
        let out = self.input.get(self.pos..end).ok_or(WireError::Truncated)?;
        self.pos = end;
        Ok(out)
    }

    /// Advance past `n` bytes.
    pub fn skip(&mut self, n: usize) -> Result<(), WireError> {
        self.take(n).map(|_| ())
    }

    /// Read a fixed-size array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let bytes = self.take(N)?;
        let mut out = [0u8; N];
        copy(&mut out, bytes);
        Ok(out)
    }

    /// Read one byte.
    pub fn u8(&mut self) -> Result<u8, WireError> {
        let b = self.peek_u8()?;
        self.pos = self.pos.saturating_add(1);
        Ok(b)
    }

    /// Read a big-endian `u16`.
    pub fn be_u16(&mut self) -> Result<u16, WireError> {
        self.array().map(u16::from_be_bytes)
    }

    /// Read a big-endian 24-bit unsigned integer (TLS handshake lengths).
    pub fn be_u24(&mut self) -> Result<u32, WireError> {
        let [a, b, c] = self.array()?;
        Ok(u32::from_be_bytes([0, a, b, c]))
    }

    /// Read a big-endian `u32`.
    pub fn be_u32(&mut self) -> Result<u32, WireError> {
        self.array().map(u32::from_be_bytes)
    }

    /// Read a big-endian `u64`.
    pub fn be_u64(&mut self) -> Result<u64, WireError> {
        self.array().map(u64::from_be_bytes)
    }

    /// Read a little-endian `u16`.
    pub fn le_u16(&mut self) -> Result<u16, WireError> {
        self.array().map(u16::from_le_bytes)
    }

    /// Read a little-endian `u32`.
    pub fn le_u32(&mut self) -> Result<u32, WireError> {
        self.array().map(u32::from_le_bytes)
    }

    /// Split off a sub-reader over the next `n` bytes (length-prefixed field).
    pub fn sub(&mut self, n: usize) -> Result<Reader<'a>, WireError> {
        self.take(n).map(Reader::new)
    }
}

/// Appending writer over a caller-owned buffer. A failed write leaves the
/// buffer contents and length unchanged.
#[derive(Debug, Eq, PartialEq)]
pub struct Writer<'b> {
    buf: &'b mut [u8],
    len: usize,
}

impl<'b> Writer<'b> {
    /// Empty writer over `buf`.
    pub const fn new(buf: &'b mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    /// Bytes written.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// True when nothing has been written.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Free bytes left.
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.len)
    }

    /// The written prefix.
    pub fn written(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    /// The written prefix, mutably (in-place transforms such as
    /// dot-segment removal).
    pub fn written_mut(&mut self) -> &mut [u8] {
        let len = self.len;
        self.buf.get_mut(..len).unwrap_or(&mut [])
    }

    /// Consume the writer and return the written prefix with the buffer's
    /// lifetime.
    pub fn into_written(self) -> &'b [u8] {
        let len = self.len;
        let buf: &'b [u8] = self.buf;
        buf.get(..len).unwrap_or(&[])
    }

    /// Discard everything written (the buffer is reused).
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Shrink the written length back to `len` (no-op if `len` is larger).
    pub fn truncate(&mut self, len: usize) {
        if len < self.len {
            self.len = len;
        }
    }

    /// Append `bytes`, or fail without writing.
    pub fn put(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        let end = self.len.checked_add(bytes.len()).ok_or(WireError::BufferFull)?;
        let dst = self.buf.get_mut(self.len..end).ok_or(WireError::BufferFull)?;
        copy(dst, bytes);
        self.len = end;
        Ok(())
    }

    /// Reserve `n` bytes and return them for in-place filling (for example a
    /// length prefix patched later through [`Writer::patch`]).
    pub fn reserve(&mut self, n: usize) -> Result<&mut [u8], WireError> {
        let start = self.len;
        let end = start.checked_add(n).ok_or(WireError::BufferFull)?;
        if end > self.buf.len() {
            return Err(WireError::BufferFull);
        }
        self.len = end;
        self.buf.get_mut(start..end).ok_or(WireError::BufferFull)
    }

    /// Overwrite already-written bytes at `at`.
    pub fn patch(&mut self, at: usize, bytes: &[u8]) -> Result<(), WireError> {
        let end = at.checked_add(bytes.len()).ok_or(WireError::BufferFull)?;
        if end > self.len {
            return Err(WireError::BufferFull);
        }
        copy(self.buf.get_mut(at..end).ok_or(WireError::BufferFull)?, bytes);
        Ok(())
    }

    /// Append one byte.
    pub fn u8(&mut self, v: u8) -> Result<(), WireError> {
        self.put(&[v])
    }

    /// Append a big-endian `u16`.
    pub fn be_u16(&mut self, v: u16) -> Result<(), WireError> {
        self.put(&v.to_be_bytes())
    }

    /// Append a big-endian 24-bit value; fails with [`WireError::BufferFull`]
    /// semantics unchanged and rejects values above `0xFF_FFFF` as `Truncated`.
    pub fn be_u24(&mut self, v: u32) -> Result<(), WireError> {
        let [z, a, b, c] = v.to_be_bytes();
        if z != 0 {
            return Err(WireError::Truncated);
        }
        self.put(&[a, b, c])
    }

    /// Append a big-endian `u32`.
    pub fn be_u32(&mut self, v: u32) -> Result<(), WireError> {
        self.put(&v.to_be_bytes())
    }

    /// Append a big-endian `u64`.
    pub fn be_u64(&mut self, v: u64) -> Result<(), WireError> {
        self.put(&v.to_be_bytes())
    }

    /// Append a little-endian `u16`.
    pub fn le_u16(&mut self, v: u16) -> Result<(), WireError> {
        self.put(&v.to_le_bytes())
    }

    /// Append a little-endian `u32`.
    pub fn le_u32(&mut self, v: u32) -> Result<(), WireError> {
        self.put(&v.to_le_bytes())
    }
}

impl core::fmt::Write for Writer<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.put(s.as_bytes()).map_err(|_| core::fmt::Error)
    }
}

/// Copy `src` into `dst` element-wise (callers pass equal lengths). Unlike
/// `copy_from_slice` this has no length-mismatch panic path, which keeps
/// the link-time no-panic proof independent of what the optimizer can
/// prove about the two lengths.
#[inline]
pub fn copy<T: Copy>(dst: &mut [T], src: &[T]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d = *s;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_are_bounded_and_endian_correct() {
        let data = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x01];
        let mut r = Reader::new(&data);
        assert_eq!(r.be_u16(), Ok(0x1234));
        assert_eq!(r.be_u24(), Ok(0x56789a));
        assert_eq!(r.le_u16(), Ok(0xdebc));
        assert_eq!(r.remaining(), 2);
        assert_eq!(r.be_u32(), Err(WireError::Truncated));
        // A failed read does not move the cursor.
        assert_eq!(r.position(), 7);
        assert_eq!(r.u8(), Ok(0xf0));
        assert_eq!(r.finish(), Err(WireError::TrailingData));
        assert_eq!(r.u8(), Ok(0x01));
        assert_eq!(r.finish(), Ok(()));
        assert_eq!(r.u8(), Err(WireError::Truncated));
        assert_eq!(r.take(usize::MAX), Err(WireError::Truncated));
    }

    #[test]
    fn writes_are_atomic() {
        let mut buf = [0u8; 5];
        let mut w = Writer::new(&mut buf);
        w.be_u16(0xabcd).unwrap();
        assert_eq!(w.be_u32(1), Err(WireError::BufferFull));
        assert_eq!(w.written(), &[0xab, 0xcd]);
        w.be_u24(0x010203).unwrap();
        assert_eq!(w.u8(0), Err(WireError::BufferFull));
        assert_eq!(w.be_u24(0x0100_0000), Err(WireError::Truncated));
        w.patch(0, &[0xff]).unwrap();
        assert_eq!(w.patch(4, &[0, 0]), Err(WireError::BufferFull));
        assert_eq!(w.into_written(), &[0xff, 0xcd, 1, 2, 3]);
    }

    #[test]
    fn reserve_then_patch_length_prefix() {
        let mut buf = [0u8; 8];
        let mut w = Writer::new(&mut buf);
        w.reserve(2).unwrap();
        w.put(b"abc").unwrap();
        let body = u16::try_from(w.len() - 2).unwrap();
        w.patch(0, &body.to_be_bytes()).unwrap();
        assert_eq!(w.written(), &[0, 3, b'a', b'b', b'c']);
        assert_eq!(w.reserve(4), Err(WireError::BufferFull));
        assert_eq!(w.len(), 5);
    }
}
