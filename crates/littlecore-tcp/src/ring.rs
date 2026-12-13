//! Byte ring over a caller-owned buffer (capacity ≤ 65 535 bytes).

use littlecore_wire::copy;

/// Ring buffer. `start` is the offset of the oldest byte, `len` the number
/// of committed bytes. Bytes may also be written beyond `len` (out-of-order
/// data) and committed later.
#[derive(Debug)]
pub(crate) struct Ring<'a> {
    buf: &'a mut [u8],
    start: u16,
    len: u16,
}

impl<'a> Ring<'a> {
    pub(crate) fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            start: 0,
            len: 0,
        }
    }

    pub(crate) fn cap(&self) -> usize {
        self.buf.len().min(usize::from(u16::MAX))
    }

    pub(crate) fn len(&self) -> usize {
        usize::from(self.len)
    }

    pub(crate) fn free(&self) -> usize {
        self.cap().saturating_sub(self.len())
    }

    pub(crate) fn clear(&mut self) {
        self.start = 0;
        self.len = 0;
    }

    /// Physical index of logical offset `off` (`off < cap`).
    fn idx(&self, off: usize) -> usize {
        let i = usize::from(self.start).saturating_add(off);
        let cap = self.cap();
        if i >= cap { i.saturating_sub(cap) } else { i }
    }

    /// Copy `data` to logical offset `pos` (from `start`); stops at capacity.
    pub(crate) fn write_at(&mut self, pos: usize, data: &[u8]) -> usize {
        let cap = self.cap();
        if pos >= cap {
            return 0;
        }
        let n = data.len().min(cap.saturating_sub(pos));
        let i = self.idx(pos);
        let first = n.min(cap.saturating_sub(i));
        let (a, b) = data.split_at_checked(first).unwrap_or((data, &[]));
        if let Some(d) = self.buf.get_mut(i..i.saturating_add(first)) {
            copy(d, a);
        }
        let rest = n.saturating_sub(first);
        if let (Some(d), Some(s)) = (self.buf.get_mut(..rest), b.get(..rest)) {
            copy(d, s);
        }
        n
    }

    /// Copy from logical offset `pos` into `out`; returns bytes copied
    /// (bounded by committed data).
    pub(crate) fn read_at(&self, pos: usize, out: &mut [u8]) -> usize {
        let avail = self.len().saturating_sub(pos);
        let n = out.len().min(avail);
        if n == 0 {
            return 0;
        }
        let cap = self.cap();
        let i = self.idx(pos);
        let first = n.min(cap.saturating_sub(i));
        let Some((a, b)) = out.split_at_mut_checked(first) else {
            return 0;
        };
        if let Some(s) = self.buf.get(i..i.saturating_add(first)) {
            copy(a, s);
        }
        let rest = n.saturating_sub(first);
        if let (Some(s), Some(d)) = (self.buf.get(..rest), b.get_mut(..rest)) {
            copy(d, s);
        }
        n
    }

    /// Append; returns bytes accepted.
    pub(crate) fn push(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.free());
        let pos = self.len();
        let w = self.write_at(pos, data.get(..n).unwrap_or(&[]));
        self.commit(w);
        w
    }

    /// Extend the committed region by `n` (bytes already written).
    pub(crate) fn commit(&mut self, n: usize) {
        let n = n.min(self.free());
        self.len = self.len.saturating_add(n as u16);
    }

    /// Drop `n` bytes from the front. Never relocates: bytes written beyond
    /// the committed region (out-of-order data) keep their logical offsets.
    pub(crate) fn consume(&mut self, n: usize) {
        let n = n.min(self.len());
        self.start = self.idx(n) as u16;
        self.len = self.len.saturating_sub(n as u16);
    }

    /// If empty, restart at physical 0 so the next write is contiguous.
    /// Only for rings that never hold data beyond the committed region (the
    /// send ring): it would relocate out-of-order bytes.
    pub(crate) fn rewind_if_empty(&mut self) {
        if self.len == 0 {
            self.start = 0;
        }
    }

    /// The longest contiguous committed run from the front.
    pub(crate) fn front_slice(&self) -> &[u8] {
        let s = usize::from(self.start);
        let n = self.len().min(self.cap().saturating_sub(s));
        self.buf.get(s..s.saturating_add(n)).unwrap_or(&[])
    }

    /// The longest contiguous free run after the committed data.
    pub(crate) fn free_slice(&mut self) -> &mut [u8] {
        let free = self.free();
        if free == 0 {
            return &mut [];
        }
        let i = self.idx(self.len());
        let n = free.min(self.cap().saturating_sub(i));
        self.buf.get_mut(i..i.saturating_add(n)).unwrap_or(&mut [])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draining_keeps_out_of_order_bytes() {
        // Regression (found by the smoltcp interop campaign): consuming every
        // committed byte used to rewind `start`, relocating OOO data.
        let mut b = [0u8; 8];
        let mut r = Ring::new(&mut b);
        r.push(b"abc");
        r.consume(2);
        assert_eq!(r.write_at(3, b"xyz"), 3); // out of order, beyond len
        assert_eq!(r.write_at(1, b"de"), 2); // fills the gap
        r.commit(2);
        let mut out = [0u8; 8];
        assert_eq!(r.read_at(0, &mut out), 3);
        assert_eq!(&out[..3], b"cde");
        r.consume(3); // drains everything committed
        r.commit(3);
        assert_eq!(r.read_at(0, &mut out), 3);
        assert_eq!(&out[..3], b"xyz");
    }

    #[test]
    fn wrap_and_out_of_order() {
        let mut b = [0u8; 8];
        let mut r = Ring::new(&mut b);
        assert_eq!(r.push(b"abcdef"), 6);
        r.consume(4);
        assert_eq!(r.front_slice(), b"ef");
        assert_eq!(r.push(b"ghijklmn"), 6); // wraps, capped at free
        assert_eq!(r.len(), 8);
        let mut o = [0u8; 8];
        assert_eq!(r.read_at(0, &mut o), 8);
        assert_eq!(&o, b"efghijkl");
        assert_eq!(r.read_at(6, &mut o), 2);
        assert_eq!(&o[..2], b"kl");
        r.consume(8);
        assert_eq!((r.len(), r.free()), (0, 8));
        // Out-of-order write then commit.
        assert_eq!(r.write_at(3, b"XY"), 2);
        assert_eq!(r.write_at(0, b"abc"), 3);
        r.commit(5);
        assert_eq!(r.read_at(0, &mut o), 5);
        assert_eq!(&o[..5], b"abcXY");
        assert_eq!(r.write_at(8, b"z"), 0);
        assert_eq!(r.free_slice().len(), 3);
        let mut e: [u8; 0] = [];
        let mut z = Ring::new(&mut e);
        assert_eq!(z.push(b"a"), 0);
        assert!(z.free_slice().is_empty());
    }
}
