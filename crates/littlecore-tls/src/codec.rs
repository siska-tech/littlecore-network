//! Bounds-checked TLS presentation-language reader and writer (RFC 8446 §3).
//! Every read and write returns an error instead of panicking.

use crate::Error;

/// Reader over a borrowed byte slice.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    #[cfg(test)]
    pub(crate) const fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Fail with `decode_error` unless every byte was consumed.
    pub(crate) const fn finish(&self) -> Result<(), Error> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::Decode)
        }
    }

    pub(crate) fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        match self.rest.split_at_checked(n) {
            Some((head, tail)) => {
                self.rest = tail;
                Ok(head)
            }
            None => Err(Error::Decode),
        }
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], Error> {
        self.bytes(N)?.try_into().map_err(|_| Error::Decode)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(*self.array::<2>()?))
    }

    pub(crate) fn u24(&mut self) -> Result<usize, Error> {
        let [a, b, c] = *self.array::<3>()?;
        Ok(usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c))
    }

    /// `opaque x<0..2^8-1>` as a sub-reader.
    pub(crate) fn vec8(&mut self) -> Result<Reader<'a>, Error> {
        let n = self.u8()?;
        Ok(Reader::new(self.bytes(usize::from(n))?))
    }

    /// `opaque x<0..2^16-1>` as a sub-reader.
    pub(crate) fn vec16(&mut self) -> Result<Reader<'a>, Error> {
        let n = self.u16()?;
        Ok(Reader::new(self.bytes(usize::from(n))?))
    }

    /// `opaque x<0..2^24-1>` as a sub-reader.
    pub(crate) fn vec24(&mut self) -> Result<Reader<'a>, Error> {
        let n = self.u24()?;
        Ok(Reader::new(self.bytes(n)?))
    }

    pub(crate) const fn rest(&self) -> &'a [u8] {
        self.rest
    }
}

/// Writer into a caller-owned buffer.
#[derive(Debug)]
pub(crate) struct Writer<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> Writer<'a> {
    pub(crate) fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn bytes(&mut self, data: &[u8]) -> Result<(), Error> {
        let end = self
            .len
            .checked_add(data.len())
            .ok_or(Error::BufferTooSmall)?;
        let dst = self
            .buf
            .get_mut(self.len..end)
            .ok_or(Error::BufferTooSmall)?;
        for (d, s) in dst.iter_mut().zip(data) {
            *d = *s;
        }
        self.len = end;
        Ok(())
    }

    pub(crate) fn u8(&mut self, v: u8) -> Result<(), Error> {
        self.bytes(&[v])
    }

    pub(crate) fn u16(&mut self, v: u16) -> Result<(), Error> {
        self.bytes(&v.to_be_bytes())
    }

    /// Reserve a big-endian length field of `width` bytes (1, 2 or 3);
    /// returns its position for [`Writer::patch_len`].
    pub(crate) fn len_field(&mut self, width: usize) -> Result<usize, Error> {
        let at = self.len;
        self.bytes([0u8; 3].get(..width).ok_or(Error::Internal)?)?;
        Ok(at)
    }

    /// Fill a field reserved by [`Writer::len_field`] with the number of
    /// bytes written after it.
    pub(crate) fn patch_len(&mut self, at: usize, width: usize) -> Result<(), Error> {
        let start = at.checked_add(width).ok_or(Error::Internal)?;
        let n = self.len.checked_sub(start).ok_or(Error::Internal)?;
        let max = match width {
            1 => 0xff,
            2 => 0xffff,
            3 => 0xff_ffff,
            _ => return Err(Error::Internal),
        };
        if n > max {
            return Err(Error::Internal);
        }
        let be = (n as u32).to_be_bytes();
        let src = be
            .get(4usize.saturating_sub(width)..)
            .ok_or(Error::Internal)?;
        let dst = self.buf.get_mut(at..start).ok_or(Error::Internal)?;
        for (d, s) in dst.iter_mut().zip(src) {
            *d = *s;
        }
        Ok(())
    }

    pub(crate) fn written(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_rejects_truncation_and_trailing_bytes() {
        let mut r = Reader::new(&[0, 3, 1, 2]);
        assert_eq!(r.vec16().map(|v| v.remaining()), Err(Error::Decode));
        let mut r = Reader::new(&[1, 9, 7]);
        let v = r.vec8().unwrap();
        assert_eq!(v.rest(), &[9]);
        assert_eq!(r.finish(), Err(Error::Decode));
        assert_eq!(Reader::new(&[0, 0]).u24(), Err(Error::Decode));
        assert_eq!(Reader::new(&[1, 2, 3]).u24(), Ok(0x010203));
    }

    #[test]
    fn writer_patches_lengths_and_refuses_overflow() {
        let mut buf = [0u8; 8];
        let mut w = Writer::new(&mut buf);
        let at = w.len_field(3).unwrap();
        w.bytes(&[0xaa, 0xbb]).unwrap();
        w.patch_len(at, 3).unwrap();
        assert_eq!(w.written(), &[0, 0, 2, 0xaa, 0xbb]);
        assert_eq!(w.bytes(&[0; 4]), Err(Error::BufferTooSmall));
        assert_eq!(w.len(), 5);
        let mut small = [0u8; 300];
        let mut w = Writer::new(&mut small);
        let at = w.len_field(1).unwrap();
        w.bytes(&[0; 256]).unwrap();
        assert_eq!(w.patch_len(at, 1), Err(Error::Internal));
    }
}
