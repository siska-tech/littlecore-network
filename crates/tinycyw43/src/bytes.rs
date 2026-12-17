//! Bounds-checked little/big-endian field access on byte slices.
//!
//! Every accessor returns `None` (or `false`) instead of panicking when the
//! field does not fit, so wire parsers stay panic-free.

/// Reads a `u8` at `off`.
#[inline]
pub fn u8_at(b: &[u8], off: usize) -> Option<u8> {
    b.get(off).copied()
}

/// Reads a little-endian `u16` at `off`.
#[inline]
pub fn le16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([*s.first()?, *s.get(1)?]))
}

/// Reads a little-endian `u32` at `off`.
#[inline]
pub fn le32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([*s.first()?, *s.get(1)?, *s.get(2)?, *s.get(3)?]))
}

/// Reads a big-endian `u16` at `off`.
#[inline]
pub fn be16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([*s.first()?, *s.get(1)?]))
}

/// Reads a big-endian `u32` at `off`.
#[inline]
pub fn be32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([*s.first()?, *s.get(1)?, *s.get(2)?, *s.get(3)?]))
}

/// Writes `v` little-endian at `off`; `false` if it does not fit.
#[inline]
pub fn put_le16(b: &mut [u8], off: usize, v: u16) -> bool {
    put(b, off, &v.to_le_bytes())
}

/// Writes `v` little-endian at `off`; `false` if it does not fit.
#[inline]
pub fn put_le32(b: &mut [u8], off: usize, v: u32) -> bool {
    put(b, off, &v.to_le_bytes())
}

/// Copies `src` to `off`; `false` if it does not fit.
#[inline]
pub fn put(b: &mut [u8], off: usize, src: &[u8]) -> bool {
    match off.checked_add(src.len()).and_then(|end| b.get_mut(off..end)) {
        Some(dst) => {
            dst.copy_from_slice(src);
            true
        }
        None => false,
    }
}

/// Rounds `n` up to a multiple of 4 (saturating).
#[inline]
pub const fn round4(n: usize) -> usize {
    match n.checked_add(3) {
        Some(v) => v & !3,
        None => usize::MAX & !3,
    }
}
