//! Bounds-checked little-endian accessors (no panics).

/// `u8` at `at`.
#[inline]
pub fn u8_at(b: &[u8], at: usize) -> Option<u8> {
    b.get(at).copied()
}

/// Little-endian `u16` at `at`.
#[inline]
pub fn le16(b: &[u8], at: usize) -> Option<u16> {
    match b.get(at..at.checked_add(2)?)? {
        &[x, y] => Some(u16::from_le_bytes([x, y])),
        _ => None,
    }
}

/// Writes `v` little-endian at `at`; false if it does not fit.
#[inline]
pub fn put_le16(b: &mut [u8], at: usize, v: u16) -> bool {
    put(b, at, &v.to_le_bytes())
}

/// Copies `src` to `at`; false if it does not fit.
#[inline]
pub fn put(b: &mut [u8], at: usize, src: &[u8]) -> bool {
    match at.checked_add(src.len()).and_then(|end| b.get_mut(at..end)) {
        Some(d) => {
            d.copy_from_slice(src);
            true
        }
        None => false,
    }
}
