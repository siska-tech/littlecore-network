//! Modulo-2^32 sequence numbers (RFC 9293 §3.4).

/// A TCP sequence number. Ordering is defined only for numbers less than
/// 2^31 apart, as in RFC 9293; all comparisons wrap.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct SeqNum(pub u32);

impl SeqNum {
    /// `self + n`.
    #[inline]
    pub const fn add(self, n: u32) -> Self {
        Self(self.0.wrapping_add(n))
    }
    /// `self - n`.
    #[inline]
    pub const fn sub(self, n: u32) -> Self {
        Self(self.0.wrapping_sub(n))
    }
    /// Forward distance from `from` to `self` (wrapping).
    #[inline]
    pub const fn dist(self, from: SeqNum) -> u32 {
        self.0.wrapping_sub(from.0)
    }
    /// Signed difference `self - other`.
    #[inline]
    pub const fn diff(self, other: SeqNum) -> i32 {
        self.0.wrapping_sub(other.0) as i32
    }
    /// `self < other`.
    #[inline]
    pub const fn lt(self, other: SeqNum) -> bool {
        self.diff(other) < 0
    }
    /// `self <= other`.
    #[inline]
    pub const fn le(self, other: SeqNum) -> bool {
        self.diff(other) <= 0
    }
    /// `self > other`.
    #[inline]
    pub const fn gt(self, other: SeqNum) -> bool {
        self.diff(other) > 0
    }
    /// `self >= other`.
    #[inline]
    pub const fn ge(self, other: SeqNum) -> bool {
        self.diff(other) >= 0
    }
    /// The later of two numbers.
    #[inline]
    pub const fn max(self, other: SeqNum) -> SeqNum {
        if self.gt(other) { self } else { other }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraparound() {
        let a = SeqNum(u32::MAX - 10);
        let b = a.add(20);
        assert_eq!(b.0, 9);
        assert!(a.lt(b) && b.gt(a) && a.le(a) && b.ge(b));
        assert_eq!(b.dist(a), 20);
        assert_eq!(a.diff(b), -20);
        assert_eq!(a.max(b), b);
        assert_eq!(b.sub(20), a);
    }
}
