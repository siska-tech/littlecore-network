//! Caller-supplied time.

/// Millisecond timestamp from a wrapping 32-bit clock.
///
/// Comparisons are wrap-safe for distances below 2^31 ms (≈ 24.8 days):
/// every timer in LittleCore-Network is shorter, and long DHCP leases are
/// tracked in seconds (see `littlecore_dhcp`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct Instant(pub u32);

impl Instant {
    /// From milliseconds.
    pub const fn from_millis(ms: u32) -> Self {
        Self(ms)
    }
    /// Raw milliseconds.
    pub const fn millis(self) -> u32 {
        self.0
    }
    /// `self + ms` (wrapping).
    pub const fn add_ms(self, ms: u32) -> Self {
        Self(self.0.wrapping_add(ms))
    }
    /// Milliseconds from `earlier` to `self` (wrapping; 0 if `earlier` is
    /// in the future).
    pub const fn since(self, earlier: Instant) -> u32 {
        let d = self.0.wrapping_sub(earlier.0);
        if d > i32::MAX as u32 { 0 } else { d }
    }
    /// True if `self` is strictly before `other`.
    pub const fn is_before(self, other: Instant) -> bool {
        (self.0.wrapping_sub(other.0) as i32) < 0
    }
    /// True once `self` is at or after `deadline`.
    pub const fn reached(self, deadline: Instant) -> bool {
        !self.is_before(deadline)
    }
    /// The earlier of two optional instants.
    pub fn min_opt(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
        match (a, b) {
            (Some(x), Some(y)) => Some(if x.is_before(y) { x } else { y }),
            (x, None) => x,
            (None, y) => y,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_safe() {
        let a = Instant(u32::MAX - 5);
        let b = a.add_ms(10);
        assert_eq!(b.0, 4);
        assert!(a.is_before(b));
        assert!(b.reached(a));
        assert_eq!(b.since(a), 10);
        assert_eq!(a.since(b), 0);
        assert_eq!(Instant::min_opt(Some(b), Some(a)), Some(a));
    }
}
