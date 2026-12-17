//! Caller-supplied monotonic time. The core never reads a clock itself.

/// Microseconds on the caller's monotonic clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Instant(pub u64);

impl Instant {
    /// `self + us`, saturating.
    #[inline]
    pub const fn after_us(self, us: u64) -> Self {
        Self(self.0.saturating_add(us))
    }

    /// `self + ms`, saturating.
    #[inline]
    pub const fn after_ms(self, ms: u64) -> Self {
        self.after_us(ms.saturating_mul(1000))
    }

    /// Whether `deadline` has been reached.
    #[inline]
    pub const fn reached(self, deadline: Instant) -> bool {
        self.0 >= deadline.0
    }
}
