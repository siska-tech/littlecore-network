//! SP 800-90B §4.4 continuous health tests over raw samples (8-bit, or
//! binary samples with values 0 and 1).
//!
//! Both tests use a false-positive probability α = 2^-20. The Repetition
//! Count Test cutoff is computed from the assessed min-entropy; the Adaptive
//! Proportion Test cutoff must be supplied from the CRITBINOM formula in
//! §4.4.2 for the source's assessed entropy, with window 512 for non-binary
//! and 1024 for binary sources.

use zeroize::Zeroize;

/// Samples examined by the startup test (SP 800-90B §4.3 requirement 4).
pub const STARTUP_SAMPLES: u32 = 1024;
/// APT window for non-binary sources.
pub const APT_WINDOW: u16 = 512;
/// APT window for binary sources (§4.4.2).
pub const APT_WINDOW_BINARY: u16 = 1024;

/// A health test detected a failure, or a parameter was invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HealthError {
    /// The test cutoff was reached.
    Failure,
    /// Min-entropy or cutoff outside the valid range.
    InvalidParameter,
}

/// RCT cutoff `C = 1 + ceil(20 / H)` for `H` in millibits per sample.
pub const fn rct_cutoff(min_entropy_millibits: u32) -> Option<u32> {
    if min_entropy_millibits == 0 || min_entropy_millibits > 8000 {
        return None;
    }
    Some(1 + 20_000u32.div_ceil(min_entropy_millibits))
}

/// Raw samples needed to collect `bits` of assessed min-entropy.
pub const fn samples_for_bits(bits: u32, min_entropy_millibits: u32) -> Option<u32> {
    if min_entropy_millibits == 0 || min_entropy_millibits > 8000 {
        return None;
    }
    match bits.checked_mul(1000) {
        Some(m) => Some(m.div_ceil(min_entropy_millibits)),
        None => None,
    }
}

/// Repetition Count Test (§4.4.1).
#[derive(Clone, Copy, Debug)]
pub struct RepetitionCountTest {
    cutoff: u32,
    last: Option<u8>,
    run: u32,
}

impl RepetitionCountTest {
    /// Test for a source with the given assessed min-entropy.
    pub const fn new(min_entropy_millibits: u32) -> Result<Self, HealthError> {
        match rct_cutoff(min_entropy_millibits) {
            Some(cutoff) => Ok(Self { cutoff, last: None, run: 0 }),
            None => Err(HealthError::InvalidParameter),
        }
    }

    pub(crate) const fn fresh(&self) -> Self {
        Self { cutoff: self.cutoff, last: None, run: 0 }
    }

    /// The computed cutoff.
    pub const fn cutoff(&self) -> u32 {
        self.cutoff
    }

    /// Examine one sample.
    pub fn feed(&mut self, sample: u8) -> Result<(), HealthError> {
        if self.last == Some(sample) {
            self.run = self.run.saturating_add(1);
            if self.run >= self.cutoff {
                return Err(HealthError::Failure);
            }
        } else {
            self.last = Some(sample);
            self.run = 1;
        }
        Ok(())
    }
}

impl Zeroize for RepetitionCountTest {
    fn zeroize(&mut self) {
        self.last.zeroize();
        self.run.zeroize();
    }
}

/// Adaptive Proportion Test (§4.4.2), window [`APT_WINDOW`] or
/// [`APT_WINDOW_BINARY`].
#[derive(Clone, Copy, Debug)]
pub struct AdaptiveProportionTest {
    window: u16,
    cutoff: u16,
    reference: u8,
    seen: u16,
    count: u16,
}

impl AdaptiveProportionTest {
    /// Non-binary test with a caller-supplied cutoff (2..=512).
    pub const fn new(cutoff: u16) -> Result<Self, HealthError> {
        Self::with_window(cutoff, APT_WINDOW)
    }

    /// Test with an explicit window: [`APT_WINDOW`] (non-binary) or
    /// [`APT_WINDOW_BINARY`]; cutoff 2..=window.
    pub const fn with_window(cutoff: u16, window: u16) -> Result<Self, HealthError> {
        if (window != APT_WINDOW && window != APT_WINDOW_BINARY) || cutoff < 2 || cutoff > window {
            return Err(HealthError::InvalidParameter);
        }
        Ok(Self { window, cutoff, reference: 0, seen: 0, count: 0 })
    }

    pub(crate) const fn fresh(&self) -> Self {
        Self { window: self.window, cutoff: self.cutoff, reference: 0, seen: 0, count: 0 }
    }

    /// Examine one sample.
    pub fn feed(&mut self, sample: u8) -> Result<(), HealthError> {
        if self.seen == 0 {
            self.reference = sample;
            self.count = 1;
            self.seen = 1;
            return Ok(());
        }
        if sample == self.reference {
            self.count = self.count.saturating_add(1);
            if self.count >= self.cutoff {
                return Err(HealthError::Failure);
            }
        }
        self.seen = self.seen.saturating_add(1);
        if self.seen >= self.window {
            self.seen = 0;
        }
        Ok(())
    }
}

impl Zeroize for AdaptiveProportionTest {
    fn zeroize(&mut self) {
        self.reference.zeroize();
        self.seen.zeroize();
        self.count.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rct_cutoff_matches_sp800_90b_formula() {
        // H = 1 bit: C = 1 + 20 = 21. H = 0.5: C = 41. H = 8: C = 1 + 3 = 4.
        assert_eq!(rct_cutoff(1000), Some(21));
        assert_eq!(rct_cutoff(500), Some(41));
        assert_eq!(rct_cutoff(8000), Some(4));
        assert_eq!(rct_cutoff(0), None);
        assert_eq!(rct_cutoff(8001), None);
    }

    #[test]
    fn apt_binary_window_is_1024() {
        assert!(AdaptiveProportionTest::with_window(1025, APT_WINDOW_BINARY).is_err());
        assert!(AdaptiveProportionTest::with_window(600, 600).is_err());
        assert!(AdaptiveProportionTest::with_window(513, APT_WINDOW).is_err());
        // 0,1 alternating with reference 0: 512 zeros per 1024 window. Cutoff
        // 513 never trips; a window boundary at 512 (the non-binary window)
        // would restart the count and is not what this checks.
        let mut t = AdaptiveProportionTest::with_window(513, APT_WINDOW_BINARY).unwrap();
        for i in 0..10_000u32 {
            assert!(t.feed((i % 2) as u8).is_ok());
        }
        // Cutoff 512 trips on the 512th zero of the first window, which is
        // index 1022; a 512-sample window would have restarted the count.
        let mut t = AdaptiveProportionTest::with_window(512, APT_WINDOW_BINARY).unwrap();
        let tripped = (0..1024u32).position(|i| t.feed((i % 2) as u8).is_err());
        assert_eq!(tripped, Some(1022));
    }

    #[test]
    fn rct_trips_exactly_at_cutoff() {
        let mut t = RepetitionCountTest::new(8000).unwrap();
        assert!(t.feed(1).is_ok());
        assert!(t.feed(1).is_ok());
        assert!(t.feed(1).is_ok());
        assert_eq!(t.feed(1), Err(HealthError::Failure));
    }

    #[test]
    fn apt_counts_reference_within_window() {
        let mut t = AdaptiveProportionTest::new(4).unwrap();
        for s in [9u8, 1, 9, 2, 9] {
            assert!(t.feed(s).is_ok());
        }
        assert_eq!(t.feed(9), Err(HealthError::Failure));
        // A fresh window resets the count.
        let mut t = AdaptiveProportionTest::new(3).unwrap();
        assert!(t.feed(5).is_ok());
        assert!(t.feed(5).is_ok());
        for _ in 2..APT_WINDOW {
            assert!(t.feed(0xee).is_ok());
        }
        assert!(t.feed(5).is_ok()); // new reference
        assert!(t.feed(5).is_ok());
    }

    #[test]
    fn sample_budget() {
        assert_eq!(samples_for_bits(192, 1000), Some(192));
        assert_eq!(samples_for_bits(128, 300), Some(427));
        assert_eq!(samples_for_bits(u32::MAX, 1000), None);
    }
}
