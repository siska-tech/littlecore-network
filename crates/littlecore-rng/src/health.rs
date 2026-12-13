//! SP 800-90B §4.4 continuous health tests over 8-bit raw samples.
//!
//! Both tests use a false-positive probability α = 2^-20. The Repetition
//! Count Test cutoff is computed from the assessed min-entropy; the Adaptive
//! Proportion Test cutoff (window 512, non-binary) must be supplied from the
//! CRITBINOM formula in §4.4.2 for the source's assessed entropy.

/// Samples examined by the startup test (SP 800-90B §4.3 requirement 12).
pub const STARTUP_SAMPLES: u32 = 1024;
/// APT window for non-binary sources.
pub const APT_WINDOW: u16 = 512;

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

/// Adaptive Proportion Test (§4.4.2), window [`APT_WINDOW`].
#[derive(Clone, Copy, Debug)]
pub struct AdaptiveProportionTest {
    cutoff: u16,
    reference: u8,
    seen: u16,
    count: u16,
}

impl AdaptiveProportionTest {
    /// Test with a caller-supplied cutoff (1..=512).
    pub const fn new(cutoff: u16) -> Result<Self, HealthError> {
        if cutoff == 0 || cutoff > APT_WINDOW {
            return Err(HealthError::InvalidParameter);
        }
        Ok(Self { cutoff, reference: 0, seen: 0, count: 0 })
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
        if self.seen >= APT_WINDOW {
            self.seen = 0;
        }
        Ok(())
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
