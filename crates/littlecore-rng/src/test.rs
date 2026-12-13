//! Test-only deterministic generator (feature `test-rng`).
//!
//! **Insecure by construction.** Fixed seeds make every run reproducible for
//! tests, fuzz replay and the transport simulator. It implements
//! [`Randomness`] but never [`crate::QualifiedRng`].

use crate::{Randomness, RngError};

/// SplitMix64 generator with an explicit seed.
#[derive(Clone, Debug)]
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    /// Generator with a fixed, caller-chosen seed.
    pub const fn from_seed(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Next 64-bit output.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Value in `0..bound` (returns 0 for `bound == 0`), near-uniform
    /// (multiply-shift).
    pub fn below(&mut self, bound: u64) -> u64 {
        // Multiply-shift (Lemire); bias < bound / 2^64, irrelevant for
        // simulation, and constant time with no retry loop.
        let wide = u128::from(self.next_u64()) * u128::from(bound);
        (wide >> 64) as u64
    }
}

impl Randomness for DeterministicRng {
    fn try_fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(v.get(..n).unwrap_or(&[]));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix64_reference_vector() {
        // Reference outputs of SplitMix64 seeded with 0.
        let mut r = DeterministicRng::from_seed(0);
        assert_eq!(r.next_u64(), 0xe220_a839_7b1d_cdaf);
        assert_eq!(r.next_u64(), 0x6e78_9e6a_a1b9_65f4);
    }

    #[test]
    fn below_is_bounded() {
        let mut r = DeterministicRng::from_seed(7);
        for b in 1..50u64 {
            assert!(r.below(b) < b);
        }
        assert_eq!(r.below(0), 0);
    }
}
