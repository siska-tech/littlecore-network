//! Random-number contract for LittleCore-Network.
//!
//! LN0 found KotoOS seeding TLS from raw RP2040 ROSC bits and the network
//! stack from a fixed constant (findings S1/S2). This crate makes the
//! difference between *qualified* randomness and *test* randomness a type
//! distinction:
//!
//! * [`Randomness`] is the minimal fill interface protocol code is written
//!   against, so it can be exercised deterministically in tests.
//! * [`QualifiedRng`] is **sealed**: the only implementation is
//!   [`QualifiedDrbg`], which requires an entropy source with a recorded
//!   SP 800-90B assessment ([`AssessedEntropy`]), runs the startup and
//!   continuous health tests in [`health`] on every raw sample, and draws
//!   output only from an approved DRBG ([`Drbg`], also sealed). Product entry
//!   points must bound on `QualifiedRng`.
//! * Fixed-seed generators exist only behind the `test-rng` feature
//!   ([`test::DeterministicRng`]) and never implement `QualifiedRng`.
//!
//! Conditioning alone never qualifies a source: a type cannot become
//! `QualifiedRng` without the health-tested [`AssessedEntropy`] path. LN1
//! ships no `Drbg` implementation; the RustCrypto-based HMAC-DRBG is LN3
//! work, so no production `QualifiedRng` can be constructed yet (by design).
//!
//! The type separation is checked by a `compile_fail,E0277` doctest in
//! `littlecore-netsim` (which always enables `test-rng`).

#![no_std]
#![forbid(unsafe_code)]

pub mod health;
#[cfg(any(test, feature = "test-rng"))]
pub mod test;

use health::{AdaptiveProportionTest, HealthError, RepetitionCountTest};

/// Random generation failure. Callers must treat every variant as fatal for
/// the operation that needed randomness; there is no degraded fallback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RngError {
    /// The entropy source could not produce a sample.
    SourceUnavailable,
    /// A startup or continuous health test failed; the generator is latched
    /// in the failed state until re-instantiated.
    HealthTestFailed,
    /// The source declaration is invalid (zero entropy, bad cutoff).
    InvalidAssessment,
    /// The generator has not been instantiated.
    NotInstantiated,
    /// The DRBG rejected the request (for example a request larger than its
    /// per-call limit).
    RequestTooLarge,
}

impl From<HealthError> for RngError {
    fn from(_: HealthError) -> Self {
        RngError::HealthTestFailed
    }
}

/// Byte-fill interface that protocol logic is written against.
pub trait Randomness {
    /// Fill `out` completely, or fail without partially-random output being
    /// usable (the content of `out` is unspecified on error).
    fn try_fill(&mut self, out: &mut [u8]) -> Result<(), RngError>;
}

mod sealed {
    pub trait Sealed {}
}

/// Randomness fit for keys, nonces and protocol identifiers in product
/// builds. Sealed: implemented only by [`QualifiedDrbg`].
pub trait QualifiedRng: Randomness + sealed::Sealed {}

/// A raw noise source with a recorded min-entropy assessment.
///
/// Implementations live in platform crates. A raw ring-oscillator bit stream
/// (RP2040 ROSC) must not implement this trait without an assessment of that
/// exact source; LN0 found none exists for KotoOS.
pub trait AssessedEntropy {
    /// Assessed min-entropy per raw sample, in millibits (1..=8000 for 8-bit
    /// samples). Comes from the assessment, never from a guess.
    const MIN_ENTROPY_MILLIBITS: u32;
    /// Adaptive Proportion Test cutoff for a 512-sample window at false
    /// positive probability 2^-20 (SP 800-90B §4.4.2, CRITBINOM).
    const APT_CUTOFF: u16;
    /// Identifier of the assessment record (document/commit) backing the two
    /// numbers above.
    const ASSESSMENT_ID: &'static str;
    /// Produce one raw (unconditioned) sample.
    fn sample(&mut self) -> Result<u8, RngError>;
}

/// An approved deterministic random bit generator (SP 800-90A). Sealed: the
/// implementation (HMAC-DRBG on RustCrypto `hmac`/`sha2`) is LN3 work.
pub trait Drbg: sealed::Sealed {
    /// Security strength in bits.
    const SECURITY_STRENGTH_BITS: u32;
    /// Maximum `generate` calls between reseeds.
    const RESEED_INTERVAL: u64;
    /// Start (re)seeding; entropy follows through [`Drbg::absorb`].
    fn begin_seed(&mut self, reseed: bool);
    /// Absorb raw, health-tested entropy input.
    fn absorb(&mut self, entropy: &[u8]);
    /// Finish (re)seeding with an optional personalization string.
    fn end_seed(&mut self, personalization: &[u8]);
    /// Generate output. Must not be called before a completed seed.
    fn generate(&mut self, out: &mut [u8]) -> Result<(), RngError>;
    /// Overwrite all secret state.
    fn zeroize(&mut self);
}

/// Health-tested source feeding an approved DRBG: the only [`QualifiedRng`].
pub struct QualifiedDrbg<E: AssessedEntropy, D: Drbg> {
    source: E,
    drbg: D,
    rct: RepetitionCountTest,
    apt: AdaptiveProportionTest,
    generates: u64,
    state: DrbgState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DrbgState {
    Uninstantiated,
    Ready,
    Failed,
}

/// Raw samples absorbed per chunk while seeding (stack scratch).
const SEED_CHUNK: usize = 32;

impl<E: AssessedEntropy, D: Drbg> QualifiedDrbg<E, D> {
    /// Validate the assessment, run the SP 800-90B startup tests over 1024
    /// samples and instantiate the DRBG with `1.5 × strength` bits of
    /// assessed entropy (entropy input plus nonce, SP 800-90A §8.6.7).
    pub fn instantiate(source: E, drbg: D, personalization: &[u8]) -> Result<Self, RngError> {
        let rct = RepetitionCountTest::new(E::MIN_ENTROPY_MILLIBITS)
            .map_err(|_| RngError::InvalidAssessment)?;
        let apt = AdaptiveProportionTest::new(E::APT_CUTOFF)
            .map_err(|_| RngError::InvalidAssessment)?;
        let mut this = Self { source, drbg, rct, apt, generates: 0, state: DrbgState::Uninstantiated };
        // Startup tests: 1024 consecutive samples, discarded.
        for _ in 0..health::STARTUP_SAMPLES {
            this.health_sample()?;
        }
        let bits = D::SECURITY_STRENGTH_BITS.saturating_mul(3) / 2;
        this.seed(bits, false, personalization)?;
        Ok(this)
    }

    fn health_sample(&mut self) -> Result<u8, RngError> {
        let s = match self.source.sample() {
            Ok(s) => s,
            Err(e) => {
                self.fail();
                return Err(e);
            }
        };
        if self.rct.feed(s).is_err() || self.apt.feed(s).is_err() {
            self.fail();
            return Err(RngError::HealthTestFailed);
        }
        Ok(s)
    }

    fn fail(&mut self) {
        self.state = DrbgState::Failed;
        self.drbg.zeroize();
    }

    fn seed(&mut self, bits: u32, reseed: bool, personalization: &[u8]) -> Result<(), RngError> {
        let samples = health::samples_for_bits(bits, E::MIN_ENTROPY_MILLIBITS)
            .ok_or(RngError::InvalidAssessment)?;
        self.drbg.begin_seed(reseed);
        let mut chunk = [0u8; SEED_CHUNK];
        let mut left = samples;
        while left > 0 {
            let n = left.min(SEED_CHUNK as u32) as usize;
            for slot in chunk.iter_mut().take(n) {
                *slot = self.health_sample()?;
            }
            self.drbg.absorb(chunk.get(..n).unwrap_or(&[]));
            left = left.saturating_sub(n as u32);
        }
        chunk.fill(0);
        self.drbg.end_seed(personalization);
        self.generates = 0;
        self.state = DrbgState::Ready;
        Ok(())
    }

    /// The assessment record identifier of the underlying source.
    pub const fn assessment_id(&self) -> &'static str {
        E::ASSESSMENT_ID
    }
}

impl<E: AssessedEntropy, D: Drbg> Randomness for QualifiedDrbg<E, D> {
    fn try_fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
        match self.state {
            DrbgState::Ready => {}
            DrbgState::Failed => return Err(RngError::HealthTestFailed),
            DrbgState::Uninstantiated => return Err(RngError::NotInstantiated),
        }
        if self.generates >= D::RESEED_INTERVAL {
            self.seed(D::SECURITY_STRENGTH_BITS, true, &[])?;
        }
        self.generates = self.generates.saturating_add(1);
        self.drbg.generate(out)
    }
}

impl<E: AssessedEntropy, D: Drbg> sealed::Sealed for QualifiedDrbg<E, D> {}
impl<E: AssessedEntropy, D: Drbg> QualifiedRng for QualifiedDrbg<E, D> {}

impl<E: AssessedEntropy, D: Drbg> Drop for QualifiedDrbg<E, D> {
    fn drop(&mut self) {
        self.drbg.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Counting "DRBG" used only to exercise the wrapper state machine. Not a
    /// generator: it exists only under cfg(test) inside this crate.
    #[derive(Default)]
    struct StateProbe {
        absorbed: u32,
        seeds: u32,
        reseeds: u32,
        zeroized: bool,
    }
    impl sealed::Sealed for StateProbe {}
    impl Drbg for StateProbe {
        const SECURITY_STRENGTH_BITS: u32 = 128;
        const RESEED_INTERVAL: u64 = 3;
        fn begin_seed(&mut self, reseed: bool) {
            if reseed {
                self.reseeds += 1;
            } else {
                self.seeds += 1;
            }
        }
        fn absorb(&mut self, entropy: &[u8]) {
            self.absorbed += entropy.len() as u32;
        }
        fn end_seed(&mut self, _: &[u8]) {}
        fn generate(&mut self, out: &mut [u8]) -> Result<(), RngError> {
            out.fill(0xa5);
            Ok(())
        }
        fn zeroize(&mut self) {
            self.zeroized = true;
        }
    }

    struct Counter(u8);
    impl AssessedEntropy for Counter {
        const MIN_ENTROPY_MILLIBITS: u32 = 1000;
        const APT_CUTOFF: u16 = 410;
        const ASSESSMENT_ID: &'static str = "test-only counter";
        fn sample(&mut self) -> Result<u8, RngError> {
            self.0 = self.0.wrapping_add(1);
            Ok(self.0)
        }
    }

    struct Stuck;
    impl AssessedEntropy for Stuck {
        const MIN_ENTROPY_MILLIBITS: u32 = 1000;
        const APT_CUTOFF: u16 = 410;
        const ASSESSMENT_ID: &'static str = "test-only stuck";
        fn sample(&mut self) -> Result<u8, RngError> {
            Ok(7)
        }
    }

    #[test]
    fn instantiate_absorbs_assessed_entropy_and_reseeds_on_interval() {
        let mut g = QualifiedDrbg::instantiate(Counter(0), StateProbe::default(), b"").unwrap();
        // 1.5 * 128 bits at 1 bit/sample.
        assert_eq!(g.drbg.absorbed, 192);
        assert_eq!(g.drbg.seeds, 1);
        let mut out = [0u8; 4];
        for _ in 0..3 {
            g.try_fill(&mut out).unwrap();
        }
        assert_eq!(g.drbg.reseeds, 0);
        g.try_fill(&mut out).unwrap();
        assert_eq!(g.drbg.reseeds, 1);
        assert_eq!(g.drbg.absorbed, 192 + 128);
    }

    #[test]
    fn stuck_source_fails_startup_and_never_generates() {
        let err = QualifiedDrbg::instantiate(Stuck, StateProbe::default(), b"").err();
        assert_eq!(err, Some(RngError::HealthTestFailed));
    }

    struct Bogus;
    impl AssessedEntropy for Bogus {
        const MIN_ENTROPY_MILLIBITS: u32 = 0;
        const APT_CUTOFF: u16 = 410;
        const ASSESSMENT_ID: &'static str = "none";
        fn sample(&mut self) -> Result<u8, RngError> {
            Ok(0)
        }
    }

    #[test]
    fn zero_entropy_declaration_is_rejected() {
        let err = QualifiedDrbg::instantiate(Bogus, StateProbe::default(), b"").err();
        assert_eq!(err, Some(RngError::InvalidAssessment));
    }
}
