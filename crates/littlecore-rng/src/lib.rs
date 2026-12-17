//! Random-number contract for LittleCore-Network.
//!
//! This crate uses distinct interfaces for qualified and test randomness.
//!
//! * [`Randomness`] is the minimal fill interface protocol code is written
//!   against, so it can be exercised deterministically in tests.
//! * [`QualifiedRng`] is **sealed**: the only implementation is
//!   [`QualifiedDrbg`] with a crate-admitted source and a recorded
//!   SP 800-90B assessment ([`AssessedEntropy`]), runs the startup and
//!   continuous health tests in [`health`] on every raw sample, and draws
//!   output only from an approved DRBG ([`Drbg`], also sealed). Product entry
//!   points must bound on `QualifiedRng`.
//! * Fixed-seed generators exist only behind the `test-rng` feature
//!   ([`test::DeterministicRng`]) and never implement `QualifiedRng`.
//!
//! Conditioning alone never qualifies a source: a type cannot become
//! `QualifiedRng` without the health-tested [`AssessedEntropy`] path. The
//! approved DRBG is [`HmacDrbg`] (HMAC_DRBG SHA-256 on RustCrypto
//! primitives). A production `QualifiedRng` additionally needs an
//! `AssessedEntropy` implementation backed by a recorded SP 800-90B
//! assessment of the exact hardware source and admission for that source
//! within this crate. No source type is currently admitted.
//!
//! The type separation is checked by a `compile_fail,E0277` doctest in
//! `littlecore-netsim` (which always enables `test-rng`).

#![no_std]
#![forbid(unsafe_code)]

pub mod health;
mod hmac_drbg;

pub use hmac_drbg::{HmacDrbg, MAX_REQUEST_BYTES};
#[cfg(any(test, feature = "test-rng"))]
pub mod test;

use health::{AdaptiveProportionTest, HealthError, RepetitionCountTest};
use zeroize::{Zeroize, Zeroizing};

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
    /// The DRBG reached its reseed interval. [`QualifiedDrbg`] reseeds
    /// before this can happen; seeing it means a reseed was skipped.
    ReseedRequired,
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

    // Implement only for concrete sources admitted by a product assessment.
    // No production source is admitted as of RNG-2.
    pub trait ProductEntropy {}
}

/// Randomness fit for keys, nonces and protocol identifiers in product
/// builds. Sealed: implemented only by [`QualifiedDrbg`].
pub trait QualifiedRng: Randomness + sealed::Sealed {}

/// A raw noise source with a recorded min-entropy assessment.
///
/// Implementations can drive research instances. Only crate-admitted sources
/// confer [`QualifiedRng`] on the resulting instance. A raw ring-oscillator bit stream
/// (RP2040 ROSC) must not implement this trait without an assessment of that
/// exact source and its operating conditions.
pub trait AssessedEntropy {
    /// Assessed min-entropy per raw sample, in millibits (1..=8000 for 8-bit
    /// samples). Comes from the assessment, never from a guess.
    const MIN_ENTROPY_MILLIBITS: u32;
    /// Adaptive Proportion Test cutoff for the source's sample alphabet at false
    /// positive probability 2^-20 (SP 800-90B §4.4.2, CRITBINOM).
    const APT_CUTOFF: u16;
    /// Identifier of the assessment record (document/commit) backing the two
    /// numbers above.
    const ASSESSMENT_ID: &'static str;
    /// The source emits binary samples (0 or 1). Its min-entropy is at most
    /// 1000 millibits per sample and its APT cutoff is for the 1024-sample
    /// window. A binary source emitting any other value fails the health
    /// tests.
    const BINARY: bool = false;
    /// Produce one raw (unconditioned) sample.
    fn sample(&mut self) -> Result<u8, RngError>;
}

/// An approved deterministic random bit generator (SP 800-90A). Sealed: the
/// only implementation is [`HmacDrbg`] (HMAC_DRBG on RustCrypto
/// `hmac`/`sha2`).
///
/// Seeding is a sequence of conditioned blocks: for each block the caller
/// absorbs raw samples carrying at least [`Drbg::BLOCK_INPUT_BITS`] of
/// assessed min-entropy, then closes it with [`Drbg::end_block`].
pub trait Drbg: sealed::Sealed {
    /// Security strength in bits.
    const SECURITY_STRENGTH_BITS: u32;
    /// Maximum `generate` calls between reseeds.
    const RESEED_INTERVAL: u64;
    /// Maximum output length per call in bytes.
    const MAX_REQUEST_BYTES: usize;
    /// Assessed min-entropy (bits) of raw input per conditioned block.
    const BLOCK_INPUT_BITS: u32;
    /// Conditioned blocks per instantiation (entropy input and nonce).
    const INSTANTIATE_BLOCKS: u32;
    /// Conditioned blocks per reseed.
    const RESEED_BLOCKS: u32;
    /// Start (re)seeding; entropy follows through [`Drbg::absorb`].
    /// Instantiation discards any previous state.
    fn begin_seed(&mut self, reseed: bool);
    /// Absorb raw, health-tested entropy input into the current block.
    fn absorb(&mut self, entropy: &[u8]);
    /// Close the current conditioned block.
    fn end_block(&mut self);
    /// Finish (re)seeding with an optional personalization string (used as
    /// additional input on reseed). Fails, wiping all state, if the number
    /// of closed blocks is wrong or a reseed has nothing to reseed.
    fn end_seed(&mut self, personalization: &[u8]) -> Result<(), RngError>;
    /// Generate output. Must not be called before a completed seed.
    fn generate(&mut self, out: &mut [u8]) -> Result<(), RngError>;
    /// Overwrite all secret state.
    fn zeroize(&mut self);
}

/// Health-tested source feeding an approved DRBG.
///
/// A downstream declaration cannot confer [`QualifiedRng`], even when it
/// supplies a plausible assessment identifier and passes health tests.
///
/// ```compile_fail,E0277
/// use littlecore_rng::{AssessedEntropy, HmacDrbg, QualifiedDrbg, QualifiedRng, RngError};
/// struct Unreviewed;
/// impl AssessedEntropy for Unreviewed {
///     const MIN_ENTROPY_MILLIBITS: u32 = 1000;
///     const APT_CUTOFF: u16 = 410;
///     const ASSESSMENT_ID: &'static str = "unreviewed";
///     fn sample(&mut self) -> Result<u8, RngError> { Ok(0) }
/// }
/// fn needs_qualified<R: QualifiedRng>(_: R) {}
/// let rng = QualifiedDrbg::instantiate(Unreviewed, HmacDrbg::new(), b"");
/// needs_qualified(rng.unwrap());
/// ```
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
    /// samples and instantiate the DRBG from `D::INSTANTIATE_BLOCKS`
    /// conditioned blocks (entropy input and nonce, SP 800-90A §8.6.7).
    pub fn instantiate(source: E, drbg: D, personalization: &[u8]) -> Result<Self, RngError> {
        let rct = RepetitionCountTest::new(E::MIN_ENTROPY_MILLIBITS)
            .map_err(|_| RngError::InvalidAssessment)?;
        if E::ASSESSMENT_ID.is_empty() || (E::BINARY && E::MIN_ENTROPY_MILLIBITS > 1000) {
            return Err(RngError::InvalidAssessment);
        }
        let window = if E::BINARY { health::APT_WINDOW_BINARY } else { health::APT_WINDOW };
        let apt = AdaptiveProportionTest::with_window(E::APT_CUTOFF, window)
            .map_err(|_| RngError::InvalidAssessment)?;
        let mut this = Self { source, drbg, rct, apt, generates: 0, state: DrbgState::Uninstantiated };
        this.startup_tests()?;
        this.seed(D::INSTANTIATE_BLOCKS, false, personalization)?;
        Ok(this)
    }

    fn startup_tests(&mut self) -> Result<(), RngError> {
        // Complete, fresh RCT/APT windows for startup or on-demand testing.
        // Preserve the continuous test stream across the on-demand call.
        let mut rct = Zeroizing::new(self.rct.fresh());
        let mut apt = Zeroizing::new(self.apt.fresh());
        for _ in 0..health::STARTUP_SAMPLES {
            let sample = self.health_sample()?;
            if rct.feed(sample).is_err() || apt.feed(sample).is_err() {
                self.fail();
                return Err(RngError::HealthTestFailed);
            }
        }
        Ok(())
    }

    /// Rerun the startup health tests on 1024 consecutive samples and discard
    /// them. A failure wipes the DRBG and aborts further use of this instance.
    pub fn health_test(&mut self) -> Result<(), RngError> {
        self.check_ready()?;
        self.startup_tests()
    }

    /// Reseed from fresh assessed entropy immediately before generating.
    /// Normal [`Randomness::try_fill`] calls reseed only at the configured interval.
    pub fn try_fill_with_prediction_resistance(&mut self, out: &mut [u8]) -> Result<(), RngError> {
        self.check_request(out)?;
        self.seed(D::RESEED_BLOCKS, true, &[])?;
        self.generate(out)
    }

    fn health_sample(&mut self) -> Result<u8, RngError> {
        let s = match self.source.sample() {
            Ok(s) => s,
            Err(e) => {
                self.fail();
                return Err(e);
            }
        };
        if (E::BINARY && s > 1) || self.rct.feed(s).is_err() || self.apt.feed(s).is_err() {
            self.fail();
            return Err(RngError::HealthTestFailed);
        }
        Ok(s)
    }

    fn fail(&mut self) {
        self.state = DrbgState::Failed;
        self.generates = 0;
        self.drbg.zeroize();
        self.rct.zeroize();
        self.apt.zeroize();
    }

    fn seed(&mut self, blocks: u32, reseed: bool, personalization: &[u8]) -> Result<(), RngError> {
        let samples = health::samples_for_bits(D::BLOCK_INPUT_BITS, E::MIN_ENTROPY_MILLIBITS)
            .ok_or(RngError::InvalidAssessment)?;
        self.drbg.begin_seed(reseed);
        let mut chunk = Zeroizing::new([0u8; SEED_CHUNK]);
        for _ in 0..blocks {
            let mut left = samples;
            while left > 0 {
                let n = left.min(SEED_CHUNK as u32) as usize;
                for slot in chunk.iter_mut().take(n) {
                    *slot = self.health_sample()?;
                }
                self.drbg.absorb(chunk.get(..n).unwrap_or(&[]));
                left = left.saturating_sub(n as u32);
            }
            self.drbg.end_block();
        }
        drop(chunk);
        if let Err(e) = self.drbg.end_seed(personalization) {
            self.fail();
            return Err(e);
        }
        self.generates = 0;
        self.state = DrbgState::Ready;
        Ok(())
    }

    /// The assessment record identifier of the underlying source.
    pub const fn assessment_id(&self) -> &'static str {
        E::ASSESSMENT_ID
    }
    fn check_ready(&self) -> Result<(), RngError> {
        match self.state {
            DrbgState::Ready => Ok(()),
            DrbgState::Failed => Err(RngError::HealthTestFailed),
            DrbgState::Uninstantiated => Err(RngError::NotInstantiated),
        }
    }

    fn check_request(&self, out: &[u8]) -> Result<(), RngError> {
        self.check_ready()?;
        if out.len() > D::MAX_REQUEST_BYTES {
            return Err(RngError::RequestTooLarge);
        }
        Ok(())
    }

    fn generate(&mut self, out: &mut [u8]) -> Result<(), RngError> {
        if let Err(e) = self.drbg.generate(out) {
            out.zeroize();
            self.fail();
            return Err(e);
        }
        self.generates = self.generates.saturating_add(1);
        Ok(())
    }
}

impl<E: AssessedEntropy, D: Drbg> Randomness for QualifiedDrbg<E, D> {
    fn try_fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
        self.check_request(out)?;
        if self.generates >= D::RESEED_INTERVAL {
            self.seed(D::RESEED_BLOCKS, true, &[])?;
        }
        self.generate(out)
    }
}

impl<E: AssessedEntropy + sealed::ProductEntropy, D: Drbg> sealed::Sealed for QualifiedDrbg<E, D> {}
impl<E: AssessedEntropy + sealed::ProductEntropy, D: Drbg> QualifiedRng for QualifiedDrbg<E, D> {}

impl<E: AssessedEntropy, D: Drbg> Drop for QualifiedDrbg<E, D> {
    fn drop(&mut self) {
        self.fail();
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
        const MAX_REQUEST_BYTES: usize = MAX_REQUEST_BYTES;
        const BLOCK_INPUT_BITS: u32 = 64;
        const INSTANTIATE_BLOCKS: u32 = 3;
        const RESEED_BLOCKS: u32 = 2;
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
        fn end_block(&mut self) {}
        fn end_seed(&mut self, _: &[u8]) -> Result<(), RngError> {
            Ok(())
        }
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
        // 3 blocks of 64 assessed bits at 1 bit/sample.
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

    struct FaultSource {
        reads: u32,
        fault_at: u32,
        stuck: bool,
    }
    impl AssessedEntropy for FaultSource {
        const MIN_ENTROPY_MILLIBITS: u32 = 1000;
        const APT_CUTOFF: u16 = 600;
        const ASSESSMENT_ID: &'static str = "test-only injected fault";
        const BINARY: bool = true;
        fn sample(&mut self) -> Result<u8, RngError> {
            self.reads += 1;
            if self.reads >= self.fault_at {
                return if self.stuck { Ok(0) } else { Err(RngError::SourceUnavailable) };
            }
            Ok((self.reads % 2) as u8)
        }
    }

    #[test]
    fn on_demand_test_discards_samples_and_latches_health_failure() {
        let source = FaultSource { reads: 0, fault_at: u32::MAX, stuck: true };
        let mut g = QualifiedDrbg::instantiate(source, StateProbe::default(), b"").unwrap();
        let reads = g.source.reads;
        g.health_test().unwrap();
        assert_eq!(g.source.reads - reads, health::STARTUP_SAMPLES);
        assert_eq!(g.drbg.absorbed, 192);
        g.source.fault_at = g.source.reads + 1;
        assert_eq!(g.health_test(), Err(RngError::HealthTestFailed));
        assert!(g.drbg.zeroized);
        let mut out = [0x5a; 32];
        assert_eq!(g.try_fill(&mut out), Err(RngError::HealthTestFailed));
        assert_eq!(g.try_fill_with_prediction_resistance(&mut out), Err(RngError::HealthTestFailed));
        assert_eq!(out, [0x5a; 32]);
    }

    #[test]
    fn prediction_resistance_reseeds_each_time_and_fails_closed_on_source_error() {
        let source = FaultSource { reads: 0, fault_at: u32::MAX, stuck: false };
        let mut g = QualifiedDrbg::instantiate(source, StateProbe::default(), b"").unwrap();
        let mut out = [0; 32];
        g.try_fill(&mut out).unwrap();
        assert_eq!(g.drbg.reseeds, 0);
        for _ in 0..2 {
            g.try_fill_with_prediction_resistance(&mut out).unwrap();
        }
        assert_eq!(g.drbg.reseeds, 2);
        assert_eq!(g.generates, 1);
        g.source.fault_at = g.source.reads + 5;
        out.fill(0x5a);
        assert_eq!(g.try_fill_with_prediction_resistance(&mut out), Err(RngError::SourceUnavailable));
        assert_eq!(out, [0x5a; 32]);
        assert!(g.drbg.zeroized);
        assert_eq!(g.try_fill(&mut out), Err(RngError::HealthTestFailed));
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

    /// Binary source declared with more than 1 bit per sample.
    struct OverclaimedBit(u8);
    impl AssessedEntropy for OverclaimedBit {
        const MIN_ENTROPY_MILLIBITS: u32 = 1001;
        const APT_CUTOFF: u16 = 600;
        const ASSESSMENT_ID: &'static str = "none";
        const BINARY: bool = true;
        fn sample(&mut self) -> Result<u8, RngError> {
            self.0 ^= 1;
            Ok(self.0)
        }
    }

    /// Binary source that emits a non-binary value after a while.
    struct LeakyBit(u32);
    impl AssessedEntropy for LeakyBit {
        const MIN_ENTROPY_MILLIBITS: u32 = 900;
        const APT_CUTOFF: u16 = 600;
        const ASSESSMENT_ID: &'static str = "test-only";
        const BINARY: bool = true;
        fn sample(&mut self) -> Result<u8, RngError> {
            self.0 += 1;
            Ok(if self.0 == 900 { 2 } else { (self.0 % 2) as u8 })
        }
    }

    #[test]
    fn binary_sources_are_bounded_and_checked() {
        let err = QualifiedDrbg::instantiate(OverclaimedBit(0), StateProbe::default(), b"").err();
        assert_eq!(err, Some(RngError::InvalidAssessment));
        let err = QualifiedDrbg::instantiate(LeakyBit(0), StateProbe::default(), b"").err();
        assert_eq!(err, Some(RngError::HealthTestFailed));
        // A cutoff valid only for the binary window is accepted for binary.
        struct Bit(u8);
        impl AssessedEntropy for Bit {
            const MIN_ENTROPY_MILLIBITS: u32 = 900;
            const APT_CUTOFF: u16 = 600;
            const ASSESSMENT_ID: &'static str = "test-only";
            const BINARY: bool = true;
            fn sample(&mut self) -> Result<u8, RngError> {
                self.0 ^= 1;
                Ok(self.0)
            }
        }
        assert!(QualifiedDrbg::instantiate(Bit(0), StateProbe::default(), b"").is_ok());
    }

    #[test]
    fn zero_entropy_declaration_is_rejected() {
        let err = QualifiedDrbg::instantiate(Bogus, StateProbe::default(), b"").err();
        assert_eq!(err, Some(RngError::InvalidAssessment));
    }
}
