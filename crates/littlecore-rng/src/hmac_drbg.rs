//! HMAC_DRBG with SHA-256 (NIST SP 800-90A Rev. 1 §10.1.2) and SHA-256
//! Hash_df conditioning of raw entropy (SP 800-90B §3.1.5.1.1).
//!
//! R8: the primitives are RustCrypto's (`hmac` 0.13 `Hmac<Sha256>`, `sha2`
//! 0.11 `Sha256`, exact versions pinned). Only the SP 800-90A mechanism —
//! the Update / Instantiate / Reseed / Generate composition of HMAC calls —
//! is written here, because RustCrypto ships no public DRBG (the HMAC_DRBG in
//! `rfc6979` 0.6 is crate-private; RustCrypto/CSRNGs#7 tracks extracting it).
//! The mechanism is checked against the NIST CAVP HMAC_DRBG SHA-256 vectors
//! (no reseed, reseed, prediction resistance; with and without
//! personalization and additional input) in this module's tests.
//!
//! Seeding. Raw samples are absorbed into Hash_df with SHA-256; each
//! conditioned block is closed after the caller has absorbed
//! [`HmacDrbg::BLOCK_INPUT_BITS`] (= 256 + 64) bits of *assessed* min-entropy,
//! so each 256-bit block is credited with full entropy (SP 800-90B
//! §3.1.5.1.2, SP 800-90C §3.2.2.2: `h_in ≥ n_out + 64`). Instantiate uses two
//! blocks (entropy input and nonce, 512 bits ≥ 1.5 × 256), reseed one block
//! (256 bits ≥ the 256-bit security strength).

#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::{Drbg, RngError, sealed};

const OUT: usize = 32;
// Hash_df input prefix: counter 1 followed by 256 as a big-endian u32.
const HASH_DF_PREFIX: [u8; 5] = [1, 0, 0, 1, 0];

/// Largest single request, SP 800-90A Table 2 (2^19 bits).
pub const MAX_REQUEST_BYTES: usize = 1 << 16;

/// HMAC_DRBG (SHA-256) internal state and Update function. Every HMAC key
/// is the 32-byte `K` zero-padded to the 64-byte block, which is what HMAC
/// does with a short key; this makes key setup infallible.
#[cfg_attr(test, derive(Clone))]
pub(crate) struct Mechanism {
    k: [u8; OUT],
    v: [u8; OUT],
    /// SP 800-90A `reseed_counter`: 1 after (re)seeding.
    reseed_counter: u64,
}

impl Mechanism {
    fn mac(&self) -> Hmac<Sha256> {
        let mut key = hmac::digest::Key::<Hmac<Sha256>>::default();
        for (d, s) in key.iter_mut().zip(self.k.iter()) {
            *d = *s;
        }
        let mac = <Hmac<Sha256> as KeyInit>::new(&key);
        key.as_mut_slice().zeroize();
        mac
    }

    #[inline(never)]
    fn finish_mac(mac: Hmac<Sha256>, destination: &mut [u8; OUT]) {
        let mut output = mac.finalize().into_bytes();
        destination.copy_from_slice(output.as_slice());
        output.as_mut_slice().zeroize();
    }

    /// `V = HMAC(K, V)` with `keyed` = HMAC keyed with the current `K`.
    ///
    /// LN5: callers key HMAC once per `K` and clone the keyed state for each
    /// use (the clone carries the inner and outer pads already compressed),
    /// instead of keying again: two SHA-256 blocks less per HMAC.
    fn update_v(&mut self, keyed: &Hmac<Sha256>) {
        let mut mac = keyed.clone();
        mac.update(&self.v);
        Self::finish_mac(mac, &mut self.v);
    }

    /// HMAC_DRBG_Update (§10.1.2.2). `provided` is the concatenation of the
    /// slices; it is Null when its total length is zero.
    fn update(&mut self, provided: &[&[u8]]) {
        let null = provided.iter().all(|p| p.is_empty());
        for round in [0x00u8, 0x01] {
            if round == 0x01 && null {
                break;
            }
            let mut mac = self.mac();
            mac.update(&self.v);
            mac.update(&[round]);
            for p in provided {
                mac.update(p);
            }
            Self::finish_mac(mac, &mut self.k);
            let mut mac = self.mac();
            mac.update(&self.v);
            Self::finish_mac(mac, &mut self.v);
        }
    }

    /// HMAC_DRBG_Instantiate_algorithm (§10.1.2.3).
    fn instantiate_in_place(&mut self, entropy: &[u8], nonce: &[u8], personalization: &[u8]) {
        self.k.fill(0);
        self.v.fill(1);
        self.update(&[entropy, nonce, personalization]);
        self.reseed_counter = 1;
    }

    #[cfg(test)]
    pub(crate) fn instantiate(entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Self {
        let mut m = Self::empty();
        m.instantiate_in_place(entropy, nonce, personalization);
        m
    }

    const fn empty() -> Self {
        Self { k: [0; OUT], v: [0; OUT], reseed_counter: 0 }
    }

    /// HMAC_DRBG_Reseed_algorithm (§10.1.2.4).
    pub(crate) fn reseed(&mut self, entropy: &[u8], additional: &[u8]) {
        self.update(&[entropy, additional]);
        self.reseed_counter = 1;
    }

    /// HMAC_DRBG_Generate_algorithm (§10.1.2.5). Fails without output when
    /// a reseed is due (`reseed_counter > interval`) or the request exceeds
    /// [`MAX_REQUEST_BYTES`].
    pub(crate) fn generate(&mut self, out: &mut [u8], additional: &[u8], interval: u64) -> Result<(), RngError> {
        if self.reseed_counter > interval {
            return Err(RngError::ReseedRequired);
        }
        if out.len() > MAX_REQUEST_BYTES {
            return Err(RngError::RequestTooLarge);
        }
        if !additional.is_empty() {
            self.update(&[additional]);
        }
        {
            let keyed = self.mac();
            for chunk in out.chunks_mut(OUT) {
                self.update_v(&keyed);
                for (d, s) in chunk.iter_mut().zip(self.v.iter()) {
                    *d = *s;
                }
            }
        }
        self.update(&[additional]);
        self.reseed_counter = self.reseed_counter.saturating_add(1);
        Ok(())
    }

    fn zeroize(&mut self) {
        self.k.zeroize();
        self.v.zeroize();
        self.reseed_counter.zeroize();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Seeding {
    Idle,
    Instantiate,
    Reseed,
}

/// HMAC_DRBG (SHA-256), 256-bit security strength. The generator has no
/// entropy-source access. [`crate::QualifiedDrbg`] implements the policy for
/// health testing, regular reseeds and a reseed before each PR request.
///
/// State: 32-byte `K` and `V`, the first conditioned block used only
/// during instantiation, and the SHA-256 conditioning state. These fields
/// are wiped on [`Drbg::zeroize`] and on drop.
pub struct HmacDrbg {
    mech: Mechanism,
    conditioner: Sha256,
    first_block: [u8; OUT],
    closed: u8,
    seeding: Seeding,
    has_input: bool,
}

impl HmacDrbg {
    /// An unseeded generator. It produces nothing until
    /// [`crate::QualifiedDrbg::instantiate`] has seeded it.
    pub fn new() -> Self {
        Self { mech: Mechanism::empty(), conditioner: Sha256::new(), first_block: [0; OUT], closed: 0, seeding: Seeding::Idle, has_input: false }
    }

    fn wipe_seed_material(&mut self) {
        // Dropping the old hasher zeroizes its state (sha2 `zeroize`).
        self.conditioner = Sha256::new();
        self.first_block.zeroize();
        self.closed = 0;
        self.has_input = false;
    }

    const fn expected_blocks(&self) -> u8 {
        match self.seeding {
            Seeding::Instantiate => 2,
            Seeding::Reseed => 1,
            Seeding::Idle => 0,
        }
    }
}

#[inline(never)]
fn finish_hash_df(conditioner: &mut Sha256, destination: &mut [u8; OUT]) {
    let mut digest = core::mem::take(conditioner).finalize();
    destination.copy_from_slice(digest.as_slice());
    digest.as_mut_slice().zeroize();
}

impl Default for HmacDrbg {
    fn default() -> Self {
        Self::new()
    }
}

impl sealed::Sealed for HmacDrbg {}

impl Drbg for HmacDrbg {
    const SECURITY_STRENGTH_BITS: u32 = 256;
    /// Generate calls between reseeds. SP 800-90A allows 2^48; the
    /// LittleCore-Network reseed policy (README) is 2^16.
    const RESEED_INTERVAL: u64 = 1 << 16;
    const MAX_REQUEST_BYTES: usize = MAX_REQUEST_BYTES;
    const BLOCK_INPUT_BITS: u32 = 256 + 64;
    const INSTANTIATE_BLOCKS: u32 = 2;
    const RESEED_BLOCKS: u32 = 1;

    fn begin_seed(&mut self, reseed: bool) {
        self.wipe_seed_material();
        if !reseed {
            self.mech.zeroize();
        }
        self.seeding = if reseed { Seeding::Reseed } else { Seeding::Instantiate };
    }

    fn absorb(&mut self, entropy: &[u8]) {
        if self.seeding != Seeding::Idle && !entropy.is_empty() {
            if self.closed >= self.expected_blocks() {
                self.zeroize();
                return;
            }
            if !self.has_input {
                self.conditioner.update(HASH_DF_PREFIX);
                self.has_input = true;
            }
            self.conditioner.update(entropy);
        }
    }

    fn end_block(&mut self) {
        if self.seeding == Seeding::Idle {
            return;
        }
        // Keep the last block in the hash state until end_seed, where it can
        // be finalized into a short-lived, explicitly erased buffer.
        if !self.has_input || self.closed >= self.expected_blocks() {
            self.zeroize();
            return;
        }
        self.closed = self.closed.saturating_add(1);
        if self.closed < self.expected_blocks() {
            finish_hash_df(&mut self.conditioner, &mut self.first_block);
        }
        self.has_input = false;
    }

    fn end_seed(&mut self, personalization: &[u8]) -> Result<(), RngError> {
        // SP 800-90A Table 2: at most 2^35 bits (2^32 bytes).
        if personalization.len() as u64 > 1 << 32 {
            self.zeroize();
            return Err(RngError::RequestTooLarge);
        }
        let seeding = self.seeding;
        if self.closed != self.expected_blocks() || seeding == Seeding::Idle
            || (seeding == Seeding::Reseed && self.mech.reseed_counter == 0)
        {
            self.zeroize();
            return Err(RngError::NotInstantiated);
        }
        let mut last_block = zeroize::Zeroizing::new([0; OUT]);
        finish_hash_df(&mut self.conditioner, &mut last_block);
        if seeding == Seeding::Instantiate {
            self.mech.instantiate_in_place(&self.first_block, &*last_block, personalization);
        } else {
            self.mech.reseed(&*last_block, personalization);
        }
        self.seeding = Seeding::Idle;
        self.wipe_seed_material();
        Ok(())
    }

    fn generate(&mut self, out: &mut [u8]) -> Result<(), RngError> {
        if self.seeding != Seeding::Idle || self.mech.reseed_counter == 0 {
            return Err(RngError::NotInstantiated);
        }
        self.mech.generate(out, &[], Self::RESEED_INTERVAL)
    }

    fn zeroize(&mut self) {
        self.mech.zeroize();
        self.seeding = Seeding::Idle;
        self.wipe_seed_material();
    }
}

impl Drop for HmacDrbg {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod speed {
    extern crate std;
    use super::*;

    /// `cargo test --release -p littlecore-rng drbg_speed -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn drbg_speed() {
        let mut m = Mechanism::instantiate(&[7u8; 48], &[1u8; 16], b"speed");
        let mut out = [0u8; 1024];
        for round in 0..3 {
            let t = std::time::Instant::now();
            for _ in 0..2_000 {
                m.reseed_counter = 1;
                m.generate(core::hint::black_box(&mut out), &[], 1 << 20).unwrap();
            }
            let e = t.elapsed();
            let t = std::time::Instant::now();
            for _ in 0..20_000 {
                m.reseed_counter = 1;
                m.generate(core::hint::black_box(&mut out[..32]), &[], 1 << 20).unwrap();
            }
            let s = t.elapsed();
            std::println!("round {round}: 1 KiB requests {:.1} ns/B; 32 B requests {:.0} ns/request", e.as_nanos() as f64 / 2_048_000.0, s.as_nanos() as f64 / 20_000.0);
        }
    }
}
