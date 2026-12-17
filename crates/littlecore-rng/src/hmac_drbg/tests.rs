//! NIST CAVP HMAC_DRBG (SHA-256) known-answer tests and seeding-protocol
//! tests. Vectors: `tests/data/HMAC_DRBG-SHA256-*.rsp`, the SHA-256 groups of
//! the CAVP `drbgtestvectors.zip` files (provenance in `tests/data/README.md`).

#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use super::*;
use crate::{AssessedEntropy, QualifiedDrbg, Randomness};
use nist_drbg_rs::{Drbg as ReferenceDrbg, HmacSha256Drbg, Policy};

const NO_RESEED: &str = include_str!("../../tests/data/HMAC_DRBG-SHA256-no_reseed.rsp");
const PR_FALSE: &str = include_str!("../../tests/data/HMAC_DRBG-SHA256-pr_false.rsp");
const PR_TRUE: &str = include_str!("../../tests/data/HMAC_DRBG-SHA256-pr_true.rsp");

/// Fixed-capacity hex field (CAVP fields are at most 1024 bits).
#[derive(Clone, Copy)]
struct Field {
    buf: [u8; 128],
    len: usize,
}

impl Field {
    fn parse(hex: &str) -> Self {
        let hex = hex.trim().as_bytes();
        assert!(hex.len().is_multiple_of(2) && hex.len() / 2 <= 128, "bad field length");
        let mut f = Field { buf: [0; 128], len: hex.len() / 2 };
        let nib = |c: u8| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("bad hex digit"),
        };
        for i in 0..f.len {
            f.buf[i] = nib(hex[2 * i]) << 4 | nib(hex[2 * i + 1]);
        }
        f
    }
    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Run every vector of one file. The file's field order is the operation
/// order: instantiate after `PersonalizationString`, reseed after
/// `AdditionalInputReseed`, a prediction-resistance reseed (with the pending
/// additional input, then a Null-input generate) at each `EntropyInputPR`,
/// and a generate for each other `AdditionalInput`. The second generate's
/// output must equal `ReturnedBits`. Returns the number of vectors checked.
fn run_file(text: &str) -> usize {
    let mut checked = 0;
    let mut returned_len = 0usize;
    let mut entropy = None;
    let mut nonce = None;
    let mut reseed_entropy = None;
    let mut pending: Option<Field> = None;
    let mut m: Option<Mechanism> = None;
    let mut reference: Option<HmacSha256Drbg> = None;
    let mut out = [0u8; 128];
    let mut count = "";
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("[ReturnedBitsLen = ").and_then(|v| v.strip_suffix(']')) {
            returned_len = v.parse::<usize>().unwrap() / 8;
            assert!(returned_len <= out.len());
            continue;
        }
        let Some((key, value)) = line.split_once(" = ").or_else(|| line.strip_suffix(" =").map(|k| (k, ""))) else {
            continue;
        };
        let generate = |m: &mut Option<Mechanism>, reference: &mut Option<HmacSha256Drbg>, addin: &[u8], out: &mut [u8; 128]| {
            let mut other = [0u8; 128];
            m.as_mut().unwrap().generate(&mut out[..returned_len], addin, 1 << 48).unwrap();
            reference.as_mut().unwrap().generate_ctx(&mut other[..returned_len], addin).unwrap();
            assert_eq!(out[..returned_len], other[..returned_len]);
        };
        match key {
            "COUNT" => {
                count = value;
                m = None;
                reference = None;
                pending = None;
            }
            "EntropyInput" => entropy = Some(Field::parse(value)),
            "Nonce" => nonce = Some(Field::parse(value)),
            "PersonalizationString" => {
                let p = Field::parse(value);
                let entropy = entropy.as_ref().unwrap().bytes();
                let nonce = nonce.as_ref().unwrap().bytes();
                m = Some(Mechanism::instantiate(entropy, nonce, p.bytes()));
                reference = Some(HmacSha256Drbg::new(entropy, nonce, p.bytes(), Policy::default()).unwrap());
            }
            "EntropyInputReseed" => reseed_entropy = Some(Field::parse(value)),
            "AdditionalInputReseed" => {
                let a = Field::parse(value);
                let entropy = reseed_entropy.as_ref().unwrap().bytes();
                m.as_mut().unwrap().reseed(entropy, a.bytes());
                reference.as_mut().unwrap().reseed_ctx(entropy, a.bytes()).unwrap();
            }
            "AdditionalInput" => {
                if let Some(a) = pending.take() {
                    generate(&mut m, &mut reference, a.bytes(), &mut out);
                }
                pending = Some(Field::parse(value));
            }
            "EntropyInputPR" => {
                let e = Field::parse(value);
                let a = pending.take().unwrap();
                m.as_mut().unwrap().reseed(e.bytes(), a.bytes());
                reference.as_mut().unwrap().reseed_ctx(e.bytes(), a.bytes()).unwrap();
                generate(&mut m, &mut reference, &[], &mut out);
            }
            "ReturnedBits" => {
                if let Some(a) = pending.take() {
                    generate(&mut m, &mut reference, a.bytes(), &mut out);
                }
                let expected = Field::parse(value);
                assert_eq!(&out[..returned_len], expected.bytes(), "COUNT = {count}");
                checked += 1;
            }
            _ => {}
        }
    }
    checked
}

#[test]
fn cavp_no_reseed() {
    assert_eq!(run_file(NO_RESEED), 240);
}

#[test]
fn cavp_reseed() {
    assert_eq!(run_file(PR_FALSE), 240);
}

#[test]
fn cavp_prediction_resistance() {
    assert_eq!(run_file(PR_TRUE), 240);
}

#[test]
fn python_reference_transcripts() {
    assert_eq!(run_file(include_str!("../../tests/data/python-reference.rsp")), 20);
}

#[test]
fn deterministic_stateful_differential_fuzz() {
    let mut generator = crate::test::DeterministicRng::from_seed(0x933b_fab3);
    let mut input = [0; 96];
    let mut left = [0; 257];
    let mut right = [0; 257];
    for case in 0..128 {
        generator.try_fill(&mut input).unwrap();
        let (entropy, nonce, personalization) = (&input[..32], &input[32..48], &input[48..]);
        let mut ours = Mechanism::instantiate(entropy, nonce, personalization);
        let mut upstream = HmacSha256Drbg::new(entropy, nonce, personalization, Policy::default()).unwrap();
        for step in 0..64 {
            generator.try_fill(&mut input).unwrap();
            let add_len = usize::from(input[0]) % (input.len() - 32);
            let additional = &input[32..32 + add_len];
            if input[1] % 5 == 0 {
                ours.reseed(&input[..32], additional);
                upstream.reseed_ctx(&input[..32], additional).unwrap();
            }
            let len = usize::from(input[2]);
            ours.generate(&mut left[..len], additional, 1 << 48).unwrap();
            upstream.generate_ctx(&mut right[..len], additional).unwrap();
            assert_eq!(left[..len], right[..len], "case {case}, step {step}");
        }
    }
}

#[test]
fn generate_enforces_interval_and_request_limit() {
    let mut m = Mechanism::instantiate(&[1; 32], &[2; 16], &[]);
    let mut out = [0u8; 8];
    m.generate(&mut out, &[], 2).unwrap();
    m.generate(&mut out, &[], 2).unwrap();
    assert_eq!(m.generate(&mut out, &[], 2), Err(RngError::ReseedRequired));
    m.reseed(&[3; 32], &[]);
    m.generate(&mut out, &[], 2).unwrap();
    let mut big = [0u8; MAX_REQUEST_BYTES + 1];
    let before = m.clone();
    big.fill(0xa5);
    assert_eq!(m.generate(&mut big, &[], 2), Err(RngError::RequestTooLarge));
    assert_eq!((m.k, m.v, m.reseed_counter), (before.k, before.v, before.reseed_counter));
    assert!(big.iter().all(|&b| b == 0xa5));
    m.generate(&mut big[..MAX_REQUEST_BYTES], &[], 2).unwrap();
    m.reseed_counter = 1 << 48;
    m.generate(&mut out, &[], 1 << 48).unwrap();
    assert_eq!(m.generate(&mut out, &[], 1 << 48), Err(RngError::ReseedRequired));
}

fn seed(d: &mut HmacDrbg, reseed: bool, blocks: usize, input: u8) -> Result<(), RngError> {
    d.begin_seed(reseed);
    for b in 0..blocks {
        d.absorb(&[input, b as u8]);
        d.end_block();
    }
    d.end_seed(b"")
}

#[test]
fn seeding_protocol_misuse_is_rejected_and_wipes_state() {
    let mut out = [0u8; 4];
    let mut d = HmacDrbg::new();
    assert_eq!(d.generate(&mut out), Err(RngError::NotInstantiated));
    // Reseed without an instance.
    assert_eq!(seed(&mut d, true, 1, 0), Err(RngError::NotInstantiated));
    // Wrong block counts.
    assert_eq!(seed(&mut d, false, 1, 0), Err(RngError::NotInstantiated));
    assert_eq!(seed(&mut d, false, 3, 0), Err(RngError::NotInstantiated));
    seed(&mut d, false, 2, 0).unwrap();
    d.generate(&mut out).unwrap();
    assert_eq!(seed(&mut d, true, 2, 0), Err(RngError::NotInstantiated));
    assert_eq!(d.generate(&mut out), Err(RngError::NotInstantiated), "failed reseed must wipe the instance");
    // Generate in the middle of seeding.
    seed(&mut d, false, 2, 0).unwrap();
    d.begin_seed(true);
    assert_eq!(d.generate(&mut out), Err(RngError::NotInstantiated));
    d.end_block(); // Empty block cannot stand in for fresh input.
    assert_eq!(d.end_seed(&[]), Err(RngError::NotInstantiated));
    assert_eq!((d.mech.k, d.mech.v, d.mech.reseed_counter), ([0; 32], [0; 32], 0));
    assert_eq!(d.first_block, [0; 32]);
}

#[test]
fn seeding_is_hash_df_then_hmac_drbg() {
    let mut d = HmacDrbg::new();
    seed(&mut d, false, 2, 9).unwrap();
    let b0: [u8; 32] = Sha256::digest([1, 0, 0, 1, 0, 9, 0]).into();
    let b1: [u8; 32] = Sha256::digest([1, 0, 0, 1, 0, 9, 1]).into();
    let mut m = Mechanism::instantiate(&b0, &b1, b"");
    let (mut x, mut y) = ([0u8; 48], [0u8; 48]);
    d.generate(&mut x).unwrap();
    m.generate(&mut y, &[], u64::MAX).unwrap();
    assert_eq!(x, y);
    seed(&mut d, true, 1, 7).unwrap();
    m.reseed(&<[u8; 32]>::from(Sha256::digest([1, 0, 0, 1, 0, 7, 0])), b"");
    d.generate(&mut x).unwrap();
    m.generate(&mut y, &[], u64::MAX).unwrap();
    assert_eq!(x, y);
}

/// Deterministic stand-in source, cfg(test) only: passes the health tests.
struct Ramp(u8);
impl AssessedEntropy for Ramp {
    const MIN_ENTROPY_MILLIBITS: u32 = 8000;
    const APT_CUTOFF: u16 = 13;
    const ASSESSMENT_ID: &'static str = "test-only ramp";
    fn sample(&mut self) -> Result<u8, RngError> {
        self.0 = self.0.wrapping_add(1);
        Ok(self.0)
    }
}

#[test]
fn qualified_drbg_over_hmac_drbg_matches_manual_composition() {
    let mut g = QualifiedDrbg::instantiate(Ramp(0), HmacDrbg::new(), b"device-7").unwrap();
    // 1024 startup samples are discarded; each block then takes 320 bits at
    // 8 bits/sample = 40 samples.
    let block = |first: u32| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([1, 0, 0, 1, 0]);
        for i in first..first + 40 {
            h.update([(i % 256) as u8]);
        }
        h.finalize().into()
    };
    let mut m = Mechanism::instantiate(&block(1025), &block(1065), b"device-7");
    let (mut x, mut y) = ([0u8; 32], [0u8; 32]);
    g.try_fill(&mut x).unwrap();
    m.generate(&mut y, &[], u64::MAX).unwrap();
    assert_eq!(x, y);
}

#[test]
fn qualified_drbg_rejects_oversized_requests_without_failing() {
    let mut g = QualifiedDrbg::instantiate(Ramp(0), HmacDrbg::new(), b"").unwrap();
    let mut big = [0u8; MAX_REQUEST_BYTES + 1];
    assert_eq!(g.try_fill(&mut big), Err(RngError::RequestTooLarge));
    g.try_fill(&mut big[..16]).unwrap();
}
