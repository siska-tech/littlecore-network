//! TB1 SMP: the cryptographic toolbox against the specification's sample
//! data, complete pairings between two in-memory peers for every method,
//! failure and hardening cases, and bond storage.
//!
//! Vectors: Bluetooth Core Specification Vol 3 Part H Appendix D (f4 D.2,
//! f5 D.3, f6 D.4, g2 D.5, ah D.7) and Vol 2 Part G §7.1.2 (P-256 data
//! sets 1 and 2), as transcribed in trouble-host 0.6.0
//! `security_manager/crypto.rs` tests (Apache-2.0 OR MIT); the RPA case is
//! that file's `rpa_test`.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::type_complexity)]

use proptest::prelude::*;
use std::{string::String, vec, vec::Vec};
use tinyble::bond::{self, Bond, BondStore, RECORD, StoreError};
use tinyble::crypto::{self, B16, B32, DEBUG_PUBLIC_KEY, KeyError, KeyPair, Point};
use tinyble::smp::{Action, Addr, IoCap, Keys, Method, Pairing, Policy, Rng, code, reason};

fn h16(s: &str) -> B16 {
    let s: String = s.chars().filter(|c| !c.is_whitespace() && *c != '_').collect();
    let mut o = [0u8; 16];
    for (i, b) in o.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    o
}

fn h32(s: &str) -> B32 {
    let s: String = s.chars().filter(|c| !c.is_whitespace() && *c != '_').collect();
    let mut o = [0u8; 32];
    o[..16].copy_from_slice(&h16(&s[..32]));
    o[16..].copy_from_slice(&h16(&s[32..]));
    o
}

const PKAX: &str = "20b003d2 f297be2c 5e2c83a7 e9f9a5b9 eff49111 acf4fddb cc030148 0e359de6";
const PKBX: &str = "55188b3d 32f6bb9a 900afcfb eed4e72a 59cb9ac2 f19d7cfb 6b4fdd49 f47fc5fd";
const N1: &str = "d5cb8454 d177733e ffffb2ec 712baeab";
const N2: &str = "a6e8e7cc 25a75f6e 216583f7 ff3dc4cf";
const DHKEY: &str = "ec0234a3 57c8ad05 341010a6 0a397d9b 99796b13 b4f866f1 868d34f3 73bfa698";
const A1: [u8; 7] = [0x00, 0x56, 0x12, 0x37, 0x37, 0xbf, 0xce];
const A2: [u8; 7] = [0x00, 0xa7, 0x13, 0x70, 0x2d, 0xcf, 0xc1];

#[test]
fn toolbox_matches_specification_sample_data() {
    assert_eq!(crypto::f4(&h32(PKAX), &h32(PKBX), &h16(N1), 0), h16("f2c916f1 07a9bd1c f1eda1be a974872d"));
    let (mac, ltk) = crypto::f5(&h32(DHKEY), &h16(N1), &h16(N2), &A1, &A2);
    assert_eq!(mac, h16("2965f176 a1084a02 fd3f6a20 ce636e20"));
    assert_eq!(ltk, h16("69867911 69d7cd23 980522b5 94750a38"));
    let r = h16("12a3343b b453bb54 08da42d2 0c2d0fc8");
    assert_eq!(crypto::f6(&mac, &h16(N1), &h16(N2), &r, &[0x01, 0x01, 0x02], &A1, &A2), h16("e3c47398 9cd0e8c5 d26c0b09 da958f61"));
    assert_eq!(crypto::g2(&h32(PKAX), &h32(PKBX), &h16(N1), &h16(N2)), 0x2f9e_d5ba % 1_000_000);
    assert_eq!(crypto::ah(&h16("ec0234a3 57c8ad05 341010a6 0a397d9b"), [0x70, 0x81, 0x94]), [0x0d, 0xfb, 0xaa]);
    assert!(crypto::resolves(&h16("8b3958c1 58ed6446 7bd27bc9 0d3cf54d"), &[0x92, 0xF2, 0x8F, 0x84, 0x72, 0x4F]));
    assert!(!crypto::resolves(&h16("8b3958c1 58ed6446 7bd27bc9 0d3cf54e"), &[0x92, 0xF2, 0x8F, 0x84, 0x72, 0x4F]));
}

#[test]
fn p256_data_sets() {
    // Data set 1 (private key A is the debug key).
    let a = KeyPair::from_seed(&h32("3f49f6d4 a3c55f38 74c9b3e3 d2103f50 4aff607b eb40b799 5899b8a6 cd3c1abd")).unwrap();
    let b = KeyPair::from_seed(&h32(PKBX)).unwrap();
    assert_eq!(a.public, DEBUG_PUBLIC_KEY);
    assert_eq!(b.public, Point { x: h32("1ea1f0f0 1faf1d96 09592284 f19e4c00 47b58afd 8615a69f 559077b2 2faaa190"), y: h32("4c55f33e 429dad37 7356703a 9ab85160 472d1130 e28e3676 5f89aff9 15b1214a") });
    assert_eq!(a.dh_key(&b.public, false).unwrap(), h32(DHKEY));
    assert_eq!(b.dh_key(&a.public, true).unwrap(), h32(DHKEY));
    assert_eq!(b.dh_key(&a.public, false), Err(KeyError::DebugKey));
    assert_eq!(b.dh_key(&b.public, true), Err(KeyError::Reflected));
    // Data set 2.
    let a = KeyPair::from_seed(&h32("06a51669 3c9aa31a 6084545d 0c5db641 b48572b9 7203ddff b7ac73f7 d0457663")).unwrap();
    let b = KeyPair::from_seed(&h32("529aa067 0d72cd64 97502ed4 73502b03 7e8803b5 c60829a5 a3caa219 505530ba")).unwrap();
    assert_eq!(a.public.x, h32("2c31a47b 5779809e f44cb5ea af5c3e43 d5f8faad 4a8794cb 987e9b03 745c78dd"));
    assert_eq!(b.public.y, h32("0201d048 bcbbd899 eeefc424 164e33c2 01c2b010 ca6b4d43 a8a155ca d8ecb279"));
    let dh = h32("ab85843a 2f6d883f 62e5684b 38e30733 5fe6e194 5ecd1960 4105c6f2 3221eb69");
    assert_eq!(a.dh_key(&b.public, false).unwrap(), dh);
    assert_eq!(b.dh_key(&a.public, false).unwrap(), dh);
    // Off-curve and identity points are rejected; zero / ≥ n seeds too.
    let mut bad = b.public;
    bad.y[31] ^= 1;
    assert_eq!(a.dh_key(&bad, false), Err(KeyError::NotOnCurve));
    assert_eq!(a.dh_key(&Point { x: [0; 32], y: [0; 32] }, false), Err(KeyError::NotOnCurve));
    assert!(KeyPair::from_seed(&[0; 32]).is_err());
    assert!(KeyPair::from_seed(&[0xFF; 32]).is_err());
}

/// Deterministic test generator (xorshift64*); never use outside tests.
struct TestRng(u64, bool);

impl Rng for TestRng {
    fn fill(&mut self, buf: &mut [u8]) -> bool {
        if self.1 {
            return false;
        }
        for b in buf {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
        true
    }
}

const CENTRAL: Addr = Addr { kind: 0, addr: [1, 2, 3, 4, 5, 6] };
const PERIPHERAL: Addr = Addr { kind: 1, addr: [0x11, 0x22, 0x33, 0x44, 0x55, 0xC6] };

fn policy(io: IoCap, irk: Option<B16>, identity: Addr) -> Policy {
    Policy { io, bonding: true, require_mitm: false, allow_debug_keys: false, irk, identity }
}

#[derive(Debug, Default)]
struct Side {
    shown: Option<u32>,
    compare: Option<u32>,
    asked: bool,
    encrypt: Option<B16>,
    paired: Option<Keys>,
    failed: Option<u8>,
    sent: Vec<Vec<u8>>,
}

/// User behaviour for a run.
#[derive(Clone, Copy)]
struct User {
    accept_c: bool,
    accept_p: bool,
    /// Passkey typed (None: type what the other side shows).
    typed_c: Option<u32>,
    typed_p: Option<u32>,
}

const YES: User = User { accept_c: true, accept_p: true, typed_c: None, typed_p: None };

/// Mutates PDUs in flight: (from central?, PDU code, f(pdu)).
type Tamper = Option<(bool, u8, fn(&mut Vec<u8>))>;

fn run(pc: Policy, pp: Policy, user: User, tamper: Tamper) -> (Side, Side, Pairing, Pairing) {
    let mut rng = TestRng(0x1234_5678_9ABC_DEF1, false);
    let mut c = Pairing::new(true, pc, CENTRAL, PERIPHERAL);
    let mut p = Pairing::new(false, pp, PERIPHERAL, CENTRAL);
    let (mut sc, mut sp) = (Side::default(), Side::default());
    c.start(0);
    let mut out = [0u8; 80];
    let mut now = 0u64;
    let mut enc_done = false;
    for _ in 0..400 {
        let mut progress = false;
        for central in [true, false] {
            let (me, other, side) = if central { (&mut c, &mut p, &mut sc) } else { (&mut p, &mut c, &mut sp) };
            let a = me.poll(now, &mut out);
            match a {
                Action::Idle => continue,
                Action::Send(n) => {
                    let mut pdu = out[..n].to_vec();
                    if let Some((from_c, code, f)) = tamper
                        && from_c == central && pdu[0] == code {
                            f(&mut pdu);
                        }
                    side.sent.push(pdu.clone());
                    other.on_pdu(&pdu, &mut rng, now);
                }
                Action::Display(v) => side.shown = Some(v),
                Action::Compare(v) => {
                    side.compare = Some(v);
                    me.confirm(if central { user.accept_c } else { user.accept_p });
                }
                Action::AskPasskey => side.asked = true,
                Action::Encrypt(ltk) => side.encrypt = Some(ltk),
                Action::Paired(k) => side.paired = Some(k),
                Action::Failed(r) => side.failed = Some(r),
            }
            progress = true;
        }
        // Passkey typed once the other side shows one (or a fixed value).
        if sc.asked && sc.shown.is_none()
            && let Some(v) = user.typed_c.or(sp.shown) {
                sc.shown = Some(v);
                c.passkey(Some(v), &mut rng);
                progress = true;
            }
        if sp.asked && sp.shown.is_none()
            && let Some(v) = user.typed_p.or(sc.shown) {
                sp.shown = Some(v);
                p.passkey(Some(v), &mut rng);
                progress = true;
            }
        // Encryption: the central starts it, the peripheral answers the LTK
        // request; then both see Encryption Change.
        if sc.encrypt.is_some() && sp.encrypt.is_some() && !enc_done {
            assert_eq!(p.ltk(), sc.encrypt, "LTK request answered with the same key");
            assert_eq!(sp.encrypt, sc.encrypt);
            c.encrypted();
            p.encrypted();
            enc_done = true;
            progress = true;
        }
        if !progress {
            if c.finished() && p.finished() {
                break;
            }
            now += 1_000_000;
        }
    }
    (sc, sp, c, p)
}

const IRK_C: B16 = [0xC0; 16];
const IRK_P: B16 = [0x9E; 16];
const ID_P: Addr = Addr { kind: 0, addr: [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5] };

#[test]
fn just_works_with_identity_distribution() {
    let (sc, sp, c, _) = run(policy(IoCap::NoInputNoOutput, Some(IRK_C), CENTRAL), policy(IoCap::NoInputNoOutput, Some(IRK_P), ID_P), YES, None);
    assert_eq!(c.method(), Method::JustWorks);
    let (kc, kp) = (sc.paired.unwrap(), sp.paired.unwrap());
    assert_eq!(kc.ltk, kp.ltk);
    assert!(!kc.authenticated && kc.bond && kc.key_size == 16);
    assert_eq!((kc.peer_irk, kc.peer_identity), (Some(IRK_P), Some(ID_P)));
    assert_eq!((kp.peer_irk, kp.peer_identity), (Some(IRK_C), Some(CENTRAL)));
    // Responder distributes first (§3.6.1): its identity PDUs precede the
    // central's.
    let codes = |s: &Side| s.sent.iter().map(|p| p[0]).collect::<Vec<_>>();
    assert_eq!(codes(&sc), vec![code::PAIRING_REQUEST, code::PAIRING_PUBLIC_KEY, code::PAIRING_RANDOM, code::PAIRING_DHKEY_CHECK, code::IDENTITY_INFORMATION, code::IDENTITY_ADDRESS_INFORMATION]);
    assert_eq!(codes(&sp), vec![code::PAIRING_RESPONSE, code::PAIRING_PUBLIC_KEY, code::PAIRING_CONFIRM, code::PAIRING_RANDOM, code::PAIRING_DHKEY_CHECK, code::IDENTITY_INFORMATION, code::IDENTITY_ADDRESS_INFORMATION]);
}

#[test]
fn numeric_comparison_accept_and_reject() {
    let pc = policy(IoCap::DisplayYesNo, None, CENTRAL);
    let pp = policy(IoCap::KeyboardDisplay, None, PERIPHERAL);
    let (sc, sp, c, _) = run(pc, pp, YES, None);
    assert_eq!(c.method(), Method::NumericComparison);
    assert_eq!(sc.compare, sp.compare, "both sides show the same six digits");
    assert!(sp.paired.unwrap().authenticated, "both sides agree on the method");
    assert!(sc.compare.unwrap() < 1_000_000);
    assert!(sc.paired.unwrap().authenticated);
    assert_eq!(sc.paired.unwrap().ltk, sp.paired.unwrap().ltk);
    for user in [User { accept_c: false, ..YES }, User { accept_p: false, ..YES }] {
        let (sc, sp, ..) = run(pc, pp, user, None);
        assert_eq!(sc.failed, Some(reason::NUMERIC_COMPARISON_FAILED));
        assert_eq!(sp.failed, Some(reason::NUMERIC_COMPARISON_FAILED));
        assert!(sc.paired.is_none() && sp.paired.is_none());
    }
}

#[test]
fn passkey_entry_all_directions() {
    for (ic, ip, c_inputs) in [(IoCap::KeyboardOnly, IoCap::DisplayOnly, true), (IoCap::DisplayOnly, IoCap::KeyboardOnly, false), (IoCap::KeyboardDisplay, IoCap::KeyboardOnly, false)] {
        let (sc, sp, c, p) = run(policy(ic, None, CENTRAL), policy(ip, None, PERIPHERAL), YES, None);
        assert_eq!(c.method(), Method::Passkey { local_inputs: c_inputs });
        assert_eq!(p.method(), Method::Passkey { local_inputs: !c_inputs });
        assert_eq!(sc.shown, sp.shown);
        let (kc, kp) = (sc.paired.expect("paired"), sp.paired.unwrap());
        assert!(kc.authenticated && kc.ltk == kp.ltk);
        // 20 rounds of confirm + random each way.
        assert_eq!(sc.sent.iter().filter(|p| p[0] == code::PAIRING_CONFIRM).count(), 20);
        assert_eq!(sp.sent.iter().filter(|p| p[0] == code::PAIRING_RANDOM).count(), 20);
    }
    // Both type the same key.
    let user = User { typed_c: Some(123_456), typed_p: Some(123_456), ..YES };
    let (sc, sp, ..) = run(policy(IoCap::KeyboardOnly, None, CENTRAL), policy(IoCap::KeyboardOnly, None, PERIPHERAL), user, None);
    assert!(sc.paired.is_some() && sp.paired.is_some());
    // A wrong passkey fails at the first differing bit's round.
    let user = User { typed_c: Some(123_456), typed_p: Some(123_457), ..YES };
    let (sc, sp, ..) = run(policy(IoCap::KeyboardOnly, None, CENTRAL), policy(IoCap::KeyboardOnly, None, PERIPHERAL), user, None);
    assert_eq!(sp.failed, Some(reason::CONFIRM_VALUE_FAILED));
    assert_eq!(sc.failed, Some(reason::CONFIRM_VALUE_FAILED));
    let confirms = sc.sent.iter().filter(|p| p[0] == code::PAIRING_CONFIRM).count();
    assert_eq!(confirms, 1, "bit 0 differs: stopped in round 0");
}

#[test]
fn policy_and_feature_failures() {
    let mut strict = policy(IoCap::DisplayYesNo, None, CENTRAL);
    strict.require_mitm = true;
    let (sc, sp, ..) = run(strict, policy(IoCap::NoInputNoOutput, None, PERIPHERAL), YES, None);
    assert_eq!(sc.failed, Some(reason::AUTHENTICATION_REQUIREMENTS), "MITM required, only Just Works possible");
    assert_eq!(sp.failed, Some(reason::AUTHENTICATION_REQUIREMENTS));
    let nn = || policy(IoCap::NoInputNoOutput, None, PERIPHERAL);
    // Peer feature tampering, as a legacy / weak / OOB peer would send.
    for (f, why) in [
        ((|p: &mut Vec<u8>| p[3] &= !0x08) as fn(&mut Vec<u8>), reason::AUTHENTICATION_REQUIREMENTS),
        (|p: &mut Vec<u8>| p[4] = 15, reason::ENCRYPTION_KEY_SIZE),
        (|p: &mut Vec<u8>| p[4] = 17, reason::INVALID_PARAMETERS),
        (|p: &mut Vec<u8>| p[2] = 1, reason::OOB_NOT_AVAILABLE),
        (|p: &mut Vec<u8>| p[1] = 5, reason::INVALID_PARAMETERS),
        (|p: &mut Vec<u8>| p.push(0), reason::INVALID_PARAMETERS),
    ] {
        let (_, sp, ..) = run(nn(), nn(), YES, Some((true, code::PAIRING_REQUEST, f)));
        assert_eq!(sp.failed, Some(why));
        let (sc, ..) = run(nn(), nn(), YES, Some((false, code::PAIRING_RESPONSE, f)));
        assert_eq!(sc.failed, Some(why));
    }
}

#[test]
fn tampered_exchange_is_detected() {
    let nn = || policy(IoCap::NoInputNoOutput, None, PERIPHERAL);
    let cases: [(bool, u8, fn(&mut Vec<u8>), u8); 7] = [
        (false, code::PAIRING_CONFIRM, |p| p[5] ^= 1, reason::CONFIRM_VALUE_FAILED),
        (false, code::PAIRING_RANDOM, |p| p[1] ^= 1, reason::CONFIRM_VALUE_FAILED),
        (true, code::PAIRING_DHKEY_CHECK, |p| p[16] ^= 0x80, reason::DHKEY_CHECK_FAILED),
        (false, code::PAIRING_DHKEY_CHECK, |p| p[1] ^= 1, reason::DHKEY_CHECK_FAILED),
        // Off-curve public key, truncated public key.
        (true, code::PAIRING_PUBLIC_KEY, |p| p[40] ^= 1, reason::DHKEY_CHECK_FAILED),
        (false, code::PAIRING_PUBLIC_KEY, |p| p.truncate(64), reason::INVALID_PARAMETERS),
        // The debug key, refused by default.
        (true, code::PAIRING_PUBLIC_KEY, |p| {
            for i in 0..32 {
                p[1 + i] = DEBUG_PUBLIC_KEY.x[31 - i];
                p[33 + i] = DEBUG_PUBLIC_KEY.y[31 - i];
            }
        }, reason::DHKEY_CHECK_FAILED),
    ];
    for (from_c, code, f, why) in cases {
        let (sc, sp, ..) = run(nn(), nn(), YES, Some((from_c, code, f)));
        let victim = if from_c { &sp } else { &sc };
        assert_eq!(victim.failed, Some(why), "tampering {code:#x} from central={from_c}");
        assert!(sc.paired.is_none() && sp.paired.is_none());
        // The victim told the other side.
        assert_eq!(victim.sent.last().unwrap()[..], [code::PAIRING_FAILED, why]);
    }
}

#[test]
fn protocol_order_rng_failure_and_timeout() {
    let pp = policy(IoCap::NoInputNoOutput, None, PERIPHERAL);
    let mut rng = TestRng(7, false);
    let mut out = [0u8; 80];
    // Random before anything: unexpected.
    let mut p = Pairing::new(false, pp, PERIPHERAL, CENTRAL);
    p.on_pdu(&[code::PAIRING_RANDOM; 17], &mut rng, 0);
    assert_eq!(p.poll(0, &mut out), Action::Send(2));
    assert_eq!(&out[..2], &[code::PAIRING_FAILED, reason::UNSPECIFIED]);
    assert_eq!(p.poll(0, &mut out), Action::Failed(reason::UNSPECIFIED));
    // Unknown code.
    let mut p = Pairing::new(false, pp, PERIPHERAL, CENTRAL);
    p.on_pdu(&[0x42, 0], &mut rng, 0);
    p.poll(0, &mut out);
    assert_eq!(out[1], reason::COMMAND_NOT_SUPPORTED);
    // Empty PDU.
    let mut p = Pairing::new(false, pp, PERIPHERAL, CENTRAL);
    p.on_pdu(&[], &mut rng, 0);
    p.poll(0, &mut out);
    assert_eq!(out[1], reason::INVALID_PARAMETERS);
    // A received Pairing Failed is not answered.
    let mut p = Pairing::new(false, pp, PERIPHERAL, CENTRAL);
    p.on_pdu(&[code::PAIRING_FAILED, reason::PAIRING_NOT_SUPPORTED], &mut rng, 0);
    assert_eq!(p.poll(0, &mut out), Action::Failed(reason::PAIRING_NOT_SUPPORTED));
    assert_eq!(p.poll(0, &mut out), Action::Idle);
    // RNG failure while generating the key pair.
    let mut bad = TestRng(1, true);
    let mut p = Pairing::new(false, pp, PERIPHERAL, CENTRAL);
    p.on_pdu(&[1, 3, 0, 0x09, 16, 0, 0], &mut bad, 0);
    assert_eq!(p.poll(0, &mut out), Action::Send(2));
    assert_eq!(out[1], reason::UNSPECIFIED);
    // 30 s SMP timeout: failure without a PDU; later PDUs are ignored.
    let mut c = Pairing::new(true, pp, CENTRAL, PERIPHERAL);
    c.start(5);
    assert_eq!(c.poll(5, &mut out), Action::Send(7));
    assert_eq!(c.poll(30_000_004, &mut out), Action::Idle);
    assert_eq!(c.poll(30_000_005, &mut out), Action::Failed(reason::UNSPECIFIED));
    c.on_pdu(&[2, 3, 0, 0x09, 16, 0, 0], &mut rng, 30_000_006);
    assert_eq!(c.poll(30_000_006, &mut out), Action::Idle);
    // A Security Request makes an idle central start.
    let mut c = Pairing::new(true, pp, CENTRAL, PERIPHERAL);
    c.on_pdu(&[code::SECURITY_REQUEST, 0x09], &mut rng, 0);
    assert_eq!(c.poll(0, &mut out), Action::Send(7));
    assert_eq!(out[0], code::PAIRING_REQUEST);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2000, ..ProptestConfig::default() })]
    /// Arbitrary PDU sequences never panic and never yield keys.
    #[test]
    fn arbitrary_pdus_never_pair(seq in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..70), 1..8), initiator in any::<bool>()) {
        let pol = policy(IoCap::KeyboardDisplay, Some(IRK_P), ID_P);
        let mut rng = TestRng(99, false);
        let mut s = Pairing::new(initiator, pol, PERIPHERAL, CENTRAL);
        s.start(0);
        let mut out = [0u8; 80];
        for pdu in &seq {
            s.on_pdu(pdu, &mut rng, 0);
            s.confirm(true);
            s.passkey(Some(1), &mut rng);
            s.encrypted();
            for _ in 0..8 {
                let a = s.poll(0, &mut out);
                prop_assert!(!matches!(a, Action::Paired(_)));
                if let Action::Send(n) = a {
                    prop_assert!(n <= 65);
                }
            }
        }
    }
}

// --- bonds -------------------------------------------------------------

struct Flash([[u8; RECORD]; 3], u32);

impl BondStore for Flash {
    fn slots(&self) -> u8 {
        3
    }
    fn read(&mut self, n: u8, rec: &mut [u8; RECORD]) -> Result<(), StoreError> {
        *rec = *self.0.get(n as usize).ok_or(StoreError::Slot)?;
        Ok(())
    }
    fn write(&mut self, n: u8, rec: &[u8; RECORD]) -> Result<(), StoreError> {
        self.1 += 1;
        *self.0.get_mut(n as usize).ok_or(StoreError::Slot)? = *rec;
        Ok(())
    }
}

#[test]
fn bonds_round_trip_resolve_and_replace() {
    let mut f = Flash([[0xFF; RECORD]; 3], 0); // erased flash
    let addr = |n: u8| Addr { kind: 0, addr: [n; 6] };
    assert_eq!(bond::find(&mut f, &addr(1)).unwrap(), None);
    // A peer with an IRK reconnects from a resolvable private address.
    let irk = h16("8b3958c1 58ed6446 7bd27bc9 0d3cf54d");
    let keys = Keys { ltk: [7; 16], authenticated: true, key_size: 16, peer_irk: Some(irk), peer_identity: Some(addr(9)), bond: true };
    let b = Bond::from_keys(Addr { kind: 1, addr: [0x92, 0xF2, 0x8F, 0x84, 0x72, 0x4F] }, &keys, 1);
    assert_eq!(b.peer, addr(9), "stored under the identity address");
    assert_eq!(bond::save(&mut f, &b).unwrap(), 0);
    let rpa = Addr { kind: 1, addr: [0x92, 0xF2, 0x8F, 0x84, 0x72, 0x4F] };
    assert_eq!(bond::find(&mut f, &rpa).unwrap(), Some((0, b)));
    assert_eq!(bond::find(&mut f, &addr(9)).unwrap(), Some((0, b)));
    // Downgrade protection.
    let weak = Keys { authenticated: false, ..keys };
    assert!(!bond::accept_repair(&b, &weak));
    assert!(bond::accept_repair(&b, &keys));
    // Same identity replaces in place; LRU eviction when full.
    let b2 = Bond { ltk: [8; 16], seq: 5, ..b };
    assert_eq!(bond::save(&mut f, &b2).unwrap(), 0);
    for (n, seq) in [(2u8, 3u32), (3, 4)] {
        let k = Keys { peer_irk: None, peer_identity: None, ..keys };
        bond::save(&mut f, &Bond::from_keys(addr(n), &k, seq)).unwrap();
    }
    let k = Keys { peer_irk: None, peer_identity: None, ..keys };
    assert_eq!(bond::save(&mut f, &Bond::from_keys(addr(4), &k, 6)).unwrap(), 1, "evicts seq 3");
    assert_eq!(bond::find(&mut f, &addr(2)).unwrap(), None);
    // Torn / damaged records read as empty.
    f.0[2][20] ^= 1;
    assert_eq!(bond::find(&mut f, &addr(3)).unwrap(), None);
    bond::remove(&mut f, 0).unwrap();
    assert_eq!(bond::find(&mut f, &rpa).unwrap(), None);
    assert_eq!(Bond::decode(&[0; RECORD]), None);
    assert_eq!(bond::find(&mut f, &addr(4)).unwrap().unwrap().0, 1);
}

proptest! {
    #[test]
    fn bond_decode_never_panics(rec in proptest::collection::vec(any::<u8>(), RECORD)) {
        let r: [u8; RECORD] = rec.try_into().unwrap();
        if let Some(b) = Bond::decode(&r) {
            prop_assert_eq!(Bond::decode(&b.encode()), Some(b));
        }
    }
}

#[test]
fn bond_records_with_an_invalid_key_size_are_rejected() {
    // Core v5.4 Vol 3 Part H §3.5.1: the encryption key size is 7..=16
    // octets. A record outside that range is not a bond, even with a valid
    // checksum (TB1 mutation finding: only the checksum was tested).
    let keys = Keys { ltk: [7; 16], authenticated: true, key_size: 16, peer_irk: None, peer_identity: None, bond: true };
    let b = Bond::from_keys(Addr { kind: 0, addr: [1; 6] }, &keys, 1);
    assert_eq!(Bond::decode(&b.encode()), Some(b));
    for size in [0u8, 6, 17, 255] {
        assert_eq!(Bond::decode(&Bond { key_size: size, ..b }.encode()), None, "key size {size}");
    }
    for size in [7u8, 16] {
        assert!(Bond::decode(&Bond { key_size: size, ..b }.encode()).is_some(), "key size {size}");
    }
}
