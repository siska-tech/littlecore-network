#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
extern crate std;

use crate::client::{Accept, Reject, SntpClient, SntpConfig};
use crate::packet::{self, NTP_UNIX_OFFSET};
use crate::SntpError;
use littlecore_rng::test::DeterministicRng;
use littlecore_net::{Endpoint, Instant, Ipv4Addr};

const S1: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const S2: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const S3: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);
const T0: i64 = 1_780_000_000; // 2026-05-28

/// NTP timestamp for Unix time `s` + `ms` (independent of the codec).
fn ntp(s: i64, ms: u32) -> u64 {
    let secs = (s + NTP_UNIX_OFFSET) as u64 & 0xffff_ffff;
    (secs << 32) | ((u64::from(ms) << 32) / 1000)
}

/// Independent server response builder.
struct Resp {
    b: [u8; 48],
}

impl Resp {
    fn new(origin: u64, unix_s: i64) -> Self {
        let mut b = [0u8; 48];
        b[0] = 0x24; // LI 0, VN 4, mode 4
        b[1] = 2;
        b[4..8].copy_from_slice(&0x0000_0400u32.to_be_bytes()); // root delay 1/64 s
        b[8..12].copy_from_slice(&0x0000_0200u32.to_be_bytes());
        b[12..16].copy_from_slice(b"GPS\0");
        b[24..32].copy_from_slice(&origin.to_be_bytes());
        b[32..40].copy_from_slice(&ntp(unix_s, 0).to_be_bytes());
        b[40..48].copy_from_slice(&ntp(unix_s, 10).to_be_bytes());
        Self { b }
    }
    fn set(mut self, i: usize, v: u8) -> Self {
        self.b[i] = v;
        self
    }
}

struct Run {
    c: SntpClient,
    cfg: SntpConfig,
    servers: std::vec::Vec<Ipv4Addr>,
    now: Instant,
}

impl Run {
    fn new(servers: &[Ipv4Addr]) -> Self {
        let mut c = SntpClient::new();
        c.start_with_test_rng(&mut DeterministicRng::from_seed(7)).unwrap();
        Self { c, cfg: SntpConfig::default(), servers: servers.to_vec(), now: Instant(10_000) }
    }
    /// Transmit the due attempt; returns (port, dst, nonce).
    fn send(&mut self) -> (u16, Endpoint, u64) {
        let mut out = [0u8; 64];
        let (port, dst, n) = self.c.transmit(self.now, &self.cfg, &self.servers, &mut out).expect("attempt due");
        assert_eq!(n, 48);
        assert_eq!(out[0], 0x23);
        assert!(out[1..40].iter().all(|&b| b == 0), "request carries no clock data");
        (port, dst, u64::from_be_bytes(out[40..48].try_into().unwrap()))
    }
    fn reply(&mut self, dst: Endpoint, port: u16, r: &Resp, after_ms: u32) -> Accept {
        self.now = self.now.add_ms(after_ms);
        self.c.accept(self.now, &self.cfg, dst, port, &r.b)
    }
}

#[test]
fn synchronizes_and_carries_forward() {
    let mut r = Run::new(&[S1]);
    let (port, dst, nonce) = r.send();
    assert_eq!(dst, Endpoint::new(S1, 123));
    assert!(port >= 49_152);
    let Accept::Synchronized(e) = r.reply(dst, port, &Resp::new(nonce, T0), 40) else { panic!() };
    // T3 = T0 + 10 ms, round trip 30 ms (40 elapsed − 10 processing).
    assert_eq!(e.unauthenticated_unix_ms, T0 * 1000 + 10 + 15);
    assert!(e.error_ms >= 15 && e.error_ms < 40);
    let later = r.now.add_ms(5_000);
    assert_eq!(r.c.estimate(later, &r.cfg).unwrap().unauthenticated_unix_ms_at(later), T0 * 1000 + 25 + 5_000);
    assert_eq!(r.c.result(), Ok(Some(e)));
    // Stale after max_age.
    assert!(r.c.estimate(r.now.add_ms(r.cfg.max_age_ms + 1), &r.cfg).is_none());
}

#[test]
fn forged_and_stale_answers_are_ignored() {
    let mut r = Run::new(&[S1]);
    let (port, dst, nonce) = r.send();
    let ok = Resp::new(nonce, T0);
    // Wrong nonce, wrong source, wrong source port, wrong local port.
    assert_eq!(r.reply(dst, port, &Resp::new(nonce ^ 1, T0), 1), Accept::Ignored);
    assert_eq!(r.reply(Endpoint::new(S2, 123), port, &ok, 1), Accept::Ignored);
    assert_eq!(r.reply(Endpoint::new(S1, 124), port, &ok, 1), Accept::Ignored);
    assert_eq!(r.reply(dst, port ^ 1, &ok, 1), Accept::Ignored);
    assert_eq!(r.reply(dst, port, &Resp { b: [0; 48] }, 1), Accept::Ignored);
    assert!(matches!(r.reply(dst, port, &ok, 40), Accept::Synchronized(_)));
    // Replay of the same answer.
    assert_eq!(r.reply(dst, port, &ok, 1), Accept::Ignored);
    // An answer to an earlier attempt is ignored after a retransmission.
    let mut r = Run::new(&[S1]);
    let (p1, d1, n1) = r.send();
    r.now = r.now.add_ms(r.cfg.timeout_ms);
    let (p2, d2, n2) = r.send();
    assert_ne!((p1, n1), (p2, n2), "fresh port and nonce per attempt");
    assert_eq!(r.reply(d1, p1, &Resp::new(n1, T0), 1), Accept::Ignored);
    assert!(matches!(r.reply(d2, p2, &Resp::new(n2, T0), 40), Accept::Synchronized(_)));
}

type Mutation = fn(Resp) -> Resp;

#[test]
fn invalid_server_packets_are_rejected() {
    let cases: [(Mutation, Reject); 7] = [
        (|r| r.set(0, 0x23), Reject::Mode),
        (|r| r.set(0, 0x14), Reject::Version),
        (|r| r.set(0, 0xe4), Reject::Unsynchronized),
        (|r| r.set(1, 16), Reject::Unsynchronized),
        (|r| r.set(4, 0x10), Reject::RootDistance),
        (
            |mut r| {
                r.b[32..40].fill(0);
                r
            },
            Reject::Timestamps,
        ),
        (
            |mut r| {
                // Receive after transmit.
                let t = r.b[40..48].to_vec();
                r.b[32..40].copy_from_slice(&t);
                r.b[47] = 0;
                r.b[46] = 0;
                r.b[45] = 0;
                r.b[44] = 0;
                r
            },
            Reject::Timestamps,
        ),
    ];
    for (mutate, want) in cases {
        let mut r = Run::new(&[S1]);
        let (port, dst, nonce) = r.send();
        assert_eq!(r.reply(dst, port, &mutate(Resp::new(nonce, T0)), 40), Accept::Rejected(want), "{want:?}");
        // The next attempt is due immediately, with a new nonce.
        let (_, _, n2) = r.send();
        assert_ne!(n2, nonce);
    }
}

#[test]
fn round_trip_processing_and_range_limits() {
    // Processing longer than the elapsed time is impossible.
    let mut r = Run::new(&[S1]);
    let (port, dst, nonce) = r.send();
    assert_eq!(r.reply(dst, port, &Resp::new(nonce, T0), 5), Accept::Rejected(Reject::Timestamps));
    // Round trip above the limit.
    let mut r = Run::new(&[S1]);
    let (port, dst, nonce) = r.send();
    assert_eq!(r.reply(dst, port, &Resp::new(nonce, T0), r.cfg.max_round_trip_ms + 20), Accept::Rejected(Reject::RoundTrip));
    // Before the floor (lands 2^32 s later after era selection) and far after.
    for t in [r.cfg.floor_unix_s - 86_400, r.cfg.floor_unix_s + (1 << 31) + 5] {
        let mut r = Run::new(&[S1]);
        let (port, dst, nonce) = r.send();
        assert_eq!(r.reply(dst, port, &Resp::new(nonce, t), 40), Accept::Rejected(Reject::Range), "{t}");
    }
}

#[test]
fn era_after_2036() {
    // 2040: NTP seconds have wrapped into era 1.
    let t = 2_210_000_000i64;
    let mut r = Run::new(&[S1]);
    let (port, dst, nonce) = r.send();
    let Accept::Synchronized(e) = r.reply(dst, port, &Resp::new(nonce, t), 40) else { panic!() };
    assert_eq!(e.unauthenticated_unix_ms / 1000, t);
    assert_eq!(packet::to_unix_ms(ntp(t, 0), 1_767_225_600), Some(t * 1000));
}

#[test]
fn kiss_of_death_skips_the_server() {
    let mut r = Run::new(&[S1, S2]);
    let (port, dst, nonce) = r.send();
    let kiss = Resp::new(nonce, T0).set(1, 0);
    let mut k = kiss;
    k.b[12..16].copy_from_slice(b"RATE");
    assert_eq!(r.reply(dst, port, &k, 30), Accept::Kiss(*b"RATE"));
    let (p2, d2, n2) = r.send();
    assert_eq!(d2, Endpoint::new(S2, 123));
    // S2 also kisses: the round ends without using S1 again.
    let mut k = Resp::new(n2, T0).set(1, 0);
    k.b[12..16].copy_from_slice(b"DENY");
    assert_eq!(r.reply(d2, p2, &k, 30), Accept::Kiss(*b"DENY"));
    assert_eq!(r.c.transmit(r.now, &r.cfg, &[S1, S2], &mut [0; 48]), None);
    assert_eq!(r.c.result(), Err(SntpError::KissOfDeath(*b"DENY")));
}

#[test]
fn steps_need_independent_confirmation() {
    let mut r = Run::new(&[S1, S2, S3]);
    let (port, dst, nonce) = r.send();
    assert!(matches!(r.reply(dst, port, &Resp::new(nonce, T0), 40), Accept::Synchronized(_)));
    // Next round: S? answers 1 hour ahead.
    r.c.start_with_test_rng(&mut DeterministicRng::from_seed(8)).unwrap();
    let (port, dst, nonce) = r.send();
    let jump = T0 + 3_600;
    assert!(matches!(r.reply(dst, port, &Resp::new(nonce, jump), 40), Accept::Sample(_)));
    // A replay of the same answer is not a second sample.
    assert_eq!(r.reply(dst, port, &Resp::new(nonce, jump), 1), Accept::Ignored);
    // The same server again does not confirm.
    let first = dst;
    let (port, dst, nonce) = r.send();
    assert_ne!(dst, first);
    let Accept::Synchronized(e) = r.reply(dst, port, &Resp::new(nonce, jump), 40) else { panic!() };
    assert!((e.unauthenticated_unix_ms / 1000 - jump).abs() <= 1);
    // A small correction is accepted from one server.
    r.c.start_with_test_rng(&mut DeterministicRng::from_seed(9)).unwrap();
    let (port, dst, nonce) = r.send();
    assert!(matches!(r.reply(dst, port, &Resp::new(nonce, jump + 2), 40), Accept::Synchronized(_)));
}

#[test]
fn unconfirmed_step_fails_the_round_and_keeps_the_clock() {
    let mut r = Run::new(&[S1]);
    let (port, dst, nonce) = r.send();
    let Accept::Synchronized(before) = r.reply(dst, port, &Resp::new(nonce, T0), 40) else { panic!() };
    r.c.start_with_test_rng(&mut DeterministicRng::from_seed(3)).unwrap();
    for _ in 0..r.cfg.attempts {
        let (port, dst, nonce) = r.send();
        assert!(matches!(r.reply(dst, port, &Resp::new(nonce, T0 + 86_400), 40), Accept::Sample(_)));
    }
    assert_eq!(r.c.transmit(r.now, &r.cfg, &[S1], &mut [0; 48]), None);
    assert_eq!(r.c.result(), Err(SntpError::StepUnconfirmed));
    assert_eq!(r.c.estimate(r.now, &r.cfg).map(|e| e.unauthenticated_unix_ms), Some(before.unauthenticated_unix_ms));
}

#[test]
fn timeouts_rotate_servers_then_fail() {
    let mut r = Run::new(&[S1, S2]);
    let mut seen = std::vec::Vec::new();
    for _ in 0..r.cfg.attempts {
        let (_, dst, _) = r.send();
        seen.push(dst.addr);
        assert_eq!(r.c.poll_at(), Some(r.now.add_ms(r.cfg.timeout_ms)));
        r.now = r.now.add_ms(r.cfg.timeout_ms);
    }
    assert_eq!(seen, [S1, S2, S1, S2]);
    assert_eq!(r.c.poll(r.now, &r.cfg, &r.servers), None);
    assert_eq!(r.c.result(), Err(SntpError::TimedOut));
    let mut c = SntpClient::new();
    c.start_with_test_rng(&mut DeterministicRng::from_seed(1)).unwrap();
    assert_eq!(c.start_with_test_rng(&mut DeterministicRng::from_seed(1)), Err(SntpError::InvalidState));
    assert_eq!(c.poll(Instant(0), &SntpConfig::default(), &[]), None);
    assert_eq!(c.result(), Err(SntpError::NoServer));
}

#[test]
fn corroboration_needs_a_trusted_reference() {
    let mut r = Run::new(&[S1]);
    let (port, dst, nonce) = r.send();
    let Accept::Synchronized(e) = r.reply(dst, port, &Resp::new(nonce, T0), 40) else { panic!() };
    assert_eq!(e.corroborated_by(r.now, T0 + 30, 60), Some(T0));
    assert_eq!(e.corroborated_by(r.now, T0 + 3_600, 60), None);
}

#[test]
fn arbitrary_datagrams_never_panic() {
    let mut rng = DeterministicRng::from_seed(42);
    for i in 0..20_000u32 {
        let mut r = Run::new(&[S1, S2]);
        let (port, dst, nonce) = r.send();
        let mut b = Resp::new(nonce, T0).b;
        let mut noise = [0u8; 8];
        littlecore_rng::Randomness::try_fill(&mut rng, &mut noise).unwrap();
        let pos = usize::from(noise[0]) % 48;
        b[pos] ^= noise[1] | 1;
        if i % 3 == 0 {
            b[usize::from(noise[2]) % 48] = noise[3];
        }
        let len = if i % 7 == 0 { usize::from(noise[4]) % 49 } else { 48 };
        let _ = r.c.accept(r.now.add_ms(u32::from(noise[5]) * 10), &r.cfg, dst, port, &b[..len]);
    }
}
