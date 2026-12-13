#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
extern crate std;
use crate::client::{Accept, DNS_PORT};
use crate::*;
use littlecore_rng::test::DeterministicRng;
use std::vec::Vec;
use littlecore_net::{Endpoint, Instant, Ipv4Addr};

const S1: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const S2: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

/// Minimal response builder (independent of the codec under test).
struct Resp(Vec<u8>);

impl Resp {
    fn new(query: &[u8], flags: u16, ancount: u16) -> Self {
        let mut v = query.to_vec();
        v[2..4].copy_from_slice(&flags.to_be_bytes());
        v[6..8].copy_from_slice(&ancount.to_be_bytes());
        Resp(v)
    }
    fn rr(mut self, owner: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) -> Self {
        self.0.extend_from_slice(owner);
        self.0.extend_from_slice(&rtype.to_be_bytes());
        self.0.extend_from_slice(&1u16.to_be_bytes());
        self.0.extend_from_slice(&ttl.to_be_bytes());
        self.0
            .extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        self.0.extend_from_slice(rdata);
        self
    }
}

fn setup(name: &str) -> (DnsClient<64, 2>, DnsConfig, u16, Vec<u8>) {
    let mut rng = DeterministicRng::from_seed(42);
    let mut c: DnsClient<64, 2> = DnsClient::new();
    let cfg = DnsConfig::default();
    c.start_with_test_rng(name, &mut rng).unwrap();
    let mut out = [0u8; 512];
    let (port, dst, n) = c.transmit(Instant(0), &cfg, &[S1, S2], &mut out).unwrap();
    assert_eq!(dst, Endpoint::new(S1, DNS_PORT));
    assert!(port >= 49152);
    (c, cfg, port, out[..n].to_vec())
}

const PTR_Q: [u8; 2] = [0xc0, 12];

#[test]
fn resolves_with_cname_chain_and_ttl() {
    let (mut c, cfg, port, q) = setup("www.Example.com");
    // www.example.com CNAME cdn.example.net; cdn.example.net A 93.184.216.34
    let cname_target = b"\x03cdn\x07example\x03net\x00";
    let r = Resp::new(&q, 0x8180, 3)
        .rr(&PTR_Q, message::TYPE_CNAME, 300, cname_target)
        .rr(
            b"\x03CDN\x07example\x03net\x00",
            message::TYPE_A,
            60,
            &[93, 184, 216, 34],
        )
        .rr(b"\x05other\x00", message::TYPE_A, 60, &[1, 1, 1, 1]);
    assert_eq!(
        c.accept(Instant(5), &cfg, Endpoint::new(S1, 53), port, &r.0),
        Accept::Finished
    );
    let res = c.result().unwrap().unwrap();
    assert_eq!(res.addresses(), &[Ipv4Addr::new(93, 184, 216, 34)]);
    assert_eq!(res.ttl_s, 60);
}

#[test]
fn spoofed_and_stale_responses_are_ignored() {
    let (mut c, cfg, port, q) = setup("api.example.com");
    let good = Resp::new(&q, 0x8180, 1)
        .rr(&PTR_Q, message::TYPE_A, 30, &[1, 2, 3, 4])
        .0;
    // Wrong server, server port, our port.
    assert_eq!(
        c.accept(Instant(1), &cfg, Endpoint::new(S2, 53), port, &good),
        Accept::Ignored
    );
    assert_eq!(
        c.accept(Instant(1), &cfg, Endpoint::new(S1, 5353), port, &good),
        Accept::Ignored
    );
    assert_eq!(
        c.accept(Instant(1), &cfg, Endpoint::new(S1, 53), port ^ 1, &good),
        Accept::Ignored
    );
    // Wrong ID.
    let mut bad = good.clone();
    bad[0] ^= 1;
    assert_eq!(
        c.accept(Instant(1), &cfg, Endpoint::new(S1, 53), port, &bad),
        Accept::Ignored
    );
    // Not a response.
    let mut bad = good.clone();
    bad[2] &= 0x7f;
    assert_eq!(
        c.accept(Instant(1), &cfg, Endpoint::new(S1, 53), port, &bad),
        Accept::Ignored
    );
    // Different question.
    let mut bad = good.clone();
    bad[13] = b'b';
    assert_eq!(
        c.accept(Instant(1), &cfg, Endpoint::new(S1, 53), port, &bad),
        Accept::Ignored
    );
    // Wrong qtype.
    let mut bad = good.clone();
    let qt = 12 + 17;
    bad[qt + 1] = 28;
    assert_eq!(
        c.accept(Instant(1), &cfg, Endpoint::new(S1, 53), port, &bad),
        Accept::Ignored
    );
    assert!(c.is_pending());
    assert_eq!(
        c.accept(Instant(1), &cfg, Endpoint::new(S1, 53), port, &good),
        Accept::Finished
    );
    assert_eq!(
        c.result().unwrap().unwrap().addresses(),
        &[Ipv4Addr::new(1, 2, 3, 4)]
    );
    // After completion even a matching duplicate is ignored.
    assert_eq!(
        c.accept(Instant(2), &cfg, Endpoint::new(S1, 53), port, &good),
        Accept::Ignored
    );
}

#[test]
fn rebinding_nxdomain_nodata() {
    let (mut c, cfg, port, q) = setup("intranet.example.com");
    let r = Resp::new(&q, 0x8180, 2)
        .rr(&PTR_Q, message::TYPE_A, 30, &[10, 0, 0, 5])
        .rr(&PTR_Q, message::TYPE_A, 30, &[127, 0, 0, 1]);
    c.accept(Instant(1), &cfg, Endpoint::new(S1, 53), port, &r.0);
    assert_eq!(c.result(), Err(DnsError::Rebinding));
    let (mut c, mut cfg, port, q) = setup("intranet.example.com");
    cfg.rebind = RebindPolicy::AllowPrivate;
    c.accept(Instant(1), &cfg, Endpoint::new(S1, 53), port, &r.0);
    assert_eq!(
        c.result().unwrap().unwrap().addresses(),
        &[Ipv4Addr::new(10, 0, 0, 5)]
    );
    let _ = q;
    let (mut c, cfg, port, q) = setup("nx.example.com");
    c.accept(
        Instant(1),
        &cfg,
        Endpoint::new(S1, 53),
        port,
        &Resp::new(&q, 0x8183, 0).0,
    );
    assert_eq!(c.result(), Err(DnsError::NotFound));
    let (mut c, cfg, port, q) = setup("nodata.example.com");
    c.accept(
        Instant(1),
        &cfg,
        Endpoint::new(S1, 53),
        port,
        &Resp::new(&q, 0x8180, 0).0,
    );
    assert_eq!(c.result(), Err(DnsError::NoAddress));
}

#[test]
fn retries_rotate_servers_with_fresh_ids_and_ports() {
    let (mut c, cfg, port1, q1) = setup("slow.example.com");
    let mut out = [0u8; 512];
    assert!(
        c.transmit(Instant(100), &cfg, &[S1, S2], &mut out)
            .is_none()
    );
    let (port2, dst2, n) = c
        .transmit(Instant(2000), &cfg, &[S1, S2], &mut out)
        .unwrap();
    assert_eq!(dst2.addr, S2);
    assert_ne!((port1, &q1[..2]), (port2, &out[..2]));
    // A late answer to attempt 1 is no longer accepted.
    let late = Resp::new(&q1, 0x8180, 1)
        .rr(&PTR_Q, message::TYPE_A, 30, &[1, 2, 3, 4])
        .0;
    assert_eq!(
        c.accept(Instant(2001), &cfg, Endpoint::new(S1, 53), port1, &late),
        Accept::Ignored
    );
    // SERVFAIL from S2 → next attempt due immediately.
    let sf = Resp::new(&out[..n], 0x8182, 0).0;
    assert_eq!(
        c.accept(Instant(2002), &cfg, Endpoint::new(S2, 53), port2, &sf),
        Accept::Retry
    );
    assert_eq!(c.poll(Instant(2002), &cfg, &[S1, S2]), Some(S1));
    // Exhaust attempts.
    let mut t = 2002;
    while c.is_pending() {
        let _ = c.transmit(Instant(t), &cfg, &[S1, S2], &mut out);
        t += 100;
    }
    assert_eq!(c.result(), Err(DnsError::TimedOut));
    assert!(t < 40_000);
    let mut rng = DeterministicRng::from_seed(1);
    c.start_with_test_rng("x.example", &mut rng).unwrap();
    assert_eq!(c.poll(Instant(0), &cfg, &[]), None);
    assert_eq!(c.result(), Err(DnsError::NoServer));
    assert_eq!(
        c.start_with_test_rng("bad name", &mut rng),
        Err(DnsError::InvalidName)
    );
    let mut small: DnsClient<8, 1> = DnsClient::new();
    assert_eq!(
        small.start_with_test_rng("toolong.example", &mut rng),
        Err(DnsError::InvalidName)
    );
}

#[test]
fn truncated_answer_falls_back_to_tcp() {
    let (mut c, cfg, port, q) = setup("big.example.com");
    assert_eq!(
        c.write_tcp_query(&mut [0u8; 64]),
        Err(DnsError::InvalidState)
    );
    let tc = Resp::new(&q, 0x8380, 0).0;
    assert_eq!(
        c.accept(Instant(1), &cfg, Endpoint::new(S1, 53), port, &tc),
        Accept::Finished
    );
    assert_eq!(c.result(), Err(DnsError::UseTcp));
    let mut out = [0u8; 128];
    let n = c.write_tcp_query(&mut out).unwrap();
    let body = tcp::complete_message(&out[..n]).unwrap();
    assert_eq!(body, &q[..]);
    let full = Resp::new(&q, 0x8180, 1)
        .rr(&PTR_Q, message::TYPE_A, 30, &[5, 6, 7, 8])
        .0;
    let mut stream = (full.len() as u16).to_be_bytes().to_vec();
    stream.extend_from_slice(&full);
    assert_eq!(
        c.accept_tcp(Instant(2), &cfg, tcp::complete_message(&stream).unwrap()),
        Accept::Finished
    );
    assert_eq!(
        c.result().unwrap().unwrap().addresses(),
        &[Ipv4Addr::new(5, 6, 7, 8)]
    );
}

#[test]
fn mutated_responses_never_panic() {
    let mut rng = DeterministicRng::from_seed(77);
    let (c0, cfg, port, q) = setup("www.example.com");
    let base = Resp::new(&q, 0x8180, 3)
        .rr(
            &PTR_Q,
            message::TYPE_CNAME,
            300,
            &[3, b'c', b'd', b'n', 0xc0, 16],
        )
        .rr(
            &[3, b'c', b'd', b'n', 0xc0, 16],
            message::TYPE_A,
            60,
            &[93, 184, 216, 34],
        )
        .rr(&PTR_Q, message::TYPE_A, 60, &[93, 184, 216, 35])
        .0;
    let mut outcomes = [0u32; 3];
    for _ in 0..200_000 {
        let mut m = base.clone();
        for _ in 0..=rng.below(4) {
            match if m.is_empty() { 3 } else { rng.below(4) } {
                0 => {
                    let i = rng.below(m.len() as u64) as usize;
                    m[i] ^= 1 << rng.below(8);
                }
                1 => {
                    let i = rng.below(m.len() as u64) as usize;
                    m[i] = [0, 0xc0, 0xff, 12, 63, 64][rng.below(6) as usize];
                }
                2 => m.truncate(rng.below(m.len() as u64 + 1) as usize),
                _ => {
                    let i = rng.below(m.len() as u64 + 1) as usize;
                    m.insert(i, rng.next_u64() as u8);
                }
            }
        }
        let mut c = c0.clone();
        let a = c.accept(Instant(1), &cfg, Endpoint::new(S1, 53), port, &m);
        outcomes[a as usize] += 1;
        if let Ok(Some(r)) = c.result() {
            assert!(r.count >= 1 && usize::from(r.count) <= 2);
            assert!(
                r.addresses()
                    .iter()
                    .all(|a| RebindPolicy::PublicOnly.allows(*a))
            );
        }
    }
    assert!(outcomes[0] > 0 && outcomes[1] > 0, "{outcomes:?}");
}
