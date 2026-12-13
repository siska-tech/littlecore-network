#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
extern crate std;
use crate::client::*;
use crate::message::{self, MessageType};
use littlecore_rng::test::DeterministicRng;
use std::vec::Vec;
use littlecore_net::{Instant, Ipv4Addr, Mac};

const MAC: Mac = Mac([2, 0, 0, 0, 0, 7]);
const SRV: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 50);

/// Independent reply builder.
fn reply(
    xid: u32,
    kind: u8,
    yiaddr: Ipv4Addr,
    server: Ipv4Addr,
    lease: Option<u32>,
    extra: &[u8],
) -> Vec<u8> {
    let mut b = std::vec![0u8; 240];
    b[0] = 2;
    b[1] = 1;
    b[2] = 6;
    b[4..8].copy_from_slice(&xid.to_be_bytes());
    b[16..20].copy_from_slice(&yiaddr.0);
    b[28..34].copy_from_slice(&MAC.0);
    b[236..240].copy_from_slice(&[99, 130, 83, 99]);
    b.extend_from_slice(&[53, 1, kind, 54, 4]);
    b.extend_from_slice(&server.0);
    if let Some(l) = lease {
        b.extend_from_slice(&[51, 4]);
        b.extend_from_slice(&l.to_be_bytes());
    }
    b.extend_from_slice(&[
        1, 4, 255, 255, 255, 0, 3, 8, 10, 0, 0, 1, 192, 168, 1, 1, 6, 8, 1, 1, 1, 1, 0, 0, 0, 0,
    ]);
    b.extend_from_slice(extra);
    b.push(255);
    b
}

struct Run {
    c: DhcpClient<2>,
    cfg: DhcpConfig,
    rng: DeterministicRng,
    now: Instant,
}

impl Run {
    fn new() -> Self {
        let mut c = DhcpClient::new(MAC);
        c.start(Instant(0));
        Run {
            c,
            cfg: DhcpConfig::default(),
            rng: DeterministicRng::from_seed(3),
            now: Instant(0),
        }
    }
    /// Poll; transmit if due; returns (event, sent message).
    fn step(&mut self) -> (Option<DhcpEvent>, Option<(Route, Vec<u8>)>) {
        let ev = self.c.poll_with_test_rng(self.now, &mut self.rng);
        let route = self.c.transmit_due(self.now);
        let mut out = [0u8; 576];
        let sent = route.and_then(|r| {
            self.c
                .transmit(self.now, &self.cfg, &mut out)
                .map(|n| (r, out[..n].to_vec()))
        });
        (ev, sent)
    }
    fn bind(&mut self) {
        let (_, d) = self.step();
        let (r, d) = d.unwrap();
        assert_eq!(r.dst, Ipv4Addr::BROADCAST);
        let d = message::parse(&d).unwrap();
        assert_eq!(d.options.message_type, Some(MessageType::Discover));
        let xid = self.c.xid();
        assert_eq!(
            self.c.process(
                self.now,
                &self.cfg,
                &reply(xid, 2, IP, SRV, Some(3600), &[])
            ),
            None
        );
        assert_eq!(self.c.state(), DhcpState::Requesting);
        let (_, req) = self.step();
        let req = req.unwrap().1;
        let req = message::parse(&req).unwrap();
        assert_eq!(req.xid, xid);
        assert_eq!(req.options.message_type, Some(MessageType::Request));
        let ev = self.c.process(
            self.now,
            &self.cfg,
            &reply(xid, 5, IP, SRV, Some(3600), &[]),
        );
        assert_eq!(ev, Some(DhcpEvent::Bound));
    }
}

#[test]
fn full_exchange_and_lease_fields() {
    let mut r = Run::new();
    r.bind();
    let l = *r.c.lease().unwrap();
    assert_eq!(l.cidr.addr, IP);
    assert_eq!(l.cidr.prefix_len, 24);
    // 10.0.0.1 is off-link: the first on-link router is chosen.
    assert_eq!(l.router, Some(SRV));
    // 0.0.0.0 is not a valid DNS server.
    assert_eq!(l.dns_servers(), &[Ipv4Addr::new(1, 1, 1, 1)]);
    assert_eq!((l.t1_s, l.t2_s, l.lease_s), (1800, 3150, 3600));
}

#[test]
fn renew_rebind_expire() {
    let mut r = Run::new();
    r.bind();
    let old_xid = r.c.xid();
    // T1: unicast REQUEST to the server with ciaddr, new xid.
    r.now = Instant(1_800_000);
    let (_, s) = r.step();
    let (route, m) = s.unwrap();
    assert_eq!(r.c.state(), DhcpState::Renewing);
    assert_eq!(route, Route { src: IP, dst: SRV });
    let m = message::parse(&m).unwrap();
    assert_eq!(m.ciaddr, IP);
    assert_ne!(m.xid, old_xid);
    assert_eq!(m.options.server_id, None);
    // No answer: retransmit after max(60 s, half of the time to T2).
    r.now = Instant(1_800_000 + 600_000);
    assert!(r.step().1.is_none());
    r.now = Instant(1_800_000 + 675_000);
    assert!(r.step().1.is_some());
    // T2: rebinding broadcast; an ACK from another server is accepted.
    r.now = Instant(3_150_000);
    let (_, s) = r.step();
    assert_eq!(r.c.state(), DhcpState::Rebinding);
    assert_eq!(s.unwrap().0.dst, Ipv4Addr::BROADCAST);
    let other = Ipv4Addr::new(192, 168, 1, 2);
    assert_eq!(
        r.c.process(
            r.now,
            &r.cfg,
            &reply(r.c.xid(), 5, IP, other, Some(600), &[])
        ),
        Some(DhcpEvent::Bound)
    );
    assert_eq!(r.c.lease().unwrap().server, other);
    // Let the new lease expire without answers.
    let mut lost = false;
    for s in 0..700 {
        r.now = Instant(3_150_000 + s * 1000);
        if r.step().0 == Some(DhcpEvent::Lost) {
            lost = true;
            break;
        }
    }
    assert!(lost);
    assert!(r.c.lease().is_none());
    assert_eq!(r.c.state(), DhcpState::Selecting);
}

#[test]
fn spoofed_and_invalid_replies_are_ignored() {
    let mut r = Run::new();
    r.step();
    let xid = r.c.xid();
    let cases: [Vec<u8>; 5] = [
        reply(xid ^ 1, 2, IP, SRV, Some(3600), &[]),
        reply(xid, 5, IP, SRV, Some(3600), &[]), // ACK while selecting
        reply(xid, 2, Ipv4Addr::BROADCAST, SRV, Some(3600), &[]),
        reply(xid, 2, IP, Ipv4Addr::UNSPECIFIED, Some(3600), &[]),
        {
            let mut m = reply(xid, 2, IP, SRV, Some(3600), &[]);
            m[28] ^= 1; // other client's MAC
            m
        },
    ];
    for m in &cases {
        assert_eq!(r.c.process(r.now, &r.cfg, m), None);
        assert_eq!(r.c.state(), DhcpState::Selecting);
    }
    r.c.process(r.now, &r.cfg, &reply(xid, 2, IP, SRV, Some(3600), &[]));
    r.step();
    // ACK from a different server, without lease time, too short, bad mask,
    // or network address: ignored.
    let bad: [Vec<u8>; 5] = [
        reply(xid, 5, IP, Ipv4Addr::new(192, 168, 1, 9), Some(3600), &[]),
        reply(xid, 5, IP, SRV, None, &[]),
        reply(xid, 5, IP, SRV, Some(10), &[]),
        reply(xid, 5, Ipv4Addr::new(192, 168, 1, 0), SRV, Some(3600), &[]),
        reply(xid, 5, Ipv4Addr::new(192, 168, 1, 51), SRV, Some(3600), &[]),
    ];
    for m in &bad {
        assert_eq!(r.c.process(r.now, &r.cfg, m), None, "{:?}", &m[240..]);
        assert_eq!(r.c.state(), DhcpState::Requesting);
    }
    // NAK from our server restarts.
    assert_eq!(
        r.c.process(
            r.now,
            &r.cfg,
            &reply(xid, 6, Ipv4Addr::UNSPECIFIED, SRV, None, &[])
        ),
        None
    );
    assert_eq!(r.c.state(), DhcpState::Init);
}

#[test]
fn backoff_and_infinite_lease() {
    let mut r = Run::new();
    let mut times = Vec::new();
    for ms in (0..400_000).step_by(100) {
        r.now = Instant(ms);
        if r.step().1.is_some() {
            times.push(ms);
        }
    }
    let gaps: Vec<u32> = times.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(gaps.len() >= 5);
    for (i, g) in gaps.iter().enumerate() {
        let base = (4000u32 << i).min(64_000);
        assert!(*g + 1100 >= base && *g <= base + 1100, "gap {i} = {g}");
    }
    let mut r = Run::new();
    r.step();
    let xid = r.c.xid();
    r.c.process(r.now, &r.cfg, &reply(xid, 2, IP, SRV, Some(u32::MAX), &[]));
    r.step();
    r.c.process(r.now, &r.cfg, &reply(xid, 5, IP, SRV, Some(u32::MAX), &[]));
    assert_eq!(r.c.state(), DhcpState::Bound);
    for d in 0..100u32 {
        r.now = Instant(d.wrapping_mul(1 << 30));
        r.step();
    }
    assert_eq!(r.c.state(), DhcpState::Bound);
}

#[test]
fn mutated_replies_never_panic() {
    let mut rng = DeterministicRng::from_seed(5);
    let mut base_run = Run::new();
    base_run.step();
    let xid = base_run.c.xid();
    let base = reply(
        xid,
        2,
        IP,
        SRV,
        Some(3600),
        &[58, 4, 0, 0, 1, 0, 59, 4, 0, 0, 2, 0],
    );
    let mut offers = 0;
    for _ in 0..100_000 {
        let mut m = base.clone();
        for _ in 0..=rng.below(3) {
            if m.len() <= 237 {
                break;
            }
            let i = 236 + rng.below((m.len() - 236) as u64) as usize;
            match rng.below(3) {
                0 => m[i] ^= 1 << rng.below(8),
                1 => m[i] = [0, 1, 4, 255, 53, 6][rng.below(6) as usize],
                _ => m.truncate(i),
            }
        }
        let mut c = base_run.c.clone();
        c.process(Instant(1), &DhcpConfig::default(), &m);
        offers += u32::from(c.state() == DhcpState::Requesting);
    }
    assert!(offers > 0);
}

#[test]
fn unusable_offer_is_not_selected() {
    // Regression (Linux interop): an OFFER whose lease the client would
    // refuse in the ACK (here shorter than min_lease_s) used to be selected,
    // so REQUESTING looped forever. It is now ignored in SELECTING.
    let mut r = Run::new();
    let (_, sent) = r.step();
    assert!(sent.is_some());
    let xid = r.c.xid();
    let short = reply(xid, 2, IP, SRV, Some(20), &[]);
    assert_eq!(r.c.process(r.now, &r.cfg, &short), None);
    assert_eq!(r.c.state(), DhcpState::Selecting);
    let none = reply(xid, 2, IP, SRV, None, &[]);
    assert_eq!(r.c.process(r.now, &r.cfg, &none), None);
    assert_eq!(r.c.state(), DhcpState::Selecting);
    let good = reply(xid, 2, IP, SRV, Some(3600), &[]);
    assert_eq!(r.c.process(r.now, &r.cfg, &good), None);
    assert_eq!(r.c.state(), DhcpState::Requesting);
}
