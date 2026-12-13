//! Two TinyTCP endpoints over a simulated, impaired link.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

extern crate std;
use super::*;
use littlecore_rng::test::DeterministicRng;
use littlecore_netsim::{Impairment, LinkSim};
use std::{vec, vec::Vec};
use littlecore_net::{Endpoint, Instant, Ipv4Addr};

const A_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const B_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

fn fast_cfg() -> TcpConfig {
    TcpConfig {
        rto_initial_ms: 100,
        rto_min_ms: 50,
        rto_max_ms: 2000,
        time_wait_ms: 200,
        ..TcpConfig::default()
    }
}

// ------------------------------------------------- independent state model

/// Independent model of the RFC 9293 state diagram (Figure 5), written from
/// the RFC rather than from `socket.rs`: the allowed `from → to` relation for
/// one observable step. Any state may go to CLOSED (abort, RST, user
/// timeout, TIME-WAIT expiry; and the documented SYN-RECEIVED → CLOSED
/// deviation). Composite moves one segment can cause (SYN-ACK carrying FIN,
/// handshake ACK carrying FIN) are listed explicitly.
fn rfc9293_allows(from: State, to: State) -> bool {
    use State::*;
    from == to
        || to == Closed
        || matches!(
            (from, to),
            (Closed, Listen)
                | (Closed, SynSent)
                | (Listen, SynReceived)
                | (SynSent, SynReceived)
                | (SynSent, Established)
                | (SynSent, CloseWait)
                | (SynReceived, Established)
                | (SynReceived, FinWait1)
                | (SynReceived, CloseWait)
                | (Established, FinWait1)
                | (Established, CloseWait)
                | (FinWait1, FinWait2)
                | (FinWait1, Closing)
                | (FinWait1, TimeWait)
                | (FinWait2, TimeWait)
                | (CloseWait, LastAck)
                | (Closing, TimeWait)
        )
}

std::thread_local! {
    static EDGES: core::cell::RefCell<std::collections::BTreeSet<(u8, u8)>> =
        const { core::cell::RefCell::new(std::collections::BTreeSet::new()) };
}

/// Check one observed step against the model and record the edge.
fn observe(prev: &mut State, now: State, who: &str) {
    assert!(
        rfc9293_allows(*prev, now),
        "{who}: transition {prev:?} -> {now:?} is not in the RFC 9293 model"
    );
    if *prev != now {
        EDGES.with(|e| e.borrow_mut().insert((*prev as u8, now as u8)));
    }
    *prev = now;
}

struct Net {
    ab: LinkSim<32, 1600>,
    ba: LinkSim<32, 1600>,
    now: Instant,
    cfg: TcpConfig,
    resets_sent: u32,
    /// Last observed states (model check).
    sa: State,
    sb: State,
}

impl Net {
    fn new(imp: Impairment, seed: u64, cfg: TcpConfig) -> Self {
        Self {
            ab: LinkSim::new(imp, seed),
            ba: LinkSim::new(imp, seed ^ 0xabcd),
            now: Instant(0),
            cfg,
            resets_sent: 0,
            sa: State::Closed,
            sb: State::Closed,
        }
    }

    /// One millisecond: both sides transmit everything they can, then every
    /// queued segment is delivered.
    fn step<const N: usize>(&mut self, a: &mut TcpSocket<'_, N>, b: &mut TcpSocket<'_, N>) {
        let mut buf = [0u8; 1600];
        // Application calls (close, abort, listen) since the last step.
        observe(&mut self.sa, a.state(), "A");
        observe(&mut self.sb, b.state(), "B");
        for _ in 0..64 {
            let mut any = false;
            if let Some(n) = a.dispatch(self.now, &self.cfg, &mut buf) {
                let _ = self.ab.send(&buf[..n]);
                any = true;
            }
            observe(&mut self.sa, a.state(), "A");
            if let Some(n) = b.dispatch(self.now, &self.cfg, &mut buf) {
                let _ = self.ba.send(&buf[..n]);
                any = true;
            }
            observe(&mut self.sb, b.state(), "B");
            if !any {
                break;
            }
        }
        assert!(a.is_live(&self.cfg), "A has pending work but poll_at is Idle: {:?}", a.state());
        assert!(b.is_live(&self.cfg), "B has pending work but poll_at is Idle: {:?}", b.state());
        while let Some(n) = self.ab.recv(&mut buf) {
            let seg = buf[..n].to_vec();
            self.deliver(A_IP, B_IP, &seg, b, true);
        }
        while let Some(n) = self.ba.recv(&mut buf) {
            let seg = buf[..n].to_vec();
            self.deliver(B_IP, A_IP, &seg, a, false);
        }
        self.now = self.now.add_ms(1);
    }

    fn deliver<const N: usize>(
        &mut self,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        seg: &[u8],
        to: &mut TcpSocket<'_, N>,
        to_b: bool,
    ) {
        let Ok((repr, payload)) = segment::parse(src, dst, seg) else {
            return;
        };
        let reply = if to.accepts(src, dst, &repr) {
            to.process(self.now, &self.cfg, src, dst, &repr, payload)
        } else {
            reset_for(&repr, payload.len())
        };
        if to_b {
            observe(&mut self.sb, to.state(), "B");
        } else {
            observe(&mut self.sa, to.state(), "A");
        }
        if let Some(r) = reply {
            let mut out = [0u8; 64];
            let n = segment::emit(&r, dst, src, &mut out, 0).unwrap();
            self.resets_sent += 1;
            let link = if to_b { &mut self.ba } else { &mut self.ab };
            let _ = link.send(&out[..n]);
        }
    }
}

fn ep(ip: Ipv4Addr, port: u16) -> Endpoint {
    Endpoint::new(ip, port)
}

fn open<'a, const N: usize>(
    net: &mut Net,
    a: &mut TcpSocket<'a, N>,
    b: &mut TcpSocket<'a, N>,
    rng: &mut DeterministicRng,
) {
    b.listen_with_test_rng(ep(Ipv4Addr::UNSPECIFIED, 80), rng)
        .unwrap();
    a.connect_with_test_rng(net.now, &net.cfg, ep(A_IP, 50000), ep(B_IP, 80), rng)
        .unwrap();
    for _ in 0..5000 {
        net.step(a, b);
        if a.state() == State::Established && b.state() == State::Established {
            return;
        }
    }
    panic!("handshake failed: {:?} {:?}", a.state(), b.state());
}

/// Transfer `len` pseudo-random bytes a→b and b→a simultaneously, close both
/// sides, and check integrity. Returns simulated milliseconds.
fn transfer<const N: usize>(
    imp: Impairment,
    seed: u64,
    len: usize,
    win: usize,
    iss: Option<u32>,
) -> u32 {
    transfer_read::<N>(imp, seed, len, win, iss, 777)
}

fn transfer_read<const N: usize>(
    imp: Impairment,
    seed: u64,
    len: usize,
    win: usize,
    iss: Option<u32>,
    read: usize,
) -> u32 {
    let mut rng = DeterministicRng::from_seed(seed);
    let cfg = fast_cfg();
    let mut net = Net::new(imp, seed, cfg);
    let (mut arx, mut atx, mut brx, mut btx) = (
        vec![0u8; win],
        vec![0u8; win],
        vec![0u8; win],
        vec![0u8; win],
    );
    let mut a: TcpSocket<'_, N> = TcpSocket::new(&mut arx, &mut atx);
    let mut b: TcpSocket<'_, N> = TcpSocket::new(&mut brx, &mut btx);
    match iss {
        Some(iss) => {
            b.listen_with_test_rng(ep(Ipv4Addr::UNSPECIFIED, 80), &mut rng)
                .unwrap();
            a.connect_with_iss(net.now, &cfg, ep(A_IP, 50000), ep(B_IP, 80), iss)
                .unwrap();
            for _ in 0..5000 {
                net.step(&mut a, &mut b);
                if a.state() == State::Established && b.state() == State::Established {
                    break;
                }
            }
        }
        None => open(&mut net, &mut a, &mut b, &mut rng),
    }
    let data: Vec<u8> = (0..len)
        .map(|i| (i.wrapping_mul(7919) >> 3) as u8 ^ (seed as u8))
        .collect();
    let (mut sent_a, mut sent_b) = (0usize, 0usize);
    let (mut got_a, mut got_b) = (Vec::new(), Vec::new());
    let (mut closed_a, mut closed_b) = (false, false);
    let mut buf = vec![0u8; read];
    for _ in 0..20_000_000u32 {
        if sent_a < len {
            sent_a += a.send_slice(&data[sent_a..]).unwrap();
        } else if !closed_a {
            a.close();
            closed_a = true;
        }
        if sent_b < len {
            sent_b += b
                .send_with(|room| {
                    let n = room.len().min(len - sent_b);
                    room[..n].copy_from_slice(&data[sent_b..sent_b + n]);
                    n
                })
                .unwrap();
        } else if !closed_b {
            b.close();
            closed_b = true;
        }
        match b.recv_slice(&mut buf) {
            Ok(n) => got_b.extend_from_slice(&buf[..n]),
            Err(TcpError::Finished) => {}
            Err(e) => panic!("b recv {e:?} state {:?}", b.state()),
        }
        match a.recv_with(|s| {
            got_a.extend_from_slice(s);
            s.len()
        }) {
            Ok(_) | Err(TcpError::Finished) => {}
            Err(e) => panic!("a recv {e:?} state {:?}", a.state()),
        }
        net.step(&mut a, &mut b);
        if a.state() == State::Closed && b.state() == State::Closed {
            break;
        }
    }
    assert_eq!(
        got_b.len(),
        len,
        "a→b length (states {:?} {:?})",
        a.state(),
        b.state()
    );
    assert!(got_b == data, "a→b content");
    assert_eq!(got_a.len(), len, "b→a length");
    assert!(got_a == data, "b→a content");
    assert_eq!(a.state(), State::Closed);
    assert_eq!(b.state(), State::Closed);
    assert_eq!(a.close_reason(), Some(CloseReason::Normal));
    assert_eq!(b.close_reason(), Some(CloseReason::Normal));
    net.now.0
}

#[test]
fn clean_link_bidirectional() {
    transfer::<2>(Impairment::default(), 1, 100_000, 1536, None);
}

#[test]
fn impaired_links_many_seeds() {
    let imp = Impairment {
        loss: 20,
        duplicate: 10,
        reorder: 20,
        corrupt: 8,
    };
    for seed in 0..12 {
        transfer::<3>(imp, seed, 30_000, 1536, None);
    }
}

#[test]
fn heavy_loss_and_no_ooo_buffer() {
    let imp = Impairment {
        loss: 60,
        duplicate: 0,
        reorder: 40,
        corrupt: 0,
    };
    for seed in 100..104 {
        transfer::<0>(imp, seed, 20_000, 1024, None);
    }
}

#[test]
fn sequence_wraparound() {
    let imp = Impairment {
        loss: 10,
        duplicate: 5,
        reorder: 10,
        corrupt: 0,
    };
    transfer::<2>(imp, 7, 60_000, 4096, Some(u32::MAX - 20_000));
    transfer::<2>(Impairment::default(), 8, 60_000, 4096, Some(0x7fff_fff0));
}

#[test]
fn tiny_windows() {
    transfer::<1>(
        Impairment {
            loss: 10,
            ..Impairment::default()
        },
        9,
        5_000,
        64,
        None,
    );
}

#[test]
fn refused_and_unanswered_connects() {
    let mut rng = DeterministicRng::from_seed(1);
    let cfg = fast_cfg();
    let mut net = Net::new(Impairment::default(), 1, cfg);
    let (mut a1, mut a2, mut b1, mut b2) = ([0u8; 256], [0u8; 256], [0u8; 256], [0u8; 256]);
    let mut a: TcpSocket<'_> = TcpSocket::new(&mut a1, &mut a2);
    let mut b: TcpSocket<'_> = TcpSocket::new(&mut b1, &mut b2);
    // Nobody listening: B answers with RST → Refused.
    a.connect_with_test_rng(net.now, &cfg, ep(A_IP, 4000), ep(B_IP, 81), &mut rng)
        .unwrap();
    for _ in 0..10 {
        net.step(&mut a, &mut b);
    }
    assert_eq!(a.state(), State::Closed);
    assert_eq!(a.close_reason(), Some(CloseReason::Refused));
    assert_eq!(
        a.send_slice(b"x"),
        Err(TcpError::Closed(CloseReason::Refused))
    );
    // Black hole: SYN retries then TimedOut.
    let mut net = Net::new(
        Impairment {
            loss: 255,
            ..Impairment::default()
        },
        2,
        cfg,
    );
    a.connect_with_test_rng(net.now, &cfg, ep(A_IP, 4001), ep(B_IP, 81), &mut rng)
        .unwrap();
    for _ in 0..100_000 {
        net.step(&mut a, &mut b);
        if a.state() == State::Closed {
            break;
        }
    }
    assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));
    // Invalid endpoints and states.
    assert_eq!(
        a.connect_with_test_rng(net.now, &cfg, ep(A_IP, 0), ep(B_IP, 81), &mut rng),
        Err(TcpError::InvalidEndpoint)
    );
    assert_eq!(
        a.connect_with_test_rng(
            net.now,
            &cfg,
            ep(A_IP, 1),
            ep(Ipv4Addr::BROADCAST, 81),
            &mut rng
        ),
        Err(TcpError::InvalidEndpoint)
    );
    b.listen_with_test_rng(ep(B_IP, 80), &mut rng).unwrap();
    assert_eq!(
        b.listen_with_test_rng(ep(B_IP, 80), &mut rng),
        Err(TcpError::InvalidState)
    );
}

#[test]
fn peer_vanishes_during_transfer() {
    let mut rng = DeterministicRng::from_seed(3);
    let cfg = fast_cfg();
    let mut net = Net::new(Impairment::default(), 3, cfg);
    let (mut a1, mut a2, mut b1, mut b2) = ([0u8; 512], [0u8; 512], [0u8; 512], [0u8; 512]);
    let mut a: TcpSocket<'_> = TcpSocket::new(&mut a1, &mut a2);
    let mut b: TcpSocket<'_> = TcpSocket::new(&mut b1, &mut b2);
    open(&mut net, &mut a, &mut b, &mut rng);
    // Disconnect: everything is lost from now on.
    net.ab = LinkSim::new(
        Impairment {
            loss: 255,
            ..Impairment::default()
        },
        4,
    );
    a.send_slice(&[1; 300]).unwrap();
    for _ in 0..200_000 {
        net.step(&mut a, &mut b);
        if a.state() == State::Closed {
            break;
        }
    }
    assert_eq!(a.close_reason(), Some(CloseReason::TimedOut));
}

#[test]
fn zero_window_persist_then_resume() {
    let mut rng = DeterministicRng::from_seed(5);
    let cfg = fast_cfg();
    let mut net = Net::new(Impairment::default(), 5, cfg);
    let (mut a1, mut a2, mut b1, mut b2) = ([0u8; 512], [0u8; 2048], [0u8; 256], [0u8; 512]);
    let mut a: TcpSocket<'_> = TcpSocket::new(&mut a1, &mut a2);
    let mut b: TcpSocket<'_> = TcpSocket::new(&mut b1, &mut b2);
    open(&mut net, &mut a, &mut b, &mut rng);
    assert_eq!(a.send_slice(&[9; 2000]).unwrap(), 2000);
    // B does not read for a long time: the window closes, A must persist
    // without aborting.
    for _ in 0..20_000 {
        net.step(&mut a, &mut b);
    }
    assert_eq!(a.state(), State::Established);
    assert_eq!(b.recv_queue(), 256);
    let mut got = 0;
    let mut buf = [0u8; 100];
    for _ in 0..50_000 {
        got += b.recv_slice(&mut buf).unwrap();
        net.step(&mut a, &mut b);
        if got == 2000 {
            break;
        }
    }
    assert_eq!(got, 2000);
}

#[test]
fn blind_rst_and_syn_get_challenge_acks() {
    let mut rng = DeterministicRng::from_seed(6);
    let cfg = fast_cfg();
    let mut net = Net::new(Impairment::default(), 6, cfg);
    let (mut a1, mut a2, mut b1, mut b2) = ([0u8; 512], [0u8; 512], [0u8; 512], [0u8; 512]);
    let mut a: TcpSocket<'_> = TcpSocket::new(&mut a1, &mut a2);
    let mut b: TcpSocket<'_> = TcpSocket::new(&mut b1, &mut b2);
    open(&mut net, &mut a, &mut b, &mut rng);
    let mut out = [0u8; 64];
    // Find A's rcv_nxt by having A send an ACK.
    a.send_slice(b"hi").unwrap();
    let n = a.dispatch(net.now, &cfg, &mut out).unwrap();
    let (seg, _) = segment::parse(A_IP, B_IP, &out[..n]).unwrap();
    let rcv_nxt = seg.ack;
    // In-window but not exact RST: challenge ACK, connection survives.
    let rst = TcpRepr {
        src_port: 80,
        dst_port: 50000,
        seq: rcv_nxt.add(10),
        flags: segment::RST,
        ..TcpRepr::default()
    };
    assert!(a.process(net.now, &cfg, B_IP, A_IP, &rst, &[]).is_none());
    assert_eq!(a.state(), State::Established);
    assert!(matches!(a.poll_at(&cfg), PollAt::Now));
    // SYN in a synchronized state: challenge ACK.
    let syn = TcpRepr {
        flags: segment::SYN,
        seq: rcv_nxt,
        ..rst
    };
    assert!(a.process(net.now, &cfg, B_IP, A_IP, &syn, &[]).is_none());
    assert_eq!(a.state(), State::Established);
    // Data with an ACK far below SND.UNA (blind injection) is dropped.
    let inj = TcpRepr {
        flags: segment::ACK,
        seq: rcv_nxt,
        ack: seg.seq.sub(100_000),
        ..rst
    };
    a.process(net.now, &cfg, B_IP, A_IP, &inj, b"evil");
    assert_eq!(a.recv_queue(), 0);
    // Exact RST resets.
    let rst = TcpRepr {
        seq: rcv_nxt,
        ..rst
    };
    a.process(net.now, &cfg, B_IP, A_IP, &rst, &[]);
    assert_eq!(a.state(), State::Closed);
    assert_eq!(a.close_reason(), Some(CloseReason::Reset));
    let mut buf = [0u8; 4];
    assert_eq!(
        a.recv_slice(&mut buf),
        Err(TcpError::Closed(CloseReason::Reset))
    );
}

#[test]
fn abort_sends_reset_and_half_close_keeps_receiving() {
    let mut rng = DeterministicRng::from_seed(8);
    let cfg = fast_cfg();
    let mut net = Net::new(Impairment::default(), 8, cfg);
    let (mut a1, mut a2, mut b1, mut b2) = ([0u8; 512], [0u8; 512], [0u8; 512], [0u8; 512]);
    let mut a: TcpSocket<'_> = TcpSocket::new(&mut a1, &mut a2);
    let mut b: TcpSocket<'_> = TcpSocket::new(&mut b1, &mut b2);
    open(&mut net, &mut a, &mut b, &mut rng);
    // A half-closes; B keeps sending; A still receives.
    a.close();
    for _ in 0..50 {
        net.step(&mut a, &mut b);
    }
    assert_eq!(a.state(), State::FinWait2);
    assert_eq!(b.state(), State::CloseWait);
    let mut buf = [0u8; 8];
    assert_eq!(b.recv_slice(&mut buf), Err(TcpError::Finished));
    b.send_slice(b"late").unwrap();
    for _ in 0..50 {
        net.step(&mut a, &mut b);
    }
    assert_eq!(a.recv_slice(&mut buf), Ok(4));
    // B aborts: A gets reset.
    b.abort();
    for _ in 0..10 {
        net.step(&mut a, &mut b);
    }
    assert_eq!(b.state(), State::Closed);
    assert_eq!(a.state(), State::Closed);
    assert_eq!(a.close_reason(), Some(CloseReason::Reset));
}

#[test]
fn random_segments_never_break_invariants() {
    // Mutation fuzz of the state machine: random segments to an
    // established socket must never panic, and the socket's buffers stay
    // within capacity.
    let mut rng = DeterministicRng::from_seed(11);
    let cfg = fast_cfg();
    for round in 0..200 {
        let mut net = Net::new(Impairment::default(), round, cfg);
        let (mut a1, mut a2, mut b1, mut b2) = ([0u8; 300], [0u8; 300], [0u8; 300], [0u8; 300]);
        let mut a: TcpSocket<'_, 2> = TcpSocket::new(&mut a1, &mut a2);
        let mut b: TcpSocket<'_, 2> = TcpSocket::new(&mut b1, &mut b2);
        open(&mut net, &mut a, &mut b, &mut rng);
        let _ = a.send_slice(&[1; 200]);
        let mut out = [0u8; 400];
        for _ in 0..300 {
            let flags = (rng.next_u64() & 0x3f) as u8;
            let near = rng.below(3);
            let seq = match near {
                0 => SeqNum(rng.next_u64() as u32),
                _ => SeqNum(rng.next_u64() as u32 % 4096).add(b.state() as u32),
            };
            let r = TcpRepr {
                src_port: 80,
                dst_port: 50000,
                seq,
                ack: SeqNum(rng.next_u64() as u32),
                flags,
                window: rng.below(2000) as u16,
                mss: None,
            };
            let plen = rng.below(200) as usize;
            let payload = vec![7u8; plen];
            let _ = a.process(net.now, &cfg, B_IP, A_IP, &r, &payload);
            observe(&mut net.sa, a.state(), "A");
            let _ = a.dispatch(net.now, &cfg, &mut out);
            observe(&mut net.sa, a.state(), "A");
            assert!(a.recv_queue() <= 300 && a.send_queue() <= 300);
            assert!(a.is_live(&cfg), "pending work but poll_at is Idle: {:?}", a.state());
            if rng.below(40) == 0 {
                a.close();
                observe(&mut net.sa, a.state(), "A");
            }
            net.now = net.now.add_ms(rng.below(300) as u32);
        }
    }
}

#[test]
fn slow_reader_with_lost_window_updates() {
    // Regression: a small non-zero window plus a lost window update used to
    // stall the sender (SWS avoidance without the override timer).
    let imp = Impairment {
        loss: 50,
        duplicate: 0,
        reorder: 10,
        corrupt: 0,
    };
    for seed in 200..240 {
        transfer_read::<2>(imp, seed, 20_000, 1536, None, 37);
    }
}

#[test]
fn full_drain_with_out_of_order_data_pending() {
    // Regression: the application draining every in-order byte while
    // out-of-order data sat in the receive ring corrupted the stream.
    let imp = Impairment { loss: 25, duplicate: 10, reorder: 80, corrupt: 0 };
    for seed in 300..340 {
        transfer_read::<2>(imp, seed, 30_000, 2048, None, 8192);
    }
}

#[test]
fn window_edge_out_of_order_then_full_drain() {
    // Exact pattern from the smoltcp interop failure: an out-of-order
    // segment ending at the right window edge, the gap filled in two
    // pieces, the application draining the ring to empty in between.
    let cfg = TcpConfig::default();
    let (mut rx, mut tx) = ([0u8; 64], [0u8; 64]);
    let mut s: TcpSocket<'_, 2> = TcpSocket::new(&mut rx, &mut tx);
    let (a, b) = (Endpoint::new(A_IP, 1000), Endpoint::new(B_IP, 2000));
    s.connect_with_iss(Instant(0), &cfg, a, b, 100).unwrap();
    let mut seg = [0u8; 128];
    s.dispatch(Instant(0), &cfg, &mut seg).unwrap();
    let syn_ack = TcpRepr { src_port: 2000, dst_port: 1000, seq: SeqNum(5000), ack: SeqNum(101), flags: segment::SYN | segment::ACK, window: 4096, mss: Some(1000) };
    s.process(Instant(1), &cfg, B_IP, A_IP, &syn_ack, &[]);
    let data: Vec<u8> = (0..200u8).collect();
    let mut got = Vec::new();
    let deliver = |s: &mut TcpSocket<'_, 2>, off: usize, len: usize, got: &mut Vec<u8>| {
        let r = TcpRepr { src_port: 2000, dst_port: 1000, seq: SeqNum(5001 + off as u32), ack: SeqNum(101), flags: segment::ACK, window: 4096, mss: None };
        s.process(Instant(2), &cfg, B_IP, A_IP, &r, &data[off..off + len]);
        let mut buf = [0u8; 256];
        let n = s.recv_slice(&mut buf).unwrap();
        got.extend_from_slice(&buf[..n]);
    };
    deliver(&mut s, 0, 10, &mut got); // ring start moves to 10
    deliver(&mut s, 40, 34, &mut got); // OOO up to the window edge (10 + 64)
    deliver(&mut s, 10, 20, &mut got); // in order; drained to empty
    deliver(&mut s, 30, 10, &mut got); // fills the gap
    deliver(&mut s, 74, 30, &mut got);
    assert_eq!(&got[..], &data[..got.len()]);
    assert_eq!(got.len(), 104);
}

#[test]
fn simultaneous_close_with_unsent_data() {
    // Regression (smoltcp interop): close() with data still unsent (FIN
    // queued in FIN-WAIT-1), then the peer's FIN moves us to CLOSING. The
    // queued data and our FIN must still be sent.
    let cfg = TcpConfig { nagle: false, ..TcpConfig::default() };
    let (mut rx, mut tx) = ([0u8; 256], [0u8; 256]);
    let mut s: TcpSocket<'_, 2> = TcpSocket::new(&mut rx, &mut tx);
    let (a, b) = (Endpoint::new(A_IP, 1000), Endpoint::new(B_IP, 2000));
    s.connect_with_iss(Instant(0), &cfg, a, b, 100).unwrap();
    let mut seg = [0u8; 600];
    s.dispatch(Instant(0), &cfg, &mut seg).unwrap();
    let peer = |seq: u32, ack: u32, flags: u8, window: u16| TcpRepr { src_port: 2000, dst_port: 1000, seq: SeqNum(seq), ack: SeqNum(ack), flags, window, mss: (flags & segment::SYN != 0).then_some(100) };
    s.process(Instant(1), &cfg, B_IP, A_IP, &peer(5000, 101, segment::SYN | segment::ACK, 100), &[]);
    s.dispatch(Instant(1), &cfg, &mut seg); // ACK
    assert_eq!(s.send_slice(&[7u8; 150]).unwrap(), 150);
    // Window 100: only the first 100 bytes go out.
    let n = s.dispatch(Instant(2), &cfg, &mut seg).unwrap();
    assert_eq!(n, 20 + 100);
    s.close();
    assert_eq!(s.state(), State::FinWait1);
    // Peer FIN first (our 100 bytes still in flight), then a separate pure
    // ACK opening the window: nothing else prompts a dispatch.
    s.process(Instant(3), &cfg, B_IP, A_IP, &peer(5001, 101, segment::FIN | segment::ACK, 100), &[]);
    assert_eq!(s.state(), State::Closing);
    while s.dispatch(Instant(3), &cfg, &mut seg).is_some() {}
    s.process(Instant(4), &cfg, B_IP, A_IP, &peer(5002, 201, segment::ACK, 100), &[]);
    let mut sent_fin = false;
    for t in 5..100 {
        if !matches!(s.poll_at(&cfg), PollAt::Now) {
            continue;
        }
        while let Some(n) = s.dispatch(Instant(t), &cfg, &mut seg) {
            let (r, p) = segment::parse(A_IP, B_IP, &seg[..n]).unwrap();
            if r.flags & segment::FIN != 0 {
                assert_eq!(r.seq.0 + p.len() as u32, 251);
                sent_fin = true;
            }
        }
    }
    assert!(sent_fin, "queued data and FIN never sent in CLOSING");
    s.process(Instant(200), &cfg, B_IP, A_IP, &peer(5002, 252, segment::ACK, 100), &[]);
    assert_eq!(s.state(), State::TimeWait);
}

#[test]
fn close_before_synchronized_cleans_up() {
    // Regression (coverage fuzzer): close() in SYN-SENT left queued data,
    // timers and flags behind and no close reason.
    let cfg = TcpConfig::default();
    let (mut rx, mut tx) = ([0u8; 64], [0u8; 64]);
    let mut s: TcpSocket<'_, 2> = TcpSocket::new(&mut rx, &mut tx);
    let (a, b) = (Endpoint::new(A_IP, 1000), Endpoint::new(B_IP, 2000));
    s.connect_with_iss(Instant(0), &cfg, a, b, 100).unwrap();
    let mut seg = [0u8; 128];
    s.dispatch(Instant(0), &cfg, &mut seg).unwrap();
    let _ = s.send_slice(b"early");
    s.close();
    assert_eq!(s.state(), State::Closed);
    assert_eq!(s.close_reason(), Some(CloseReason::Aborted));
    assert_eq!(s.send_queue(), 0);
    assert!(matches!(s.poll_at(&cfg), PollAt::Idle));
    assert_eq!(s.dispatch(Instant(5000), &cfg, &mut seg), None);
    let mut rng = DeterministicRng::from_seed(1);
    s.listen_with_test_rng(Endpoint::new(Ipv4Addr::UNSPECIFIED, 1000), &mut rng).unwrap();
    s.close();
    assert_eq!(s.close_reason(), Some(CloseReason::Normal));
    assert!(matches!(s.poll_at(&cfg), PollAt::Idle));
}

#[test]
fn inverted_rto_bounds_do_not_panic() {
    // Regression (strict no-panic link on ARM): `clamp(min, max)` panicked
    // when a caller configured rto_min_ms > rto_max_ms.
    let cfg = TcpConfig { rto_min_ms: 5000, rto_max_ms: 100, ..fast_cfg() };
    let mut net = Net::new(Impairment::default(), 1, cfg);
    let (mut a1, mut a2, mut b1, mut b2) = ([0u8; 300], [0u8; 300], [0u8; 300], [0u8; 300]);
    let mut a: TcpSocket<'_, 2> = TcpSocket::new(&mut a1, &mut a2);
    let mut b: TcpSocket<'_, 2> = TcpSocket::new(&mut b1, &mut b2);
    let mut rng = DeterministicRng::from_seed(2);
    open(&mut net, &mut a, &mut b, &mut rng);
    assert_eq!(a.send_slice(&[1; 100]).unwrap(), 100);
    for _ in 0..50 {
        net.step(&mut a, &mut b);
    }
    assert!(a.rto_ms() <= 100);
}

#[test]
fn simultaneous_close_over_link() {
    // RFC 9293 Figure 13: both sides close at once, the FINs cross, both
    // pass through CLOSING and TIME-WAIT, and both end CLOSED (model-checked
    // by `Net`).
    let cfg = fast_cfg();
    let mut net = Net::new(Impairment::default(), 7, cfg);
    let (mut a1, mut a2, mut b1, mut b2) = ([0u8; 300], [0u8; 300], [0u8; 300], [0u8; 300]);
    let mut a: TcpSocket<'_, 2> = TcpSocket::new(&mut a1, &mut a2);
    let mut b: TcpSocket<'_, 2> = TcpSocket::new(&mut b1, &mut b2);
    let mut rng = DeterministicRng::from_seed(4);
    open(&mut net, &mut a, &mut b, &mut rng);
    a.close();
    b.close();
    let (mut a_closing, mut b_closing) = (false, false);
    for _ in 0..2000 {
        net.step(&mut a, &mut b);
        a_closing |= a.state() == State::Closing;
        b_closing |= b.state() == State::Closing;
        if a.state() == State::Closed && b.state() == State::Closed {
            break;
        }
    }
    assert!(a_closing && b_closing, "FINs did not cross");
    assert_eq!((a.state(), b.state()), (State::Closed, State::Closed));
}

#[test]
fn state_model_edges_are_exercised() {
    // The model check above is only as good as the transitions it sees: run
    // the scenario tests on this thread and require every edge of the RFC
    // 9293 diagram that TinyTCP implements to have been observed at least
    // once (and none outside the model, which `observe` already asserts).
    use State::*;
    EDGES.with(|e| e.borrow_mut().clear());
    clean_link_bidirectional();
    simultaneous_close_with_unsent_data();
    refused_and_unanswered_connects();
    abort_sends_reset_and_half_close_keeps_receiving();
    close_before_synchronized_cleans_up();
    simultaneous_close_over_link();
    random_segments_never_break_invariants();
    let seen = EDGES.with(|e| e.borrow().clone());
    let required = [
        (Closed, Listen),
        (Closed, SynSent),
        (Listen, SynReceived),
        (SynSent, Established),
        (SynReceived, Established),
        (Established, FinWait1),
        (Established, CloseWait),
        (FinWait1, FinWait2),
        (FinWait1, Closing),
        (FinWait2, TimeWait),
        (CloseWait, LastAck),
        (Closing, TimeWait),
        (LastAck, Closed),
        (TimeWait, Closed),
        (Established, Closed),
        (SynSent, Closed),
    ];
    let missing: Vec<_> = required
        .iter()
        .filter(|(f, t)| !seen.contains(&(*f as u8, *t as u8)))
        .collect();
    std::println!("observed {} edges: {:?}", seen.len(), seen);
    assert!(missing.is_empty(), "edges never exercised: {missing:?}");
}
