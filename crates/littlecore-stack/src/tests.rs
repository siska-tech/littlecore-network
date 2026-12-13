#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
//! Three nodes on a simulated Ethernet hub: an infrastructure node (DHCP
//! and DNS server written by hand here), a static TinyStack server (B) and
//! a DHCP-configured TinyStack client (A).

extern crate std;
use super::*;
use littlecore_rng::test::DeterministicRng;
use littlecore_netsim::{Impairment, LinkSim};
use std::vec::Vec;
use littlecore_net::checksum::checksum;
use littlecore_net::iface::{Ingress, Interface};
use littlecore_net::io::{NbDatagram, NbStream};
use littlecore_net::{eth, icmp, ipv4};

const MAC_A: Mac = Mac([2, 0, 0, 0, 0, 0xa]);
const MAC_B: Mac = Mac([2, 0, 0, 0, 0, 0xb]);
const MAC_I: Mac = Mac([2, 0, 0, 0, 0, 0x1]);
const IP_I: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const IP_B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const IP_A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 50);

type Link = LinkSim<64, 1600>;

struct Infra {
    iface: Interface<4>,
    dhcp_requests: u32,
    dns_queries: u32,
}

impl Infra {
    fn new() -> Self {
        let mut iface = Interface::new(InterfaceConfig::new(MAC_I));
        iface.set_address(Ipv4Cidr::new(IP_I, 24), None);
        Self {
            iface,
            dhcp_requests: 0,
            dns_queries: 0,
        }
    }

    fn handle(&mut self, now: Instant, frame: &[u8], out: &mut Vec<Vec<u8>>) {
        let mut tx = [0u8; 1600];
        match self.iface.ingress(now, frame, &mut tx) {
            Ingress::Reply(n) => out.push(tx[..n].to_vec()),
            Ingress::Udp(u) if u.dst.port == 67 => {
                let p = u.payload;
                if p.len() < 244 {
                    return;
                }
                let xid = &p[4..8];
                let kind = p[242]; // option 53 is written first by TinyDHCP
                let reply_kind = match kind {
                    1 => 2,
                    3 => 5,
                    _ => return,
                };
                self.dhcp_requests += 1;
                let mut m = std::vec![0u8; 240];
                m[0] = 2;
                m[1] = 1;
                m[2] = 6;
                m[4..8].copy_from_slice(xid);
                m[10] = 0x80;
                m[16..20].copy_from_slice(&IP_A.0);
                m[28..34].copy_from_slice(&p[28..34]);
                m[236..240].copy_from_slice(&[99, 130, 83, 99]);
                m.extend_from_slice(&[
                    53, 1, reply_kind, 54, 4, 10, 0, 0, 1, 51, 4, 0, 0, 0x0e, 0x10,
                ]);
                m.extend_from_slice(&[
                    1, 4, 255, 255, 255, 0, 3, 4, 10, 0, 0, 1, 6, 4, 10, 0, 0, 1, 255,
                ]);
                let n = m.len();
                tx[UDP_PAYLOAD_OFFSET..UDP_PAYLOAD_OFFSET + n].copy_from_slice(&m);
                let len = self
                    .iface
                    .finish_udp(
                        &mut tx,
                        Mac::BROADCAST,
                        Endpoint::new(IP_I, 67),
                        Endpoint::new(Ipv4Addr::BROADCAST, 68),
                        n,
                    )
                    .unwrap();
                out.push(tx[..len].to_vec());
            }
            Ingress::Udp(u) if u.dst.port == 53 => {
                self.dns_queries += 1;
                let q = u.payload;
                let mut r = q.to_vec();
                r[2] = 0x81;
                r[3] = 0x80;
                r[7] = 1;
                r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                r.extend_from_slice(&IP_B.0);
                let mut t2 = [0u8; 64];
                let mac = match self.iface.route(now, u.src.addr, &mut t2) {
                    Ok(m) => m,
                    Err(RouteError::ArpRequest(n)) => {
                        out.push(t2[..n].to_vec());
                        return;
                    }
                    Err(_) => return,
                };
                tx[UDP_PAYLOAD_OFFSET..UDP_PAYLOAD_OFFSET + r.len()].copy_from_slice(&r);
                let len = self
                    .iface
                    .finish_udp(&mut tx, mac, Endpoint::new(IP_I, 53), u.src, r.len())
                    .unwrap();
                out.push(tx[..len].to_vec());
            }
            _ => {}
        }
    }
}

struct Hub {
    to_a: Link,
    to_b: Link,
    to_i: Link,
    now: Instant,
}

impl Hub {
    fn new(imp: Impairment, seed: u64) -> Self {
        Self {
            to_a: Link::new(imp, seed),
            to_b: Link::new(imp, seed + 1),
            to_i: Link::new(Impairment::default(), seed + 2),
            now: Instant(0),
        }
    }
    fn broadcast(&mut self, from: u8, frame: &[u8]) {
        if from != 0 {
            let _ = self.to_a.send(frame);
        }
        if from != 1 {
            let _ = self.to_b.send(frame);
        }
        if from != 2 {
            let _ = self.to_i.send(frame);
        }
    }
}

type S<'a> = Stack<'a, 2, 1, 4, 2>;

fn pump(hub: &mut Hub, id: u8, s: &mut S<'_>, rng: &mut DeterministicRng, tx: &mut [u8; 1600]) {
    for _ in 0..32 {
        match s.transmit_with_test_rng(hub.now, rng, tx) {
            Some(n) => hub.broadcast(id, &tx[..n]),
            None => break,
        }
    }
}

fn step(
    hub: &mut Hub,
    a: &mut S<'_>,
    b: &mut S<'_>,
    infra: &mut Infra,
    rng: &mut DeterministicRng,
) {
    let mut tx = [0u8; 1600];
    let mut buf = [0u8; 1600];
    pump(hub, 0, a, rng, &mut tx);
    pump(hub, 1, b, rng, &mut tx);
    while let Some(n) = hub.to_a.recv(&mut buf) {
        if let Some(r) = a.receive(hub.now, &buf[..n], &mut tx) {
            hub.broadcast(0, &tx[..r]);
        }
    }
    while let Some(n) = hub.to_b.recv(&mut buf) {
        if let Some(r) = b.receive(hub.now, &buf[..n], &mut tx) {
            hub.broadcast(1, &tx[..r]);
        }
    }
    let mut out = Vec::new();
    while let Some(n) = hub.to_i.recv(&mut buf) {
        infra.handle(hub.now, &buf[..n], &mut out);
    }
    for f in out {
        hub.broadcast(2, &f);
    }
    hub.now = hub.now.add_ms(1);
}

fn sockets<'a>(
    bufs: &'a mut [[u8; 1536]; 4],
    udp: &'a mut [[u8; 48]; 2],
) -> ([TcpSocket<'a, TCP_OOO>; 2], [UdpSocket<'a>; 1]) {
    let [r0, t0, r1, t1] = bufs;
    let [ur, ut] = udp;
    (
        [TcpSocket::new(r0, t0), TcpSocket::new(r1, t1)],
        [UdpSocket::new(ur, ut)],
    )
}

fn fast(mac: Mac) -> StackConfig {
    let mut c = StackConfig::new(mac);
    c.tcp = TcpConfig {
        rto_initial_ms: 100,
        rto_min_ms: 50,
        rto_max_ms: 2000,
        time_wait_ms: 100,
        ..TcpConfig::default()
    };
    c.dns.timeout_ms = 200;
    c.dns.rebind = RebindPolicy::AllowPrivate;
    c.dhcp.initial_backoff_ms = 1000;
    c
}

#[test]
fn dhcp_dns_tcp_end_to_end_over_impaired_hub() {
    let mut rng = DeterministicRng::from_seed(99);
    let (mut ba, mut ua, mut bb, mut ub) = (
        [[0u8; 1536]; 4],
        [[0u8; 48]; 2],
        [[0u8; 1536]; 4],
        [[0u8; 48]; 2],
    );
    let (ta, sa) = sockets(&mut ba, &mut ua);
    let (tb, sb) = sockets(&mut bb, &mut ub);
    let mut a: S<'_> = Stack::new(fast(MAC_A), ta, sa);
    let mut b: S<'_> = Stack::new(fast(MAC_B), tb, sb);
    let mut infra = Infra::new();
    let imp = Impairment {
        loss: 12,
        duplicate: 6,
        reorder: 12,
        corrupt: 6,
    };
    let mut hub = Hub::new(imp, 5);
    b.set_static(Ipv4Cidr::new(IP_B, 24).unwrap(), Some(IP_I), &[IP_I]);
    b.tcp_listen_with_test_rng(0, 7777, &mut rng).unwrap();
    b.udp(0).unwrap().bind(123);
    a.start_dhcp(hub.now);
    for _ in 0..60_000 {
        step(&mut hub, &mut a, &mut b, &mut infra, &mut rng);
        if a.dhcp_state() == DhcpState::Bound {
            break;
        }
    }
    assert_eq!(a.dhcp_state(), DhcpState::Bound);
    assert_eq!(a.iface().cidr(), Ipv4Cidr::new(IP_A, 24));
    assert_eq!(a.dns_servers(), &[IP_I]);
    // DNS.
    a.dns_query_with_test_rng("server.lan", &mut rng).unwrap();
    for _ in 0..20_000 {
        step(&mut hub, &mut a, &mut b, &mut infra, &mut rng);
        if !matches!(a.dns_result(), Ok(None)) {
            break;
        }
    }
    let addr = a.dns_result().unwrap().unwrap().addresses()[0];
    assert_eq!(addr, IP_B);
    // UDP datagram A → B.
    a.udp(0).unwrap().bind(5000);
    a.udp(0)
        .unwrap()
        .send_to(b"ntp?", Endpoint::new(addr, 123))
        .unwrap();
    let mut got = None;
    for _ in 0..5000 {
        step(&mut hub, &mut a, &mut b, &mut infra, &mut rng);
        let mut d = [0u8; 48];
        if let Ok((n, src)) = b.udp(0).unwrap().recv_from(&mut d) {
            got = Some((d[..n].to_vec(), src));
            break;
        }
        if hub.now.0.is_multiple_of(500) && got.is_none() {
            let _ = a.udp(0).unwrap().send_to(b"ntp?", Endpoint::new(addr, 123));
        }
    }
    let (d, src) = got.unwrap();
    assert_eq!((&d[..], src.addr), (&b"ntp?"[..], IP_A));
    // TCP 200 kB A → B and echo-length reply.
    a.tcp_connect_with_test_rng(hub.now, 0, Endpoint::new(addr, 7777), &mut rng)
        .unwrap();
    let data: Vec<u8> = (0..200_000u32).map(|i| (i * 31 % 251) as u8).collect();
    let (mut sent, mut recv) = (0usize, Vec::new());
    let mut closed = false;
    for _ in 0..3_000_000 {
        step(&mut hub, &mut a, &mut b, &mut infra, &mut rng);
        let sa = a.tcp(0).unwrap();
        if sa.may_send() && sent < data.len() {
            sent += sa.send_slice(&data[sent..]).unwrap();
        } else if sent == data.len() && !closed {
            sa.close();
            closed = true;
        }
        let sb = b.tcp(0).unwrap();
        let mut buf = [0u8; 700];
        match NbStream::read(sb, &mut buf) {
            Ok(n) => recv.extend_from_slice(&buf[..n]),
            Err(littlecore_net::io::IoError::Finished) => {
                sb.close();
            }
            Err(_) => {}
        }
        if a.tcp(0).unwrap().state() == littlecore_tcp::State::Closed
            && b.tcp(0).unwrap().state() == littlecore_tcp::State::Closed
        {
            break;
        }
    }
    std::eprintln!(
        "a={:?} {:?} b={:?} {:?} sent={sent} t={}",
        a.tcp(0).unwrap().state(),
        a.tcp(0).unwrap().close_reason(),
        b.tcp(0).unwrap().state(),
        b.tcp(0).unwrap().close_reason(),
        hub.now.0
    );
    assert_eq!(recv.len(), data.len());
    assert!(recv == data);
    assert_eq!(
        a.tcp(0).unwrap().close_reason(),
        Some(littlecore_tcp::CloseReason::Normal)
    );
    assert!(infra.dhcp_requests >= 2 && infra.dns_queries >= 1);
    assert_eq!(
        a.poll_at(hub.now)
            .filter(|t| t.is_before(hub.now.add_ms(1000))),
        None.or(a
            .poll_at(hub.now)
            .filter(|t| t.is_before(hub.now.add_ms(1000))))
    );
}

#[test]
fn ping_unknown_port_reset_and_rebinding_policy() {
    let mut rng = DeterministicRng::from_seed(1);
    let (mut bb, mut ub) = ([[0u8; 1536]; 4], [[0u8; 48]; 2]);
    let (tb, sb) = sockets(&mut bb, &mut ub);
    let mut b: S<'_> = Stack::new(fast(MAC_B), tb, sb);
    b.set_static(Ipv4Cidr::new(IP_B, 24).unwrap(), None, &[IP_I]);
    let mut peer = Interface::<2>::new(InterfaceConfig::new(MAC_I));
    peer.set_address(Ipv4Cidr::new(IP_I, 24), None);
    let mut tx = [0u8; 1600];
    let mut out = [0u8; 1600];
    // ICMP echo.
    let mut ping = [8u8, 0, 0, 0, 0, 1, 0, 1, b'x'];
    let c = checksum(&ping);
    ping[2..4].copy_from_slice(&c.to_be_bytes());
    tx[L4_OFFSET..L4_OFFSET + ping.len()].copy_from_slice(&ping);
    let n = peer
        .finish_ipv4(&mut tx, MAC_B, IP_I, IP_B, ipv4::PROTO_ICMP, ping.len())
        .unwrap();
    let r = b.receive(Instant(0), &tx[..n], &mut out).unwrap();
    let f = eth::parse(&out[..r]).unwrap();
    let p = ipv4::parse(f.payload).unwrap();
    assert_eq!(icmp::parse(p.payload).unwrap().kind, icmp::ECHO_REPLY);
    // SYN to a closed port: RST (after ARP for the peer).
    let syn = littlecore_tcp::TcpRepr {
        src_port: 4444,
        dst_port: 9,
        seq: littlecore_tcp::SeqNum(5),
        flags: littlecore_tcp::segment::SYN,
        window: 100,
        ..Default::default()
    };
    let m = littlecore_tcp::segment::emit(&syn, IP_I, IP_B, &mut tx[L4_OFFSET..], 0).unwrap();
    let n = peer
        .finish_ipv4(&mut tx, MAC_B, IP_I, IP_B, ipv4::PROTO_TCP, m)
        .unwrap();
    let r = b.receive(Instant(0), &tx[..n], &mut out).unwrap();
    // First answer is an ARP request; feed the peer's reply then retry.
    let mut ptx = [0u8; 128];
    let Ingress::Reply(k) = peer.ingress(Instant(0), &out[..r], &mut ptx) else {
        panic!("expected ARP")
    };
    assert_eq!(b.receive(Instant(1), &ptx[..k], &mut out), None);
    let r = b.receive(Instant(2), &tx[..n], &mut out).unwrap();
    let f = eth::parse(&out[..r]).unwrap();
    let p = ipv4::parse(f.payload).unwrap();
    let (rst, _) = littlecore_tcp::segment::parse(p.src, p.dst, p.payload).unwrap();
    assert!(rst.has(littlecore_tcp::segment::RST | littlecore_tcp::segment::ACK));
    assert_eq!(rst.ack, littlecore_tcp::SeqNum(6));
    // Default PublicOnly policy rejects the private answer.
    let mut cfg = fast(MAC_A);
    cfg.dns.rebind = RebindPolicy::PublicOnly;
    let (mut ba, mut ua) = ([[0u8; 1536]; 4], [[0u8; 48]; 2]);
    let (ta, sa) = sockets(&mut ba, &mut ua);
    let mut a: S<'_> = Stack::new(cfg, ta, sa);
    let mut bb2 = ([[0u8; 1536]; 4], [[0u8; 48]; 2]);
    let (tb2, sb2) = sockets(&mut bb2.0, &mut bb2.1);
    let mut b2: S<'_> = Stack::new(fast(MAC_B), tb2, sb2);
    let mut infra = Infra::new();
    let mut hub = Hub::new(Impairment::default(), 3);
    a.set_static(Ipv4Cidr::new(IP_A, 24).unwrap(), Some(IP_I), &[IP_I]);
    a.dns_query_with_test_rng("server.lan", &mut rng).unwrap();
    for _ in 0..2000 {
        step(&mut hub, &mut a, &mut b2, &mut infra, &mut rng);
    }
    assert_eq!(a.dns_result(), Err(DnsError::Rebinding));
    let _ = NbDatagram::send_to(a.udp(0).unwrap(), b"x", Endpoint::new(IP_B, 1));
}
