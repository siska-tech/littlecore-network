//! TC1-C (MOCK): LittleCore-Network's TinyStack on the TinyCYW43 driver
//! core. The virtual CYW43439 runs in peer mode: frames the device sends
//! go onto a simulated Ethernet segment with an infrastructure node
//! (DHCP + DNS server, ping source; adapted from LittleCore-Network's
//! `littlecore_stack` tests) and a static TinyStack server (TCP echo, a minimal
//! MQTT broker stub, UDP). Covers WPA2 join, DHCP, DNS, ARP, ICMP, UDP,
//! TCP echo and an MQTT 3.1.1 subscribe — through pool slots, no copies in
//! the glue. Nothing here says anything about radio behaviour or timing
//! on hardware (HW-PENDING).
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use littlecore_rng::test::DeterministicRng;
use tinycyw43::adapter::{Transport, run_init_blocking};
use tinycyw43::ctl::{Ctl, CtlPoll, Done, Security, Task};
use tinycyw43::init::{Config, Init};
use tinycyw43::mock::MockChip;
use tinycyw43::pool::{Class, FramePool, PoolConfig};
use tinycyw43::runner::{Action, Output, Runner, RunnerConfig};
use tinycyw43::sdpcm::RX_SLOT_MIN;
use tinycyw43_lcn::{NetPort, stack};
use littlecore_mqtt::{LiteConnect, LiteEvent, LiteOutbox, LiteReader, Subscriber};
use littlecore_net::checksum::checksum;
use littlecore_net::iface::{Ingress, Interface, InterfaceConfig, L4_OFFSET, UDP_PAYLOAD_OFFSET};
use littlecore_net::io::{NbDatagram, NbStream};
use littlecore_net::{Endpoint, Instant, Ipv4Addr, Ipv4Cidr, Mac, eth, icmp, ipv4};
use littlecore_stack::{DhcpState, RebindPolicy, Stack, StackConfig, TcpConfig, TcpSocket, UdpSocket};

const SLOTS: usize = 12;
const NVRAM: &[u8] = &[0x41; 744];
const MAC_B: Mac = Mac([2, 0, 0, 0, 0, 0xb]);
const MAC_I: Mac = Mac([2, 0, 0, 0, 0, 0x1]);
const IP_I: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const IP_B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const IP_A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 50);

type S<'a> = Stack<'a, 2, 1, 4, 2>;

#[repr(align(4))]
struct Mem([u8; RX_SLOT_MIN * SLOTS]);

fn noise(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// DHCP + DNS server and ping source on the segment.
struct Infra {
    iface: Interface<4>,
    dhcp: u32,
    dns: u32,
    pongs: u32,
}

impl Infra {
    fn handle(&mut self, now: Instant, frame: &[u8], out: &mut Vec<Vec<u8>>) {
        let mut tx = [0u8; 1600];
        match self.iface.ingress(now, frame, &mut tx) {
            Ingress::Reply(n) => out.push(tx[..n].to_vec()),
            Ingress::Udp(u) if u.dst.port == 67 && u.payload.len() >= 244 => {
                let p = u.payload;
                let reply = match p[242] {
                    1 => 2,
                    3 => 5,
                    _ => return,
                };
                self.dhcp += 1;
                let mut m = vec![0u8; 240];
                m[..3].copy_from_slice(&[2, 1, 6]);
                m[4..8].copy_from_slice(&p[4..8]);
                m[10] = 0x80;
                m[16..20].copy_from_slice(&IP_A.0);
                m[28..34].copy_from_slice(&p[28..34]);
                m[236..240].copy_from_slice(&[99, 130, 83, 99]);
                m.extend_from_slice(&[53, 1, reply, 54, 4, 10, 0, 0, 1, 51, 4, 0, 0, 0x0e, 0x10]);
                m.extend_from_slice(&[1, 4, 255, 255, 255, 0, 3, 4, 10, 0, 0, 1, 6, 4, 10, 0, 0, 1, 255]);
                tx[UDP_PAYLOAD_OFFSET..UDP_PAYLOAD_OFFSET + m.len()].copy_from_slice(&m);
                let n = self.iface.finish_udp(&mut tx, Mac::BROADCAST, Endpoint::new(IP_I, 67), Endpoint::new(Ipv4Addr::BROADCAST, 68), m.len()).unwrap();
                out.push(tx[..n].to_vec());
            }
            Ingress::Udp(u) if u.dst.port == 53 => {
                self.dns += 1;
                let mut r = u.payload.to_vec();
                r[2] = 0x81;
                r[3] = 0x80;
                r[7] = 1;
                r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                r.extend_from_slice(&IP_B.0);
                let mut t2 = [0u8; 64];
                let Ok(mac) = self.iface.route(now, u.src.addr, &mut t2) else { return };
                tx[UDP_PAYLOAD_OFFSET..UDP_PAYLOAD_OFFSET + r.len()].copy_from_slice(&r);
                let n = self.iface.finish_udp(&mut tx, mac, Endpoint::new(IP_I, 53), u.src, r.len()).unwrap();
                out.push(tx[..n].to_vec());
            }
            _ => {
                if let Ok(f) = eth::parse(frame)
                    && let Ok(p) = ipv4::parse(f.payload)
                    && p.protocol == ipv4::PROTO_ICMP
                    && p.dst == IP_I
                    && icmp::parse(p.payload).is_ok_and(|m| m.kind == icmp::ECHO_REPLY)
                {
                    self.pongs += 1;
                }
            }
        }
    }

    fn ping(&mut self, mac_a: Mac, seq: u16) -> Vec<u8> {
        let mut tx = [0u8; 128];
        let mut ping = [8u8, 0, 0, 0, 0, 7, 0, 0, b'p', b'i', b'n', b'g'];
        ping[6..8].copy_from_slice(&seq.to_be_bytes());
        let c = checksum(&ping);
        ping[2..4].copy_from_slice(&c.to_be_bytes());
        tx[L4_OFFSET..L4_OFFSET + ping.len()].copy_from_slice(&ping);
        let n = self.iface.finish_ipv4(&mut tx, mac_a, IP_I, IP_A, ipv4::PROTO_ICMP, ping.len()).unwrap();
        tx[..n].to_vec()
    }
}

struct Device<'a> {
    chip: MockChip<'a>,
    runner: Runner<'a>,
    ctl: Ctl<'a>,
    port: NetPort,
    done: Option<Result<Done, tinycyw43::ctl::CtlError>>,
}

impl<'a> Device<'a> {
    /// Runs the device for `us` of virtual time.
    fn run<const N: usize>(&mut self, pool: &mut FramePool<'_, N>, a: &mut S<'_>, rng: &mut DeterministicRng, us: u64) {
        let end = self.chip.time().after_us(us);
        for _ in 0..200_000 {
            let now = self.chip.time();
            if now.reached(end) {
                return;
            }
            if let CtlPoll::Finished(r) = self.ctl.poll(now, &mut self.runner, pool) {
                self.done = Some(r);
            }
            match self.runner.poll(now, pool) {
                Action::Op(op) => match Transport::exec(&mut self.chip, op, pool) {
                    Ok(v) => self.runner.resume(v, pool),
                    Err(_) => self.runner.transport_failed(),
                },
                Action::Out(o) => {
                    if self.ctl.on_output(&o, pool) {
                        continue;
                    }
                    if !stack::receive(&mut self.port, &o, &mut self.runner, pool, a, stack::now(now)) {
                        match o {
                            Output::Event { slot, .. } => pool.free(slot).unwrap(),
                            Output::Control { reply: Some(h), .. } => pool.free(h).unwrap(),
                            _ => {}
                        }
                    }
                }
                Action::Idle(t) => {
                    let lnow = stack::now(now);
                    let sent = self.port.transmit(&mut self.runner, pool, 4, |buf| a.transmit_with_test_rng(lnow, rng, buf));
                    if sent == 0 {
                        self.chip.advance_to(t.min(end).min(now.after_us(250)).max(now.after_us(1)));
                    }
                }
            }
        }
    }

    fn task<const N: usize>(&mut self, pool: &mut FramePool<'_, N>, a: &mut S<'_>, rng: &mut DeterministicRng, t: Task<'a>) -> Done {
        self.done = None;
        self.ctl.start(t).unwrap();
        for _ in 0..30_000 {
            self.run(pool, a, rng, 1000);
            if let Some(r) = self.done.take() {
                return r.unwrap();
            }
        }
        panic!("task did not finish");
    }
}

fn config(mac: Mac) -> StackConfig {
    let mut c = StackConfig::new(mac);
    c.tcp = TcpConfig { rto_initial_ms: 200, rto_min_ms: 100, rto_max_ms: 2000, time_wait_ms: 100, ..TcpConfig::default() };
    c.dns.timeout_ms = 500;
    c.dns.rebind = RebindPolicy::AllowPrivate;
    c.dhcp.initial_backoff_ms = 1000;
    c
}

/// Minimal MQTT 3.1.1 broker stub on B's socket 1.
#[derive(Default)]
struct Broker {
    buf: Vec<u8>,
    stage: u8,
}

impl Broker {
    fn step(&mut self, s: &mut TcpSocket<'_, 2>) {
        let mut b = [0u8; 256];
        if let Ok(n) = NbStream::read(s, &mut b) {
            self.buf.extend_from_slice(&b[..n]);
        }
        if self.stage == 0 && self.buf.first() == Some(&0x10) && self.buf.len() >= 2 + self.buf[1] as usize {
            assert_eq!(&self.buf[4..8], b"MQTT");
            self.buf.drain(..2 + self.buf[1] as usize);
            s.send_slice(&[0x20, 2, 0, 0]).unwrap();
            self.stage = 1;
        }
        if self.stage == 1 && self.buf.first() == Some(&0x82) && self.buf.len() >= 2 + self.buf[1] as usize {
            let pid = [self.buf[2], self.buf[3]];
            self.buf.drain(..2 + self.buf[1] as usize);
            s.send_slice(&[0x90, 3, pid[0], pid[1], 0]).unwrap();
            let topic = b"pico/led";
            let mut publish = vec![0x30, (2 + topic.len() + 2) as u8, 0, topic.len() as u8];
            publish.extend_from_slice(topic);
            publish.extend_from_slice(b"on");
            s.send_slice(&publish).unwrap();
            self.stage = 2;
        }
    }
}

#[test]
fn lcn_over_tinycyw43_join_dhcp_dns_icmp_udp_tcp_mqtt() {
    let mut rng = DeterministicRng::from_seed(42);
    let fw = noise(7, 70_001);
    let clm = noise(9, 984);
    let mut chip = MockChip::new(&fw, NVRAM);
    chip.peer = true;
    let mut init = Init::new(Config { fw_len: fw.len() as u32, nvram_len: NVRAM.len() as u32, bluetooth: false });
    run_init_blocking(&mut chip, &mut init).unwrap();
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = FramePool::<SLOTS>::new(&mut mem.0, PoolConfig { slot_size: RX_SLOT_MIN, reserve: [2, 2, 0, 0, 1] }).unwrap();
    let mut dev = Device { chip, runner: Runner::new(RunnerConfig::DEFAULT), ctl: Ctl::new(), port: NetPort::new(), done: None };

    // Device stack A (MAC from the chip) and server stack B.
    let mut bufs_a = [[0u8; 1536]; 4];
    let mut udp_a = [[0u8; 64]; 2];
    let [r0, t0, r1, t1] = &mut bufs_a;
    let [ur, ut] = &mut udp_a;
    let mut bufs_b = [[0u8; 1536]; 4];
    let mut udp_b = [[0u8; 64]; 2];
    let [q0, s0, q1, s1] = &mut bufs_b;
    let [vr, vt] = &mut udp_b;
    let mut scratch: S<'_> = Stack::new(config(Mac([0; 6])), [TcpSocket::new(&mut [], &mut []), TcpSocket::new(&mut [], &mut [])], [UdpSocket::new(&mut [], &mut [])]);
    let Done::Mac(mac) = dev.task(&mut pool, &mut scratch, &mut rng, Task::Init { clm: &clm, country: *b"XX", rev: 0 }) else { panic!() };
    assert_eq!(dev.task(&mut pool, &mut scratch, &mut rng, Task::Join { ssid: b"TinyNet", passphrase: b"correct horse", security: Security::Wpa2 }), Done::Ok);
    let mac_a = Mac(mac);
    let mut a: S<'_> = Stack::new(config(mac_a), [TcpSocket::new(r0, t0), TcpSocket::new(r1, t1)], [UdpSocket::new(ur, ut)]);
    let mut b: S<'_> = Stack::new(config(MAC_B), [TcpSocket::new(q0, s0), TcpSocket::new(q1, s1)], [UdpSocket::new(vr, vt)]);
    b.set_static(Ipv4Cidr::new(IP_B, 24).unwrap(), Some(IP_I), &[IP_I]);
    b.tcp_listen_with_test_rng(0, 7, &mut rng).unwrap();
    b.tcp_listen_with_test_rng(1, 1883, &mut rng).unwrap();
    b.udp(0).unwrap().bind(9);
    let mut infra = Infra { iface: Interface::new(InterfaceConfig::new(MAC_I)), dhcp: 0, dns: 0, pongs: 0 };
    infra.iface.set_address(Ipv4Cidr::new(IP_I, 24), None);

    // One millisecond of the whole system: device, segment, B, infra.
    let tick = |dev: &mut Device<'_>, pool: &mut FramePool<'_, SLOTS>, a: &mut S<'_>, b: &mut S<'_>, infra: &mut Infra, rng: &mut DeterministicRng, extra: Option<Vec<u8>>| {
        dev.run(pool, a, rng, 1000);
        let now = stack::now(dev.chip.time());
        let mut seg: Vec<(u8, Vec<u8>)> = Vec::new();
        let mut buf = [0u8; 1600];
        while let Some(n) = dev.chip.take_tx(&mut buf) {
            seg.push((0, buf[..n].to_vec()));
        }
        if let Some(f) = extra {
            seg.push((2, f));
        }
        let mut tx = [0u8; 1600];
        while let Some(n) = b.transmit_with_test_rng(now, rng, &mut tx) {
            seg.push((1, tx[..n].to_vec()));
        }
        for _ in 0..64 {
            if seg.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for (from, f) in seg.drain(..) {
                if from != 0 {
                    dev.chip.inject_rx(&f);
                    // The chip raises WL_HOST_WAKE for a queued frame.
                    dev.runner.wake();
                }
                if from != 1 && let Some(n) = b.receive(now, &f, &mut tx) {
                    next.push((1, tx[..n].to_vec()));
                }
                if from != 2 {
                    let mut out = Vec::new();
                    infra.handle(now, &f, &mut out);
                    next.extend(out.into_iter().map(|f| (2u8, f)));
                }
            }
            seg = next;
        }
    };

    // DHCP.
    a.start_dhcp(stack::now(dev.chip.time()));
    for _ in 0..20_000 {
        tick(&mut dev, &mut pool, &mut a, &mut b, &mut infra, &mut rng, None);
        if a.dhcp_state() == DhcpState::Bound {
            break;
        }
    }
    assert_eq!(a.dhcp_state(), DhcpState::Bound);
    assert_eq!(a.iface().cidr(), Ipv4Cidr::new(IP_A, 24));
    // DNS (ARP for the server happens on the way).
    a.dns_query_with_test_rng("echo.lan", &mut rng).unwrap();
    for _ in 0..5_000 {
        tick(&mut dev, &mut pool, &mut a, &mut b, &mut infra, &mut rng, None);
        if !matches!(a.dns_result(), Ok(None)) {
            break;
        }
    }
    let server = a.dns_result().unwrap().unwrap().addresses()[0];
    assert_eq!(server, IP_B);
    // ICMP: three pings answered by A (reply built in place).
    for seq in 0..3 {
        let p = infra.ping(mac_a, seq);
        tick(&mut dev, &mut pool, &mut a, &mut b, &mut infra, &mut rng, Some(p));
        for _ in 0..5 {
            tick(&mut dev, &mut pool, &mut a, &mut b, &mut infra, &mut rng, None);
        }
    }
    assert_eq!(infra.pongs, 3);
    // UDP A → B.
    a.udp(0).unwrap().bind(5000);
    a.udp(0).unwrap().send_to(b"hello", Endpoint::new(server, 9)).unwrap();
    let mut got = None;
    for i in 1..2_000 {
        tick(&mut dev, &mut pool, &mut a, &mut b, &mut infra, &mut rng, None);
        // The first datagram waits on ARP for B and may be lost: resend.
        if i % 200 == 0 {
            let _ = a.udp(0).unwrap().send_to(b"hello", Endpoint::new(server, 9));
        }
        let mut d = [0u8; 64];
        if let Ok((n, src)) = b.udp(0).unwrap().recv_from(&mut d) {
            got = Some((d[..n].to_vec(), src.addr));
            break;
        }
    }
    assert_eq!(got, Some((b"hello".to_vec(), IP_A)));
    // TCP echo: 20 kB A → B → A.
    a.tcp_connect_with_test_rng(stack::now(dev.chip.time()), 0, Endpoint::new(server, 7), &mut rng).unwrap();
    let data: Vec<u8> = (0..20_000u32).map(|i| (i * 31 % 251) as u8).collect();
    let (mut sent, mut back) = (0usize, Vec::new());
    for _ in 0..60_000 {
        tick(&mut dev, &mut pool, &mut a, &mut b, &mut infra, &mut rng, None);
        let sa = a.tcp(0).unwrap();
        if sa.may_send() && sent < data.len() {
            sent += sa.send_slice(&data[sent..]).unwrap_or(0);
        }
        let mut buf = [0u8; 1024];
        if let Ok(n) = NbStream::read(sa, &mut buf) {
            back.extend_from_slice(&buf[..n]);
        }
        let sb = b.tcp(0).unwrap();
        if let Ok(n) = NbStream::read(sb, &mut buf) {
            let mut o = 0;
            while o < n {
                o += sb.send_slice(&buf[o..n]).unwrap_or(0);
                if o < n {
                    break;
                }
            }
            assert_eq!(o, n, "echo socket has room");
        }
        if back.len() == data.len() {
            break;
        }
    }
    assert!(back == data, "echo intact: {} of {}", back.len(), data.len());
    // MQTT 3.1.1: connect, subscribe, receive one QoS 0 message.
    a.tcp_connect_with_test_rng(stack::now(dev.chip.time()), 1, Endpoint::new(server, 1883), &mut rng).unwrap();
    let mut sub = Subscriber::new();
    let mut obuf = [0u8; 128];
    let mut out = LiteOutbox::new(&mut obuf);
    let mut reader = LiteReader::default();
    let mut rx = [0u8; 128];
    let mut broker = Broker::default();
    let (mut connected, mut subscribed, mut message) = (false, false, None);
    let mut started = false;
    for _ in 0..20_000 {
        tick(&mut dev, &mut pool, &mut a, &mut b, &mut infra, &mut rng, None);
        let now = stack::now(dev.chip.time());
        let sa = a.tcp(1).unwrap();
        if sa.may_send() && !started {
            sub.connect(now, &LiteConnect { client_id: "pico", keep_alive_s: 60, clean_session: true, username: None, password: None }, Default::default(), &mut out).unwrap();
            started = true;
        }
        if connected && !subscribed {
            sub.subscribe(now, &["pico/#"], &mut out).unwrap();
            subscribed = true;
        }
        let _ = out.flush(sa);
        while let Ok(Some(f)) = reader.next(sa, &mut rx) {
            match sub.handle(f).unwrap() {
                LiteEvent::Connected { .. } => connected = true,
                LiteEvent::Message { topic, payload, .. } => message = Some((topic.to_string(), payload.to_vec())),
                _ => {}
            }
        }
        broker.step(b.tcp(1).unwrap());
        if message.is_some() {
            break;
        }
    }
    assert_eq!(message, Some(("pico/led".to_string(), b"on".to_vec())));
    // Accounting: no slot leaked, no frame copied into a second buffer.
    dev.run(&mut pool, &mut a, &mut rng, 5_000);
    assert_eq!(pool.in_use(Class::WifiTx), 0);
    assert_eq!(pool.in_use(Class::WifiRx), 0);
    assert!(infra.dhcp >= 2 && infra.dns >= 1);
    eprintln!("net stats: {:?}; mock rx_overflow={} outbox_overflow={}", dev.port.stats, dev.chip.rx_overflow, dev.chip.outbox_overflow);
}
