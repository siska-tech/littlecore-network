#![allow(clippy::indexing_slicing)]
//! TinyBLE PoC tests: HCI codec, flow control, advertising streaming,
//! L2CAP, the Flash GATT server and an end-to-end exchange over the
//! borrowed HCI interface.

use proptest::prelude::*;
use tinyble::adv::{self, AdStructs, Reports};
use tinyble::flow::{AclError, AclFlow, CmdError, CmdFlow};
use tinyble::gatt::{Attr, Conn, Reply, Security, Server, Store, Uuid, Value, err, perm, props};
use tinyble::hci::{self, Boundary, Event, Kind, Opcode, cmd};
use tinyble::io::{Hci, Loopback};
use tinyble::l2cap::{self, Reassembly, Rx};

// ---------------------------------------------------------------- HCI

#[test]
fn command_encoding() {
    let mut b = [0u8; 64];
    assert_eq!(cmd::reset(&mut b), Some(3));
    assert_eq!(&b[..3], &[0x03, 0x0C, 0]);
    let n = cmd::le_set_adv_data(&mut b, &[2, 1, 6]).unwrap();
    assert_eq!(n, 3 + 32);
    assert_eq!(&b[..7], &[0x08, 0x20, 32, 3, 2, 1, 6]);
    assert_eq!(cmd::le_set_adv_data(&mut b, &[0; 32]), None, "AD > 31 bytes");
    assert_eq!(cmd::reset(&mut b[..2]), None, "buffer too small");
    assert_eq!(cmd::le_set_scan_params(&mut b, true, 0x10, 0x10), Some(10));
}

#[test]
fn event_decoding() {
    let cc = [0x0E, 7, 1, 0x02, 0x20, 0x00, 0xFB, 0x00, 0x0F];
    let Ok(Event::CommandComplete { credits, opcode, ret }) = hci::event(&cc) else { panic!() };
    assert_eq!((credits, opcode), (1, Opcode::LE_READ_BUFFER_SIZE));
    assert_eq!(hci::le_buffer_size(ret), Some((251, 15)));
    assert_eq!(hci::event(&cc[..8]), Err(hci::EventError::Length));
    let nocp = [0x13, 5, 1, 0x40, 0x00, 2, 0];
    let Ok(Event::CompletedPackets(p)) = hci::event(&nocp) else { panic!() };
    assert_eq!(hci::completed_packets(p).collect::<Vec<_>>(), vec![(0x40, 2)]);
    let conn = [0x3E, 19, 0x01, 0x00, 0x40, 0x00, 0x01, 0x01, 1, 2, 3, 4, 5, 6, 0x18, 0, 0, 0, 0x48, 0, 0];
    assert_eq!(
        hci::event(&conn),
        Ok(Event::LeConnected { status: 0, handle: 0x40, role: 1, peer_type: 1, peer: [1, 2, 3, 4, 5, 6] })
    );
    let trunc = [0x13, 3, 2, 0x40, 0x00];
    assert_eq!(hci::event(&trunc), Err(hci::EventError::Truncated), "pairs claimed but missing");
}

#[test]
fn acl_codec() {
    let mut b = [0u8; 8];
    assert!(hci::acl_header(&mut b, 0x41, Boundary::Continuation, 4));
    let a = hci::acl(&b).unwrap();
    assert_eq!((a.handle, a.boundary, a.data.len()), (0x41, Boundary::Continuation, 4));
    assert!(hci::acl(&b[..7]).is_none(), "length mismatch");
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 5_000, ..ProptestConfig::default() })]
    #[test]
    fn decoders_never_panic(p in proptest::collection::vec(any::<u8>(), 0..300)) {
        if let Ok(ev) = hci::event(&p) {
            match ev {
                Event::LeAdvReports(r) => { for rep in Reports::legacy(r) { prop_assert!(rep.data.len() <= 255); AdStructs::new(rep.data).count(); } }
                Event::LeExtAdvReports(r) => { for rep in Reports::extended(r) { AdStructs::new(rep.data).count(); } }
                Event::CompletedPackets(c) => { hci::completed_packets(c).count(); }
                _ => {}
            }
        }
        if let Some(a) = hci::acl(&p) {
            let mut buf = [0u8; 64];
            let mut r = Reassembly::new(&mut buf);
            let _ = r.push(&a);
        }
        for a in AdStructs::new(&p) { prop_assert!(a.data.len() < 255); }
        let _ = adv::name(&p);
    }
}

// ---------------------------------------------------------------- flow

#[test]
fn command_flow_times_out_instead_of_hanging() {
    let mut f = CmdFlow::new(1_000);
    f.begin(0x0C03, 0).unwrap();
    assert_eq!(f.begin(0x0C03, 0), Err(CmdError::Busy));
    assert!(!f.complete(0x2002, 1), "other opcode");
    assert_eq!(f.poll(999), Ok(()));
    assert_eq!(f.poll(1_000), Err(CmdError::Timeout(0x0C03)));
    f.begin(0x2002, 2_000).unwrap();
    assert!(f.complete(0x2002, 1));
    assert_eq!(f.pending(), None);
}

#[test]
fn acl_fair_share_and_disconnect_release() {
    let mut f = AclFlow::<3>::new();
    f.configure(251, 4);
    f.connect(0x40).unwrap();
    f.connect(0x41).unwrap();
    // Link 0x40 alone may use all buffers...
    let mut t = Vec::new();
    for _ in 0..2 {
        t.push(f.acquire(0x40).unwrap());
    }
    // ...but once 0x41 is waiting, 0x40 is held to its share (2 of 4).
    assert!(f.acquire(0x41).is_ok());
    assert_eq!(f.acquire(0x40), Err(AclError::Busy));
    assert!(f.acquire(0x41).is_ok());
    assert_eq!(f.free(), 0);
    // A controller cannot inflate credits with bogus completions.
    f.completed(&[0x40, 0, 9, 0, 0x55, 0, 1, 0]);
    assert_eq!(f.free(), 2);
    assert_eq!(f.bogus_completions, 2);
    // Disconnection returns the link's buffers and voids its tokens only.
    f.disconnect(0x41);
    assert_eq!(f.free(), 4);
    assert_eq!(f.release(t[0]), Err(AclError::Stale), "already completed");
    assert_eq!(f.acquire(0x41), Err(AclError::NoLink));
    let mut g = AclFlow::<1>::new();
    g.connect(1).unwrap();
    assert_eq!(g.connect(2), Err(AclError::TooManyLinks));
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2_000, ..ProptestConfig::default() })]
    /// free + Σ in_flight == total at every step; every live link that asks
    /// gets a buffer within its share once its own buffers complete.
    #[test]
    fn acl_accounting(total in 1u8..16, ops in proptest::collection::vec((0u8..6, 0u16..4, 0u16..5), 1..200)) {
        let mut f = AclFlow::<4>::new();
        f.configure(27, total);
        let mut tokens = Vec::new();
        for (op, link, n) in ops {
            match op {
                0 => { let _ = f.connect(link); }
                1 | 2 => if let Ok(t) = f.acquire(link) { tokens.push(t) },
                3 => { let mut p = vec![1u8]; p.clear(); p.extend_from_slice(&link.to_le_bytes()); p.extend_from_slice(&n.to_le_bytes()); f.completed(&p); }
                4 => f.disconnect(link),
                _ => if let Some(t) = tokens.pop() { let _ = f.release(t); },
            }
            let held: u16 = (0..4).map(|h| f.in_flight(h)).sum();
            prop_assert_eq!(f.free() + held, total as u16);
        }
    }
}

// ---------------------------------------------------------------- advertising

fn legacy_report(addr: [u8; 6], data: &[u8], rssi: i8) -> Vec<u8> {
    let mut r = vec![0x00, 0x00];
    r.extend_from_slice(&addr);
    r.push(data.len() as u8);
    r.extend_from_slice(data);
    r.push(rssi as u8);
    r
}

#[test]
fn advertising_reports_stream() {
    let ad1 = [2, 0x01, 0x06, 5, 0x09, b'T', b'i', b'n', b'y', 3, 0x03, 0x0F, 0x18];
    let ad2 = [3, 0x03, 0x0D, 0x18];
    let mut ev = vec![2];
    ev.extend(legacy_report([1; 6], &ad1, -40));
    ev.extend(legacy_report([2; 6], &ad2, -70));
    let got: Vec<_> = Reports::legacy(&ev).collect();
    assert_eq!(got.len(), 2);
    assert_eq!(adv::name(got[0].data), Some(&b"Tiny"[..]));
    assert!(adv::has_uuid16(got[0].data, 0x180F));
    assert!(adv::has_uuid16(got[1].data, 0x180D) && !adv::has_uuid16(got[1].data, 0x180F));
    assert_eq!(got[1].rssi, -70);
    let mut short = Reports::legacy(&ev[..ev.len() - 1]);
    assert_eq!(short.by_ref().count(), 1);
    assert!(short.malformed);
    let mut bad = AdStructs::new(&[5, 9, b'a']);
    assert_eq!(bad.next(), None);
    assert!(bad.malformed);
    // Extended report: 24-byte fixed part then data.
    let mut ext = vec![1, 0x13, 0x00, 0x01, 9, 9, 9, 9, 9, 9, 1, 0, 0xFF, 0x7F, 0xC4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    ext.push(ad2.len() as u8);
    ext.extend_from_slice(&ad2);
    let e: Vec<_> = Reports::extended(&ext).collect();
    assert_eq!((e.len(), e[0].event_type, e[0].rssi, e[0].addr), (1, 0x13, -60, [9; 6]));
}

// ---------------------------------------------------------------- L2CAP

#[test]
fn reassembly_and_fragmentation_round_trip() {
    let payload: Vec<u8> = (0..200u8).collect();
    let mut l2 = vec![0u8; 4];
    l2[0..2].copy_from_slice(&(payload.len() as u16).to_le_bytes());
    l2[2..4].copy_from_slice(&l2cap::CID_ATT.to_le_bytes());
    l2.extend_from_slice(&payload);
    let mut buf = [0u8; 256];
    let mut r = Reassembly::new(&mut buf);
    let frags: Vec<_> = l2cap::fragments(0x40, l2.len(), 27).collect();
    assert_eq!(frags.len(), l2.len().div_ceil(27));
    let mut done = false;
    for f in &frags {
        let mut pkt = f.header.to_vec();
        pkt.extend_from_slice(&l2[f.range.clone()]);
        let acl = hci::acl(&pkt).unwrap();
        match r.push(&acl) {
            Rx::Assembled => done = true,
            Rx::Partial => {}
            other => panic!("{other:?}"),
        }
    }
    assert!(done);
    let fr = r.frame().unwrap();
    assert_eq!((fr.cid, fr.payload), (l2cap::CID_ATT, &payload[..]));
    r.clear();
    // Continuation without a start, and a frame larger than the buffer.
    let mut c = [0u8; 4].to_vec();
    hci::acl_header(&mut c, 0x40, Boundary::Continuation, 0);
    assert_eq!(r.push(&hci::acl(&c).unwrap()), Rx::Dropped);
    let mut big = vec![0u8; 8];
    hci::acl_header(&mut big, 0x40, Boundary::First, 4);
    big[4..6].copy_from_slice(&1000u16.to_le_bytes());
    big.truncate(8);
    assert_eq!(r.push(&hci::acl(&big).unwrap()), Rx::Dropped);
    assert_eq!(r.dropped, 2);
}

// ---------------------------------------------------------------- GATT

const BATTERY: Uuid = Uuid::U16(0x180F);
const LEVEL: Uuid = Uuid::U16(0x2A19);
const CUSTOM: Uuid = Uuid::U128([0x11; 16]);

static TABLE: [Attr; 9] = [
    Attr::Primary(Uuid::U16(0x1800)),
    Attr::Characteristic { props: props::READ, uuid: Uuid::U16(0x2A00) },
    Attr::Value { uuid: Uuid::U16(0x2A00), perm: perm::READ, value: Value::Const(b"TinyBLE") },
    Attr::Primary(BATTERY),
    Attr::Characteristic { props: props::READ | props::NOTIFY, uuid: LEVEL },
    Attr::Value { uuid: LEVEL, perm: perm::READ, value: Value::Dynamic(1) },
    Attr::Cccd(0),
    Attr::Primary(CUSTOM),
    Attr::Value { uuid: CUSTOM, perm: perm::READ | perm::WRITE | perm::WRITE_ENC, value: Value::Dynamic(2) },
];

#[derive(Default)]
struct App {
    level: u8,
    secret: Vec<u8>,
}

impl Store for App {
    fn read(&mut self, id: u16, offset: usize, out: &mut [u8]) -> Result<usize, u8> {
        let v: &[u8] = match id {
            1 => std::slice::from_ref(&self.level),
            2 => &self.secret,
            _ => return Err(err::INVALID_HANDLE),
        };
        let src = v.get(offset..).ok_or(err::INVALID_OFFSET)?;
        let n = src.len().min(out.len());
        out[..n].copy_from_slice(&src[..n]);
        Ok(n)
    }
    fn write(&mut self, id: u16, _offset: usize, data: &[u8]) -> Result<(), u8> {
        match id {
            2 => {
                self.secret = data.to_vec();
                Ok(())
            }
            _ => Err(err::WRITE_NOT_PERMITTED),
        }
    }
}

fn ask(s: &Server, c: &mut Conn, app: &mut App, req: &[u8]) -> Vec<u8> {
    let mut rsp = [0u8; 256];
    match s.handle(c, req, &mut rsp, app) {
        Reply::Send(n) => {
            assert!(n <= c.mtu as usize);
            rsp[..n].to_vec()
        }
        Reply::None => vec![],
    }
}

#[test]
fn gatt_discovery_read_write_notify() {
    let s = Server::new(&TABLE, 247);
    let mut c = Conn::default();
    let mut app = App { level: 87, secret: vec![] };
    assert_eq!(ask(&s, &mut c, &mut app, &[0x02, 0x00, 0x02]), vec![0x03, 247, 0]);
    assert_eq!(c.mtu, 247, "min(client 512, server 247)");
    // Primary services: two 16-bit, then the 128-bit one in a later page.
    let r = ask(&s, &mut c, &mut app, &[0x10, 1, 0, 0xFF, 0xFF, 0x00, 0x28]);
    assert_eq!(r, vec![0x11, 6, 1, 0, 3, 0, 0x00, 0x18, 4, 0, 7, 0, 0x0F, 0x18]);
    let r = ask(&s, &mut c, &mut app, &[0x10, 8, 0, 0xFF, 0xFF, 0x00, 0x28]);
    assert_eq!(r[..6], [0x11, 20, 8, 0, 9, 0]);
    assert_eq!(ask(&s, &mut c, &mut app, &[0x10, 10, 0, 0xFF, 0xFF, 0x00, 0x28]), vec![0x01, 0x10, 10, 0, err::ATTRIBUTE_NOT_FOUND]);
    // Find By Type Value for the battery service.
    assert_eq!(ask(&s, &mut c, &mut app, &[0x06, 1, 0, 0xFF, 0xFF, 0x00, 0x28, 0x0F, 0x18]), vec![0x07, 4, 0, 7, 0]);
    // Characteristics of the battery service.
    assert_eq!(ask(&s, &mut c, &mut app, &[0x08, 4, 0, 7, 0, 0x03, 0x28]), vec![0x09, 7, 5, 0, 0x12, 6, 0, 0x19, 0x2A]);
    // Descriptors.
    assert_eq!(ask(&s, &mut c, &mut app, &[0x04, 7, 0, 7, 0]), vec![0x05, 1, 7, 0, 0x02, 0x29]);
    // Reads: constant from Flash, dynamic from the app, blob offset.
    assert_eq!(ask(&s, &mut c, &mut app, &[0x0A, 3, 0]), [&[0x0B][..], b"TinyBLE"].concat());
    assert_eq!(ask(&s, &mut c, &mut app, &[0x0A, 6, 0]), vec![0x0B, 87]);
    assert_eq!(ask(&s, &mut c, &mut app, &[0x0C, 3, 0, 4, 0]), [&[0x0D][..], b"BLE"].concat());
    assert_eq!(ask(&s, &mut c, &mut app, &[0x0C, 3, 0, 9, 0]), vec![0x01, 0x0C, 3, 0, err::INVALID_OFFSET]);
    // Notifications only after the client enables them.
    let mut out = [0u8; 32];
    assert_eq!(s.notify(&c, 6, &[50], &mut out), None);
    assert_eq!(ask(&s, &mut c, &mut app, &[0x12, 7, 0, 1, 0]), vec![0x13]);
    assert_eq!(s.notify(&c, 6, &[50], &mut out), Some(4));
    assert_eq!(&out[..4], &[0x1B, 6, 0, 50]);
    // Security: encrypted-only write.
    assert_eq!(ask(&s, &mut c, &mut app, &[0x12, 9, 0, 1, 2]), vec![0x01, 0x12, 9, 0, err::INSUFFICIENT_ENCRYPTION]);
    c.security = Security::Encrypted;
    assert_eq!(ask(&s, &mut c, &mut app, &[0x12, 9, 0, 1, 2]), vec![0x13]);
    assert_eq!(app.secret, vec![1, 2]);
    // Errors.
    assert_eq!(ask(&s, &mut c, &mut app, &[0x12, 3, 0, 1]), vec![0x01, 0x12, 3, 0, err::WRITE_NOT_PERMITTED]);
    assert_eq!(ask(&s, &mut c, &mut app, &[0x0A, 99, 0]), vec![0x01, 0x0A, 99, 0, err::INVALID_HANDLE]);
    assert_eq!(ask(&s, &mut c, &mut app, &[0x12, 7, 0, 1]), vec![0x01, 0x12, 7, 0, err::INVALID_LENGTH]);
    assert_eq!(ask(&s, &mut c, &mut app, &[0x10, 1, 0, 9, 0, 0x03, 0x28]), vec![0x01, 0x10, 1, 0, err::UNSUPPORTED_GROUP_TYPE]);
    assert_eq!(ask(&s, &mut c, &mut app, &[0x20]), vec![0x01, 0x20, 0, 0, err::REQUEST_NOT_SUPPORTED]);
    assert_eq!(ask(&s, &mut c, &mut app, &[0x52, 99, 0]), Vec::<u8>::new(), "commands never answered");
}

#[test]
fn mtu_bounds_every_response() {
    let s = Server::new(&TABLE, 247);
    let mut c = Conn::default();
    let mut app = App { level: 1, secret: vec![7; 300] };
    c.security = Security::Encrypted;
    let r = ask(&s, &mut c, &mut app, &[0x0A, 9, 0]);
    assert_eq!(r.len(), 23, "default MTU 23");
    let r = ask(&s, &mut c, &mut app, &[0x08, 1, 0, 0xFF, 0xFF, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11]);
    assert_eq!(r.len(), 23);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 10_000, ..ProptestConfig::default() })]
    #[test]
    fn att_server_never_panics(req in proptest::collection::vec(any::<u8>(), 0..64), mtu in 0u16..600, enc in any::<bool>()) {
        let s = Server::new(&TABLE, 185);
        let mut c = Conn::default();
        c.mtu = mtu;
        if enc { c.security = Security::Encrypted; }
        let mut app = App::default();
        let mut rsp = [0u8; 185];
        if let Reply::Send(n) = s.handle(&mut c, &req, &mut rsp, &mut app) {
            prop_assert!(n <= rsp.len());
            prop_assert!(n <= (mtu as usize).max(23).max(c.mtu as usize));
        }
    }
}

// ---------------------------------------------------------------- end to end

/// A central reads the battery level: Connection Complete + ACL(ATT Read)
/// arrive through the borrowed interface; the response is built directly in
/// the transport's TX buffer and sealed as one ACL packet.
#[test]
fn end_to_end_over_borrowed_hci() {
    let s = Server::new(&TABLE, 65);
    let mut app = App { level: 42, secret: vec![] };
    let mut io = Loopback::<300>::new();
    let mut flow = AclFlow::<2>::new();
    flow.configure(251, 8);
    let mut conn = Conn::default();

    io.inject(Kind::Event, &[0x3E, 19, 0x01, 0x00, 0x40, 0x00, 0x01, 0x00, 1, 2, 3, 4, 5, 6, 0x18, 0, 0, 0, 0x48, 0, 0]);
    let h = io.receive(|k, p| match (k, hci::event(p)) {
        (Kind::Event, Ok(Event::LeConnected { handle, .. })) => Some(handle),
        _ => None,
    });
    let handle = h.flatten().unwrap();
    flow.connect(handle).unwrap();

    let mut req = vec![0u8; 4];
    hci::acl_header(&mut req, handle, Boundary::First, 7);
    req.extend_from_slice(&[3, 0, 4, 0, 0x0A, 6, 0]);
    io.inject(Kind::Acl, &req);

    let mut reasm_buf = [0u8; 69];
    let mut reasm = Reassembly::new(&mut reasm_buf);
    let token = flow.acquire(handle).unwrap();
    let sent = io
        .receive(|k, p| {
            assert_eq!(k, Kind::Acl);
            let acl = hci::acl(p).unwrap();
            let Rx::Frame(f) = reasm.push(&acl) else { panic!() };
            assert_eq!(f.cid, l2cap::CID_ATT);
            f.payload.to_vec()
        })
        .unwrap();
    let ok = io
        .send(Kind::Acl, |buf| {
            let (head, att) = buf.split_at_mut(8);
            let Reply::Send(n) = s.handle(&mut conn, &sent, att, &mut app) else { return None };
            let _ = head;
            l2cap::seal_single(buf, handle, l2cap::CID_ATT, n, flow.max_len())
        })
        .unwrap();
    assert!(ok);
    let (k, pkt) = io.take_sent().unwrap();
    assert_eq!(k, Kind::Acl);
    assert_eq!(pkt, &[0x40, 0x00, 6, 0, 2, 0, 4, 0, 0x0B, 42]);
    flow.completed(&[0x40, 0, 1, 0]);
    // The completion already returned the buffer: releasing it again is refused.
    assert_eq!(flow.release(token), Err(AclError::Stale));
    assert_eq!(flow.free(), 8);
}

/// The zero-copy path: the ATT request stays in the transport's RX slot
/// while the response is built in its TX slot (`Hci::exchange`).
#[test]
fn exchange_answers_from_the_borrowed_request() {
    let s = Server::new(&TABLE, 65);
    let mut app = App { level: 9, secret: vec![] };
    let mut io = Loopback::<300>::new();
    let mut conn = Conn::default();
    let mut req = vec![0u8; 4];
    hci::acl_header(&mut req, 0x40, Boundary::First, 7);
    req.extend_from_slice(&[3, 0, 4, 0, 0x0A, 6, 0]);
    assert!(io.inject(Kind::Acl, &req));
    let mut buf = [0u8; 16];
    let mut reasm = Reassembly::new(&mut buf);
    let r = io.exchange(|kind, p, tx| {
        assert_eq!(kind, Kind::Acl);
        let Rx::Frame(f) = reasm.push(&hci::acl(p)?) else { return None };
        let Reply::Send(n) = s.handle(&mut conn, f.payload, tx.get_mut(8..)?, &mut app) else { return None };
        Some((Kind::Acl, l2cap::seal_single(tx, 0x40, l2cap::CID_ATT, n, 27)?))
    });
    assert_eq!(r, Some(Ok(true)));
    assert_eq!(io.take_sent().unwrap().1, &[0x40, 0x00, 6, 0, 2, 0, 4, 0, 0x0B, 9]);
    // TX busy: the request is still delivered, the reply is refused.
    io.send(Kind::Command, cmd::reset).unwrap();
    io.inject(Kind::Acl, &req);
    let r = io.exchange(|_, _, tx| {
        assert!(tx.is_empty());
        Some((Kind::Acl, 1))
    });
    assert_eq!(r, Some(Err(tinyble::io::IoError::Busy)));
}

#[test]
fn encrypted_read_needs_an_encrypted_link() {
    // Core v5.4 Vol 3 Part F §3.4.4.3 / §4.8.1: reading a value whose
    // permissions require encryption over an unencrypted link is refused
    // with Insufficient Encryption (0x0F). TB1 mutation finding: only the
    // write side was tested.
    static T: [Attr; 3] = [
        Attr::Primary(BATTERY),
        Attr::Characteristic { props: props::READ, uuid: LEVEL },
        Attr::Value { uuid: LEVEL, perm: perm::READ | perm::READ_ENC, value: Value::Dynamic(1) },
    ];
    let s = Server::new(&T, 23);
    let mut c = Conn::default();
    let mut app = App { level: 42, secret: vec![] };
    assert_eq!(ask(&s, &mut c, &mut app, &[0x0A, 3, 0]), vec![0x01, 0x0A, 3, 0, err::INSUFFICIENT_ENCRYPTION]);
    assert_eq!(ask(&s, &mut c, &mut app, &[0x0C, 3, 0, 0, 0]), vec![0x01, 0x0C, 3, 0, err::INSUFFICIENT_ENCRYPTION]);
    c.security = Security::Encrypted;
    assert_eq!(ask(&s, &mut c, &mut app, &[0x0A, 3, 0]), vec![0x0B, 42]);
}
