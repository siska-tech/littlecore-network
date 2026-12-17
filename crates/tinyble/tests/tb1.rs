#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable)]
//! TB1: GAP lifecycle, GATT client against the in-tree server, L2CAP CoC
//! between two channel tables.

use proptest::prelude::*;
use tinyble::coc::{self, Coc, Decision, Local, RxEvent, SigEvent};
use tinyble::gap::{self, Gap, GapError, GapEvent, LinkState, Role, cmd};
use tinyble::gatt::{Attr, Conn, Reply, Server, Store, Uuid, Value, err, perm, props};
use tinyble::gattc::{self, Discovery, Found, Progress, RspError, req};
use tinyble::hci::Event;
use tinyble::smp::Addr;

const PEER: Addr = Addr { kind: 0, addr: [1, 2, 3, 4, 5, 6] };

fn connected(status: u8, handle: u16, role: u8) -> Event<'static> {
    Event::LeConnected { status, handle, role, peer_type: 0, peer: PEER.addr }
}

// ---------------------------------------------------------------- GAP

#[test]
fn gap_central_lifecycle_and_stale_ids() {
    let mut g = Gap::<2>::new();
    g.connect(PEER, 0, 5_000_000).unwrap();
    assert_eq!(g.connect(PEER, 0, 1), Err(GapError::Busy));
    assert!(!g.poll(4_999_999));
    let GapEvent::Connected(a) = g.on_event(&connected(0, 0x40, 0)) else { panic!() };
    let l = *g.link(a).unwrap();
    assert_eq!((l.handle, l.role, l.peer, l.state), (0x40, Role::Central, PEER, LinkState::Open));
    // The attempt is over: the deadline no longer fires.
    assert!(!g.poll(10_000_000));
    // Encryption: Encryption Change (status 0, enabled).
    assert_eq!(g.encrypting(a), Ok(0x40));
    assert_eq!(g.on_event(&Event::Other(0x08, &[0, 0x40, 0, 1])), GapEvent::Encrypted(a));
    assert_eq!(g.link(a).unwrap().state, LinkState::Encrypted);
    // Bonded reconnection with a key the peer lost: PIN/key missing.
    assert_eq!(g.on_event(&Event::Other(0x08, &[0x06, 0x40, 0, 0])), GapEvent::EncryptionFailed(a, 0x06));
    assert_eq!(g.on_event(&Event::Other(0x30, &[0, 0x40, 0])), GapEvent::Encrypted(a));
    // Disconnect: the id becomes stale; a second Disconnection Complete
    // for the same handle is counted, not acted on.
    assert_eq!(g.disconnect(a), Ok(0x40));
    assert_eq!(g.link(a).unwrap().state, LinkState::Closing);
    let ev = Event::Disconnected { status: 0, handle: 0x40, reason: 0x16 };
    assert_eq!(g.on_event(&ev), GapEvent::Disconnected(a, 0x16));
    assert_eq!(g.on_event(&ev), GapEvent::None);
    assert_eq!(g.stats.unknown, 1);
    assert!(g.link(a).is_none());
    assert_eq!(g.disconnect(a), Err(GapError::Stale));
    // The same slot and handle reused: the old id stays stale.
    g.connect(PEER, 0, 5_000_000).unwrap();
    let GapEvent::Connected(b) = g.on_event(&connected(0, 0x40, 0)) else { panic!() };
    assert_ne!(a, b);
    assert!(g.link(a).is_none() && g.link(b).is_some());
    // Controller reset invalidates everything.
    g.reset();
    assert!(g.link(b).is_none());
    assert_eq!(g.count(), 0);
}

#[test]
fn gap_connect_timeout_cancel_and_failures() {
    let mut g = Gap::<1>::new();
    let mut buf = [0u8; 64];
    g.connect(PEER, 100, 1_000).unwrap();
    assert!(!g.poll(1_099));
    assert!(g.poll(1_100), "deadline → cancel");
    assert!(!g.poll(1_200), "cancel is requested once");
    assert_eq!(cmd::le_create_connection_cancel(&mut buf), Some(3));
    assert_eq!(&buf[..3], &[0x0E, 0x20, 0]);
    // The controller completes the cancelled attempt with 0x02 (Unknown
    // Connection Identifier).
    assert_eq!(g.on_event(&connected(0x02, 0, 0)), GapEvent::ConnectTimeout);
    assert!(g.connect(PEER, 0, 1).is_ok(), "idle again");
    // Command Status failure for Create Connection.
    let ev = Event::CommandStatus { status: 0x0C, credits: 1, opcode: gap::op::LE_CREATE_CONNECTION };
    assert_eq!(g.on_event(&ev), GapEvent::ConnectFailed(0x0C));
    // A connection that races the cancel still opens the link.
    g.connect(PEER, 0, 10).unwrap();
    assert!(g.poll(10));
    assert!(matches!(g.on_event(&connected(0, 1, 0)), GapEvent::Connected(_)));
    // Full table: no attempt, and a peripheral connection is rejected.
    assert_eq!(g.connect(PEER, 0, 10), Err(GapError::Full));
    assert_eq!(g.on_event(&connected(0, 2, 1)), GapEvent::Rejected(2));
    assert_eq!(g.stats.rejected, 1);
    // A duplicate handle is refused too.
    g.reset();
    assert!(matches!(g.on_event(&connected(0, 7, 1)), GapEvent::Connected(_)));
}

#[test]
fn gap_peripheral_ltk_request_and_encoders() {
    let mut g = Gap::<2>::new();
    g.set_advertising(true);
    let GapEvent::Connected(a) = g.on_event(&connected(0, 0x41, 1)) else { panic!() };
    assert!(!g.advertising(), "legacy advertising stops on connection");
    assert_eq!(g.link(a).unwrap().role, Role::Peripheral);
    let mut ltk_req = [0u8; 13];
    ltk_req[0] = 0x05;
    ltk_req[1] = 0x41;
    assert_eq!(g.on_event(&Event::Other(0x3E, &ltk_req)), GapEvent::LtkRequest(a));
    assert_eq!(g.link(a).unwrap().state, LinkState::Encrypting);
    // Malformed / unknown-handle events are ignored.
    assert_eq!(g.on_event(&Event::Other(0x3E, &ltk_req[..12])), GapEvent::None);
    assert_eq!(g.on_event(&Event::Other(0x08, &[0, 0x99, 0, 1])), GapEvent::None);
    assert_eq!(g.on_event(&Event::Disconnected { status: 0x0C, handle: 0x41, reason: 0 }), GapEvent::None);
    assert!(g.link(a).is_some());
    // Encoders (byte layouts per Core Vol 4 Part E §7.8.12/24/25/26).
    let ltk: [u8; 16] = core::array::from_fn(|i| i as u8);
    let mut b = [0u8; 64];
    let n = cmd::le_ltk_reply(&mut b, 0x41, &ltk).unwrap();
    assert_eq!(n, 3 + 18);
    assert_eq!(&b[..5], &[0x1A, 0x20, 18, 0x41, 0]);
    assert_eq!(b[5], 15, "LTK little-endian on the wire");
    assert_eq!(b[20], 0);
    let n = cmd::le_enable_encryption(&mut b, 0x41, &ltk).unwrap();
    assert_eq!((n, &b[..3]), (31, &[0x19, 0x20, 28][..]));
    assert_eq!(&b[5..15], &[0; 10], "Rand and EDIV are zero for LE SC");
    assert_eq!((b[15], b[30]), (15, 0));
    assert_eq!(cmd::le_ltk_negative_reply(&mut b, 0x41), Some(5));
    assert_eq!(&b[..5], &[0x1B, 0x20, 2, 0x41, 0]);
    let n = cmd::le_create_connection(&mut b, &PEER, &cmd::ConnParams::DEFAULT).unwrap();
    assert_eq!((n, &b[..3]), (28, &[0x0D, 0x20, 25][..]));
    assert_eq!(&b[9..15], &PEER.addr);
    assert_eq!(&b[22..24], &400u16.to_le_bytes(), "supervision timeout");
    assert!(cmd::le_create_connection(&mut b[..27], &PEER, &cmd::ConnParams::DEFAULT).is_none());
}

// ---------------------------------------------------------------- GATT client

const CUSTOM: Uuid = Uuid::U128([0x22; 16]);

static TABLE: [Attr; 12] = [
    Attr::Primary(Uuid::U16(0x1800)),
    Attr::Characteristic { props: props::READ, uuid: Uuid::U16(0x2A00) },
    Attr::Value { uuid: Uuid::U16(0x2A00), perm: perm::READ, value: Value::Const(b"TinyBLE") },
    Attr::Primary(Uuid::U16(0x180F)),
    Attr::Characteristic { props: props::READ | props::NOTIFY, uuid: Uuid::U16(0x2A19) },
    Attr::Value { uuid: Uuid::U16(0x2A19), perm: perm::READ, value: Value::Dynamic(1) },
    Attr::Cccd(0),
    Attr::Primary(CUSTOM),
    Attr::Characteristic { props: props::READ | props::WRITE | props::INDICATE, uuid: CUSTOM },
    Attr::Value { uuid: CUSTOM, perm: perm::READ | perm::WRITE, value: Value::Dynamic(2) },
    Attr::Cccd(1),
    Attr::Characteristic { props: props::WRITE_CMD, uuid: Uuid::U16(0x2A06) },
];

#[derive(Default)]
struct App {
    level: u8,
    blob: Vec<u8>,
}

impl Store for App {
    fn read(&mut self, id: u16, offset: usize, out: &mut [u8]) -> Result<usize, u8> {
        let v: &[u8] = match id {
            1 => std::slice::from_ref(&self.level),
            2 => &self.blob,
            _ => return Err(err::INVALID_HANDLE),
        };
        let src = v.get(offset..).ok_or(err::INVALID_OFFSET)?;
        let n = src.len().min(out.len());
        out[..n].copy_from_slice(&src[..n]);
        Ok(n)
    }
    fn write(&mut self, id: u16, _o: usize, data: &[u8]) -> Result<(), u8> {
        if id == 2 {
            self.blob = data.to_vec();
            return Ok(());
        }
        Err(err::WRITE_NOT_PERMITTED)
    }
}

fn exchange(s: &Server, c: &mut Conn, app: &mut App, req: &[u8]) -> Vec<u8> {
    let mut rsp = [0u8; 256];
    match s.handle(c, req, &mut rsp, app) {
        Reply::Send(n) => rsp[..n].to_vec(),
        Reply::None => vec![],
    }
}

#[derive(Debug, PartialEq)]
enum Item {
    S(u16, u16, Vec<u8>),
    C(u16, u8, u16, Vec<u8>),
}

fn own(u: gattc::Uuid<'_>) -> Vec<u8> {
    match u {
        gattc::Uuid::U16(v) => v.to_le_bytes().to_vec(),
        gattc::Uuid::U128(b) => b.to_vec(),
    }
}

fn discover(s: &Server, c: &mut Conn, app: &mut App) -> (Vec<Item>, u16) {
    let mut d = Discovery::new();
    let mut items = vec![];
    let mut q = [0u8; 16];
    loop {
        let n = d.request(&mut q).unwrap();
        let rsp = exchange(s, c, app, &q[..n]);
        let p = d
            .on_response(&rsp, |f| match f {
                Found::Service(x) => items.push(Item::S(x.start, x.end, own(x.uuid))),
                Found::Characteristic(x) => items.push(Item::C(x.decl, x.props, x.value, own(x.uuid))),
            })
            .unwrap();
        if p == Progress::Done {
            return (items, d.requests);
        }
        assert!(d.requests < 50);
    }
}

#[test]
fn gatt_client_discovers_reads_writes_against_server() {
    let s = Server::new(&TABLE, 247);
    let mut c = Conn::default();
    let mut app = App { level: 77, blob: vec![] };
    let mut q = [0u8; 300];
    // MTU: min(ours, theirs), never below 23.
    let n = req::exchange_mtu(&mut q, 100).unwrap();
    let rsp = exchange(&s, &mut c, &mut app, &q[..n]);
    assert_eq!(gattc::mtu(&rsp, 100), Ok(100));
    assert_eq!(c.mtu, 100);
    assert_eq!(gattc::mtu(&[0x03, 5, 0], 100), Ok(23));
    let (items, _) = discover(&s, &mut c, &mut app);
    let custom = vec![0x22; 16];
    assert_eq!(
        items,
        vec![
            Item::S(1, 3, vec![0x00, 0x18]),
            Item::S(4, 7, vec![0x0F, 0x18]),
            Item::S(8, 12, custom.clone()),
            Item::C(2, props::READ, 3, vec![0x00, 0x2A]),
            Item::C(5, props::READ | props::NOTIFY, 6, vec![0x19, 0x2A]),
            Item::C(9, props::READ | props::WRITE | props::INDICATE, 10, custom),
            Item::C(12, props::WRITE_CMD, 13, vec![0x06, 0x2A]),
        ]
    );
    // Descriptors of the battery level.
    let n = req::find_information(&mut q, 7, 7).unwrap();
    let rsp = exchange(&s, &mut c, &mut app, &q[..n]);
    let d: Vec<_> = gattc::descriptors(&rsp).unwrap().map(Option::unwrap).collect();
    assert_eq!(d, vec![(7, gattc::Uuid::U16(0x2902))]);
    // Read, write, read back, subscribe.
    let n = req::read(&mut q, 6).unwrap();
    assert_eq!(gattc::read_value(&exchange(&s, &mut c, &mut app, &q[..n])), Ok(&[77u8][..]));
    let n = req::write_req(&mut q, 10, b"hello").unwrap();
    assert_eq!(gattc::write_done(&exchange(&s, &mut c, &mut app, &q[..n])), Ok(()));
    assert_eq!(app.blob, b"hello");
    let n = req::read_blob(&mut q, 10, 2).unwrap();
    assert_eq!(gattc::read_value(&exchange(&s, &mut c, &mut app, &q[..n])).unwrap_err(), RspError::Malformed, "Read Blob answers 0x0D");
    let n = req::subscribe(&mut q, 11, 2).unwrap();
    assert_eq!(gattc::write_done(&exchange(&s, &mut c, &mut app, &q[..n])), Ok(()));
    // Errors are surfaced with their code.
    let n = req::write_req(&mut q, 6, &[1]).unwrap();
    assert_eq!(gattc::write_done(&exchange(&s, &mut c, &mut app, &q[..n])), Err(RspError::Att(0x12, 6, err::WRITE_NOT_PERMITTED)));
    let n = req::read(&mut q, 99).unwrap();
    assert_eq!(gattc::read_value(&exchange(&s, &mut c, &mut app, &q[..n])), Err(RspError::Att(0x0A, 99, err::INVALID_HANDLE)));
    // Write Command: no response.
    let n = req::write_cmd(&mut q, 10, b"x").unwrap();
    assert!(exchange(&s, &mut c, &mut app, &q[..n]).is_empty());
    // Indication from the server and our confirmation.
    let hv = gattc::handle_value(&[0x1D, 10, 0, 9, 8]).unwrap();
    assert_eq!((hv.handle, hv.value, hv.indication), (10, &[9u8, 8][..], true));
    assert_eq!(req::confirmation(&mut q), Some(1));
    assert_eq!(q[0], 0x1E);
    assert!(gattc::handle_value(&[0x1B, 0, 0, 1]).is_none(), "handle 0 is invalid");
    assert!(gattc::handle_value(&[0x1B, 1]).is_none());
}

#[test]
fn gatt_client_small_mtu_paginates_discovery() {
    let s = Server::new(&TABLE, 23);
    let mut big = Conn::default();
    let mut app = App::default();
    let (a, r23) = discover(&s, &mut Conn::default(), &mut app);
    let s2 = Server::new(&TABLE, 247);
    let mut q = [0u8; 8];
    let n = req::exchange_mtu(&mut q, 247).unwrap();
    exchange(&s2, &mut big, &mut app, &q[..n]);
    let (b, r247) = discover(&s2, &mut big, &mut app);
    assert_eq!(a, b, "same result at MTU 23 and 247");
    assert!(r23 >= r247, "MTU 23 needs at least as many round trips ({r23} vs {r247})");
}

#[test]
fn gatt_client_rejects_hostile_responses() {
    // A server that rewinds or repeats handles cannot make the walk loop.
    let mut d = Discovery::new();
    let mut q = [0u8; 8];
    d.request(&mut q).unwrap();
    let first = [0x11, 6, 1, 0, 5, 0, 0x00, 0x18];
    assert_eq!(d.on_response(&first, |_| {}), Ok(Progress::More));
    d.request(&mut q).unwrap();
    assert_eq!(&q[1..3], &6u16.to_le_bytes());
    assert_eq!(d.on_response(&first, |_| {}), Err(RspError::Malformed), "rewind");
    let mut d = Discovery::new();
    d.request(&mut q).unwrap();
    // Out of order within one response, and end < start.
    assert!(d.on_response(&[0x11, 6, 5, 0, 6, 0, 1, 1, 1, 0, 2, 0, 1, 1], |_| {}).is_err());
    let mut d = Discovery::new();
    d.request(&mut q).unwrap();
    assert!(d.on_response(&[0x11, 6, 5, 0, 4, 0, 1, 1], |_| {}).is_err());
    // A service ending at 0xFFFF finishes the service phase.
    let mut d = Discovery::new();
    d.request(&mut q).unwrap();
    assert_eq!(d.on_response(&[0x11, 6, 1, 0, 0xFF, 0xFF, 1, 1], |_| {}), Ok(Progress::More));
    d.request(&mut q).unwrap();
    assert_eq!(q[0], 0x08, "characteristics next");
    // Characteristic value handle must follow its declaration.
    assert!(d.on_response(&[0x09, 7, 2, 0, 2, 2, 0, 1, 1], |_| {}).is_err());
    // Bad record sizes.
    for bad in [&[0x11][..], &[0x11, 6], &[0x11, 6, 1, 0, 2, 0, 1], &[0x11, 5, 1, 0, 2, 0, 1], &[0x09, 6, 1, 0, 2, 3, 0, 1]] {
        assert!(gattc::services(bad).is_err() || gattc::services(bad).unwrap().any(|x| x.is_none()), "{bad:?}");
    }
    assert!(gattc::descriptors(&[0x05, 3, 1, 0, 0, 0x29]).is_err());
    assert!(gattc::mtu(&[0x03, 1], 50).is_err());
    assert_eq!(gattc::write_done(&[0x01, 0x12, 1, 0]), Err(RspError::Malformed), "short Error Response");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(3000))]
    #[test]
    fn gatt_client_decoders_never_panic(b in proptest::collection::vec(any::<u8>(), 0..64)) {
        let _ = gattc::services(&b).map(|it| it.count());
        let _ = gattc::characteristics(&b).map(|it| it.count());
        let _ = gattc::descriptors(&b).map(|it| it.count());
        let _ = gattc::mtu(&b, 247);
        let _ = gattc::handle_value(&b);
        let mut d = Discovery::new();
        let mut q = [0u8; 8];
        for _ in 0..3 {
            if d.request(&mut q).is_none() { break; }
            let _ = d.on_response(&b, |_| {});
        }
    }
}

// ---------------------------------------------------------------- L2CAP CoC

const SPSM: u16 = 0x0080;
const L: Local = Local { mtu: 512, mps: 64, credits: 4 };

/// Opens a channel from `a` to `b`; returns (a's id, b's id).
fn open(a: &mut Coc<2>, b: &mut Coc<2>, la: Local, lb: Local) -> (coc::ChanId, coc::ChanId) {
    let mut p = [0u8; 32];
    let mut r = [0u8; 32];
    let (ia, n) = a.connect(SPSM, la, &mut p).unwrap();
    let (ev, m) = b.on_signal(&p[..n], &mut r, |s| if s == SPSM { Decision::Accept(lb) } else { Decision::Refuse(coc::result::SPSM_NOT_SUPPORTED) });
    let SigEvent::Accepted(ib) = ev else { panic!("{ev:?}") };
    let (ev, none) = a.on_signal(&r[..m.unwrap()], &mut p, |_| unreachable!());
    assert_eq!((ev, none), (SigEvent::Opened(ia), None));
    (ia, ib)
}

/// Sends `sdu` from `a` to `b`, returning credits as needed.
fn transfer(a: &mut Coc<2>, ia: coc::ChanId, b: &mut Coc<2>, ib: coc::ChanId, sdu: &[u8]) -> (Vec<u8>, usize) {
    let mut off = 0;
    let mut k = [0u8; 128];
    let mut out = vec![0u8; 1024];
    let mut sig = [0u8; 16];
    let mut frames = 0;
    let (b_local, a_peer) = (b.cids(ib).unwrap().0, a.cids(ia).unwrap().1);
    assert_eq!(b_local, a_peer);
    loop {
        match a.send(ia, sdu, &mut off, &mut k) {
            Ok(Some((cid, n))) => {
                frames += 1;
                match b.receive(cid, &k[..n], &mut out) {
                    RxEvent::Complete(len) => return (out[..len as usize].to_vec(), frames),
                    RxEvent::Partial => {}
                    e => panic!("{e:?}"),
                }
            }
            Err(coc::CocError::NoCredits) => {
                let n = b.credits(ib, &mut sig).expect("receiver returns credits");
                let mut x = [0u8; 16];
                assert_eq!(a.on_signal(&sig[..n], &mut x, |_| unreachable!()), (SigEvent::Credits(ia), None));
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn coc_open_segment_reassemble_with_credits() {
    let (mut a, mut b) = (Coc::<2>::new(), Coc::<2>::new());
    let (ia, ib) = open(&mut a, &mut b, L, Local { mtu: 300, mps: 23, credits: 3 });
    assert_eq!(a.tx_window(ia), Some((300, 3)));
    assert_eq!(b.tx_window(ib), Some((512, 4)));
    // 300 bytes in 23-byte K-frames: 21 + 12×23 + 3 → 14 frames, needing
    // several credit returns.
    let sdu: Vec<u8> = (0..300).map(|i| i as u8).collect();
    let (got, frames) = transfer(&mut a, ia, &mut b, ib, &sdu);
    assert_eq!(got, sdu);
    assert_eq!(frames, 14);
    // Exactly one frame for a short SDU, an empty SDU is one frame too.
    assert_eq!(transfer(&mut a, ia, &mut b, ib, b"hi"), (b"hi".to_vec(), 1));
    assert_eq!(transfer(&mut a, ia, &mut b, ib, b""), (vec![], 1));
    // Other direction.
    assert_eq!(transfer(&mut b, ib, &mut a, ia, &sdu[..200]).0, &sdu[..200]);
    // Too long for the peer.
    let mut off = 0;
    assert_eq!(a.send(ia, &[0; 301], &mut off, &mut [0; 64]), Err(coc::CocError::TooLong));
    // Close from b; a answers, both ids are stale afterwards.
    let mut p = [0u8; 16];
    let mut r = [0u8; 16];
    let n = b.disconnect(ib, &mut p).unwrap();
    let (ev, m) = a.on_signal(&p[..n], &mut r, |_| unreachable!());
    assert_eq!(ev, SigEvent::Closed(ia));
    assert_eq!(b.on_signal(&r[..m.unwrap()], &mut p, |_| unreachable!()), (SigEvent::Closed(ib), None));
    assert_eq!(a.tx_window(ia), None);
    assert_eq!(a.send(ia, b"x", &mut 0, &mut [0; 64]), Err(coc::CocError::Stale));
    assert_eq!(b.disconnect(ib, &mut p), Err(coc::CocError::Stale));
}

#[test]
fn coc_refusals_and_parameter_validation() {
    let (mut a, mut b) = (Coc::<2>::new(), Coc::<2>::new());
    let mut p = [0u8; 32];
    let mut r = [0u8; 32];
    assert_eq!(a.connect(SPSM, Local { mtu: 22, mps: 23, credits: 1 }, &mut p), Err(coc::CocError::Invalid));
    assert_eq!(a.connect(SPSM, Local { mtu: 23, mps: 65534, credits: 1 }, &mut p), Err(coc::CocError::Invalid));
    // Refused by the application.
    let (ia, n) = a.connect(0x0099, L, &mut p).unwrap();
    let (ev, m) = b.on_signal(&p[..n], &mut r, |_| Decision::Refuse(coc::result::SPSM_NOT_SUPPORTED));
    assert_eq!(ev, SigEvent::None);
    assert_eq!(&r[12..14], &2u16.to_le_bytes());
    assert_eq!(a.on_signal(&r[..m.unwrap()], &mut p, |_| unreachable!()), (SigEvent::Refused(ia, 2), None));
    assert_eq!(a.tx_window(ia), None, "slot released");
    // Requests with bad parameters, each answered with its result code.
    let req = |scid: u16, mtu: u16, mps: u16| {
        let mut v = vec![0x14, 7, 10, 0];
        for x in [SPSM, scid, mtu, mps, 1] {
            v.extend(x.to_le_bytes());
        }
        v
    };
    for (pdu, code) in [(req(0x0001, 100, 23), 0x0009), (req(0x0040, 22, 23), 0x000B), (req(0x0040, 100, 22), 0x000B)] {
        let (ev, m) = b.on_signal(&pdu, &mut r, |_| Decision::Accept(L));
        assert_eq!(ev, SigEvent::None);
        assert_eq!((m, &r[..2], &r[12..14]), (Some(14), &[0x15, 7][..], &(code as u16).to_le_bytes()[..]));
    }
    // Duplicate source CID, then table full.
    assert!(matches!(b.on_signal(&req(0x0040, 100, 23), &mut r, |_| Decision::Accept(L)).0, SigEvent::Accepted(_)));
    b.on_signal(&req(0x0040, 100, 23), &mut r, |_| Decision::Accept(L));
    assert_eq!(&r[12..14], &0x000Au16.to_le_bytes());
    assert!(matches!(b.on_signal(&req(0x0041, 100, 23), &mut r, |_| Decision::Accept(L)).0, SigEvent::Accepted(_)));
    b.on_signal(&req(0x0042, 100, 23), &mut r, |_| Decision::Accept(L));
    assert_eq!(&r[12..14], &0x0004u16.to_le_bytes());
    // Application gives invalid local parameters → no resources.
    let mut c = Coc::<2>::new();
    c.on_signal(&req(0x0040, 100, 23), &mut r, |_| Decision::Accept(Local { mtu: 10, mps: 23, credits: 1 }));
    assert_eq!(&r[12..14], &0x0004u16.to_le_bytes());
    // Malformed / unknown signaling → Command Reject, no state change.
    for bad in [&[0x14, 1, 10, 0][..], &[0x14, 1, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], &[0x7F, 3, 0, 0], &[0x14]] {
        let (ev, m) = c.on_signal(bad, &mut r, |_| unreachable!());
        assert_eq!(ev, SigEvent::Rejected, "{bad:?}");
        assert_eq!(r[0], 0x01);
        assert!(m.is_some());
    }
    // Disconnection Request for an unknown CID: rejected (invalid CID).
    let (ev, _) = c.on_signal(&[0x06, 9, 4, 0, 0x40, 0, 0x40, 0], &mut r, |_| unreachable!());
    assert_eq!((ev, &r[4..6]), (SigEvent::Rejected, &[2u8, 0][..]));
    // An invalid acceptance (MPS 10) is closed at once.
    let mut a = Coc::<2>::new();
    let (ia, n) = a.connect(SPSM, L, &mut p).unwrap();
    let ident = p[1];
    let mut rsp = vec![0x15, ident, 10, 0];
    for x in [0x0040u16, 100, 10, 1, 0] {
        rsp.extend(x.to_le_bytes());
    }
    let _ = n;
    let (ev, m) = a.on_signal(&rsp, &mut r, |_| unreachable!());
    assert_eq!((ev, r[0]), (SigEvent::Violation(ia), 0x06));
    assert!(m.is_some());
    // A Command Reject to our request fails it.
    let (ib, _) = a.connect(SPSM, L, &mut p).unwrap();
    let ident = p[1];
    assert_eq!(a.on_signal(&[0x01, ident, 2, 0, 0, 0], &mut r, |_| unreachable!()).0, SigEvent::Refused(ib, coc::result::SPSM_NOT_SUPPORTED));
}

#[test]
fn coc_credit_and_framing_violations() {
    let (mut a, mut b) = (Coc::<2>::new(), Coc::<2>::new());
    let (ia, ib) = open(&mut a, &mut b, L, Local { mtu: 100, mps: 30, credits: 2 });
    let cid = b.cids(ib).unwrap().0;
    let mut out = [0u8; 100];
    // Frame larger than our MPS.
    assert_eq!(b.receive(cid, &[0; 31], &mut out), RxEvent::Violation(ib));
    // SDU length beyond our MTU.
    assert_eq!(b.receive(cid, &[101, 0, 1], &mut out), RxEvent::Violation(ib));
    // First frame shorter than the SDU header.
    assert_eq!(b.receive(cid, &[1], &mut out), RxEvent::Violation(ib));
    // Overrun: SDU of 3 with 5 bytes.
    assert_eq!(b.receive(cid, &[3, 0, 1, 2, 3, 4, 5], &mut out), RxEvent::Violation(ib));
    // Credits exhausted: 2 frames allowed, the third is a violation.
    assert_eq!(b.receive(cid, &[60, 0, 1], &mut out), RxEvent::Partial);
    assert_eq!(b.receive(cid, &[1; 30], &mut out), RxEvent::Partial);
    assert_eq!(b.receive(cid, &[1; 29], &mut out), RxEvent::Violation(ib));
    assert_eq!(b.stats.violations, 5);
    // Unknown CID.
    assert_eq!(b.receive(0x7F, &[0, 0], &mut out), RxEvent::Unknown);
    // Credit overflow from the peer → we disconnect.
    let mut r = [0u8; 16];
    let lc = a.cids(ia).unwrap().1;
    let mut ind = vec![0x16, 1, 4, 0];
    ind.extend(lc.to_le_bytes());
    ind.extend(0xFFFFu16.to_le_bytes());
    let (ev, m) = a.on_signal(&ind, &mut r, |_| unreachable!());
    assert_eq!((ev, r[0], m), (SigEvent::Violation(ia), 0x06, Some(8)));
    // The channel is closing: no more sends.
    assert_eq!(a.send(ia, b"x", &mut 0, &mut [0; 64]), Err(coc::CocError::Stale));
    // Link loss resets everything.
    b.reset();
    assert_eq!(b.tx_window(ib), None);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]
    #[test]
    fn coc_never_panics_and_keeps_bounds(ops in proptest::collection::vec((0u8..3, proptest::collection::vec(any::<u8>(), 0..40)), 0..40)) {
        let (mut a, mut b) = (Coc::<2>::new(), Coc::<2>::new());
        let (_, ib) = open(&mut a, &mut b, L, Local { mtu: 64, mps: 23, credits: 3 });
        let cid = b.cids(ib).unwrap().0;
        let mut out = [0u8; 64];
        let mut r = [0u8; 32];
        for (k, bytes) in ops {
            match k {
                0 => { let _ = b.receive(cid, &bytes, &mut out); }
                1 => { let _ = b.on_signal(&bytes, &mut r, |_| Decision::Accept(L)); }
                _ => { let _ = b.credits(ib, &mut r); }
            }
            let _ = b.tx_window(ib);
        }
    }
}

#[test]
fn characteristic_discovery_rejects_rewinding_handles() {
    // Core v5.4 Vol 3 Part G §4.6.1: Read By Type responses walk handles
    // upwards from the requested start; a declaration before the cursor or
    // out of order within one response is refused, so a hostile server
    // cannot make the walk loop (TB1 mutation finding: only the service
    // phase was tested).
    let mut q = [0u8; 8];
    let chars_phase = || {
        let mut d = Discovery::new();
        let mut q = [0u8; 8];
        d.request(&mut q).unwrap();
        assert_eq!(d.on_response(&[0x11, 6, 1, 0, 0xFF, 0xFF, 1, 1], |_| {}), Ok(Progress::More));
        d
    };
    let mut d = chars_phase();
    d.request(&mut q).unwrap();
    let first = [0x09, 7, 2, 0, 0x02, 3, 0, 0x19, 0x2A];
    assert_eq!(d.on_response(&first, |_| {}), Ok(Progress::More));
    d.request(&mut q).unwrap();
    assert_eq!(&q[1..3], &3u16.to_le_bytes(), "the walk continues after the declaration");
    assert_eq!(d.on_response(&first, |_| {}), Err(RspError::Malformed), "rewind");
    let mut d = chars_phase();
    d.request(&mut q).unwrap();
    let unordered = [0x09, 7, 5, 0, 0x02, 6, 0, 0x19, 0x2A, 3, 0, 0x02, 4, 0, 0x19, 0x2A];
    assert_eq!(d.on_response(&unordered, |_| {}), Err(RspError::Malformed), "out of order");
}

#[test]
fn coc_credits_are_returned_only_below_half() {
    // coc::Coc::credits contract: consumed credits are returned when fewer
    // than half of the local credits remain (one indication per half, not
    // one per frame; Core v5.4 Vol 3 Part A §10.1 leaves the policy to the
    // implementation). TB1 mutation finding: the threshold was untested.
    let (mut a, mut b) = (Coc::<2>::new(), Coc::<2>::new());
    let (_, ib) = open(&mut a, &mut b, L, L);
    let cid = b.cids(ib).unwrap().0;
    let mut sdu = [0u8; 16];
    let mut r = [0u8; 16];
    assert_eq!(b.receive(cid, &[1, 0, 7], &mut sdu), RxEvent::Complete(1));
    assert_eq!(b.credits(ib, &mut r), None, "3 of 4 left");
    assert_eq!(b.receive(cid, &[1, 0, 7], &mut sdu), RxEvent::Complete(1));
    assert_eq!(b.credits(ib, &mut r), None, "2 of 4 left: not below half");
    assert_eq!(b.receive(cid, &[1, 0, 7], &mut sdu), RxEvent::Complete(1));
    let n = b.credits(ib, &mut r).expect("1 of 4 left");
    assert_eq!((r[0], u16::from_le_bytes([r[n - 2], r[n - 1]])), (0x16, 3), "credit indication grants 3");
    assert_eq!(b.credits(ib, &mut r), None, "back to 4");
}
