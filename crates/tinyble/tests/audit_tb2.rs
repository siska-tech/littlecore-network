//! TB2-A independent security and protocol audit regression tests for `tinyble`.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::format;
use tinyble::bond::{self, Bond, BondStore, RECORD, StoreError};
use tinyble::coc::{self, Coc, CocError, Decision, Local, RxEvent, SigEvent};
use tinyble::crypto::{self, DEBUG_PUBLIC_KEY, KeyError, KeyPair, Point};
use tinyble::gap::{Gap, GapEvent, LinkState};
use tinyble::gatt::{Attr, Conn, Reply, Security, Server, Store, Uuid, Value, err, perm, props};
use tinyble::hci::{self, Event};
use tinyble::l2cap::{self, Reassembly, Rx};
use tinyble::smp::{Action, Addr, IoCap, Keys, Pairing, Policy, Rng, TIMEOUT_US, code, reason};

struct DetRng(u64);
impl Rng for DetRng {
    fn fill(&mut self, buf: &mut [u8]) -> bool {
        for b in buf.iter_mut() {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (self.0 >> 33) as u8;
        }
        true
    }
}

struct MemStore([[u8; RECORD]; 3]);
impl BondStore for MemStore {
    fn slots(&self) -> u8 {
        3
    }
    fn read(&mut self, n: u8, rec: &mut [u8; RECORD]) -> Result<(), StoreError> {
        *rec = *self.0.get(n as usize).ok_or(StoreError::Slot)?;
        Ok(())
    }
    fn write(&mut self, n: u8, rec: &[u8; RECORD]) -> Result<(), StoreError> {
        *self.0.get_mut(n as usize).ok_or(StoreError::Slot)? = *rec;
        Ok(())
    }
}

/// Negates a P-256 Y coordinate modulo p = 2^256 - 2^224 + 2^192 + 2^96 - 1.
fn negate_p256_y(y: [u8; 32]) -> [u8; 32] {
    const P: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    ];
    let mut out = [0u8; 32];
    let mut borrow = 0u16;
    for i in (0..32).rev() {
        let sub = (y[i] as u16) + borrow;
        if (P[i] as u16) >= sub {
            out[i] = (P[i] as u16 - sub) as u8;
            borrow = 0;
        } else {
            out[i] = (256 + P[i] as u16 - sub) as u8;
            borrow = 1;
        }
    }
    out
}

#[test]
fn p256_negated_reflection_and_debug_key_are_rejected() {
    let kp = KeyPair::from_seed(&[0x11; 32]).unwrap();
    let neg_self = Point { x: kp.public.x, y: negate_p256_y(kp.public.y) };
    assert_eq!(kp.dh_key(&neg_self, true), Err(KeyError::Reflected));

    let neg_debug = Point { x: DEBUG_PUBLIC_KEY.x, y: negate_p256_y(DEBUG_PUBLIC_KEY.y) };
    assert_eq!(kp.dh_key(&neg_debug, false), Err(KeyError::DebugKey));
    assert!(kp.dh_key(&neg_debug, true).is_ok());
}

#[test]
fn bond_save_prevents_downgrade_and_all_zero_keys() {
    let mut store = MemStore([[0; RECORD]; 3]);
    let peer = Addr { kind: 0, addr: [1, 2, 3, 4, 5, 6] };
    let auth_bond = Bond { peer, peer_irk: Some([0xAA; 16]), ltk: [0x22; 16], authenticated: true, key_size: 16, cccd: 0, seq: 1 };
    bond::save(&mut store, &auth_bond).unwrap();

    // Unauthenticated overwrite of the same peer identity must fail with Downgrade.
    let unauth_spoof = Bond { peer, peer_irk: None, ltk: [0x33; 16], authenticated: false, key_size: 16, cccd: 0, seq: 2 };
    assert_eq!(bond::save(&mut store, &unauth_spoof), Err(StoreError::Downgrade));

    // All-zero LTK or IRK must be rejected.
    let zero_irk = Bond { peer: Addr { kind: 0, addr: [9; 6] }, peer_irk: Some([0; 16]), ltk: [0x44; 16], authenticated: false, key_size: 16, cccd: 0, seq: 3 };
    assert_eq!(bond::save(&mut store, &zero_irk), Err(StoreError::Downgrade));
    let zero_ltk = Bond { peer: Addr { kind: 0, addr: [8; 6] }, peer_irk: None, ltk: [0; 16], authenticated: false, key_size: 16, cccd: 0, seq: 4 };
    assert_eq!(bond::save(&mut store, &zero_ltk), Err(StoreError::Downgrade));

    // Debug formatting must not leak LTK or IRK bytes.
    let dbg = format!("{auth_bond:?}");
    assert!(!dbg.contains("34, 34, 34") && !dbg.contains("170, 170"));
}

#[test]
fn gatt_enforces_authenticated_and_cccd_and_notify_security() {
    struct DummyStore;
    impl Store for DummyStore {
        fn read(&mut self, _: u16, _: usize, out: &mut [u8]) -> Result<usize, u8> {
            out.fill(0x5A);
            // Intentionally return > out.len() to verify clamping!
            Ok(out.len() + 50)
        }
        fn write(&mut self, _: u16, _: usize, _: &[u8]) -> Result<(), u8> {
            Ok(())
        }
    }

    static TABLE: [Attr; 6] = [
        Attr::Primary(Uuid::U16(0x180F)),
        Attr::Characteristic { props: props::READ | props::NOTIFY, uuid: Uuid::U16(0x2A19) },
        Attr::Value { uuid: Uuid::U16(0x2A19), perm: perm::READ | perm::READ_ENC, value: Value::Dynamic(1) },
        Attr::Cccd(0),
        Attr::Characteristic { props: props::READ, uuid: Uuid::U16(0x2A1A) },
        Attr::Value { uuid: Uuid::U16(0x2A1A), perm: perm::READ | perm::READ_AUTHEN, value: Value::Const(b"mitm") },
    ];
    let srv = Server::new(&TABLE, 23);
    let mut st = DummyStore;
    let mut rsp = [0u8; 32];

    // Unencrypted CCCD write on an encrypted characteristic must be refused.
    let mut conn = Conn::default();
    let Reply::Send(n) = srv.handle(&mut conn, &[0x12, 4, 0, 1, 0], &mut rsp, &mut st) else { panic!("expected error") };
    assert_eq!(&rsp[..n], &[0x01, 0x12, 4, 0, err::INSUFFICIENT_ENCRYPTION]);

    // Enable CCCD while encrypted, then drop back to Open (bonded reconnect before encryption):
    // notify() must refuse on Open link.
    conn.security = Security::Encrypted;
    let Reply::Send(n) = srv.handle(&mut conn, &[0x12, 4, 0, 1, 0], &mut rsp, &mut st) else { panic!("expected ok") };
    assert_eq!(&rsp[..n], &[0x13]);
    conn.security = Security::Open;
    assert_eq!(srv.notify(&conn, 3, b"secret", &mut rsp), None);

    // On Encrypted link: notify works, READ_ENC works (clamped to MTU!), READ_AUTHEN refused!
    conn.security = Security::Encrypted;
    assert!(srv.notify(&conn, 3, b"secret", &mut rsp).is_some());
    let Reply::Send(n) = srv.handle(&mut conn, &[0x0A, 3, 0], &mut rsp, &mut st) else { panic!("expected read") };
    assert_eq!(n, 23); // clamped to conn.mtu
    let Reply::Send(n) = srv.handle(&mut conn, &[0x0A, 6, 0], &mut rsp, &mut st) else { panic!("expected err") };
    assert_eq!(&rsp[..n], &[0x01, 0x0A, 6, 0, err::INSUFFICIENT_AUTHENTICATION]);

    // On Authenticated link: READ_AUTHEN succeeds.
    conn.security = Security::Authenticated;
    let Reply::Send(n) = srv.handle(&mut conn, &[0x0A, 6, 0], &mut rsp, &mut st) else { panic!("expected read") };
    assert_eq!(&rsp[..n], b"\x0Bmitm");
}

#[test]
fn smp_timeout_blocks_restart_and_failed_pairing_enforces_lockout_and_no_bond_hides_irk() {
    let mut rng = DetRng(0xBEEF);
    let local = Addr { kind: 0, addr: [1; 6] };
    let peer = Addr { kind: 1, addr: [2; 6] };
    let policy = Policy { io: IoCap::NoInputNoOutput, bonding: true, require_mitm: false, allow_debug_keys: false, irk: Some([0x77; 16]), identity: local };

    // 1. Timeout must permanently prevent restarting SMP on the same link (§3.4).
    let mut p = Pairing::new(false, policy, local, peer);
    let preq = [code::PAIRING_REQUEST, 3, 0, 0x09, 16, 0x02, 0x02];
    p.on_pdu(&preq, &mut rng, 100);
    let mut out = [0u8; 65];
    assert!(matches!(p.poll(100, &mut out), Action::Send(7)));
    assert_eq!(p.poll(100 + TIMEOUT_US, &mut out), Action::Failed(reason::UNSPECIFIED));
    // Sending another Pairing Request after timeout must be ignored.
    p.on_pdu(&preq, &mut rng, 100 + TIMEOUT_US + 10_000_000);
    assert_eq!(p.poll(100 + TIMEOUT_US + 10_000_000, &mut out), Action::Idle);

    // 2. Repeated-attempts lockout (§2.3.6): immediate retry after failure returns REPEATED_ATTEMPTS.
    let mut p2 = Pairing::new(false, policy, local, peer);
    p2.on_pdu(&[code::PAIRING_REQUEST, 3, 0, 0x00, 16, 0, 0], &mut rng, 1_000); // legacy -> fails
    assert!(matches!(p2.poll(1_000, &mut out), Action::Send(2)));
    assert_eq!(p2.poll(1_000, &mut out), Action::Failed(reason::AUTHENTICATION_REQUIREMENTS));
    // Immediate retry at t=1_500 must fail with REPEATED_ATTEMPTS.
    p2.on_pdu(&preq, &mut rng, 1_500);
    assert!(matches!(p2.poll(1_500, &mut out), Action::Send(2)));
    assert_eq!(out[1], reason::REPEATED_ATTEMPTS);

    // 3. No-bonding peer (AUTH_BONDING=0) requesting DIST_ID must NOT receive our IRK.
    let mut p3 = Pairing::new(false, policy, local, peer);
    let no_bond_req = [code::PAIRING_REQUEST, 3, 0, 0x08, 16, 0x02, 0x02]; // SC=1, Bonding=0, DIST_ID set
    p3.on_pdu(&no_bond_req, &mut rng, 1_000);
    assert_eq!(p3.poll(1_000, &mut out), Action::Send(7));
    assert_eq!(out[5], 0, "initiator key dist must be 0 when peer declined bonding");
    assert_eq!(out[6], 0, "responder key dist must be 0 when peer declined bonding");

    // 4. Keys/Action Debug formatting must redact secrets.
    let k = Keys { ltk: [0x55; 16], authenticated: true, key_size: 16, peer_irk: Some([0x66; 16]), peer_identity: None, bond: true };
    assert!(!format!("{k:?}").contains("85, 85"));
    assert!(!format!("{:?}", Action::Encrypt([0x55; 16])).contains("85, 85"));
    assert!(crypto::ct_eq(&[1, 2, 3], &[1, 2, 3]));
    assert!(!crypto::ct_eq(&[1, 2, 3], &[1, 2, 4]));
}

#[test]
fn coc_buffer_prechecks_and_validation_and_short_sdu_buffer() {
    let mut coc = Coc::<1>::new();
    let local = Local { mtu: 64, mps: 30, credits: 2 };
    // connect() with too-small buffer must NOT leak the slot.
    let mut tiny = [0u8; 4];
    assert_eq!(coc.connect(0x0080, local, &mut tiny), Err(CocError::Invalid));
    let mut out = [0u8; 32];
    let (id, _) = coc.connect(0x0080, local, &mut out).unwrap();
    // disconnect() with too-small buffer must NOT leave channel in Closing.
    assert_eq!(coc.disconnect(id, &mut tiny), Err(CocError::Invalid));
    // ident == 0 signaling must be rejected.
    let (ev, _) = coc.on_signal(&[coc::sig::DISCONNECTION_REQ, 0, 4, 0, 0x40, 0, 0x40, 0], &mut out, |_| Decision::Refuse(2));
    assert_eq!(ev, SigEvent::Rejected);

    // Open channel and test short continuation buffer + credit precheck.
    let mut b = Coc::<2>::new();
    let mut req = [0u8; 14];
    req[..4].copy_from_slice(&[0x14, 1, 10, 0]);
    for (i, v) in [0x0080u16, 0x0040, 64, 30, 4].iter().enumerate() {
        req[4 + 2 * i..6 + 2 * i].copy_from_slice(&v.to_le_bytes());
    }
    let (SigEvent::Accepted(bid), _) = b.on_signal(&req, &mut out, |_| Decision::Accept(local)) else { panic!("expected accept") };
    let lcid = b.cids(bid).unwrap().0;
    let mut full_sdu = [0u8; 64];
    // First K-frame announces SDU len=20 with 10 bytes.
    let mut f1 = [0u8; 12];
    f1[0..2].copy_from_slice(&20u16.to_le_bytes());
    assert_eq!(b.receive(lcid, &f1, &mut full_sdu), RxEvent::Partial);
    // Continuation passed a too-short buffer (only 12 bytes instead of 20) -> must report Violation, NOT corrupt Complete!
    let mut short_sdu = [0u8; 12];
    assert_eq!(b.receive(lcid, &[0xAA; 10], &mut short_sdu), RxEvent::Violation(bid));
    // Consume the second credit so rx_credits drops below half (2 -> 0), then test credits() precheck.
    assert_eq!(b.receive(lcid, &[2, 0, 1, 2], &mut full_sdu), RxEvent::Complete(2));
    // credits() with too-small out buffer must return None AND still be able to emit credits later!
    assert_eq!(b.credits(bid, &mut tiny), None);
    assert_eq!(b.credits(bid, &mut out), Some(8));
}

#[test]
fn gap_l2cap_hci_audit_regressions() {
    // GAP: LeConnected error with role=1 must still clear pending connect(), and Key Refresh sets Encrypted.
    let mut gap = Gap::<2>::new();
    gap.connect(Addr { kind: 0, addr: [1; 6] }, 100, 1000).unwrap();
    let ev = Event::LeConnected { status: 0x3E, handle: 0, role: 1, peer_type: 0, peer: [0; 6] };
    assert_eq!(gap.on_event(&ev), GapEvent::ConnectFailed(0x3E));
    // Must not be wedged: a new connect() succeeds.
    assert!(gap.connect(Addr { kind: 0, addr: [2; 6] }, 200, 1000).is_ok());

    let id = match gap.on_event(&Event::LeConnected { status: 0, handle: 0x40, role: 0, peer_type: 0, peer: [2; 6] }) {
        GapEvent::Connected(id) => id,
        other => panic!("expected connected, got {other:?}"),
    };
    assert_eq!(gap.on_event(&Event::Other(0x30, &[0, 0x40, 0])), GapEvent::Encrypted(id));
    assert_eq!(gap.link(id).unwrap().state, LinkState::Encrypted);

    // L2CAP: seal_single overflow and empty continuation replay.
    let mut frame_buf = [0u8; 32];
    assert_eq!(l2cap::seal_single(&mut frame_buf, 0x40, 4, usize::MAX - 2, 251), None);
    let mut rbuf = [0u8; 32];
    let mut ra = Reassembly::new(&mut rbuf);
    let first = hci::Acl { handle: 0x40, boundary: hci::Boundary::First, data: &[4, 0, 4, 0, 1, 2] };
    assert_eq!(ra.push(&first), Rx::Partial);
    let cont = hci::Acl { handle: 0x40, boundary: hci::Boundary::Continuation, data: &[3, 4] };
    assert_eq!(ra.push(&cont), Rx::Assembled);
    // Empty continuation after Assembled must NOT replay Rx::Assembled.
    let empty_cont = hci::Acl { handle: 0x40, boundary: hci::Boundary::Continuation, data: &[] };
    assert_eq!(ra.push(&empty_cont), Rx::Dropped);

    // HCI: reserved PB=0b11 and non-zero BC flags must be rejected.
    assert!(hci::acl(&[0x40, 0x30, 0, 0]).is_none()); // PB=0b11
    assert!(hci::acl(&[0x40, 0x40, 0, 0]).is_none()); // BC=0b01
}
