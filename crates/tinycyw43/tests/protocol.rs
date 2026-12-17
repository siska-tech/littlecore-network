//! SDPCM / CDC / BDC framing, credit, ioctl control, events, link state and
//! streaming scan: unit, regression (cyw43 0.7.0 panic inputs), property
//! and deterministic fuzz tests.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use proptest::prelude::*;
use tinycyw43::credit::Credit;
use tinycyw43::event::{self, Link, LinkTracker, code, status};
use tinycyw43::ioctl::{Control, ControlError, Kind, Outcome, Request, write_iovar, write_iovar_get};
use tinycyw43::scan::{Flow, ScanStream, Step, parse_bss};
use tinycyw43::sdpcm::*;
use tinycyw43::time::Instant;

// ---------------------------------------------------------------- SDPCM

#[test]
fn data_seal_then_parse_round_trips() {
    let mut slot = vec![0u8; TX_SLOT_MIN];
    let eth = common::noise(1, 98);
    slot[ETH_TX_OFFSET..ETH_TX_OFFSET + eth.len()].copy_from_slice(&eth);
    let n = seal_data(&mut slot, eth.len(), 9).unwrap();
    assert_eq!(n % 4, 0);
    // The device sees the frame after the 4-byte command word.
    let total = u16::from_le_bytes([slot[4], slot[5]]) as usize;
    let rx = parse(&slot[CMD_LEN..CMD_LEN + total]).unwrap();
    assert_eq!(rx.seq, 9);
    assert_eq!(rx.channel, 2);
    let Payload::Data(r) = rx.payload else { panic!() };
    assert_eq!(&slot[CMD_LEN + r.start..CMD_LEN + r.end], &eth[..]);
    assert_eq!(seal_data(&mut slot, MTU + 1, 0), Err(FrameError::TooLong));
    const _: () = assert!(TX_SLOT_MIN <= 1540, "TX slot fits a 1,540-byte pool slot");
}

#[test]
fn control_seal_then_parse_round_trips() {
    let mut slot = vec![0u8; 256];
    let len = write_iovar(&mut slot, "bus:txglom", &0u32.to_le_bytes()).unwrap();
    let n = seal_control(&mut slot, 263, 2, 0x1234, len, 3).unwrap();
    let total = u16::from_le_bytes([slot[4], slot[5]]) as usize;
    assert_eq!(n, (CMD_LEN + total).div_ceil(4) * 4);
    let rx = parse(&slot[CMD_LEN..CMD_LEN + total]).unwrap();
    let Payload::Control { id, status, cmd, data } = rx.payload else { panic!() };
    assert_eq!((id, status, cmd), (0x1234, 0, 263));
    assert_eq!(&slot[CMD_LEN + data.start..CMD_LEN + data.start + 11], b"bus:txglom\0");
}

/// Inputs on which cyw43 0.7.0 panics (`structs.rs` subtraction overflow,
/// unchecked slicing) are rejected as recoverable errors.
#[test]
fn upstream_panic_inputs_are_errors() {
    let mut f = vec![0u8; 20];
    let len = 20u16;
    f[0..2].copy_from_slice(&len.to_le_bytes());
    f[2..4].copy_from_slice(&(!len).to_le_bytes());
    f[5] = 2; // data
    f[7] = 4; // header_length < 12
    assert_eq!(parse(&f), Err(FrameError::HeaderLength));
    f[7] = 200; // past the frame
    assert_eq!(parse(&f), Err(FrameError::HeaderLength));
    f[7] = 12;
    f[12 + 3] = 255; // BDC data offset 1020 B past the frame
    assert_eq!(parse(&f), Err(FrameError::Bdc));
    f[5] = 0; // control frame too short for CDC
    assert_eq!(parse(&f), Err(FrameError::Cdc));
    f[5] = 7;
    assert_eq!(parse(&f), Err(FrameError::Channel));
    assert_eq!(parse(&f[..3]), Err(FrameError::Short));
    f[2] ^= 1;
    assert_eq!(parse(&f), Err(FrameError::LenCheck));
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4_000, ..ProptestConfig::default() })]

    #[test]
    fn parse_never_panics_and_ranges_are_in_bounds(mut f in proptest::collection::vec(any::<u8>(), 0..600), fix_len in any::<bool>()) {
        if fix_len && f.len() >= 4 {
            let l = f.len() as u16;
            f[0..2].copy_from_slice(&l.to_le_bytes());
            f[2..4].copy_from_slice(&(!l).to_le_bytes());
        }
        if let Ok(rx) = parse(&f) {
            let r = match rx.payload {
                Payload::Control { data, .. } => data,
                Payload::Event(r) | Payload::Data(r) => r,
                Payload::Empty => 0..0,
            };
            prop_assert!(r.start <= r.end && r.end <= f.len());
            if let Ok(ev) = event::parse(&f, r.clone()) {
                prop_assert!(ev.data.end <= r.end);
                let _ = parse_bss(&f, &ev);
            }
        }
    }

    #[test]
    fn data_round_trip(len in 0usize..=MTU, seq in any::<u8>(), seed in 1u32..) {
        let mut slot = vec![0u8; TX_SLOT_MIN];
        let eth = common::noise(seed, len);
        slot[ETH_TX_OFFSET..ETH_TX_OFFSET + len].copy_from_slice(&eth);
        let n = seal_data(&mut slot, len, seq).unwrap();
        prop_assert!(n <= slot.len());
        let total = u16::from_le_bytes([slot[4], slot[5]]) as usize;
        let rx = parse(&slot[CMD_LEN..CMD_LEN + total]).unwrap();
        prop_assert_eq!(rx.seq, seq);
        let Payload::Data(r) = rx.payload else { panic!() };
        prop_assert_eq!(&slot[CMD_LEN + r.start..CMD_LEN + r.end], &eth[..]);
    }

    /// Credit semantics equal cyw43 0.7.0 `update_credit` / `has_credit`
    /// (computed with wrapping arithmetic where upstream overflows).
    #[test]
    fn credit_matches_upstream(steps in proptest::collection::vec((any::<u8>(), 0u8..4, any::<bool>()), 1..300)) {
        let mut c = Credit::new();
        let (mut seq, mut max) = (0u8, 1u8);
        for (credit, chan, send) in steps {
            c.update(chan, credit);
            if chan < 3 {
                max = if credit.wrapping_sub(seq) > 0x40 { seq.wrapping_add(2) } else { credit };
            }
            let has = seq != max && max.wrapping_sub(seq) & 0x80 == 0;
            prop_assert_eq!(c.available(), has);
            if send {
                prop_assert_eq!(c.take(), has.then_some(seq));
                if has { seq = seq.wrapping_add(1); }
            }
        }
    }
}

#[test]
fn credit_clamp_at_sequence_wrap() {
    // cyw43 0.7.0 computes `sdpcm_seq + 2` on a u8: overflow at seq 254/255.
    let mut c = Credit::new();
    while c.seq() < 254 {
        let s = c.seq();
        c.update(0, (s as u16 + 0x40).min(254) as u8);
        while c.take().is_some() {}
    }
    assert_eq!(c.clamped, 0);
    assert_eq!(c.seq(), 254);
    c.update(0, 100); // window of 102 > 0x40: bogus
    assert_eq!(c.clamped, 1);
    assert_eq!(c.window(), 2);
    assert_eq!(c.take(), Some(254));
    assert_eq!(c.take(), Some(255));
    assert_eq!(c.take(), None);
}

/// Deterministic fuzz: 200k mutated valid frames through every parser.
#[test]
fn mutation_fuzz_parsers() {
    let mut slot = vec![0u8; TX_SLOT_MIN];
    let ev = common::event_frame(code::ESCAN_RESULT, status::PARTIAL, 0, 0, 0, &common::escan_data([1; 6], b"x", -40, 6, &[0xdd, 2, 1, 2]));
    slot[ETH_TX_OFFSET..ETH_TX_OFFSET + ev.len()].copy_from_slice(&ev);
    let n = seal_data(&mut slot, ev.len(), 1).unwrap();
    slot[CMD_LEN + 5] = 1; // event channel
    let base = slot[CMD_LEN..n].to_vec();
    let mut x = 0x1234_5678u32;
    let mut accepted = 0u32;
    for _ in 0..200_000 {
        let mut f = base.clone();
        for _ in 0..1 + common::rng(&mut x) % 4 {
            let i = common::rng(&mut x) as usize % f.len();
            f[i] = common::rng(&mut x) as u8;
        }
        if common::rng(&mut x).is_multiple_of(8) {
            let cut = common::rng(&mut x) as usize % f.len();
            f.truncate(cut);
        }
        if let Ok(rx) = parse(&f)
            && let Payload::Event(r) = rx.payload
                && let Ok(e) = event::parse(&f, r) {
                    accepted += 1;
                    let mut s = ScanStream::<4>::new();
                    s.start();
                    let _ = s.on_event(&f, &e, |b| {
                        assert!(b.ssid.len() <= 32);
                        Flow::Continue
                    });
                    let _ = LinkTracker::default().on_event(&e);
                }
    }
    eprintln!("mutation fuzz: {accepted} / 200000 mutants accepted as events");
}

// ---------------------------------------------------------------- ioctl

fn req(len: usize) -> Request {
    Request { kind: Kind::Set, cmd: 263, iface: 0, len }
}

#[test]
fn ioctl_reply_timeout_cancel_reset() {
    let mut c = Control::new(100_000);
    let mut slot = vec![0u8; 128];
    let t0 = Instant(0);
    let tk = c.submit(req(4), t0).unwrap();
    assert_eq!(c.submit(req(4), t0), Err(ControlError::Busy));
    // cmd word 4 + SDPCM 12 + CDC 16 + payload 4.
    assert_eq!(c.take_tx(&mut slot, 0), Some(Ok(36)));
    assert!(c.on_reply(0x7777, 0, 0..0).is_none(), "foreign id");
    assert_eq!(c.stats.stale, 1);
    let done = c.on_reply(1, 0, 40..44).unwrap();
    assert_eq!((done.ticket, done.outcome), (tk, Outcome::Ok(40..44)));
    assert!(c.on_reply(1, 0, 40..44).is_none(), "duplicate reply is stale");

    // Timeout, then the late reply is stale.
    let tk = c.submit(req(0), t0).unwrap();
    c.take_tx(&mut slot, 1).unwrap().unwrap();
    assert!(c.poll(Instant(99_999)).is_none());
    assert_eq!(c.poll(Instant(100_000)).unwrap().outcome, Outcome::Timeout);
    assert!(c.on_reply(2, 0, 0..0).is_none());
    assert!(c.is_abandoned(2));
    assert_eq!(c.stats.timeouts, 1);
    let _ = tk;

    // Cancel before sending: nothing is framed.
    let tk = c.submit(req(0), t0).unwrap();
    c.cancel(tk).unwrap();
    assert_eq!(c.take_tx(&mut slot, 2), None);
    assert_eq!(c.poll(t0).unwrap().outcome, Outcome::Cancelled);
    assert_eq!(c.cancel(tk), Err(ControlError::NotPending));

    // Reset: completes with Reset; a reply with the same id is from the old epoch.
    let _ = c.submit(req(0), t0).unwrap();
    c.take_tx(&mut slot, 3).unwrap().unwrap();
    c.reset();
    assert_eq!(c.poll(t0).unwrap().outcome, Outcome::Reset);
    assert!(c.on_reply(4, 0, 0..0).is_none());

    // Firmware error and oversized payload.
    let _ = c.submit(req(0), t0).unwrap();
    c.take_tx(&mut slot, 4).unwrap().unwrap();
    assert_eq!(c.on_reply(5, -23, 0..0).unwrap().outcome, Outcome::Firmware(-23));
    let _ = c.submit(req(4096), t0).unwrap();
    assert!(matches!(c.take_tx(&mut slot, 5), Some(Err(ControlError::Frame(FrameError::TooLong)))));
    assert!(!c.busy());
}

#[test]
fn iovar_writers_bound_check() {
    let mut slot = vec![0u8; CTRL_DATA_OFFSET + 16];
    assert_eq!(write_iovar(&mut slot, "ampdu_ba_wsize", &8u32.to_le_bytes()), None, "does not fit");
    assert_eq!(write_iovar(&mut slot, "mpc", &1u32.to_le_bytes()), Some(8));
    assert_eq!(write_iovar_get(&mut slot, "cur_etheraddr", 6), Some(14));
    assert_eq!(&slot[CTRL_DATA_OFFSET..CTRL_DATA_OFFSET + 14], b"cur_etheraddr\0");
    assert_eq!(write_iovar_get(&mut slot, "x", 17), None);
}

// ---------------------------------------------------------------- events / link

fn ev_of(f: &[u8]) -> event::Event {
    event::parse(f, 0..f.len()).unwrap()
}

#[test]
fn event_validation() {
    let f = common::event_frame(code::LINK, status::SUCCESS, 0, 1, 0, &[1, 2, 3]);
    let e = ev_of(&f);
    assert_eq!((e.code, e.flags, e.data.clone()), (code::LINK, 1, 72..75));
    let mut bad = f.clone();
    bad[12] = 0x08;
    assert_eq!(event::parse(&bad, 0..bad.len()), Err(event::EventError::NotEvent));
    let mut long = f.clone();
    long[24 + 23] = 200;
    assert_eq!(event::parse(&long, 0..long.len()), Err(event::EventError::DataLength));
    assert_eq!(event::parse(&f, 0..71), Err(event::EventError::Short));
}

#[test]
fn link_tracker_follows_upstream_sequence() {
    let mut l = LinkTracker::default();
    l.secure = true;
    let feed = |l: &mut LinkTracker, c, s, r, fl, a| l.on_event(&ev_of(&common::event_frame(c, s, r, fl, a, &[])));
    assert_eq!(feed(&mut l, code::AUTH, status::SUCCESS, 0, 0, 0), None);
    assert_eq!(feed(&mut l, code::JOIN, status::SUCCESS, 0, 0, 0), Some(Link::Down), "secure: wait for key");
    assert_eq!(feed(&mut l, code::PSK_SUP, status::UNSOLICITED, 0, 0, 0), Some(Link::Up));
    assert_eq!(feed(&mut l, code::PSK_SUP, status::UNSOLICITED, 14, 0, 0), None, "reason 14 ignored");
    assert_eq!(feed(&mut l, code::LINK, status::SUCCESS, 0, 0, 0), Some(Link::Down), "link down flag 0");
    let mut open = LinkTracker::default();
    assert_eq!(feed(&mut open, code::JOIN, status::SUCCESS, 0, 0, 0), Some(Link::Up));
    assert_eq!(feed(&mut open, code::DEAUTH, status::SUCCESS, 0, 0, 0), Some(Link::Down));
}

// ---------------------------------------------------------------- scan

fn scan_event(bssid: [u8; 6], ssid: &[u8], st: u32) -> Vec<u8> {
    common::event_frame(code::ESCAN_RESULT, st, 0, 0, 0, &common::escan_data(bssid, ssid, -51, 11, &[48, 2, 1, 0]))
}

#[test]
fn scan_streams_dedups_and_stops() {
    let mut s = ScanStream::<2>::new();
    let a = scan_event([1; 6], b"alpha", status::PARTIAL);
    assert_eq!(s.on_event(&a, &ev_of(&a), |_| Flow::Continue), Step::Ignored, "not started");
    s.start();
    let mut seen = Vec::new();
    for b in [[1u8; 6], [1; 6], [2; 6], [3; 6], [1; 6]] {
        let f = scan_event(b, b"alpha", status::PARTIAL);
        assert_eq!(
            s.on_event(&f, &ev_of(&f), |bss| {
                assert_eq!((bss.ssid, bss.rssi, bss.channel, bss.ies), (&b"alpha"[..], -51, 11, &[48u8, 2, 1, 0][..]));
                seen.push(bss.bssid);
                Flow::Continue
            }),
            Step::Pending
        );
    }
    // Window of 2: [1] is evicted by [3], so the last [1] is delivered again.
    assert_eq!(seen, vec![[1; 6], [2; 6], [3; 6], [1; 6]]);
    assert_eq!((s.stats.duplicates, s.stats.dedup_evicted), (1, 2));
    let f = scan_event([4; 6], b"", status::PARTIAL);
    s.on_event(&f, &ev_of(&f), |_| Flow::Stop);
    let f = scan_event([5; 6], b"", status::PARTIAL);
    s.on_event(&f, &ev_of(&f), |_| panic!("stopped"));
    assert_eq!(s.stats.skipped, 1);
    let end = scan_event([0; 6], b"", status::SUCCESS);
    assert_eq!(s.on_event(&end, &ev_of(&end), |_| Flow::Continue), Step::Done { aborted: false });
    assert!(!s.active());
}

#[test]
fn bss_rejects_bad_records() {
    let mut f = scan_event([1; 6], b"net", status::PARTIAL);
    let e = ev_of(&f);
    let rec = e.data.start + 12;
    f[rec + 18] = 33; // SSID length > 32
    assert!(parse_bss(&f, &e).is_none());
    f[rec + 18] = 3;
    f[rec + 120] = 0xff; // IE length past the record
    assert!(parse_bss(&f, &e).is_none());
    f[rec + 120] = 4;
    f[rec + 4] = 10; // record shorter than the fixed part
    assert!(parse_bss(&f, &e).is_none());
}
