//! The transport engine against a word-level model of the PIO + DMA port
//! (HOST). The model records every word clocked out, supplies scripted
//! words in, checks the X / Y bit counts against the words actually moved,
//! and can stall the DMA channel or make an abort never complete.
//!
//! Expected word streams are written from Embassy `cyw43` 0.7.0 `spi.rs`
//! (`read32_swapped`, `write32_swapped`, `readn`, `bp_read`, `bp_write`,
//! `wlan_read`, `wlan_write`): command first, a response-delay word on
//! backplane reads, one status word at the end of every transaction.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, unsafe_code, clippy::undocumented_unsafe_blocks, clippy::type_complexity)]

use std::cell::RefCell;
use std::collections::VecDeque;

use tinycyw43::adapter::{BlockingBus, Transport};
use tinycyw43::consts::*;
use tinycyw43::gspi::{Op, Reg, Source, cmd_word, swap16};
use tinycyw43::pool::{Class, FramePool, Owner, PoolConfig};
use tinycyw43_rp::engine::{DmaArea, Engine, EngineConfig};
use tinycyw43_rp::hw::Hw;
use tinycyw43_rp::lease::{Lease, LeaseError, State};

const STATUS: u32 = 0x0000_0123;

#[derive(Default)]
struct Dma {
    to_pio: bool,
    ptr: usize,
    words: u32,
    incr: bool,
    polls: u32,
}

#[derive(Default)]
struct Inner {
    now: u64,
    out: Vec<u32>,
    rx: VecDeque<u32>,
    xy: (u32, u32),
    txn_out: u32,
    txn_in: u32,
    running: bool,
    selected: bool,
    power: Option<bool>,
    dma: Option<Dma>,
    dma_ops: u32,
    stall: bool,
    abort_sticks: bool,
    aborting: bool,
    aborts: u32,
    transactions: Vec<(u32, u32, u32, u32)>, // (x, y, words out, words in)
}

struct Fake(RefCell<Inner>);

impl Fake {
    fn new() -> Self {
        Fake(RefCell::new(Inner::default()))
    }
    fn script(&self, words: &[u32]) {
        self.0.borrow_mut().rx.extend(words.iter().copied());
    }
    fn finish_txn(i: &mut Inner) {
        if i.selected {
            let t = (i.xy.0, i.xy.1, i.txn_out, i.txn_in);
            i.transactions.push(t);
        }
    }
}

impl Hw for Fake {
    fn now_us(&self) -> u64 {
        let mut i = self.0.borrow_mut();
        i.now += 1;
        i.now
    }
    fn power(&mut self, on: bool) {
        self.0.borrow_mut().power = Some(on);
    }
    fn select(&mut self, on: bool) {
        let mut i = self.0.borrow_mut();
        if !on {
            Fake::finish_txn(&mut i);
        }
        i.selected = on;
    }
    fn prepare(&mut self, x: u32, y: u32) {
        let mut i = self.0.borrow_mut();
        assert!(i.dma.is_none() || i.aborting, "prepare while DMA busy");
        i.running = false;
        i.xy = (x, y);
        i.txn_out = 0;
        i.txn_in = 0;
    }
    fn run(&mut self, on: bool) {
        self.0.borrow_mut().running = on;
    }
    fn push(&mut self, w: u32) -> bool {
        let mut i = self.0.borrow_mut();
        i.out.push(w);
        i.txn_out += 1;
        true
    }
    fn pull(&mut self) -> Option<u32> {
        let mut i = self.0.borrow_mut();
        if !i.running {
            return None;
        }
        let w = i.rx.pop_front()?;
        i.txn_in += 1;
        Some(w)
    }
    unsafe fn dma_to_pio(&mut self, src: *const u32, words: u32) {
        let mut i = self.0.borrow_mut();
        assert!(i.dma.is_none(), "DMA started while busy");
        assert_eq!(src as usize % 4, 0);
        i.dma_ops += 1;
        i.dma = Some(Dma { to_pio: true, ptr: src as usize, words, incr: true, polls: 0 });
    }
    unsafe fn dma_from_pio(&mut self, dst: *mut u32, words: u32, incr: bool) {
        let mut i = self.0.borrow_mut();
        assert!(i.dma.is_none(), "DMA started while busy");
        assert_eq!(dst as usize % 4, 0);
        i.dma_ops += 1;
        i.dma = Some(Dma { to_pio: false, ptr: dst as usize, words, incr, polls: 0 });
    }
    fn dma_busy(&self) -> bool {
        let mut i = self.0.borrow_mut();
        if i.aborting {
            if i.abort_sticks {
                return true;
            }
            i.aborting = false;
            i.dma = None;
            return false;
        }
        let stall = i.stall;
        let Some(d) = i.dma.as_mut() else { return false };
        d.polls += 1;
        if stall || d.polls < 3 {
            return true;
        }
        let d = i.dma.take().unwrap();
        for k in 0..d.words as usize {
            if d.to_pio {
                // SAFETY (test): the engine guarantees validity until idle.
                let w = unsafe { *(d.ptr as *const u32).add(k) };
                i.out.push(w);
                i.txn_out += 1;
            } else {
                let w = i.rx.pop_front().expect("rx script too short");
                i.txn_in += 1;
                let p = if d.incr { (d.ptr as *mut u32).wrapping_add(k) } else { d.ptr as *mut u32 };
                unsafe { *p = w };
            }
        }
        false
    }
    fn dma_abort(&mut self) {
        let mut i = self.0.borrow_mut();
        i.aborts += 1;
        if i.dma.is_some() {
            i.aborting = true;
        }
    }
    fn event(&self) -> bool {
        false
    }
    fn clear_event(&mut self) {}
}

fn engine<'f>(fw: &'f [u8], nvram: &'f [u8], area: &'f mut DmaArea) -> Engine<'f, Fake> {
    Engine::new(Fake::new(), fw, nvram, area, EngineConfig::DEFAULT)
}

fn take(e: &mut Engine<'_, Fake>) -> (Vec<u32>, Vec<(u32, u32, u32, u32)>) {
    let mut i = e.hw().0.borrow_mut();
    (std::mem::take(&mut i.out), std::mem::take(&mut i.transactions))
}

/// Every transaction moved exactly the words its X / Y announced.
fn check_xy(t: &[(u32, u32, u32, u32)]) {
    for &(x, y, o, n) in t {
        assert_eq!((x + 1) / 32, o, "write bits vs words out");
        assert_eq!((y + 1) / 32, n, "read bits vs words in");
    }
}

#[repr(align(4))]
struct Mem([u8; 4 * 1600]);

#[test]
fn register_access_matches_embassy_words() {
    let mut area = DmaArea::new();
    let mut e = engine(&[], &[], &mut area);
    // read32_swapped(FUNC_BUS, REG_BUS_TEST_RO)
    e.hw().script(&[swap16(FEEDBEAD), STATUS]);
    let r = Reg { func: FUNC_BUS, addr: REG_BUS_TEST_RO, len: 4, swapped: true };
    assert_eq!(BlockingBus::exec(&mut e, Op::Read(r)).unwrap(), FEEDBEAD);
    // write32_swapped(FUNC_BUS, REG_BUS_TEST_RW, pattern)
    let w = Reg { func: FUNC_BUS, addr: REG_BUS_TEST_RW, len: 4, swapped: true };
    e.hw().script(&[STATUS]);
    BlockingBus::exec(&mut e, Op::Write(w, 0x1234_5678)).unwrap();
    // readn(FUNC_BACKPLANE, addr, 1): response-delay word, value in word 2.
    let b = Reg { func: FUNC_BACKPLANE, addr: 0x1_000E, len: 1, swapped: false };
    e.hw().script(&[0xDEAD_DEAD, 0x0000_10AB, STATUS]);
    assert_eq!(BlockingBus::exec(&mut e, Op::Read(b)).unwrap(), 0xAB);
    // read16 on F1 without delay word? No: every backplane read has it; bus reads don't.
    let s = Reg { func: FUNC_BUS, addr: REG_BUS_INTERRUPT, len: 2, swapped: false };
    e.hw().script(&[0xFFFF_0042, STATUS]);
    assert_eq!(BlockingBus::exec(&mut e, Op::Read(s)).unwrap(), 0x42);
    let (out, txns) = take(&mut e);
    assert_eq!(
        out,
        vec![
            swap16(cmd_word(false, true, FUNC_BUS, REG_BUS_TEST_RO, 4)),
            swap16(cmd_word(true, true, FUNC_BUS, REG_BUS_TEST_RW, 4)),
            swap16(0x1234_5678),
            cmd_word(false, true, FUNC_BACKPLANE, 0x1_000E, 1),
            cmd_word(false, true, FUNC_BUS, REG_BUS_INTERRUPT, 2),
        ]
    );
    check_xy(&txns);
    assert_eq!(txns.len(), 4);
    assert_eq!(e.last_status(), STATUS);
    assert_eq!(e.hw().0.borrow().dma_ops, 0, "register accesses use the CPU, not DMA");
}

#[test]
fn backplane_writes_stream_firmware_in_place_or_staged() {
    let fw: Vec<u8> = (0..300u32).map(|i| (i * 7) as u8).collect();
    // A 4-aligned copy and a misaligned view of the same bytes.
    let mut aligned = vec![0u32; 80];
    let mut skewed = vec![0u32; 80];
    let al: &mut [u8] = unsafe { std::slice::from_raw_parts_mut(aligned.as_mut_ptr().cast::<u8>(), 320) };
    al[..300].copy_from_slice(&fw);
    let sk: &mut [u8] = unsafe { std::slice::from_raw_parts_mut(skewed.as_mut_ptr().cast::<u8>(), 320) };
    sk[1..301].copy_from_slice(&fw);
    let nvram = [0x41u8; 10];
    for (img, expect_staged) in [(&sk[1..301], true), (&al[..300], false)] {
        let mut area = DmaArea::new();
        let mut e = engine(img, &nvram, &mut area);
        for off in [0u32, 64, 256] {
            let len: u16 = if off == 256 { 44 } else { 64 };
            e.hw().script(&[STATUS]);
            BlockingBus::exec(&mut e, Op::BulkWrite { addr: 0x100 + off, len, src: Source::WifiFirmware { offset: off } }).unwrap();
        }
        // NVRAM: 10 bytes → 12 with zero padding (Embassy pads the last word).
        e.hw().script(&[STATUS]);
        BlockingBus::exec(&mut e, Op::BulkWrite { addr: 0x7F00, len: 12, src: Source::Nvram { offset: 0 } }).unwrap();
        let staged = e.stats.staged;
        let (out, txns) = take(&mut e);
        check_xy(&txns);
        let mut i = 0;
        for off in [0usize, 64, 256] {
            let len = if off == 256 { 44 } else { 64 };
            assert_eq!(out[i], cmd_word(true, true, FUNC_BACKPLANE, 0x100 + off as u32, len as u32));
            let data: Vec<u8> = out[i + 1..i + 1 + len / 4].iter().flat_map(|w| w.to_le_bytes()).collect();
            assert_eq!(&data[..], &fw[off..off + len]);
            i += 1 + len / 4;
        }
        assert_eq!(out[i], cmd_word(true, true, FUNC_BACKPLANE, 0x7F00, 12));
        assert_eq!(&out[i + 1..], &[0x4141_4141, 0x4141_4141, 0x0000_4141]);
        // Aligned firmware streams from flash; NVRAM ends in a partial word.
        assert_eq!(staged, if expect_staged { 4 } else { 1 }, "staged chunks");
    }
}

#[test]
fn wlan_and_bp_transfers_use_slots_without_copies() {
    let mut mem = Mem([0; 4 * 1600]);
    let mut pool: FramePool<'_, 4> = FramePool::new(&mut mem.0, PoolConfig { slot_size: 1600, reserve: [0; 5] }).unwrap();
    let mut area = DmaArea::new();
    let mut e = engine(&[], &[], &mut area);
    // WLAN write: the slot already starts with its command word.
    let h = pool.alloc(Class::WifiTx).unwrap();
    {
        let b = pool.bytes_mut(h).unwrap();
        b[..4].copy_from_slice(&cmd_word(true, true, FUNC_WLAN, 0, 100).to_le_bytes());
        for (k, x) in b[4..104].iter_mut().enumerate() {
            *x = k as u8;
        }
    }
    pool.set_owner(h, Owner::Transport).unwrap();
    e.hw().script(&[STATUS]);
    Transport::exec(&mut e, Op::WlanWrite { slot: h, len: 104 }, &mut pool).unwrap();
    let (out, txns) = take(&mut e);
    check_xy(&txns);
    assert_eq!(out.len(), 26);
    assert_eq!(out[0], cmd_word(true, true, FUNC_WLAN, 0, 100));
    assert_eq!(out[1], u32::from_le_bytes([0, 1, 2, 3]));
    // WLAN read of 61 bytes: command for 64, 16 words into the slot.
    let r = pool.alloc(Class::WifiRx).unwrap();
    pool.set_owner(r, Owner::Transport).unwrap();
    let words: Vec<u32> = (0..16).map(|k| 0x1000 + k).collect();
    e.hw().script(&words);
    e.hw().script(&[STATUS]);
    Transport::exec(&mut e, Op::WlanRead { slot: r, len: 61 }, &mut pool).unwrap();
    let (out, txns) = take(&mut e);
    check_xy(&txns);
    assert_eq!(out, vec![cmd_word(false, true, FUNC_WLAN, 0, 64)]);
    let got = pool.transport_bytes_mut(r).unwrap();
    assert_eq!(&got[..8], &[0x00, 0x10, 0, 0, 0x01, 0x10, 0, 0]);
    // Backplane read: response-delay word discarded, data at slot offset 4.
    e.hw().script(&[0xDEAD_DEAD, 0xA1A2_A3A4, 0xB1B2_B3B4, STATUS]);
    Transport::exec(&mut e, Op::BpRead { addr: 0x7F00, len: 8, slot: r, offset: 4 }, &mut pool).unwrap();
    let (out, txns) = take(&mut e);
    check_xy(&txns);
    assert_eq!(out, vec![cmd_word(false, true, FUNC_BACKPLANE, 0x7F00, 8)]);
    let got = pool.transport_bytes_mut(r).unwrap();
    assert_eq!(&got[..12], &[0x00, 0x10, 0, 0, 0xA4, 0xA3, 0xA2, 0xA1, 0xB4, 0xB3, 0xB2, 0xB1]);
    // Drain 1514 bytes: 379 words into the sink word.
    e.hw().script(&vec![7; 379]);
    e.hw().script(&[STATUS]);
    Transport::exec(&mut e, Op::WlanDrain { len: 1514 }, &mut pool).unwrap();
    let (_, txns) = take(&mut e);
    check_xy(&txns);
    // A slot not lent to the transport is refused before the bus.
    let n = pool.alloc(Class::WifiTx).unwrap();
    assert!(Transport::exec(&mut e, Op::WlanWrite { slot: n, len: 8 }, &mut pool).is_err());
    // Invalid lengths and alignment are refused before the bus.
    pool.set_owner(n, Owner::Transport).unwrap();
    for op in [
        Op::WlanWrite { slot: n, len: 6 },
        Op::WlanWrite { slot: n, len: 4000 },
        Op::WlanRead { slot: n, len: 0 },
        Op::WlanRead { slot: n, len: 2049 },
        Op::BpRead { addr: 0, len: 68, slot: n, offset: 0 },
        Op::BpRead { addr: 0, len: 8, slot: n, offset: 2 },
        Op::BpRead { addr: 0, len: 8, slot: n, offset: 1596 },
        Op::BulkWrite { addr: 0, len: 0, src: Source::Slot { slot: n, offset: 0 } },
        Op::BulkWrite { addr: 0, len: 8, src: Source::WifiFirmware { offset: 4 } },
    ] {
        assert!(Transport::exec(&mut e, op, &mut pool).is_err(), "{op:?}");
    }
    assert_eq!(e.stats.invalid, 10);
    let (out, _) = take(&mut e);
    assert!(out.is_empty(), "nothing clocked for refused ops");
    assert_eq!(e.stats.timeouts, 0);
}

#[test]
fn power_is_a_gpio_not_a_transaction() {
    let mut area = DmaArea::new();
    let mut e = engine(&[], &[], &mut area);
    BlockingBus::exec(&mut e, Op::Power(true)).unwrap();
    assert_eq!(e.hw().0.borrow().power, Some(true));
    assert!(take(&mut e).1.is_empty());
}

#[test]
fn dma_stall_times_out_aborts_and_quiesces() {
    let mut mem = Mem([0; 4 * 1600]);
    let mut pool: FramePool<'_, 4> = FramePool::new(&mut mem.0, PoolConfig { slot_size: 1600, reserve: [0; 5] }).unwrap();
    let mut area = DmaArea::new();
    let mut e = engine(&[], &[], &mut area);
    let h = pool.alloc(Class::WifiRx).unwrap();
    pool.set_owner(h, Owner::Transport).unwrap();
    e.hw().0.borrow_mut().stall = true;
    let t0 = e.hw().now_us();
    assert!(Transport::exec(&mut e, Op::WlanRead { slot: h, len: 1500 }, &mut pool).is_err());
    let took = e.hw().now_us() - t0;
    // 1 ms + 4 µs × (1 + 375 + 1) words.
    assert!((2_500..3_000).contains(&took), "deadline {took} us");
    assert_eq!(e.stats.timeouts, 1);
    assert_eq!(e.hw().0.borrow().aborts, 1);
    assert!(e.quiesced(), "abort observed idle → buffer released");
    assert_eq!(e.lease().stats.stops, 1);
    assert_eq!(e.lease().stats.quiesced, 1);
    let i = e.hw().0.borrow();
    assert!(!i.running && !i.selected, "bus released");
    drop(i);
    // The next transaction works.
    e.hw().0.borrow_mut().stall = false;
    e.hw().0.borrow_mut().rx.clear();
    e.hw().script(&[0xDEAD, 0x55, STATUS]);
    let r = Reg { func: FUNC_BACKPLANE, addr: 0x1_000E, len: 1, swapped: false };
    assert_eq!(BlockingBus::exec(&mut e, Op::Read(r)).unwrap(), 0x55);
}

#[test]
fn abort_without_quiescence_refuses_until_idle() {
    let mut mem = Mem([0; 4 * 1600]);
    let mut pool: FramePool<'_, 4> = FramePool::new(&mut mem.0, PoolConfig { slot_size: 1600, reserve: [0; 5] }).unwrap();
    let mut area = DmaArea::new();
    let mut e = engine(&[], &[], &mut area);
    let h = pool.alloc(Class::WifiTx).unwrap();
    pool.set_owner(h, Owner::Transport).unwrap();
    {
        let mut i = e.hw().0.borrow_mut();
        i.stall = true;
        i.abort_sticks = true;
    }
    assert!(Transport::exec(&mut e, Op::WlanWrite { slot: h, len: 64 }, &mut pool).is_err());
    assert!(!e.quiesced(), "stop requested is not quiesced");
    assert_eq!(e.lease().state(), State::StopRequested { slot: Some(h) });
    assert!(e.lease().holds(h));
    assert_eq!(e.stats.unquiesced, 1);
    // The core resets: the transport-owned slot is quarantined, not freed.
    pool.reset();
    assert_eq!(pool.quarantined(), 1);
    assert!(pool.alloc(Class::WifiTx).is_ok());
    // Everything is refused (nothing clocked) while the stop is pending.
    let out_before = e.hw().0.borrow().out.len();
    let r = Reg { func: FUNC_BUS, addr: REG_BUS_STATUS, len: 4, swapped: false };
    assert!(BlockingBus::exec(&mut e, Op::Read(r)).is_err());
    assert_eq!(e.stats.refused, 1);
    assert_eq!(e.hw().0.borrow().out.len(), out_before);
    let rep = e.stop();
    assert!(rep.was_pending && !rep.quiesced);
    // The channel finally reads idle: quiescence confirmed, then reuse.
    e.hw().0.borrow_mut().abort_sticks = false;
    assert!(e.try_quiesce());
    assert_eq!(e.stop(), tinycyw43_rp::engine::StopReport { was_pending: false, quiesced: true });
    pool.release_quarantine();
    assert_eq!(pool.quarantined(), 0);
    e.hw().0.borrow_mut().stall = false;
    e.hw().script(&[0x1, STATUS]);
    assert_eq!(BlockingBus::exec(&mut e, Op::Read(r)).unwrap(), 1);
}

#[test]
fn lease_generation_late_completion_and_reuse() {
    let mut l = Lease::with_generation(u16::MAX - 1);
    let t1 = l.arm(None).unwrap();
    assert_eq!(t1.generation(), u16::MAX);
    assert_eq!(l.arm(None), Err(LeaseError::Busy), "buffer not reusable while DMA runs");
    l.request_stop();
    l.request_stop(); // idempotent
    assert_eq!(l.stats.stops, 1);
    assert_eq!(l.arm(None), Err(LeaseError::Stopping));
    // The aborted transfer's completion arrives late: stale.
    assert_eq!(l.complete(t1), Err(LeaseError::Stale));
    assert_eq!(l.confirm_quiesced(), None);
    assert!(l.is_idle());
    // Wraparound: generations 0xFFFF → 0 → 1, old tickets never match.
    let t2 = l.arm(None).unwrap();
    assert_eq!(t2.generation(), 1);
    assert_eq!(l.complete(t1), Err(LeaseError::Stale));
    assert_eq!(l.complete(t2), Ok(None));
    assert_eq!(l.complete(t2), Err(LeaseError::Stale), "double completion");
    assert_eq!(l.stats.stale, 3);
    // Full cycle of 65,536 generations: a ticket from one lap earlier is
    // equal in value — the lease is only ever Busy for one ticket at a
    // time, so it can only match the running transfer itself.
    let mut l = Lease::new();
    let first = l.arm(None).unwrap();
    l.complete(first).unwrap();
    for _ in 0..65_535 {
        let t = l.arm(None).unwrap();
        l.complete(t).unwrap();
    }
    let lap = l.arm(None).unwrap();
    assert_eq!(lap, first);
    assert_eq!(l.complete(lap), Ok(None));
}
