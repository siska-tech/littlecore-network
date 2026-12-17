//! Frame pool: reservation (no starvation), generations, ownership,
//! quarantine, aliasing — unit and property tests against a reference model.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use proptest::prelude::*;
use tinycyw43::pool::{CLASSES, Class, FramePool, Handle, Owner, PoolConfig, PoolError};

const ALL: [Class; CLASSES] = [Class::WifiRx, Class::WifiTx, Class::BtRx, Class::BtTx, Class::Control];

#[repr(align(4))]
struct Mem<const B: usize>([u8; B]);

#[test]
fn config_is_validated() {
    let mut m = Mem([0u8; 1024]);
    let cfg = PoolConfig { slot_size: 256, reserve: [1, 1, 1, 1, 0] };
    assert!(FramePool::<8>::new(&mut m.0, cfg).is_ok());
    assert_eq!(FramePool::<8>::new(&mut m.0[1..], cfg).err(), Some(PoolError::Config), "unaligned");
    let bad = PoolConfig { slot_size: 250, reserve: [0; 5] };
    assert_eq!(FramePool::<8>::new(&mut m.0, bad).err(), Some(PoolError::Config), "slot % 4");
    let over = PoolConfig { slot_size: 256, reserve: [2, 2, 1, 0, 0] };
    assert_eq!(FramePool::<8>::new(&mut m.0, over).err(), Some(PoolError::Config), "reserves > slots");
}

#[test]
fn wifi_flood_cannot_starve_bluetooth_or_control() {
    // 6 slots: 1 reserved each for WifiRx, BtRx, BtTx, Control; 2 shared.
    let mut m = Mem([0u8; 6 * 64]);
    let mut p = FramePool::<6>::new(&mut m.0, PoolConfig { slot_size: 64, reserve: [1, 0, 1, 1, 1] }).unwrap();
    let mut wifi = Vec::new();
    while let Ok(h) = p.alloc(Class::WifiRx) {
        wifi.push(h);
    }
    assert_eq!(wifi.len(), 3, "own reserve + 2 shared");
    assert_eq!(p.alloc(Class::WifiTx), Err(PoolError::Exhausted), "no reserve, shared gone");
    assert!(p.alloc(Class::BtRx).is_ok());
    assert!(p.alloc(Class::BtTx).is_ok());
    assert!(p.alloc(Class::Control).is_ok());
    assert_eq!(p.exhausted[Class::WifiRx as usize], 1);
}

#[test]
fn generations_ownership_and_quarantine() {
    let mut m = Mem([0u8; 4 * 64]);
    let mut p = FramePool::<4>::new(&mut m.0, PoolConfig { slot_size: 64, reserve: [0; 5] }).unwrap();
    let a = p.alloc(Class::WifiTx).unwrap();
    p.free(a).unwrap();
    assert_eq!(p.free(a), Err(PoolError::Stale), "double free");
    let b = p.alloc(Class::WifiTx).unwrap();
    assert_eq!(b.index(), a.index());
    assert_eq!(p.bytes(a).err(), Some(PoolError::Stale), "old handle never reaches reused slot");

    p.set_owner(b, Owner::Transport).unwrap();
    assert_eq!(p.bytes_mut(b).err(), Some(PoolError::Owner));
    assert_eq!(p.free(b), Err(PoolError::Owner));
    p.reset();
    assert_eq!(p.quarantined(), 1);
    assert_eq!(p.bytes(b).err(), Some(PoolError::Stale));
    // The quarantined slot is not handed out while DMA may still run.
    let mut got = Vec::new();
    while let Ok(h) = p.alloc(Class::WifiRx) {
        assert_ne!(h.index(), b.index());
        got.push(h);
    }
    assert_eq!(got.len(), 3);
    p.release_quarantine();
    assert_eq!(p.alloc(Class::WifiRx).unwrap().index(), b.index());
    assert_eq!(p.set_len(got[0], 65), Err(PoolError::Length));
}

#[derive(Clone, Debug)]
enum Act {
    Alloc(usize),
    Free(usize),
    ToTransport(usize),
    ToDriver(usize),
    Reset,
    Release,
    Write(usize, u8),
}

fn act() -> impl Strategy<Value = Act> {
    prop_oneof![
        4 => (0..CLASSES).prop_map(Act::Alloc),
        3 => (0..16usize).prop_map(Act::Free),
        1 => (0..16usize).prop_map(Act::ToTransport),
        1 => (0..16usize).prop_map(Act::ToDriver),
        1 => Just(Act::Reset),
        1 => Just(Act::Release),
        2 => (0..16usize, any::<u8>()).prop_map(|(i, v)| Act::Write(i, v)),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 1_000, ..ProptestConfig::default() })]

    /// Against a model: a class below its reserve always gets a slot when
    /// nothing is quarantined; live handles never alias; stale handles never
    /// resolve; counts match.
    #[test]
    fn pool_model(reserve in proptest::array::uniform5(0u8..2), slots in 5usize..12, acts in proptest::collection::vec(act(), 1..200)) {
        let total: usize = reserve.iter().map(|&r| r as usize).sum();
        prop_assume!(total <= slots);
        let mut mem = Mem([0u8; 12 * 16]);
        let mut p = FramePool::<12>::new(&mut mem.0[..slots * 16], PoolConfig { slot_size: 16, reserve }).unwrap();
        // Model: live handles with class, owner, and content tag.
        let mut live: Vec<(Handle, usize, Owner, u8)> = Vec::new();
        let mut dead: Vec<Handle> = Vec::new();
        let mut quarantined = 0usize;
        for a in acts {
            match a {
                Act::Alloc(c) => {
                    let used = live.iter().filter(|l| l.1 == c).count();
                    let r = p.alloc(ALL[c]);
                    if used < reserve[c] as usize && quarantined == 0 {
                        prop_assert!(r.is_ok(), "class {} below reserve starved", c);
                    }
                    if let Ok(h) = r {
                        prop_assert!(live.iter().all(|l| l.0.index() != h.index()), "aliasing");
                        p.bytes_mut(h).unwrap().fill(0);
                        live.push((h, c, Owner::Driver, 0));
                    }
                }
                Act::Free(i) if !live.is_empty() => {
                    let k = i % live.len();
                    let (h, _, o, _) = live[k];
                    let r = p.free(h);
                    if o == Owner::Transport {
                        prop_assert_eq!(r, Err(PoolError::Owner));
                    } else {
                        prop_assert_eq!(r, Ok(()));
                        live.remove(k);
                        dead.push(h);
                    }
                }
                Act::ToTransport(i) | Act::ToDriver(i) if !live.is_empty() => {
                    let k = i % live.len();
                    let o = if matches!(a, Act::ToTransport(_)) { Owner::Transport } else { Owner::Driver };
                    prop_assert_eq!(p.set_owner(live[k].0, o), Ok(()));
                    live[k].2 = o;
                }
                Act::Write(i, v) if !live.is_empty() => {
                    let k = i % live.len();
                    let h = live[k].0;
                    match p.bytes_mut(h) {
                        Ok(b) => { b.fill(v); live[k].3 = v; }
                        Err(e) => prop_assert_eq!(e, PoolError::Owner),
                    }
                }
                Act::Reset => {
                    quarantined += live.iter().filter(|l| l.2 == Owner::Transport).count();
                    dead.extend(live.drain(..).map(|l| l.0));
                }
                Act::Release => quarantined = 0,
                _ => {}
            }
            if matches!(a, Act::Reset) { p.reset(); }
            if matches!(a, Act::Release) { p.release_quarantine(); }
            prop_assert_eq!(p.quarantined(), quarantined);
            for (c, &class) in ALL.iter().enumerate() {
                prop_assert_eq!(p.in_use(class) as usize, live.iter().filter(|l| l.1 == c).count());
            }
            for &(h, _, _, v) in &live {
                prop_assert!(p.bytes(h).unwrap().iter().all(|&b| b == v), "content clobbered");
            }
            for &h in &dead {
                if live.iter().all(|l| l.0 != h) {
                    prop_assert_eq!(p.bytes(h).err(), Some(PoolError::Stale));
                }
            }
        }
    }
}

#[test]
fn pair_lends_two_disjoint_slots() {
    let mut m = Mem([0u8; 1024]);
    let mut p = FramePool::<4>::new(&mut m.0, PoolConfig { slot_size: 256, reserve: [0; 5] }).unwrap();
    let a = p.alloc(Class::BtRx).unwrap();
    let b = p.alloc(Class::BtTx).unwrap();
    p.bytes_mut(a).unwrap().fill(0xAA);
    p.bytes_mut(b).unwrap().fill(0xBB);
    for (src, dst, s, d) in [(a, b, 0xAA, 0xBB), (b, a, 0xBB, 0xAA)] {
        let (x, y) = p.pair(src, dst).unwrap();
        assert_eq!((x.len(), y.len()), (256, 256));
        assert!(x.iter().all(|&v| v == s) && y.iter().all(|&v| v == d));
        y[0] = d;
    }
    assert_eq!(p.pair(a, a).unwrap_err(), PoolError::Stale, "same slot twice");
    p.set_owner(b, Owner::Transport).unwrap();
    assert_eq!(p.pair(a, b).unwrap_err(), PoolError::Owner, "no writes into a DMA slot");
    assert!(p.pair(b, a).is_ok(), "reading next to a DMA slot is allowed");
    p.set_owner(b, Owner::Driver).unwrap();
    p.free(a).unwrap();
    assert!(p.pair(a, b).is_err(), "stale handle");
}

#[test]
fn pair_boundary_and_generation_semantics() {
    // Non-multiple backing size (last partial 12 B ignored -> exactly 4 slots)
    // exercises first/last slot edges (0 and 3) in both directions plus post-reset stale.
    let mut m = Mem([0u8; 4 * 64 + 12]);
    let mut p = FramePool::<4>::new(&mut m.0, PoolConfig { slot_size: 64, reserve: [0; 5] }).unwrap();
    let s0 = p.alloc(Class::WifiRx).unwrap();
    let _s1 = p.alloc(Class::WifiTx).unwrap();
    let _s2 = p.alloc(Class::BtRx).unwrap();
    let s3 = p.alloc(Class::Control).unwrap();
    p.bytes_mut(s0).unwrap().fill(0x11);
    p.bytes_mut(s3).unwrap().fill(0x44);

    let (x, y) = p.pair(s0, s3).unwrap();
    assert_eq!((x.len(), y.len(), x[0], y[63]), (64, 64, 0x11, 0x44));
    y[63] = 0x99;
    let (x2, y2) = p.pair(s3, s0).unwrap();
    assert_eq!((x2.len(), y2.len(), x2[63], y2[0]), (64, 64, 0x99, 0x11));

    // Reused slot with old generation returns PoolError::Stale in either position.
    p.free(s0).unwrap();
    let s0_new = p.alloc(Class::WifiRx).unwrap();
    assert_eq!(s0_new.index(), s0.index());
    assert_eq!(p.pair(s0, s3).unwrap_err(), PoolError::Stale);
    assert_eq!(p.pair(s3, s0).unwrap_err(), PoolError::Stale);
    assert!(p.pair(s0_new, s3).is_ok());

    // Reset invalidates all prior handles without panicking.
    p.reset();
    assert_eq!(p.pair(s0_new, s3).unwrap_err(), PoolError::Stale);
}
