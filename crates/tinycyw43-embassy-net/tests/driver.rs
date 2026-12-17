//! TC1-C (MOCK): the embassy-net-driver contract over the virtual chip —
//! tokens, the reply built inside the RX closure (smoltcp's pattern),
//! back-pressure, link-down flushing and dropped tokens.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::task::{Context, Waker};
use embassy_net_driver::{Driver, HardwareAddress, LinkState, RxToken, TxToken};
use tinycyw43::adapter::{Transport, run_init_blocking};
use tinycyw43::ctl::{Ctl, CtlPoll, Done, Security, Task};
use tinycyw43::init::{Config, Init};
use tinycyw43::mock::MockChip;
use tinycyw43::pool::{Class, FramePool, PoolConfig};
use tinycyw43::runner::{Output, Runner, RunnerConfig};
use tinycyw43::sdpcm::RX_SLOT_MIN;
use tinycyw43_embassy_net::{Shared, Step};

const SLOTS: usize = 8;
const NVRAM: &[u8] = &[0x41; 744];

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

fn run(chip: &mut MockChip<'_>, s: &Shared<'_, '_, SLOTS, 4>, ctl: &mut Ctl<'_>, us: u64) -> Option<Done> {
    let end = chip.time().after_us(us);
    let mut done = None;
    while !chip.time().reached(end) {
        let now = chip.time();
        if let CtlPoll::Finished(r) = s.with(|p| ctl.poll(now, &mut p.runner, &mut p.pool)) {
            done = Some(r.unwrap());
        }
        match s.step(now, |op, pool| Transport::exec(chip, op, pool).map_err(|_| ()), |o, p| {
            if ctl.on_output(&o, &mut p.pool) {
                return;
            }
            match o {
                Output::Event { slot, .. } => p.pool.free(slot).unwrap(),
                Output::Control { reply: Some(h), .. } => p.pool.free(h).unwrap(),
                _ => {}
            }
        }) {
            Step::Again => {}
            Step::Idle(t) => chip.advance_to(t.min(end).min(now.after_us(200)).max(now.after_us(1))),
            Step::Failed => panic!(),
        }
    }
    done
}

fn frame(dst: [u8; 6], src: [u8; 6], tag: u8, len: usize) -> Vec<u8> {
    let mut f = Vec::with_capacity(len);
    f.extend(dst);
    f.extend(src);
    f.extend([0x08, 0x00]);
    f.extend((14..len).map(|i| (i as u8) ^ tag));
    f
}

#[test]
fn tokens_nested_reply_backpressure_and_link() {
    let fw = noise(7, 70_001);
    let clm = noise(9, 984);
    let mut chip = MockChip::new(&fw, NVRAM);
    let mut init = Init::new(Config { fw_len: fw.len() as u32, nvram_len: NVRAM.len() as u32, bluetooth: false });
    run_init_blocking(&mut chip, &mut init).unwrap();
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let pool = FramePool::<SLOTS>::new(&mut mem.0, PoolConfig { slot_size: RX_SLOT_MIN, reserve: [1, 1, 0, 0, 1] }).unwrap();
    let shared: Shared<'_, '_, SLOTS, 4> = Shared::new(Runner::new(RunnerConfig::DEFAULT), pool);
    let mut ctl = Ctl::new();
    ctl.start(Task::Init { clm: &clm, country: *b"XX", rev: 0 }).unwrap();
    let mut mac = None;
    for _ in 0..100 {
        if let Some(Done::Mac(m)) = run(&mut chip, &shared, &mut ctl, 100_000) {
            mac = Some(m);
            break;
        }
    }
    let mac = mac.unwrap();
    shared.with(|p| p.set_mac(mac));
    ctl.start(Task::Join { ssid: b"TinyNet", passphrase: b"correct horse", security: Security::Wpa2 }).unwrap();
    let mut joined = false;
    for _ in 0..200 {
        if run(&mut chip, &shared, &mut ctl, 100_000) == Some(Done::Ok) {
            joined = true;
            break;
        }
    }
    assert!(joined);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut dev = shared.device();
    assert_eq!(dev.hardware_address(), HardwareAddress::Ethernet(mac));
    assert_eq!(dev.capabilities().max_transmission_unit, 1514);
    assert!(dev.link_state(&mut cx) == LinkState::Down);
    // Link down: an echoed frame is dropped, not queued.
    let peer = [2, 0, 0, 0, 0, 9];
    dev.transmit(&mut cx).unwrap().consume(60, |b| b.copy_from_slice(&frame(peer, mac, 1, 60)));
    run(&mut chip, &shared, &mut ctl, 20_000);
    assert!(dev.receive(&mut cx).is_none());
    assert_eq!(shared.with(|p| p.stats.rx_dropped), 1);
    shared.with(|p| p.set_link(true));
    assert!(dev.link_state(&mut cx) == LinkState::Up);
    // Frames of several sizes out and back (the mock echoes with MACs
    // swapped). The reply is built inside the RX closure, as smoltcp does.
    for (i, len) in [60usize, 61, 590, 1514].into_iter().enumerate() {
        let f = frame(peer, mac, i as u8, len);
        dev.transmit(&mut cx).unwrap().consume(len, |b| b.copy_from_slice(&f));
        run(&mut chip, &shared, &mut ctl, 20_000);
        let (rx, tx) = dev.receive(&mut cx).expect("echo");
        let got = rx.consume(|b| {
            let v = b.to_vec();
            tx.consume(42, |t| t.fill(0xEE));
            v
        });
        assert_eq!(got.len(), len);
        assert_eq!(&got[0..6], &mac);
        assert_eq!(&got[14..], &f[14..]);
        run(&mut chip, &shared, &mut ctl, 20_000);
        // The nested reply was sent and echoed too: consume and drop it.
        let (rx, tx) = dev.receive(&mut cx).expect("reply echo");
        assert_eq!(rx.consume(|b| b.len()), 42);
        drop(tx);
    }
    // A length above the advertised MTU (1514) is clamped to it: the
    // driver never hands out bytes beyond the frame it can send.
    dev.transmit(&mut cx).unwrap().consume(1600, |b| assert_eq!(b.len(), 1514));
    run(&mut chip, &shared, &mut ctl, 20_000);
    if let Some((rx, tx)) = dev.receive(&mut cx) {
        assert_eq!(rx.consume(|b| b.len()), 1514);
        drop(tx);
    }
    // Back-pressure: with every TX-eligible slot taken, receive yields
    // nothing (the frame stays queued) until a slot returns.
    dev.transmit(&mut cx).unwrap().consume(60, |b| b.copy_from_slice(&frame(peer, mac, 7, 60)));
    run(&mut chip, &shared, &mut ctl, 20_000);
    let mut held = Vec::new();
    while let Some(t) = dev.transmit(&mut cx) {
        held.push(t);
    }
    assert!(dev.receive(&mut cx).is_none());
    drop(held);
    let (rx, _tx) = dev.receive(&mut cx).expect("released");
    // A dropped RX token frees its slot (frame lost, counted).
    drop(rx);
    drop(_tx);
    let s = shared.with(|p| (p.stats, p.pool.in_use(Class::WifiRx), p.pool.in_use(Class::WifiTx)));
    assert_eq!((s.1, s.2), (0, 0), "no slot leaked");
    assert_eq!(s.0.rx_dropped, 2);
    // Link down flushes queued frames.
    dev.transmit(&mut cx).unwrap().consume(60, |b| b.copy_from_slice(&frame(peer, mac, 8, 60)));
    run(&mut chip, &shared, &mut ctl, 20_000);
    shared.with(|p| p.set_link(false));
    assert!(dev.receive(&mut cx).is_none());
    assert_eq!(shared.with(|p| p.pool.in_use(Class::WifiRx)), 0);
}
