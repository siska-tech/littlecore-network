//! TC1-D (MOCK): TinyBLE driving the virtual CYW43439 controller through
//! the borrowed HCI port — commands, events, ACL out and back, a GATT reply
//! built in place from the received request, queue limits and reset.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use tinyble::gatt::{Attr, Conn, Reply, Server, Store, Uuid, Value, perm, props};
use tinyble::hci::{self, Event, Kind};
use tinyble::io::{Hci, IoError};
use tinyble::l2cap;
use tinycyw43::adapter::{Transport, run_init_blocking};
use tinycyw43::init::{Config, Init};
use tinycyw43::mock::MockChip;
use tinycyw43::pool::{Class, FramePool, PoolConfig};
use tinycyw43::runner::{Action, Output, Runner, RunnerConfig};
use tinycyw43::sdpcm::RX_SLOT_MIN;
use tinycyw43_hci::{HciPort, PortError};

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

fn patch() -> Vec<u8> {
    let mut p = vec![2, b'v', b'1', 0];
    p.extend([2, 0x00, 0x00, 4, 0x00, 0x10]);
    p.extend([4, 0x00, 0x01, 0, 1, 2, 3, 4]);
    p.extend([0, 0, 0, 1]);
    p
}

struct Rig<'a, const Q: usize> {
    chip: MockChip<'a>,
    runner: Runner<'a>,
    port: HciPort<Q>,
}

impl<'a, const Q: usize> Rig<'a, Q> {
    fn new(fw: &'a [u8], patch: &'a [u8], pool: &mut FramePool<'_, SLOTS>) -> Self {
        let mut chip = MockChip::new(fw, NVRAM);
        let mut init = Init::new(Config { fw_len: fw.len() as u32, nvram_len: NVRAM.len() as u32, bluetooth: true });
        run_init_blocking(&mut chip, &mut init).unwrap();
        let mut r = Self { chip, runner: Runner::new(RunnerConfig::DEFAULT), port: HciPort::new() };
        // Before the controller is up the host cannot send.
        assert_eq!(r.port.bind(&mut r.runner, pool).send(Kind::Command, hci::cmd::reset), Err(IoError::Down));
        r.runner.start_bt(patch).unwrap();
        assert!(r.run(pool, 2_000_000, |p| p.is_up()));
        r
    }

    /// Drives the runner; HCI outputs go to the port.
    fn run(&mut self, pool: &mut FramePool<'_, SLOTS>, max_us: u64, mut stop: impl FnMut(&HciPort<Q>) -> bool) -> bool {
        let end = self.chip.time().after_us(max_us);
        for _ in 0..1_000_000 {
            if stop(&self.port) {
                return true;
            }
            let now = self.chip.time();
            if now.reached(end) {
                return false;
            }
            match self.runner.poll(now, pool) {
                Action::Op(op) => match Transport::exec(&mut self.chip, op, pool) {
                    Ok(v) => self.runner.resume(v, pool),
                    Err(_) => self.runner.transport_failed(),
                },
                Action::Out(o) => {
                    if !self.port.on_output(&o, pool) {
                        match o {
                            Output::Data { slot, .. } | Output::Event { slot, .. } => pool.free(slot).unwrap(),
                            Output::Control { reply: Some(h), .. } => pool.free(h).unwrap(),
                            _ => {}
                        }
                    }
                }
                Action::Idle(t) => self.chip.advance_to(t.min(now.after_us(500)).max(now.after_us(1))),
            }
        }
        false
    }
}

static TABLE: [Attr; 3] = [
    Attr::Primary(Uuid::U16(0x180F)),
    Attr::Characteristic { props: props::READ, uuid: Uuid::U16(0x2A19) },
    Attr::Value { uuid: Uuid::U16(0x2A19), perm: perm::READ, value: Value::Dynamic(1) },
];

struct Level(u8);
impl Store for Level {
    fn read(&mut self, _id: u16, _o: usize, out: &mut [u8]) -> Result<usize, u8> {
        out[0] = self.0;
        Ok(1)
    }
    fn write(&mut self, _id: u16, _o: usize, _d: &[u8]) -> Result<(), u8> {
        Err(3)
    }
}

#[test]
fn tinyble_commands_events_and_acl_through_the_port() {
    let fw = noise(7, 70_001);
    let patch = patch();
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = FramePool::<SLOTS>::new(&mut mem.0, PoolConfig { slot_size: RX_SLOT_MIN, reserve: [1, 1, 1, 1, 1] }).unwrap();
    let mut rig = Rig::<4>::new(&fw, &patch, &mut pool);

    // HCI_Reset → Command Complete, parsed in place from the RX slot.
    assert_eq!(rig.port.bind(&mut rig.runner, &mut pool).send(Kind::Command, hci::cmd::reset), Ok(true));
    assert!(rig.run(&mut pool, 100_000, |p| p.pending() > 0));
    let ev = rig.port.bind(&mut rig.runner, &mut pool).receive(|k, p| (k, matches!(hci::event(p), Ok(Event::CommandComplete { opcode: hci::Opcode::RESET, .. }))));
    assert_eq!(ev, Some((Kind::Event, true)));
    // LE Read Buffer Size → (251, 8).
    rig.port.bind(&mut rig.runner, &mut pool).send(Kind::Command, hci::cmd::le_read_buffer_size).unwrap();
    assert!(rig.run(&mut pool, 100_000, |p| p.pending() > 0));
    let size = rig.port.bind(&mut rig.runner, &mut pool).receive(|_, p| match hci::event(p) {
        Ok(Event::CommandComplete { ret, .. }) => hci::le_buffer_size(ret),
        _ => None,
    });
    assert_eq!(size, Some(Some((251, 8))));
    // Abandoned build: nothing sent, slot back.
    assert_eq!(rig.port.bind(&mut rig.runner, &mut pool).send(Kind::Command, |_| None), Ok(false));
    assert_eq!(pool.in_use(Class::BtTx), 0);

    // An ATT Read Request sealed in place; the mock controller loops ACL
    // back, so it returns as if the peer had sent it.
    let read_req = [0x0A, 3, 0];
    rig.port
        .bind(&mut rig.runner, &mut pool)
        .send(Kind::Acl, |b| {
            b[8..11].copy_from_slice(&read_req);
            l2cap::seal_single(b, 0x40, 4, 3, 251)
        })
        .unwrap();
    // The request comes back (plus Number Of Completed Packets).
    assert!(rig.run(&mut pool, 200_000, |p| p.pending() >= 2));
    // Answer with exchange: the GATT server reads the request from the RX
    // slot and writes the response into the TX slot; nothing is copied.
    let server = Server::new(&TABLE, 23);
    let mut conn = Conn::default();
    let mut level = Level(88);
    let mut replies = 0;
    let mut completed = 0;
    for _ in 0..2 {
        let r = rig.port.bind(&mut rig.runner, &mut pool).exchange(|k, p, tx| {
            if k == Kind::Event {
                completed += 1;
                return None;
            }
            let acl = hci::acl(p)?;
            let f = acl.data;
            assert_eq!(&f[4..], &read_req);
            let Reply::Send(n) = server.handle(&mut conn, &f[4..], tx.get_mut(8..)?, &mut level) else { return None };
            replies += 1;
            l2cap::seal_single(tx, acl.handle, 4, n, 251).map(|n| (Kind::Acl, n))
        });
        assert!(r.unwrap().is_ok());
    }
    assert_eq!((replies, completed), (1, 1));
    // The response is echoed back: Read Response with the level.
    assert!(rig.run(&mut pool, 200_000, |p| p.pending() >= 1));
    let rsp = rig.port.bind(&mut rig.runner, &mut pool).receive(|_, p| hci::acl(p).map(|a| a.data[4..].to_vec()));
    assert_eq!(rsp, Some(Some(vec![0x0B, 88])));
    assert_eq!(rig.port.stats.dropped, 0);
    assert!(rig.run(&mut pool, 200_000, |p| p.pending() >= 1));
    rig.port.bind(&mut rig.runner, &mut pool).receive(|_, _| ());
    assert_eq!((pool.in_use(Class::BtTx), pool.in_use(Class::BtRx)), (0, 0), "no slot leaked");
}

#[test]
fn queue_limit_tx_exhaustion_and_reset() {
    let fw = noise(7, 70_001);
    let patch = patch();
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = FramePool::<SLOTS>::new(&mut mem.0, PoolConfig { slot_size: RX_SLOT_MIN, reserve: [1, 1, 1, 1, 1] }).unwrap();
    let mut rig = Rig::<1>::new(&fw, &patch, &mut pool);
    // Two commands, queue of one: the second event is dropped, its slot
    // freed, the first kept.
    for _ in 0..2 {
        rig.port.bind(&mut rig.runner, &mut pool).send(Kind::Command, hci::cmd::reset).unwrap();
        rig.run(&mut pool, 50_000, |_| false);
    }
    assert_eq!((rig.port.pending(), rig.port.stats.dropped), (1, 1));
    assert_eq!(pool.in_use(Class::BtRx), 1);
    // TX exhaustion: hold every BtTx-eligible slot, then send → Busy; the
    // receive path still works (exchange delivers with an empty TX).
    let mut held = vec![];
    while let Ok(h) = pool.alloc(Class::BtTx) {
        held.push(h);
    }
    assert_eq!(rig.port.bind(&mut rig.runner, &mut pool).send(Kind::Command, hci::cmd::reset), Err(IoError::Busy));
    let r = rig.port.bind(&mut rig.runner, &mut pool).exchange(|_, p, tx| {
        assert!(tx.is_empty());
        assert_eq!(p[0], 0x0E);
        Some((Kind::Command, 3))
    });
    assert_eq!(r, Some(Err(IoError::Busy)));
    for h in held {
        pool.free(h).unwrap();
    }
    // A packet queued before a reset is never delivered after it.
    rig.port.bind(&mut rig.runner, &mut pool).send(Kind::Command, hci::cmd::reset).unwrap();
    assert!(rig.run(&mut pool, 50_000, |p| p.pending() == 1));
    let g = rig.port.generation();
    rig.port.reset(&mut pool);
    assert_eq!((rig.port.pending(), rig.port.generation(), rig.port.is_up()), (0, g.wrapping_add(1), false));
    assert_eq!(pool.in_use(Class::BtRx), 0);
    assert_eq!(rig.port.send(&mut rig.runner, &mut pool, tinycyw43::bt::Kind::Command, |_| Some(3)), Err(PortError::Down));
    // Stale handles (pool reset behind the port) are skipped, not read.
    rig.port.on_output(&Output::BtReady, &mut pool);
    rig.port.send(&mut rig.runner, &mut pool, tinycyw43::bt::Kind::Command, hci::cmd::reset).unwrap();
    assert!(rig.run(&mut pool, 50_000, |p| p.pending() == 1));
    pool.reset();
    assert_eq!(rig.port.receive(&mut pool, |_, _| ()), None);
    assert_eq!(rig.port.stats.stale, 1);
}

#[test]
fn hci_packets_before_bt_ready_are_dropped_and_freed() {
    // HciPort contract (on_output docs): the queue opens at BtReady; a
    // packet delivered before that is not queued, and its slot is returned
    // (TC1 mutation finding: the `up` check was untested).
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = FramePool::<SLOTS>::new(&mut mem.0, PoolConfig { slot_size: RX_SLOT_MIN, reserve: [1, 1, 1, 1, 1] }).unwrap();
    let mut port = HciPort::<2>::new();
    let h = pool.alloc(Class::BtRx).unwrap();
    assert!(port.on_output(&Output::Hci { slot: h, kind: tinycyw43::bt::Kind::Event, len: 3 }, &mut pool));
    assert_eq!((port.pending(), port.stats.dropped, pool.in_use(Class::BtRx)), (0, 1, 0));
}
