//! TC1-D (MOCK): bt-hci 0.8.1's ExternalController — the controller type
//! TrouBLE 0.6 runs on — over the bridge and the virtual CYW43439: typed
//! commands, ACL out and back, back-pressure.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable)]

use bt_hci::ControllerToHostPacket;
use bt_hci::cmd::controller_baseband::Reset;
use bt_hci::cmd::le::LeReadBufferSize;
use bt_hci::controller::{Controller, ControllerCmdSync, ExternalController};
use bt_hci::data::{AclBroadcastFlag, AclPacket, AclPacketBoundary};
use bt_hci::param::ConnHandle;
use embassy_futures::block_on;
use embassy_futures::select::{Either, select};
use embassy_futures::yield_now;
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use tinycyw43::adapter::{Transport as Bus, run_init_blocking};
use tinycyw43::init::{Config, Init};
use tinycyw43::mock::MockChip;
use tinycyw43::pool::{Class, FramePool, PoolConfig};
use tinycyw43::runner::{Output, Runner, RunnerConfig};
use tinycyw43::sdpcm::RX_SLOT_MIN;
use tinycyw43_bt_hci::{Bridge, Step};

const SLOTS: usize = 8;
const NVRAM: &[u8] = &[0x41; 744];

#[repr(align(4))]
struct Mem([u8; RX_SLOT_MIN * SLOTS]);

fn noise(len: usize) -> Vec<u8> {
    let mut x = 7u32;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

async fn drive<M: embassy_sync::blocking_mutex::raw::RawMutex>(chip: &mut MockChip<'_>, bridge: &Bridge<'_, '_, M, 4, SLOTS>) {
    loop {
        let now = chip.time();
        match bridge.step(now, |op, pool| Bus::exec(chip, op, pool).map_err(|_| ()), |o, pool| {
            if let Output::Data { slot, .. } | Output::Event { slot, .. } = o {
                pool.free(*slot).unwrap();
            }
        }) {
            Step::Again => {}
            Step::Idle(t) => chip.advance_to(t.min(now.after_us(200)).max(now.after_us(1))),
            Step::Failed => panic!("transport failed"),
        }
        yield_now().await;
    }
}

#[test]
fn external_controller_runs_over_the_bridge() {
    let fw = noise(70_001);
    let mut patch = vec![2, b'v', b'1', 0, 2, 0, 0, 4, 0, 0x10, 4, 0, 1, 0, 1, 2, 3, 4];
    patch.extend([0, 0, 0, 1]);
    let mut chip = MockChip::new(&fw, NVRAM);
    let mut init = Init::new(Config { fw_len: fw.len() as u32, nvram_len: NVRAM.len() as u32, bluetooth: true });
    run_init_blocking(&mut chip, &mut init).unwrap();
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let pool = FramePool::<SLOTS>::new(&mut mem.0, PoolConfig { slot_size: RX_SLOT_MIN, reserve: [1, 1, 1, 1, 1] }).unwrap();
    let mut runner = Runner::new(RunnerConfig::DEFAULT);
    runner.start_bt(&patch).unwrap();
    let bridge: Bridge<'_, '_, NoopRawMutex, 4, SLOTS> = Bridge::new(runner, pool);
    let controller: ExternalController<_, 4> = ExternalController::new(&bridge);

    let host = async {
        // Commands are issued before the controller is up: the write waits.
        let reader = async {
            let mut buf = [0u8; 300];
            let mut acl = Vec::new();
            loop {
                match controller.read(&mut buf).await.unwrap() {
                    ControllerToHostPacket::Acl(p) => {
                        acl.push(p.data().to_vec());
                        if acl.len() == 3 {
                            return acl;
                        }
                    }
                    ControllerToHostPacket::Event(_) => {}
                    _ => {}
                }
            }
        };
        let commands = async {
            controller.exec(&Reset::new()).await.unwrap();
            let r = controller.exec(&LeReadBufferSize::new()).await.unwrap();
            assert_eq!((r.le_acl_data_packet_length, r.total_num_le_acl_data_packets), (251, 8));
            for i in 0..3u8 {
                let data = [4 + i, 0, 4, 0, 0x0A, 3, 0, i];
                let pkt = AclPacket::new(ConnHandle::new(0x40), AclPacketBoundary::FirstNonFlushable, AclBroadcastFlag::PointToPoint, &data);
                controller.write_acl_data(&pkt).await.unwrap();
            }
            core::future::pending::<()>().await;
        };
        match select(reader, commands).await {
            Either::First(acl) => acl,
            Either::Second(()) => unreachable!(),
        }
    };
    let acl = block_on(async {
        match select(drive(&mut chip, &bridge), host).await {
            Either::First(()) => unreachable!(),
            Either::Second(acl) => acl,
        }
    });
    assert_eq!(acl.len(), 3);
    assert_eq!(acl[1], vec![5, 0, 4, 0, 0x0A, 3, 0, 1]);
    bridge.with(|p| {
        assert_eq!(p.port.stats.dropped, 0);
        assert_eq!(p.pool.in_use(Class::BtTx), 0);
        assert!(p.port.stats.sent >= 5);
    });
}

struct Count(std::sync::atomic::AtomicUsize);
impl std::task::Wake for Count {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[test]
fn a_step_that_frees_a_tx_slot_wakes_the_blocked_writer() {
    // Waker contract (core::task::Waker): a pending write must be woken when
    // the condition it waits for (a free BtTx slot) changes. The test polls
    // with a counting waker instead of a busy-polling executor, so a missing
    // wake is observable (TC1 mutation finding).
    use bt_hci::transport::Transport;
    use core::pin::pin;
    use core::task::Context;
    let fw = noise(70_001);
    let mut patch = vec![2, b'v', b'1', 0, 2, 0, 0, 4, 0, 0x10, 4, 0, 1, 0, 1, 2, 3, 4];
    patch.extend([0, 0, 0, 1]);
    let mut chip = MockChip::new(&fw, NVRAM);
    let mut init = Init::new(Config { fw_len: fw.len() as u32, nvram_len: NVRAM.len() as u32, bluetooth: true });
    run_init_blocking(&mut chip, &mut init).unwrap();
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let pool = FramePool::<SLOTS>::new(&mut mem.0, PoolConfig { slot_size: RX_SLOT_MIN, reserve: [1, 1, 1, 1, 1] }).unwrap();
    let mut runner = Runner::new(RunnerConfig::DEFAULT);
    runner.start_bt(&patch).unwrap();
    let bridge: Bridge<'_, '_, NoopRawMutex, 4, SLOTS> = Bridge::new(runner, pool);
    let step = |chip: &mut MockChip<'_>| {
        let now = chip.time();
        match bridge.step(now, |op, pool| Bus::exec(chip, op, pool).map_err(|_| ()), |o, pool| {
            if let Output::Data { slot, .. } | Output::Event { slot, .. } = o {
                pool.free(*slot).unwrap();
            }
        }) {
            Step::Again => {}
            Step::Idle(t) => chip.advance_to(t.min(now.after_us(200)).max(now.after_us(1))),
            Step::Failed => panic!("transport failed"),
        }
    };
    let data = [4, 0, 4, 0, 0x0A, 3, 0, 1];
    let pkt = AclPacket::new(ConnHandle::new(0x40), AclPacketBoundary::FirstNonFlushable, AclBroadcastFlag::PointToPoint, &data);
    // Run the driver until the port is up (the first write is accepted).
    let noop = std::task::Waker::noop();
    let mut up = false;
    for _ in 0..200_000 {
        if pin!(bridge.write(&pkt)).as_mut().poll(&mut Context::from_waker(noop)).is_ready() {
            up = true;
            break;
        }
        step(&mut chip);
    }
    assert!(up, "the controller never came up");
    // Queue writes without running the driver until one has to wait.
    let count = std::sync::Arc::new(Count(std::sync::atomic::AtomicUsize::new(0)));
    let waker = std::task::Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    let mut fut = None;
    for _ in 0..64 {
        let mut w = Box::pin(bridge.write(&pkt));
        if w.as_mut().poll(&mut cx).is_pending() {
            fut = Some(w);
            break;
        }
    }
    let mut fut = fut.expect("the writer never waited");
    let load = || count.0.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(load(), 0);
    // Run the driver as an executor would: re-poll the write after every
    // wake (a WakerRegistration wakes once). While it is pending, a step
    // that returns a BtTx slot must wake it in that same step.
    let mut freed = false;
    let mut done = false;
    for _ in 0..10_000 {
        let before = bridge.with(|p| p.pool.in_use(Class::BtTx));
        let wakes = load();
        step(&mut chip);
        if bridge.with(|p| p.pool.in_use(Class::BtTx)) < before {
            assert!(load() > wakes, "a TX slot was freed without waking the pending writer");
            freed = true;
        }
        if load() > wakes && fut.as_mut().poll(&mut cx).is_ready() {
            done = true;
            break;
        }
    }
    assert!(freed && done, "freed {freed}, write completed {done}");
}
