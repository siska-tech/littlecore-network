//! TC2-A independent audit regression tests for `tinycyw43`.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use tinycyw43::bt::{Kind as HciKind, Ring, RingError};
use tinycyw43::consts::{CHIP_RAM_SIZE, IRQ_F1_INTR, IRQ_F2_PACKET_AVAILABLE, REG_BUS_INTERRUPT_ENABLE};
use tinycyw43::ctl::{Ctl, CtlError, CtlPoll, Task};
use tinycyw43::fw::{checked_nvram_layout, nvram_layout};
use tinycyw43::gspi::Op;
use tinycyw43::init::{Config, Fault, Init, Step};
use tinycyw43::ioctl::{Control, Kind as IoctlKind, Request};
use tinycyw43::pool::{Class, FramePool, PoolConfig};
use tinycyw43::runner::{Action, Output, Runner, RunnerConfig, SendError};
use tinycyw43::sdpcm::{self, FrameError, MTU, TX_SLOT_MIN};
use tinycyw43::time::Instant;

#[repr(align(4))]
struct Mem<const N: usize>([u8; N]);

#[test]
fn runner_send_accepts_full_mtu_on_tx_slot_min() {
    let mut mem = Mem([0u8; TX_SLOT_MIN * 2]);
    let mut pool = FramePool::<2>::new(&mut mem.0, PoolConfig { slot_size: TX_SLOT_MIN, reserve: [0, 1, 0, 0, 1] }).unwrap();
    let mut runner = Runner::new(RunnerConfig::DEFAULT);
    let h = pool.alloc(Class::WifiTx).unwrap();
    // ETH_TX_OFFSET (22) + MTU (1514) == 1536 == TX_SLOT_MIN: must succeed.
    assert!(runner.send(&mut pool, h, MTU).is_ok());
}

#[test]
fn runner_send_hci_and_seal_control_reject_overflow_and_oversize() {
    let mut slot = [0u8; 4096];
    // Overflow in usize addition must not wrap or panic.
    assert_eq!(sdpcm::seal_control(&mut slot, 1, 0, 1, usize::MAX - 27, 0), Err(FrameError::TooLong));
    assert_eq!(sdpcm::seal_control(&mut slot, 1, 0, 1, usize::MAX, 0), Err(FrameError::TooLong));
    // Exceeding gSPI 2048-byte limit must be rejected even if the slot is larger.
    assert_eq!(sdpcm::seal_control(&mut slot, 1, 0, 1, 2021, 0), Err(FrameError::TooLong));
    assert!(sdpcm::seal_control(&mut slot, 1, 0, 1, 2020, 0).is_ok());

    let mut mem = Mem([0u8; TX_SLOT_MIN * 2]);
    let mut pool = FramePool::<2>::new(&mut mem.0, PoolConfig { slot_size: TX_SLOT_MIN, reserve: [0; 5] }).unwrap();
    let mut runner = Runner::new(RunnerConfig::DEFAULT);
    let h = pool.alloc(Class::Control).unwrap();
    let req = tinycyw43::ioctl::Request { kind: tinycyw43::ioctl::Kind::Set, cmd: 1, iface: 0, len: usize::MAX - 32 };
    assert_eq!(runner.send_control(&mut pool, h, req, Instant(0)), Err(SendError::TooLong));
}

#[test]
fn bt_ring_plan_tx_rejects_u32_max_without_overflow() {
    let r = Ring::new();
    assert_eq!(r.plan_tx(0x0010_0000, HciKind::Command, u32::MAX - 3, 0), Err(RingError::TooLong));
    assert_eq!(r.plan_tx(0x0010_0000, HciKind::Command, u32::MAX, 0), Err(RingError::TooLong));
}

#[test]
fn init_rejects_oversized_nvram_and_latches_failure_and_keeps_bt_irq() {
    assert!(checked_nvram_layout(CHIP_RAM_SIZE).is_none());
    assert!(checked_nvram_layout(u32::MAX).is_none());
    let _ = nvram_layout(u32::MAX); // must not underflow/panic

    let mut init = Init::new(Config { fw_len: 1024, nvram_len: CHIP_RAM_SIZE, bluetooth: false });
    let Step::Done(Err(e)) = init.step(Instant(0), 0) else { panic!("expected Config fault") };
    assert_eq!(e.fault, Fault::Config);
    // Subsequent step calls return the same latched failure until restart().
    assert_eq!(init.step(Instant(1), 0), Step::Done(Err(e)));

    // Verify TAIL keeps IRQ_F1_INTR enabled when bluetooth=true.
    let fw = [0u8; 64];
    let nv = [0x41u8; 64];
    let mut chip = tinycyw43::mock::MockChip::new(&fw, &nv);
    let mut init_bt = Init::new(Config { fw_len: fw.len() as u32, nvram_len: nv.len() as u32, bluetooth: true });
    let mut last_irq_enable = 0u32;
    let mut last = 0u32;
    loop {
        match init_bt.step(chip.time(), last) {
            Step::Op(op) => {
                if let Op::Write(r, v) = op
                    && r.addr == REG_BUS_INTERRUPT_ENABLE
                {
                    last_irq_enable = v;
                }
                last = tinycyw43::adapter::BlockingBus::exec(&mut chip, op).unwrap();
            }
            Step::WaitUntil(t) => {
                tinycyw43::adapter::BlockingBus::wait_until(&mut chip, t);
                last = 0;
            }
            Step::Done(r) => {
                r.unwrap();
                break;
            }
        }
    }
    assert_eq!(last_irq_enable & (IRQ_F2_PACKET_AVAILABLE | IRQ_F1_INTR), IRQ_F2_PACKET_AVAILABLE | IRQ_F1_INTR);
}

#[test]
fn ctl_rejects_truncated_rssi_and_non_hex_64_ap_passphrase_and_reports_too_long() {
    let mut ctl = Ctl::new();
    // 64-byte non-hex passphrase for StartAp must be rejected.
    let bad_pass = [b'z'; 64];
    assert_eq!(ctl.start(Task::StartAp { ssid: b"ap", passphrase: &bad_pass, channel: 6 }), Err(CtlError::Param));

    // Tiny pool slot too small for Init step must return Finished(Err(Param)), not Blocked.
    let mut small_mem = Mem([0u8; 40 * 2]);
    let mut small_pool = FramePool::<2>::new(&mut small_mem.0, PoolConfig { slot_size: 40, reserve: [0, 0, 0, 0, 1] }).unwrap();
    let mut runner = Runner::new(RunnerConfig::DEFAULT);
    ctl.start(Task::Init { clm: &[1, 2, 3, 4], country: *b"XX", rev: 0 }).unwrap();
    let mut got_err = false;
    for _ in 0..4 {
        if let CtlPoll::Finished(Err(CtlError::Param)) = ctl.poll(Instant(0), &mut runner, &mut small_pool) {
            got_err = true;
            break;
        }
    }
    assert!(got_err, "too-small slot must finish with Param error instead of stalling");

    // Truncated RSSI reply (< 4 bytes) must be rejected with CtlError::Reply.
    let mut mem = Mem([0u8; TX_SLOT_MIN * 2]);
    let mut pool = FramePool::<2>::new(&mut mem.0, PoolConfig { slot_size: TX_SLOT_MIN, reserve: [0, 0, 0, 0, 1] }).unwrap();
    let mut runner = Runner::new(RunnerConfig::DEFAULT);
    ctl.start(Task::Rssi).unwrap();
    assert_eq!(ctl.poll(Instant(0), &mut runner, &mut pool), CtlPoll::Pending);
    // Construct the matching Completion (id=1, epoch=0) via Control::on_reply.
    let mut c = Control::new(1_000_000);
    let _ = c.submit(Request { kind: IoctlKind::Get, cmd: 127, iface: 0, len: 4 }, Instant(0)).unwrap();
    let mut scratch = [0u8; 64];
    let _ = c.take_tx(&mut scratch, 0).unwrap().unwrap();
    let completion = c.on_reply(1, 0, 0..2).unwrap();
    let reply_slot = pool.alloc(Class::Control).unwrap();
    let out = Output::Control { completion, reply: Some(reply_slot) };
    assert!(ctl.on_output(&out, &mut pool));
    assert_eq!(ctl.poll(Instant(1), &mut runner, &mut pool), CtlPoll::Finished(Err(CtlError::Reply)));
}

#[test]
fn runner_btrx_exhaustion_yields_idle_instead_of_bus_spin() {
    let fw = [0u8; 64];
    let nv = [0x41u8; 64];
    let mut chip = tinycyw43::mock::MockChip::new(&fw, &nv);
    let mut init = Init::new(Config { fw_len: fw.len() as u32, nvram_len: nv.len() as u32, bluetooth: true });
    tinycyw43::adapter::run_init_blocking(&mut chip, &mut init).unwrap();

    // Synthetic BT patch: version "v1", extended address, 1 data record, EOF record.
    let patch: &[u8] = &[2, b'v', b'1', 0, 2, 0x00, 0x00, 4, 0x00, 0x10, 4, 0x12, 0x00, 0, 1, 2, 3, 4, 0, 0, 0, 1];
    let mut mem = Mem([0u8; TX_SLOT_MIN * 4]);
    let mut pool = FramePool::<4>::new(&mut mem.0, PoolConfig { slot_size: TX_SLOT_MIN, reserve: [1, 0, 1, 1, 1] }).unwrap();
    let mut runner = Runner::new(RunnerConfig::DEFAULT);
    runner.start_bt(patch).unwrap();
    // Boot BT to BtReady.
    let mut ready = false;
    for _ in 0..50_000 {
        let now = chip.time();
        match runner.poll(now, &mut pool) {
            Action::Op(op) => {
                let v = tinycyw43::adapter::Transport::exec(&mut chip, op, &mut pool).unwrap();
                runner.resume(v, &mut pool);
            }
            Action::Out(Output::BtReady) => {
                ready = true;
                break;
            }
            Action::Out(Output::BtFailed(f)) => panic!("BT boot failed: {f:?}"),
            Action::Out(o) => {
                if let Output::Data { slot, .. } | Output::Event { slot, .. } | Output::Hci { slot, .. } = o {
                    let _ = pool.free(slot);
                }
            }
            Action::Idle(t) => chip.advance_to(t.max(now.after_us(1_000))),
        }
    }
    assert!(ready);

    // Exhaust all BtRx slots (and shared slots) so pool.alloc(Class::BtRx) fails.
    let mut held = Vec::new();
    while let Ok(h) = pool.alloc(Class::BtRx) {
        held.push(h);
    }
    // Inject a controller→host BT event and advance time to next_bt_poll.
    chip.bt_push(4, &[0x0E, 0x04, 0x01, 0x03, 0x0C, 0x00]);
    chip.advance_to(chip.time().after_us(20_000));
    let mut saw_idle = false;
    for _ in 0..200 {
        let now = chip.time();
        match runner.poll(now, &mut pool) {
            Action::Op(op) => {
                let v = tinycyw43::adapter::Transport::exec(&mut chip, op, &mut pool).unwrap();
                runner.resume(v, &mut pool);
            }
            Action::Out(_) => {}
            Action::Idle(_) => {
                saw_idle = true;
                break;
            }
        }
    }
    assert!(runner.stats.bt_rx_deferred > 0, "BT RX should be deferred when BtRx slots are exhausted");
    assert!(saw_idle, "runner must yield Action::Idle instead of spinning on SPI when BtRx slots are exhausted");
    for h in held {
        pool.free(h).unwrap();
    }
}
