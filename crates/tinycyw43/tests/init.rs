//! Bring-up against the virtual chip: success, every injected fault,
//! transport failure at every point, restart, trace record / replay and
//! the async adapter.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use tinycyw43::adapter::{AsyncBus, BlockingBus, TransportError, run_init, run_init_blocking};
use tinycyw43::consts::{BACKPLANE_ADDRESS_MASK, BACKPLANE_MAX_TRANSFER, BACKPLANE_WINDOW_SIZE};
use tinycyw43::gspi::Op;
use tinycyw43::init::{Config, Fault, Init, Step};
use tinycyw43::mock::{Faults, MockChip};
use tinycyw43::time::Instant;

const NVRAM: &[u8] = &[0x41; 744];

fn cfg(fw: &[u8], bt: bool) -> Config {
    Config { fw_len: fw.len() as u32, nvram_len: NVRAM.len() as u32, bluetooth: bt }
}

fn synthetic_fw() -> Vec<u8> {
    // Longer than one 32 KiB window and not a multiple of 64 or 4.
    common::noise(7, 70_001)
}

fn run(fw: &[u8], faults: Faults, bt: bool) -> (Result<(), tinycyw43::init::InitError>, MockChip<'_>, Init) {
    let mut chip = MockChip::new(fw, NVRAM);
    chip.faults = faults;
    let mut init = Init::new(cfg(fw, bt));
    let r = run_init_blocking(&mut chip, &mut init);
    (r, chip, init)
}

#[test]
fn bring_up_succeeds_synthetic() {
    let fw = synthetic_fw();
    for bt in [false, true] {
        let (r, chip, init) = run(&fw, Faults::default(), bt);
        assert_eq!(r, Ok(()), "bt={bt}");
        assert_eq!(chip.downloaded, fw.len() as u32 + 744, "every firmware + NVRAM byte written once");
        assert!(init.ops > 1_000);
        eprintln!("synthetic bt={bt}: {} ops, virtual time {} us", init.ops, chip.now().0);
    }
}

#[test]
fn bring_up_succeeds_real_firmware() {
    let Some(fw) = common::firmware("43439A0.bin") else { return };
    let (r, chip, init) = run(&fw, Faults::default(), false);
    assert_eq!(r, Ok(()));
    assert_eq!(chip.downloaded, fw.len() as u32 + 744);
    // 231,077 B / 64 B per transfer = 3,611 bulk writes + window switches.
    eprintln!("real firmware: {} ops, virtual time {} us", init.ops, chip.now().0);
}

#[test]
fn every_fault_is_reported_not_hung() {
    let fw = synthetic_fw();
    let cases: [(Faults, Fault); 8] = [
        (Faults { dead_bus: true, ..Faults::default() }, Fault::BusDead),
        (Faults { test_rw_corrupt: true, ..Faults::default() }, Fault::TestPattern),
        (Faults { watermark_stuck: true, ..Faults::default() }, Fault::Watermark),
        (Faults { alp_never: true, ..Faults::default() }, Fault::AlpClock),
        (Faults { chip_id: Some(43430), ..Faults::default() }, Fault::ChipId),
        (Faults { core_stuck: true, ..Faults::default() }, Fault::CoreDown),
        (Faults { f2_never: true, ..Faults::default() }, Fault::F2Ready),
        (Faults { corrupt_fw_at: Some(40_000), ..Faults::default() }, Fault::HtClock),
    ];
    for (faults, want) in cases {
        let (r, chip, _) = run(&fw, faults, false);
        let e = r.expect_err("fault must fail bring-up");
        assert_eq!(e.fault, want, "{faults:?}");
        // Bounded: total power-up + longest deadline + download, far below 5 s.
        assert!(chip.now().0 < 5_000_000, "{faults:?} took {} us", chip.now().0);
    }
}

#[test]
fn transport_failure_at_any_op_then_restart() {
    let fw = common::noise(3, 9_000);
    let (_, clean, _) = run(&fw, Faults::default(), true);
    let total = clean.ops;
    let mut step = 1;
    let mut i = 0;
    while i < total {
        let mut chip = MockChip::new(&fw, NVRAM);
        chip.faults.transport_fail_at = Some(i);
        let mut init = Init::new(cfg(&fw, true));
        let e = run_init_blocking(&mut chip, &mut init).expect_err("must fail");
        assert_eq!(e.fault, Fault::Transport);
        // Recover: clear the fault and start over on the same objects.
        chip.faults.transport_fail_at = None;
        init.restart();
        assert_eq!(run_init_blocking(&mut chip, &mut init), Ok(()), "restart after failure at op {i}");
        i += step;
        if i > 200 {
            step = 37;
        }
    }
}

#[test]
fn bulk_writes_respect_bus_limits() {
    let fw = synthetic_fw();
    let mut chip = MockChip::new(&fw, NVRAM);
    let mut init = Init::new(cfg(&fw, false));
    let mut last = 0;
    let mut bulk = 0u32;
    loop {
        match init.step(chip.now(), last) {
            Step::Op(op) => {
                if let Op::BulkWrite { addr, len, .. } = op {
                    assert!(len as usize <= BACKPLANE_MAX_TRANSFER && len > 0);
                    assert!(addr <= BACKPLANE_ADDRESS_MASK);
                    assert!(addr + len as u32 <= BACKPLANE_WINDOW_SIZE, "crosses a window");
                    bulk += 1;
                }
                last = chip.exec(op).unwrap();
            }
            Step::WaitUntil(t) => {
                assert!(t >= chip.now() || t.0 + 1 >= chip.now().0);
                chip.wait_until(t);
                last = 0;
            }
            Step::Done(r) => {
                assert_eq!(r, Ok(()));
                break;
            }
        }
    }
    // Windows are 64-byte aligned, so only the length splits transfers.
    assert_eq!(bulk, 70_001u32.div_ceil(64) + 744u32.div_ceil(64));
}

/// One recorded step: what the core asked for and what it was answered.
#[derive(Clone, Debug, PartialEq)]
enum Rec {
    Op(Op, u32, u64),
    Wait(u64, u64),
}

fn record(fw: &[u8], faults: Faults) -> Vec<Rec> {
    let mut chip = MockChip::new(fw, NVRAM);
    chip.faults = faults;
    let mut init = Init::new(cfg(fw, true));
    let mut last = 0;
    let mut trace = Vec::new();
    loop {
        let now = chip.now();
        match init.step(now, last) {
            Step::Op(op) => {
                last = chip.exec(op).unwrap_or(0);
                trace.push(Rec::Op(op, last, now.0));
            }
            Step::WaitUntil(t) => {
                trace.push(Rec::Wait(t.0, now.0));
                chip.wait_until(t);
                last = 0;
            }
            Step::Done(_) => return trace,
        }
    }
}

#[test]
fn trace_replay_is_deterministic() {
    let fw = common::noise(11, 5_000);
    for faults in [Faults::default(), Faults { f2_never: true, ..Faults::default() }] {
        let a = record(&fw, faults);
        let b = record(&fw, faults);
        assert_eq!(a, b);
        // Replay: feed the recorded results and times to a fresh core and
        // check it issues exactly the recorded requests (no chip needed).
        let mut init = Init::new(cfg(&fw, true));
        let mut last = 0;
        for rec in &a {
            match *rec {
                Rec::Op(op, res, at) => {
                    assert_eq!(init.step(Instant(at), last), Step::Op(op));
                    last = res;
                }
                Rec::Wait(t, at) => {
                    assert_eq!(init.step(Instant(at), last), Step::WaitUntil(Instant(t)));
                    last = 0;
                }
            }
        }
    }
}

struct AsyncMock<'a>(MockChip<'a>, u32);

impl AsyncBus for AsyncMock<'_> {
    async fn exec(&mut self, op: Op) -> Result<u32, TransportError> {
        // Yield once per op, like a DMA completion interrupt would.
        Yield(false).await;
        self.1 += 1;
        self.0.exec(op)
    }
    async fn wait_until(&mut self, t: Instant) {
        Yield(false).await;
        self.0.wait_until(t);
    }
    fn now(&self) -> Instant {
        self.0.now()
    }
}

struct Yield(bool);
impl Future for Yield {
    type Output = ();
    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    let waker = Waker::noop().clone();
    let mut cx = Context::from_waker(&waker);
    let mut f = pin!(f);
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

#[test]
fn async_adapter_and_cancel_safety() {
    let fw = common::noise(5, 3_000);
    let mut bus = AsyncMock(MockChip::new(&fw, NVRAM), 0);
    let mut init = Init::new(cfg(&fw, false));
    assert_eq!(block_on(run_init(&mut bus, &mut init)), Ok(()));

    // Size of the adapter future on the host (the ARM probe measures the
    // target size): it holds the bus reference, `last`, the step and the
    // transport future, and no buffer.
    let mut bus2 = AsyncMock(MockChip::new(&fw, NVRAM), 0);
    let mut init2 = Init::new(cfg(&fw, false));
    let fut = run_init(&mut bus2, &mut init2);
    eprintln!("run_init future (host, x86_64): {} B", core::mem::size_of_val(&fut));
    assert!(core::mem::size_of_val(&fut) <= 128);
    drop(fut);

    // Cancel (drop) the future mid-way: the core holds no borrowed buffer
    // and no hidden state, so a restart on the same objects succeeds.
    let mut bus3 = AsyncMock(MockChip::new(&fw, NVRAM), 0);
    let mut init3 = Init::new(cfg(&fw, false));
    {
        let waker = Waker::noop().clone();
        let mut cx = Context::from_waker(&waker);
        let mut f = pin!(run_init(&mut bus3, &mut init3));
        for _ in 0..60 {
            assert!(f.as_mut().poll(&mut cx).is_pending());
        }
    }
    assert!(init3.pc() > 0);
    init3.restart();
    assert_eq!(block_on(run_init(&mut bus3, &mut init3)), Ok(()));
}
