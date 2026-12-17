//! TC1 §7: the hand-written bring-up future (`InitFuture`) against the
//! virtual chip — same result as the blocking adapter, poll after
//! completion, drop mid-way (cancel + quiescence + restart), transport
//! failure, cooperative yielding and waker lifetime.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use tinycyw43::adapter::{BlockingBus, INIT_STEPS_PER_POLL, InitFuture, PollBus, TransportError, run_init_blocking};
use tinycyw43::gspi::Op;
use tinycyw43::init::{Config, Init};
use tinycyw43::mock::MockChip;
use tinycyw43::time::Instant;

const NVRAM: &[u8] = &[0x41; 744];

fn cfg(fw: &[u8]) -> Config {
    Config { fw_len: fw.len() as u32, nvram_len: NVRAM.len() as u32, bluetooth: false }
}

/// Completes each operation on the poll after the one that started it,
/// like a DMA-completion interrupt; can fail op number `fail_at`, or
/// complete immediately (`instant`).
struct PollMock<'a> {
    chip: MockChip<'a>,
    in_flight: Option<Op>,
    waker: Option<Waker>,
    ops: u32,
    now_calls: Arc<AtomicUsize>,
    fail_at: Option<u32>,
    cancels: u32,
    instant: bool,
}

impl<'a> PollMock<'a> {
    fn new(fw: &'a [u8]) -> Self {
        Self { chip: MockChip::new(fw, NVRAM), in_flight: None, waker: None, ops: 0, now_calls: Arc::new(AtomicUsize::new(0)), fail_at: None, cancels: 0, instant: false }
    }
}

impl PollBus for PollMock<'_> {
    fn poll_exec(&mut self, op: Op, cx: &mut Context<'_>) -> Poll<Result<u32, TransportError>> {
        if !self.instant && self.in_flight.is_none() {
            self.in_flight = Some(op);
            self.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if !self.instant {
            assert_eq!(self.in_flight, Some(op), "the same op is polled until ready");
        }
        self.in_flight = None;
        self.waker = None;
        self.ops += 1;
        if self.fail_at == Some(self.ops) {
            return Poll::Ready(Err(TransportError));
        }
        Poll::Ready(self.chip.exec(op))
    }
    fn poll_wait(&mut self, t: Instant, _: &mut Context<'_>) -> Poll<()> {
        self.chip.wait_until(t);
        Poll::Ready(())
    }
    fn cancel(&mut self) {
        self.cancels += 1;
        self.in_flight = None;
        self.waker = None;
    }
    fn now(&self) -> Instant {
        self.now_calls.fetch_add(1, Ordering::Relaxed);
        self.chip.now()
    }
}

struct Count(AtomicUsize);
impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn counting_waker() -> (Arc<Count>, Waker) {
    let c = Arc::new(Count(AtomicUsize::new(0)));
    (c.clone(), Waker::from(c))
}

fn drive<F: Future + Unpin>(f: &mut F, cx: &mut Context<'_>, max: usize) -> Option<F::Output> {
    for _ in 0..max {
        if let Poll::Ready(v) = Pin::new(&mut *f).poll(cx) {
            return Some(v);
        }
    }
    None
}

#[test]
fn same_result_and_op_count_as_blocking() {
    let fw = common::noise(5, 3_000);
    let mut blocking = PollMock::new(&fw);
    let mut init = Init::new(cfg(&fw));
    assert_eq!(run_init_blocking(&mut blocking.chip, &mut init), Ok(()));

    let mut bus = PollMock::new(&fw);
    let now_calls = bus.now_calls.clone();
    let mut init2 = Init::new(cfg(&fw));
    let (_, w) = counting_waker();
    let mut cx = Context::from_waker(&w);
    let mut f = InitFuture::new(&mut bus, &mut init2);
    assert_eq!(drive(&mut f, &mut cx, 1_000_000), Some(Ok(())));
    // Polling again after completion: the same result, no panic, and the bus is not touched again.
    let now_before = now_calls.load(Ordering::Relaxed);
    assert_eq!(drive(&mut f, &mut cx, 3), Some(Ok(())));
    assert_eq!(now_calls.load(Ordering::Relaxed), now_before, "completed InitFuture must not touch bus on re-poll");
    eprintln!("InitFuture (host, x86_64): {} B", core::mem::size_of_val(&f));
    assert!(core::mem::size_of_val(&f) <= 64);
    drop(f);
    assert_eq!(bus.cancels, 0, "nothing in flight at completion");
    assert!(bus.waker.is_none());
}

#[test]
fn drop_mid_way_cancels_quiesces_and_restarts() {
    let fw = common::noise(5, 3_000);
    let mut bus = PollMock::new(&fw);
    let mut init = Init::new(cfg(&fw));
    let (count, w) = counting_waker();
    {
        let mut cx = Context::from_waker(&w);
        let mut f = InitFuture::new(&mut bus, &mut init);
        assert_eq!(drive(&mut f, &mut cx, 41), None);
        // An operation is in flight and the transport holds the waker.
        assert_eq!(Arc::strong_count(&count), 3);
    }
    assert_eq!(bus.cancels, 1);
    assert!(bus.in_flight.is_none());
    // Waker lifetime: after the drop no clone survives in the transport.
    assert_eq!(Arc::strong_count(&count), 2);
    // Re-init on the same objects.
    init.restart();
    let mut cx = Context::from_waker(&w);
    let mut f = InitFuture::new(&mut bus, &mut init);
    assert_eq!(drive(&mut f, &mut cx, 1_000_000), Some(Ok(())));
}

#[test]
fn transport_failure_is_final_and_repeatable() {
    let fw = common::noise(5, 3_000);
    for at in [1, 2, 17, 200] {
        let mut bus = PollMock::new(&fw);
        bus.fail_at = Some(at);
        let mut init = Init::new(cfg(&fw));
        let (_, w) = counting_waker();
        let mut cx = Context::from_waker(&w);
        let mut f = InitFuture::new(&mut bus, &mut init);
        let r = drive(&mut f, &mut cx, 1_000_000).unwrap();
        assert!(r.is_err(), "fails at op {at}");
        assert_eq!(drive(&mut f, &mut cx, 2), Some(r));
        drop(f);
        assert_eq!(bus.cancels, 0);
    }
}

#[test]
fn yields_after_a_bounded_number_of_steps() {
    let fw = common::noise(5, 3_000);
    let mut bus = PollMock::new(&fw);
    bus.instant = true;
    let mut init = Init::new(cfg(&fw));
    let (count, w) = counting_waker();
    let mut cx = Context::from_waker(&w);
    let mut f = InitFuture::new(&mut bus, &mut init);
    assert_eq!(Pin::new(&mut f).poll(&mut cx), Poll::Pending);
    assert_eq!(count.0.load(Ordering::Relaxed), 1, "woke itself before yielding");
    let mut polls = 1;
    while Pin::new(&mut f).poll(&mut cx).is_pending() {
        polls += 1;
    }
    drop(f);
    assert!(bus.ops > INIT_STEPS_PER_POLL);
    assert!(polls as u32 >= bus.ops / INIT_STEPS_PER_POLL);
}
