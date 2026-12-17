//! Executor-agnostic drivers for the core state machines.
//!
//! The core is synchronous and sans-I/O; an adapter only moves operations to
//! a transport. Two adapters are provided:
//!
//! - [`run_init_blocking`] for a polled / bare-metal loop (no executor);
//! - [`run_init`], an `async fn` that works under any executor (Embassy,
//!   LittleDOʳS STEP, RTIC, a test `block_on`). Its future holds only the
//!   interpreter state and the transport's own future: there is no buffer
//!   inside it to survive across `.await` points.

use crate::gspi::Op;
use crate::init::{Init, InitError, Step};
use crate::time::Instant;

/// A transport failure (DMA timeout, bus error).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportError;

/// A blocking transport.
pub trait BlockingBus {
    /// Performs `op`, returning the read value (0 for writes).
    fn exec(&mut self, op: Op) -> Result<u32, TransportError>;
    /// Waits until `t`.
    fn wait_until(&mut self, t: Instant);
    /// Current time.
    fn now(&self) -> Instant;
}

/// An asynchronous transport.
pub trait AsyncBus {
    /// Performs `op`.
    fn exec(&mut self, op: Op) -> impl core::future::Future<Output = Result<u32, TransportError>>;
    /// Waits until `t`.
    fn wait_until(&mut self, t: Instant) -> impl core::future::Future<Output = ()>;
    /// Current time.
    fn now(&self) -> Instant;
}

/// Runs bring-up to completion on a blocking transport.
pub fn run_init_blocking<B: BlockingBus>(bus: &mut B, init: &mut Init) -> Result<(), InitError> {
    let mut last = 0;
    loop {
        match init.step(bus.now(), last) {
            Step::Op(op) => match bus.exec(op) {
                Ok(v) => last = v,
                Err(TransportError) => return Err(init.transport_failed()),
            },
            Step::WaitUntil(t) => {
                bus.wait_until(t);
                last = 0;
            }
            Step::Done(r) => return r,
        }
    }
}

/// Runs bring-up to completion on an asynchronous transport.
pub async fn run_init<B: AsyncBus>(bus: &mut B, init: &mut Init) -> Result<(), InitError> {
    let mut last = 0;
    loop {
        match init.step(bus.now(), last) {
            Step::Op(op) => match bus.exec(op).await {
                Ok(v) => last = v,
                Err(TransportError) => return Err(init.transport_failed()),
            },
            Step::WaitUntil(t) => {
                bus.wait_until(t).await;
                last = 0;
            }
            Step::Done(r) => return r,
        }
    }
}

/// A transport for the steady-state [`crate::runner::Runner`]: operations
/// that move data name a frame-pool slot, which the runner has lent to the
/// transport ([`crate::pool::Owner::Transport`]) for the duration of `exec`.
pub trait Transport {
    /// Performs `op`, returning the read value (0 for writes). Slot data is
    /// accessed with [`crate::pool::FramePool::transport_bytes_mut`].
    fn exec<const N: usize>(&mut self, op: Op, pool: &mut crate::pool::FramePool<'_, N>) -> Result<u32, TransportError>;
}

/// A poll-based transport for [`InitFuture`]: the transport keeps the
/// operation in flight between polls and stores the waker itself.
pub trait PollBus {
    /// Starts `op` on the first call and reports completion on a later one.
    /// It is called with the same `op` until it returns `Ready`.
    fn poll_exec(&mut self, op: Op, cx: &mut core::task::Context<'_>) -> core::task::Poll<Result<u32, TransportError>>;
    /// `Ready` once `t` is reached.
    fn poll_wait(&mut self, t: Instant, cx: &mut core::task::Context<'_>) -> core::task::Poll<()>;
    /// The future was dropped with an operation in flight. Stop it, wait
    /// until it is quiesced (no DMA may still reach a buffer), and drop the
    /// stored waker.
    fn cancel(&mut self);
    /// Current time.
    fn now(&self) -> Instant;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pend {
    None,
    Op(Op),
    Wait(Instant),
}

/// Steps the bring-up interpreter runs per `poll` before it yields (wakes
/// itself and returns `Pending`), so that a transport that completes
/// immediately does not monopolise the executor.
pub const INIT_STEPS_PER_POLL: u32 = 32;

/// Bring-up as a hand-written future (TC1 §7). Same behaviour as
/// [`run_init`], without the compiler-generated state machine. As a result:
///
/// - Polling after completion returns the same result again. It does not
///   panic: an `async fn` panics with "resumed after completion".
/// - Dropping it mid-way calls [`PollBus::cancel`] for an operation in
///   flight. The [`Init`] is left failed, and `Init::restart` re-runs it.
/// - Its size is fixed and visible: references, `last`, the pending item
///   and the result. No transport future is nested inside it.
pub struct InitFuture<'b, B: PollBus> {
    bus: &'b mut B,
    init: &'b mut Init,
    last: u32,
    pend: Pend,
    done: Option<Result<(), InitError>>,
}

impl<'b, B: PollBus> InitFuture<'b, B> {
    /// A future that runs `init` on `bus`.
    pub fn new(bus: &'b mut B, init: &'b mut Init) -> Self {
        Self { bus, init, last: 0, pend: Pend::None, done: None }
    }
}

impl<B: PollBus> core::future::Future for InitFuture<'_, B> {
    type Output = Result<(), InitError>;

    fn poll(self: core::pin::Pin<&mut Self>, cx: &mut core::task::Context<'_>) -> core::task::Poll<Self::Output> {
        use core::task::Poll;
        // No field is structurally pinned (`InitFuture: Unpin`).
        let this = self.get_mut();
        if let Some(r) = this.done {
            return Poll::Ready(r);
        }
        for _ in 0..INIT_STEPS_PER_POLL {
            match this.pend {
                Pend::Op(op) => match this.bus.poll_exec(op, cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(v)) => {
                        this.last = v;
                        this.pend = Pend::None;
                    }
                    Poll::Ready(Err(TransportError)) => {
                        this.pend = Pend::None;
                        let r = Err(this.init.transport_failed());
                        this.done = Some(r);
                        return Poll::Ready(r);
                    }
                },
                Pend::Wait(t) => match this.bus.poll_wait(t, cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {
                        this.last = 0;
                        this.pend = Pend::None;
                    }
                },
                Pend::None => {}
            }
            match this.init.step(this.bus.now(), this.last) {
                Step::Op(op) => this.pend = Pend::Op(op),
                Step::WaitUntil(t) => this.pend = Pend::Wait(t),
                Step::Done(r) => {
                    this.done = Some(r);
                    return Poll::Ready(r);
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<B: PollBus> Drop for InitFuture<'_, B> {
    fn drop(&mut self) {
        if matches!(self.pend, Pend::Op(_) | Pend::Wait(_)) {
            self.bus.cancel();
            // The operation's result (or wait state) is abandoned: the
            // interpreter must be restarted before continuing.
            let _ = self.init.transport_failed();
        }
    }
}
