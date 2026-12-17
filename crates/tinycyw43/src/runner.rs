//! The steady-state driver loop (TC1): WLAN (F2) receive and transmit, the
//! ioctl transport, firmware events, the Bluetooth patch download and the
//! Bluetooth shared-memory ring, as one sans-I/O state machine.
//!
//! Protocol (one loop, any executor or none):
//!
//! ```text
//! loop {
//!     match runner.poll(now, &mut pool) {
//!         Action::Op(op)      => { let r = transport.exec(op, &mut pool)?; runner.resume(r, &mut pool) }
//!         Action::Out(output) => handle(output),          // frames, events, replies, HCI packets
//!         Action::Idle(until) => wait_for_irq_or(until),  // then runner.wake() if WL_HOST_WAKE fired
//!     }
//! }
//! ```
//!
//! Buffers are frame-pool slots. Before an operation that reads or writes a
//! slot is returned, the runner hands that slot to the transport
//! ([`Owner::Transport`]); [`Runner::resume`] takes it back. Received frames,
//! events, ioctl replies and HCI packets are handed to the caller by handle
//! ([`Owner::Upper`]); the caller frees them. Nothing is copied except the
//! Bluetooth patch records (≤ 256 B each, once at start-up), which are staged
//! in a slot so that their unaligned edges can be merged with chip memory.
//!
//! Compared with Embassy `cyw43` 0.7.0 (`runner.rs`, `bluetooth.rs`): the
//! sequence of register accesses is the same; differences are that every
//! wait has a deadline, a full Bluetooth receive queue no longer blocks
//! Wi-Fi (records stay in the chip's ring until a slot is free), an ioctl
//! error is a result instead of a panic, and frames are not copied into a
//! runner-owned buffer.

use core::ops::Range;

use crate::bt::{Kind as HciKind, Ring, RingError, Span, TxPlan};
use crate::consts::*;
use crate::credit::Credit;
use crate::event::{self, Event};
use crate::fw::{BtPatch, PatchError, align_write};
use crate::gspi::{Op, Reg, Source, Window};
use crate::ioctl::{Completion, Control, ControlError, Outcome, Request, Ticket};
use crate::pool::{Class, FramePool, Handle, Owner};
use crate::sdpcm::{self, CTRL_DATA_OFFSET, Payload};
use crate::time::Instant;

/// Offset of the HCI packet in a Bluetooth slot. `slot[0..4]` holds the
/// ring record header (24-bit length, packet type), so header and packet
/// are one contiguous, 4-aligned transfer.
pub const HCI_OFFSET: usize = 4;

/// Timing parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunnerConfig {
    /// ioctl reply timeout.
    pub ioctl_timeout_us: u64,
    /// WLAN status poll interval when no interrupt arrives (the interrupt
    /// line is optional).
    pub poll_us: u64,
    /// Bluetooth ring poll interval (the chip gives no interrupt for it on
    /// gSPI; Embassy busy-polls).
    pub bt_poll_us: u64,
    /// Deadline of each Bluetooth handshake wait (firmware ready, awake).
    pub bt_timeout_us: u64,
}

impl RunnerConfig {
    /// Defaults: 1 s ioctl timeout, 10 ms WLAN poll, 1 ms BT poll, 300 ms
    /// BT handshake (cyw43 0.7.0 uses 300 × 1 ms and asserts).
    pub const DEFAULT: Self = Self { ioctl_timeout_us: 1_000_000, poll_us: 10_000, bt_poll_us: 1_000, bt_timeout_us: 300_000 };
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// What the caller must do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Execute this operation, then call [`Runner::resume`] with its result.
    Op(Op),
    /// Deliver this output.
    Out(Output),
    /// Nothing to do until this time or an interrupt ([`Runner::wake`]).
    Idle(Instant),
}

/// Something the runner hands to the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// A received Ethernet frame at `range` in `slot`.
    Data {
        /// The slot (caller frees it).
        slot: Handle,
        /// Frame bytes.
        range: Range<usize>,
    },
    /// A firmware event (scan results, link changes, join progress).
    Event {
        /// The slot (caller frees it).
        slot: Handle,
        /// The parsed event (data range refers to `slot`).
        event: Event,
    },
    /// An ioctl finished.
    Control {
        /// Result.
        completion: Completion,
        /// Slot holding the reply data for [`Outcome::Ok`] (caller frees it).
        reply: Option<Handle>,
    },
    /// A received HCI packet at [`HCI_OFFSET`] in `slot`.
    Hci {
        /// The slot (caller frees it).
        slot: Handle,
        /// Packet type.
        kind: HciKind,
        /// Packet length (without the type byte).
        len: u16,
    },
    /// The Bluetooth controller is running and the ring is usable.
    BtReady,
    /// Bluetooth start-up or a ring handshake failed.
    BtFailed(BtFault),
}

/// Bluetooth failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtFault {
    /// The patch image is malformed.
    Patch(PatchError),
    /// No slot for staging, or a record larger than a slot.
    Staging,
    /// The firmware never signalled ready.
    NotReady,
    /// The WLAN RAM base register read 0.
    NoRamBase,
    /// The controller did not wake up.
    NotAwake,
}

/// Why a send was refused. The caller keeps the slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// The queue is full; retry later.
    Full,
    /// The handle is stale or the slot is lent to the transport.
    Slot,
    /// The payload does not fit the slot or the protocol limit.
    TooLong,
    /// Bluetooth is not running.
    NotReady,
    /// The control channel refused the request (one ioctl at a time).
    Control(ControlError),
}

/// Why the runner cannot enter bus sleep right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SleepError {
    /// A job, transfer, interrupt, or queued frame is pending.
    Busy,
    /// The runner is in a failed state and must be reset.
    Failed,
}

/// Bus-wake handshake timeout (`HT_AVAIL_REQ` → `HT_AVAIL`).
pub const BUS_WAKE_TIMEOUT_US: u64 = 100_000;

/// Counters (saturating).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunnerStats {
    /// WLAN transfers received.
    pub rx_frames: u32,
    /// Transfers dropped as malformed.
    pub rx_errors: u32,
    /// Transfers drained because they exceed the slot size.
    pub rx_oversize: u32,
    /// Receive attempts deferred because no Wi-Fi RX slot was free.
    pub rx_deferred: u32,
    /// Data frames received into a reserved control slot (no Wi-Fi RX
    /// slot was free) and dropped, so that ioctl replies and events keep
    /// flowing while the network stack holds every receive slot.
    pub rx_shed: u32,
    /// WLAN transfers sent (data + control).
    pub tx_frames: u32,
    /// Data frames dropped at sealing.
    pub tx_errors: u32,
    /// Bus error interrupts cleared.
    pub bus_errors: u32,
    /// HCI packets received / sent.
    pub bt_rx: u32,
    /// HCI packets sent.
    pub bt_tx: u32,
    /// Sends postponed because the controller's ring was full.
    pub bt_tx_full: u32,
    /// HCI receive attempts deferred because no BT RX slot was free.
    pub bt_rx_deferred: u32,
    /// Corrupt / oversize ring records skipped.
    pub bt_rx_dropped: u32,
    /// Successful bus sleep entries (`HT_AVAIL_REQ` released).
    pub bus_sleeps: u32,
    /// Successful bus wakes (`HT_AVAIL` restored).
    pub bus_wakes: u32,
    /// Fail-closed bus wake timeouts (`HT_AVAIL` never asserted).
    pub wake_timeouts: u32,
}

const TXQ: usize = 4;

#[derive(Clone, Copy, Debug)]
struct Queue {
    items: [Option<(Handle, u16, u8)>; TXQ],
    head: u8,
    len: u8,
}

impl Queue {
    const fn new() -> Self {
        Self { items: [None; TXQ], head: 0, len: 0 }
    }
    fn push(&mut self, v: (Handle, u16, u8)) -> bool {
        if self.len as usize >= TXQ {
            return false;
        }
        let i = (self.head as usize + self.len as usize) % TXQ;
        if let Some(s) = self.items.get_mut(i) {
            *s = Some(v);
            self.len += 1;
            return true;
        }
        false
    }
    fn front(&self) -> Option<(Handle, u16, u8)> {
        if self.len == 0 {
            return None;
        }
        self.items.get(self.head as usize % TXQ).copied().flatten()
    }
    fn pop(&mut self) {
        if self.len == 0 {
            return;
        }
        if let Some(s) = self.items.get_mut(self.head as usize % TXQ) {
            *s = None;
        }
        self.head = ((self.head as usize + 1) % TXQ) as u8;
        self.len -= 1;
    }
}

/// A bus request before window handling.
#[derive(Clone, Copy, Debug)]
enum Req {
    Bus(Op),
    R32(u32),
    W32(u32, u32),
    BpRead { addr: u32, len: u16, slot: Handle, offset: u16 },
    BpWrite { addr: u32, len: u16, slot: Handle, offset: u16 },
    Wait(Instant),
    Done,
}

/// A transfer spread over up to three ring spans, sent / read in chunks of
/// at most 64 bytes that never cross a backplane window.
#[derive(Clone, Copy, Debug)]
struct Spans {
    spans: [(Span, u16); 3],
    n: u8,
    i: u8,
    pos: u32,
}

impl Spans {
    fn new(list: &[(Span, u16)]) -> Self {
        let mut spans = [(Span { addr: 0, len: 0 }, 0); 3];
        let mut n = 0u8;
        for (dst, src) in spans.iter_mut().zip(list.iter()) {
            *dst = *src;
            n += 1;
        }
        Self { spans, n, i: 0, pos: 0 }
    }

    /// Next chunk: (backplane address, length, slot offset).
    fn next(&self) -> Option<(u32, u16, u16)> {
        let mut i = self.i;
        let mut pos = self.pos;
        while i < self.n {
            let (span, off) = *self.spans.get(i as usize)?;
            if pos < span.len {
                let addr = span.addr.wrapping_add(pos);
                let room = BACKPLANE_WINDOW_SIZE - (addr & BACKPLANE_ADDRESS_MASK);
                let len = (span.len - pos).min(BACKPLANE_MAX_TRANSFER as u32).min(room);
                return Some((addr, len as u16, off.wrapping_add(pos as u16)));
            }
            i += 1;
            pos = 0;
        }
        None
    }

    fn advance(&mut self, len: u16) {
        self.pos += len as u32;
        while let Some(&(span, _)) = self.spans.get(self.i as usize) {
            if self.i >= self.n || self.pos < span.len {
                break;
            }
            self.i += 1;
            self.pos = 0;
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum BootSt {
    PowerUp,
    Delay(Instant),
    NextRecord,
    Head,
    Tail,
    Write,
    Ready,
    ReadyWait(Instant),
    Base,
    Zero(u8),
    Awake,
    AwakeWait(Instant),
    HostRead,
    HostWrite(u32),
    ToggleRead,
    ToggleWrite(u32),
}

#[derive(Clone, Copy, Debug)]
struct Boot<'a> {
    st: BootSt,
    patch: BtPatch<'a>,
    stage: Option<Handle>,
    start: u32,
    total: u32,
    head: u32,
    tail: u32,
    pos: u32,
    deadline: Instant,
    base: u32,
}

#[derive(Clone, Copy, Debug)]
enum TxSt {
    WakeRead,
    WakeWrite(u32),
    Awake,
    AwakeWait(Instant),
    ReadOut,
    Write,
    Commit,
    ToggleRead,
    ToggleWrite(u32),
}

#[derive(Clone, Copy, Debug)]
enum RxSt {
    IntStatus,
    IntClear(u32),
    ReadIn,
    Header,
    Payload,
    Ack,
    ToggleRead,
    ToggleWrite(u32),
}

#[derive(Clone, Copy, Debug)]
enum BusSleepSt {
    BtRead,
    BtClear(u32),
    ClkClr,
}

#[derive(Clone, Copy, Debug)]
enum BusWakeSt {
    Req,
    Poll,
    Wait(Instant),
}

#[derive(Clone, Copy, Debug)]
enum Job<'a> {
    None,
    Irq,
    ClearIrq { mask: u32, status: bool },
    Status,
    Read { slot: Handle, len: u16, shed: bool },
    Drain { len: u16 },
    Write { slot: Handle, len: u16 },
    Boot(Boot<'a>),
    BtTx { slot: Handle, kind: HciKind, len: u16, st: TxSt, deadline: Instant, plan: Option<TxPlan>, spans: Spans },
    BtRx { st: RxSt, slot: Option<Handle>, b2h_in: u32, deliver: Option<(HciKind, u16)>, spans: Spans },
    BusSleep { st: BusSleepSt },
    BusWake { st: BusWakeSt, deadline: Instant },
}

#[derive(Clone, Copy, Debug)]
struct BtLink {
    base: u32,
    ring: Ring,
}

/// The driver loop state. Holds no buffers (≈ 200 B; see `probes/`).
#[derive(Debug)]
pub struct Runner<'a> {
    cfg: RunnerConfig,
    now: Instant,
    window: Window,
    credit: Credit,
    /// The control (ioctl) state machine.
    pub control: Control,
    ctrl_tx: Option<Handle>,
    ctrl_ticket: Option<Ticket>,
    wifi_q: Queue,
    bt_q: Queue,
    job: Job<'a>,
    awaiting: Option<Op>,
    window_op: bool,
    out: Option<Output>,
    irq: bool,
    need_status: bool,
    next_poll: Instant,
    next_bt_poll: Instant,
    bt_retry_at: Instant,
    bt_rx_retry_at: Instant,
    bt: Option<BtLink>,
    pending_boot: Option<Boot<'a>>,
    bt_rx_pending: bool,
    turn: bool,
    failed: bool,
    bus_sleeping: bool,
    sleep_req: bool,
    wake_req: bool,
    /// Counters.
    pub stats: RunnerStats,
}

impl<'a> Runner<'a> {
    /// A runner for a chip that [`crate::init::Init`] just brought up.
    pub const fn new(cfg: RunnerConfig) -> Self {
        Self {
            cfg,
            now: Instant(0),
            window: Window::new(),
            credit: Credit::new(),
            control: Control::new(cfg.ioctl_timeout_us),
            ctrl_tx: None,
            ctrl_ticket: None,
            wifi_q: Queue::new(),
            bt_q: Queue::new(),
            job: Job::None,
            awaiting: None,
            window_op: false,
            out: None,
            irq: true,
            need_status: false,
            next_poll: Instant(0),
            next_bt_poll: Instant(0),
            bt_retry_at: Instant(0),
            bt_rx_retry_at: Instant(0),
            bt: None,
            pending_boot: None,
            bt_rx_pending: false,
            turn: false,
            failed: false,
            bus_sleeping: false,
            sleep_req: false,
            wake_req: false,
            stats: RunnerStats {
                rx_frames: 0,
                rx_errors: 0,
                rx_oversize: 0,
                rx_deferred: 0,
                rx_shed: 0,
                tx_frames: 0,
                tx_errors: 0,
                bus_errors: 0,
                bt_rx: 0,
                bt_tx: 0,
                bt_tx_full: 0,
                bt_rx_deferred: 0,
                bt_rx_dropped: 0,
                bus_sleeps: 0,
                bus_wakes: 0,
                wake_timeouts: 0,
            },
        }
    }

    /// Forgets all protocol state after a chip reset or a transport failure
    /// (call together with [`FramePool::reset`], which quarantines slots the
    /// transport still holds). Pending ioctls complete with
    /// [`Outcome::Reset`]. Queued slots become stale through the pool reset.
    pub fn reset(&mut self) {
        let cfg = self.cfg;
        let stats = self.stats;
        let mut control = core::mem::replace(&mut self.control, Control::new(cfg.ioctl_timeout_us));
        control.reset();
        *self = Self::new(cfg);
        self.control = control;
        self.stats = stats;
    }

    /// The transport failed the operation last returned. The runner stops
    /// issuing operations until [`Self::reset`]; the slot of that operation
    /// stays with the transport (it is quarantined by [`FramePool::reset`]).
    pub fn transport_failed(&mut self) {
        self.awaiting = None;
        self.job = Job::None;
        self.sleep_req = false;
        self.wake_req = false;
        self.failed = true;
    }

    /// Whether the runner stopped after a transport failure.
    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// Whether the gSPI backplane clock request (`HT_AVAIL_REQ`) is currently
    /// released for bus sleep.
    pub fn is_bus_sleeping(&self) -> bool {
        self.bus_sleeping
    }

    /// Whether the runner is completely idle and eligible to release
    /// `HT_AVAIL_REQ` for bus sleep.
    pub fn can_sleep(&self) -> bool {
        !self.failed
            && !self.bus_sleeping
            && !self.sleep_req
            && matches!(self.job, Job::None)
            && self.awaiting.is_none()
            && self.out.is_none()
            && self.ctrl_tx.is_none()
            && self.wifi_q.front().is_none()
            && self.bt_q.front().is_none()
            && !self.irq
            && !self.need_status
            && !self.bt_rx_pending
            && self.pending_boot.is_none()
    }

    /// Requests bus sleep: releases `BTSDIO_REG_WAKE_BT_BITMASK` (if BT is
    /// running) and clears `HT_AVAIL_REQ` in `REG_BACKPLANE_CHIP_CLOCK_CSR`.
    /// Once asleep, periodic bus polling is suppressed until [`Self::wake`],
    /// [`Self::wake_bus`], or any queued transmit / control / HCI operation.
    pub fn request_bus_sleep(&mut self) -> Result<(), SleepError> {
        if self.failed {
            return Err(SleepError::Failed);
        }
        if self.bus_sleeping {
            return Ok(());
        }
        if !self.can_sleep() {
            return Err(SleepError::Busy);
        }
        self.sleep_req = true;
        Ok(())
    }

    /// Explicitly wakes the bus from sleep (re-requesting `HT_AVAIL_REQ` on
    /// the next [`Self::poll`]). Also cancels any pending sleep request.
    pub fn wake_bus(&mut self) {
        self.sleep_req = false;
        if self.bus_sleeping {
            self.wake_req = true;
        }
    }

    /// The chip raised its interrupt line (WL_HOST_WAKE) or the caller
    /// freed receive slots: check the bus now.
    pub fn wake(&mut self) {
        self.sleep_req = false;
        if self.bus_sleeping {
            self.wake_req = true;
        }
        self.irq = true;
    }

    /// Whether Bluetooth is running.
    pub fn bt_ready(&self) -> bool {
        self.bt.is_some()
    }

    /// Whether an operation is outstanding (between `poll` returning
    /// [`Action::Op`] and [`Self::resume`]).
    pub fn awaiting(&self) -> bool {
        self.awaiting.is_some()
    }

    /// Queues an ioctl whose payload (`req.len` bytes) the caller wrote at
    /// [`CTRL_DATA_OFFSET`] in a [`Class::Control`] slot. The runner frees
    /// the slot once sent (or on cancel / timeout before sending).
    pub fn send_control<const N: usize>(&mut self, pool: &mut FramePool<'_, N>, slot: Handle, req: Request, now: Instant) -> Result<Ticket, SendError> {
        if pool.owner(slot).map_err(|_| SendError::Slot)? == Owner::Transport {
            return Err(SendError::Slot);
        }
        let max_data = 2048 - sdpcm::SDPCM_LEN - sdpcm::CDC_LEN;
        let fits = req.len <= max_data && crate::bytes::round4(CTRL_DATA_OFFSET + req.len) <= pool.slot_size();
        if !fits {
            return Err(SendError::TooLong);
        }
        if self.ctrl_tx.is_some() {
            return Err(SendError::Control(ControlError::Busy));
        }
        let ticket = self.control.submit(req, now).map_err(SendError::Control)?;
        let _ = pool.set_owner(slot, Owner::Driver);
        self.ctrl_tx = Some(slot);
        self.ctrl_ticket = Some(ticket);
        self.wake_bus();
        Ok(ticket)
    }

    /// Cancels a pending ioctl; its completion ([`Outcome::Cancelled`])
    /// arrives through [`Self::poll`]. A late reply is discarded.
    pub fn cancel_control(&mut self, ticket: Ticket) -> Result<(), ControlError> {
        self.control.cancel(ticket)
    }

    /// Queues an Ethernet frame of `eth_len` bytes written at
    /// [`crate::sdpcm::ETH_TX_OFFSET`] in a slot. The runner frees the slot
    /// once sent.
    pub fn send<const N: usize>(&mut self, pool: &mut FramePool<'_, N>, slot: Handle, eth_len: usize) -> Result<(), SendError> {
        if pool.owner(slot).map_err(|_| SendError::Slot)? == Owner::Transport {
            return Err(SendError::Slot);
        }
        if eth_len > sdpcm::MTU || crate::bytes::round4(sdpcm::ETH_TX_OFFSET + eth_len) > pool.slot_size() {
            return Err(SendError::TooLong);
        }
        if !self.wifi_q.push((slot, eth_len as u16, 0)) {
            return Err(SendError::Full);
        }
        let _ = pool.set_owner(slot, Owner::Driver);
        self.wake_bus();
        Ok(())
    }

    /// Queues an HCI packet of `len` bytes written at [`HCI_OFFSET`] in a
    /// slot. The runner frees the slot once the controller has it.
    pub fn send_hci<const N: usize>(&mut self, pool: &mut FramePool<'_, N>, slot: Handle, kind: HciKind, len: usize) -> Result<(), SendError> {
        if self.bt.is_none() {
            return Err(SendError::NotReady);
        }
        if pool.owner(slot).map_err(|_| SendError::Slot)? == Owner::Transport {
            return Err(SendError::Slot);
        }
        if len >= BTSDIO_FWBUF_SIZE as usize {
            return Err(SendError::TooLong);
        }
        let rounded = len.saturating_add(3) & !3;
        if HCI_OFFSET.checked_add(rounded).is_none_or(|n| n > pool.slot_size() || n >= BTSDIO_FWBUF_SIZE as usize) {
            return Err(SendError::TooLong);
        }
        if !self.bt_q.push((slot, len as u16, kind as u8)) {
            return Err(SendError::Full);
        }
        let _ = pool.set_owner(slot, Owner::Driver);
        self.wake_bus();
        Ok(())
    }

    /// Starts the Bluetooth controller with its patch image (read in place,
    /// e.g. from XIP flash). Completion is reported as [`Output::BtReady`]
    /// or [`Output::BtFailed`]. Wi-Fi traffic waits while the patch loads.
    pub fn start_bt(&mut self, patch: &'a [u8]) -> Result<(), PatchError> {
        let patch = BtPatch::new(patch)?;
        self.bt = None;
        self.wake_bus();
        self.pending_boot = Some(Boot {
            st: BootSt::PowerUp,
            patch,
            stage: None,
            start: 0,
            total: 0,
            head: 0,
            tail: 0,
            pos: 0,
            deadline: Instant(0),
            base: 0,
        });
        Ok(())
    }

    /// Next action. Must be followed by [`Self::resume`] after an
    /// [`Action::Op`] (calling `poll` again first returns the same op).
    pub fn poll<const N: usize>(&mut self, now: Instant, pool: &mut FramePool<'_, N>) -> Action {
        self.now = now;
        if let Some(op) = self.awaiting {
            return Action::Op(op);
        }
        // Bounded: each pass either returns or completes a non-bus step.
        for _ in 0..64 {
            if let Some(o) = self.out.take() {
                return Action::Out(o);
            }
            if self.failed {
                return Action::Idle(now.after_us(self.cfg.poll_us));
            }
            if matches!(self.job, Job::None) {
                if let Some(c) = self.control.poll(now) {
                    if let Some(h) = self.ctrl_tx.take() {
                        let _ = pool.free(h);
                    }
                    self.ctrl_ticket = None;
                    return Action::Out(Output::Control { completion: c, reply: None });
                }
                if !self.pick(pool) {
                    return Action::Idle(self.idle_deadline());
                }
            }
            match self.req(pool) {
                Req::Done => self.job = Job::None,
                Req::Wait(t) => {
                    if !now.reached(t) {
                        return Action::Idle(t);
                    }
                    self.advance(0, pool);
                }
                req => {
                    let (op, window) = self.materialize(req);
                    if let Some(h) = op.slot()
                        && pool.set_owner(h, Owner::Transport).is_err() {
                            // The slot vanished (pool reset by the caller).
                            self.job = Job::None;
                            continue;
                        }
                    self.window_op = window;
                    self.awaiting = Some(op);
                    return Action::Op(op);
                }
            }
        }
        Action::Idle(now)
    }

    /// Result of the operation last returned by [`Self::poll`].
    pub fn resume<const N: usize>(&mut self, result: u32, pool: &mut FramePool<'_, N>) {
        let Some(op) = self.awaiting.take() else { return };
        if let Some(h) = op.slot() {
            let _ = pool.set_owner(h, Owner::Driver);
        }
        if core::mem::take(&mut self.window_op) {
            return;
        }
        self.advance(result, pool);
    }

    fn idle_deadline(&self) -> Instant {
        if self.bus_sleeping {
            let mut t = self.now.after_us(1_000_000);
            if let Some(d) = self.control.deadline() {
                t = t.min(d);
            }
            return t.max(self.now);
        }
        let mut t = self.next_poll;
        if let Some(d) = self.control.deadline() {
            t = t.min(d);
        }
        if self.bt.is_some() {
            t = t.min(self.next_bt_poll);
            if self.bt_rx_pending {
                t = t.min(self.bt_rx_retry_at);
            }
        }
        t.max(self.now)
    }

    fn materialize(&mut self, req: Req) -> (Op, bool) {
        let addr = match req {
            Req::R32(a) | Req::W32(a, _) | Req::BpRead { addr: a, .. } | Req::BpWrite { addr: a, .. } => Some(a),
            _ => None,
        };
        if let Some(a) = addr
            && let Some(w) = self.window.next_op(a) {
                return (w, true);
            }
        let op = match req {
            Req::Bus(op) => op,
            Req::R32(a) => Op::Read(Window::reg(a, 4)),
            Req::W32(a, v) => Op::Write(Window::reg(a, 4), v),
            Req::BpRead { addr, len, slot, offset } => Op::BpRead { addr: addr & BACKPLANE_ADDRESS_MASK, len, slot, offset },
            Req::BpWrite { addr, len, slot, offset } => {
                Op::BulkWrite { addr: addr & BACKPLANE_ADDRESS_MASK, len, src: Source::Slot { slot, offset } }
            }
            Req::Wait(_) | Req::Done => Op::Power(true),
        };
        (op, false)
    }

    /// Chooses the next job. Order: Bluetooth start-up (exclusive), bus
    /// status, ioctl, then Wi-Fi and Bluetooth transmit alternately, then
    /// the Bluetooth receive ring.
    fn pick<const N: usize>(&mut self, pool: &mut FramePool<'_, N>) -> bool {
        let now = self.now;
        if self.bus_sleeping {
            let need_wake = self.wake_req
                || self.irq
                || self.need_status
                || self.pending_boot.is_some()
                || self.ctrl_tx.is_some()
                || self.wifi_q.front().is_some()
                || self.bt_q.front().is_some()
                || self.bt_rx_pending;
            if need_wake {
                self.wake_req = false;
                self.job = Job::BusWake { st: BusWakeSt::Req, deadline: now.after_us(BUS_WAKE_TIMEOUT_US) };
                return true;
            }
            return false;
        }
        if self.sleep_req {
            self.sleep_req = false;
            if self.pending_boot.is_none()
                && !self.irq
                && !self.need_status
                && self.ctrl_tx.is_none()
                && self.wifi_q.front().is_none()
                && self.bt_q.front().is_none()
                && !self.bt_rx_pending
            {
                let st = if self.bt.is_some() { BusSleepSt::BtRead } else { BusSleepSt::ClkClr };
                self.job = Job::BusSleep { st };
                return true;
            }
        }
        if let Some(b) = self.pending_boot.take() {
            self.job = Job::Boot(b);
            return true;
        }
        if self.irq || self.need_status || now.reached(self.next_poll) {
            self.irq = false;
            self.need_status = false;
            self.next_poll = now.after_us(self.cfg.poll_us);
            self.job = Job::Irq;
            return true;
        }
        if let Some(h) = self.ctrl_tx
            && self.control.has_tx() && self.credit.available() {
                self.ctrl_tx = None;
                let sealed = if pool.is_live(h) && pool.owner(h) != Ok(Owner::Transport) {
                    self.credit.take().and_then(|seq| pool.bytes_mut(h).ok().and_then(|b| self.control.take_tx(b, seq)))
                } else {
                    None
                };
                match sealed {
                    Some(Ok(n)) => {
                        self.job = Job::Write { slot: h, len: n as u16 };
                        return true;
                    }
                    _ => {
                        let _ = pool.free(h);
                        if let Some(t) = self.ctrl_ticket.take() {
                            let _ = self.control.cancel(t);
                        }
                    }
                }
            }
        for _ in 0..2 {
            self.turn = !self.turn;
            if self.turn {
                if let Some((h, len, _)) = self.wifi_q.front()
                    && self.credit.available() {
                        self.wifi_q.pop();
                        let sealed = if pool.is_live(h) && pool.owner(h) != Ok(Owner::Transport) {
                            self.credit.take().map(|seq| pool.bytes_mut(h).map(|b| sdpcm::seal_data(b, len as usize, seq)))
                        } else {
                            None
                        };
                        match sealed {
                            Some(Ok(Ok(n))) => {
                                self.job = Job::Write { slot: h, len: n as u16 };
                                return true;
                            }
                            _ => {
                                self.stats.tx_errors = self.stats.tx_errors.saturating_add(1);
                                let _ = pool.free(h);
                            }
                        }
                    }
            } else if self.bt.is_some() && now.reached(self.bt_retry_at)
                && let Some((h, len, k)) = self.bt_q.front() {
                    let kind = HciKind::from_u8(k).unwrap_or(HciKind::Command);
                    self.job = Job::BtTx { slot: h, kind, len, st: TxSt::WakeRead, deadline: now, plan: None, spans: Spans::new(&[]) };
                    return true;
                }
        }
        if self.bt.is_some() && ((self.bt_rx_pending && now.reached(self.bt_rx_retry_at)) || now.reached(self.next_bt_poll)) {
            self.next_bt_poll = now.after_us(self.cfg.bt_poll_us);
            let st = if self.bt_rx_pending { RxSt::ReadIn } else { RxSt::IntStatus };
            self.job = Job::BtRx { st, slot: None, b2h_in: 0, deliver: None, spans: Spans::new(&[]) };
            return true;
        }
        false
    }

    /// The bus request of the current job (may complete non-bus steps).
    fn req<const N: usize>(&mut self, pool: &mut FramePool<'_, N>) -> Req {
        let now = self.now;
        let timeout = self.cfg.bt_timeout_us;
        let bus = |addr: u32, len: u8| Reg { func: FUNC_BUS, addr, len, swapped: false };
        match &mut self.job {
            Job::None => Req::Done,
            Job::Irq => Req::Bus(Op::Read(bus(REG_BUS_INTERRUPT, 2))),
            Job::ClearIrq { mask, .. } => Req::Bus(Op::Write(bus(REG_BUS_INTERRUPT, 2), *mask)),
            Job::Status => Req::Bus(Op::Read(bus(REG_BUS_STATUS, 4))),
            Job::Read { slot, len, .. } => Req::Bus(Op::WlanRead { slot: *slot, len: *len }),
            Job::Drain { len } => Req::Bus(Op::WlanDrain { len: *len }),
            Job::Write { slot, len } => Req::Bus(Op::WlanWrite { slot: *slot, len: *len }),
            Job::Boot(b) => loop {
                match b.st {
                    BootSt::PowerUp => return Req::W32(BLUETOOTH_BASE + BT2WLAN_PWRUP_ADDR, BT2WLAN_PWRUP_WAKE),
                    BootSt::Delay(t) => return Req::Wait(t),
                    BootSt::NextRecord => {
                        let stage = match b.stage {
                            Some(h) => h,
                            None => match pool.alloc(Class::BtTx) {
                                Ok(h) => {
                                    b.stage = Some(h);
                                    h
                                }
                                Err(_) => return self.boot_fail(BtFault::Staging, pool),
                            },
                        };
                        match b.patch.next_record() {
                            None => {
                                let _ = pool.free(stage);
                                b.stage = None;
                                b.deadline = now.after_us(timeout);
                                b.st = BootSt::Ready;
                            }
                            Some(Err(e)) => return self.boot_fail(BtFault::Patch(e), pool),
                            Some(Ok(rec)) => {
                                let a = align_write(rec.addr, rec.data.len() as u32);
                                let total = a.end.wrapping_sub(a.start);
                                let staged = pool.bytes_mut(stage).ok().and_then(|s| {
                                    let dst = s.get_mut(a.head as usize..a.head as usize + rec.data.len())?;
                                    dst.copy_from_slice(rec.data);
                                    Some(())
                                });
                                if staged.is_none() || total as usize > pool.slot_size() {
                                    return self.boot_fail(BtFault::Staging, pool);
                                }
                                b.start = a.start;
                                b.total = total;
                                b.head = a.head;
                                b.tail = a.tail;
                                b.pos = 0;
                                b.st = if a.head > 0 {
                                    BootSt::Head
                                } else if a.tail > 0 {
                                    BootSt::Tail
                                } else {
                                    BootSt::Write
                                };
                            }
                        }
                    }
                    BootSt::Head => return Req::R32(b.start),
                    BootSt::Tail => return Req::R32(b.start.wrapping_add(b.total).wrapping_sub(4)),
                    BootSt::Write => {
                        let Some(stage) = b.stage else { return self.boot_fail(BtFault::Staging, pool) };
                        if b.pos >= b.total {
                            b.st = BootSt::NextRecord;
                            continue;
                        }
                        let addr = b.start.wrapping_add(b.pos);
                        let room = BACKPLANE_WINDOW_SIZE - (addr & BACKPLANE_ADDRESS_MASK);
                        let len = (b.total - b.pos).min(BACKPLANE_MAX_TRANSFER as u32).min(room);
                        return Req::BpWrite { addr, len: len as u16, slot: stage, offset: b.pos as u16 };
                    }
                    BootSt::Ready => return Req::R32(BT_CTRL_REG_ADDR),
                    BootSt::ReadyWait(t) | BootSt::AwakeWait(t) => return Req::Wait(t),
                    BootSt::Base => return Req::R32(WLAN_RAM_BASE_REG_ADDR),
                    BootSt::Zero(i) => return Req::W32(b.base.wrapping_add(BTSDIO_OFFSET_HOST2BT_IN).wrapping_add(4 * i as u32), 0),
                    BootSt::Awake => return Req::R32(BT_CTRL_REG_ADDR),
                    BootSt::HostRead | BootSt::ToggleRead => return Req::R32(HOST_CTRL_REG_ADDR),
                    BootSt::HostWrite(v) => return Req::W32(HOST_CTRL_REG_ADDR, v | BTSDIO_REG_SW_RDY_BITMASK),
                    BootSt::ToggleWrite(v) => return Req::W32(HOST_CTRL_REG_ADDR, v ^ BTSDIO_REG_DATA_VALID_BITMASK),
                }
            },
            Job::BtTx { slot, st, spans, .. } => {
                let Some(link) = self.bt else {
                    self.job = Job::None;
                    return Req::Done;
                };
                let base = link.base;
                match *st {
                    TxSt::WakeRead | TxSt::ToggleRead => Req::R32(HOST_CTRL_REG_ADDR),
                    TxSt::WakeWrite(v) => Req::W32(HOST_CTRL_REG_ADDR, v | BTSDIO_REG_WAKE_BT_BITMASK),
                    TxSt::Awake => Req::R32(BT_CTRL_REG_ADDR),
                    TxSt::AwakeWait(t) => Req::Wait(t),
                    TxSt::ReadOut => Req::R32(base.wrapping_add(BTSDIO_OFFSET_HOST2BT_OUT)),
                    TxSt::Write => match spans.next() {
                        Some((addr, len, offset)) => Req::BpWrite { addr, len, slot: *slot, offset },
                        None => {
                            *st = TxSt::Commit;
                            self.req(pool)
                        }
                    },
                    TxSt::Commit => {
                        let ptr = match &self.job {
                            Job::BtTx { plan: Some(p), .. } => p.new_ptr,
                            _ => 0,
                        };
                        Req::W32(base.wrapping_add(BTSDIO_OFFSET_HOST2BT_IN), ptr)
                    }
                    TxSt::ToggleWrite(v) => Req::W32(HOST_CTRL_REG_ADDR, v ^ BTSDIO_REG_DATA_VALID_BITMASK),
                }
            }
            Job::BtRx { st, slot, spans, .. } => {
                let Some(link) = self.bt else {
                    if let Some(h) = *slot {
                        let _ = pool.free(h);
                    }
                    self.job = Job::None;
                    return Req::Done;
                };
                let base = link.base;
                let int = SDIOD_CORE_BASE + SDIO_INT_STATUS;
                match *st {
                    RxSt::IntStatus => Req::R32(int),
                    RxSt::IntClear(v) => Req::W32(int, v),
                    RxSt::ReadIn => Req::R32(base.wrapping_add(BTSDIO_OFFSET_BT2HOST_IN)),
                    RxSt::Header => {
                        let at = link.ring.b2h_read();
                        match slot {
                            Some(h) => Req::BpRead { addr: base.wrapping_add(BTSDIO_OFFSET_HOST_READ_BUF).wrapping_add(at), len: 4, slot: *h, offset: 0 },
                            None => Req::Done,
                        }
                    }
                    RxSt::Payload => match (spans.next(), *slot) {
                        (Some((addr, len, offset)), Some(h)) => Req::BpRead { addr, len, slot: h, offset },
                        _ => {
                            *st = RxSt::Ack;
                            self.req(pool)
                        }
                    },
                    RxSt::Ack => {
                        let ptr = link.ring.b2h_read();
                        Req::W32(base.wrapping_add(BTSDIO_OFFSET_BT2HOST_OUT), ptr)
                    }
                    RxSt::ToggleRead => Req::R32(HOST_CTRL_REG_ADDR),
                    RxSt::ToggleWrite(v) => Req::W32(HOST_CTRL_REG_ADDR, v ^ BTSDIO_REG_DATA_VALID_BITMASK),
                }
            }
            Job::BusSleep { st } => match *st {
                BusSleepSt::BtRead => Req::R32(HOST_CTRL_REG_ADDR),
                BusSleepSt::BtClear(v) => Req::W32(HOST_CTRL_REG_ADDR, v & !BTSDIO_REG_WAKE_BT_BITMASK),
                BusSleepSt::ClkClr => Req::Bus(Op::Write(
                    Reg { func: FUNC_BACKPLANE, addr: REG_BACKPLANE_CHIP_CLOCK_CSR, len: 1, swapped: false },
                    0,
                )),
            },
            Job::BusWake { st, .. } => match *st {
                BusWakeSt::Req => Req::Bus(Op::Write(
                    Reg { func: FUNC_BACKPLANE, addr: REG_BACKPLANE_CHIP_CLOCK_CSR, len: 1, swapped: false },
                    HT_AVAIL_REQ,
                )),
                BusWakeSt::Poll => Req::Bus(Op::Read(Reg {
                    func: FUNC_BACKPLANE,
                    addr: REG_BACKPLANE_CHIP_CLOCK_CSR,
                    len: 1,
                    swapped: false,
                })),
                BusWakeSt::Wait(t) => Req::Wait(t),
            },
        }
    }

    fn boot_fail<const N: usize>(&mut self, fault: BtFault, pool: &mut FramePool<'_, N>) -> Req {
        if let Job::Boot(b) = &self.job
            && let Some(h) = b.stage {
                let _ = pool.free(h);
            }
        self.job = Job::None;
        self.out = Some(Output::BtFailed(fault));
        Req::Done
    }

    /// Applies the result of the current job's operation.
    fn advance<const N: usize>(&mut self, v: u32, pool: &mut FramePool<'_, N>) {
        let now = self.now;
        let timeout = self.cfg.bt_timeout_us;
        let poll_1ms = now.after_us(1_000);
        match &mut self.job {
            Job::None => {}
            Job::Irq => {
                let errors = IRQ_F2_F3_FIFO_RD_UNDERFLOW | IRQ_F2_F3_FIFO_WR_OVERFLOW | IRQ_COMMAND_ERROR | IRQ_DATA_ERROR | IRQ_F1_OVERFLOW;
                if v & errors != 0 {
                    self.stats.bus_errors = self.stats.bus_errors.saturating_add(1);
                }
                let clear = v & (IRQ_DATA_UNAVAILABLE | errors);
                let status = v & IRQ_F2_PACKET_AVAILABLE != 0;
                self.job = if clear != 0 {
                    Job::ClearIrq { mask: clear, status }
                } else if status {
                    Job::Status
                } else {
                    Job::None
                };
            }
            Job::ClearIrq { status, .. } => {
                self.job = if *status { Job::Status } else { Job::None };
            }
            Job::Status => {
                self.job = Job::None;
                if v & STATUS_F2_PKT_AVAILABLE == 0 || v == u32::MAX {
                    return;
                }
                let len = ((v & STATUS_F2_PKT_LEN_MASK) >> STATUS_F2_PKT_LEN_SHIFT) as u16;
                if len == 0 {
                    return;
                }
                if (len as usize).saturating_add(3) & !3 > pool.slot_size() {
                    self.stats.rx_oversize = self.stats.rx_oversize.saturating_add(1);
                    self.job = Job::Drain { len };
                    return;
                }
                match pool.alloc(Class::WifiRx) {
                    Ok(slot) => self.job = Job::Read { slot, len, shed: false },
                    // Fall back to the control reserve: replies and events
                    // must not wait for the network stack to free slots.
                    Err(_) => match pool.alloc(Class::Control) {
                        Ok(slot) => self.job = Job::Read { slot, len, shed: true },
                        Err(_) => self.stats.rx_deferred = self.stats.rx_deferred.saturating_add(1),
                    },
                }
            }
            Job::Drain { .. } => self.job = Job::Status,
            Job::Read { slot, len, shed } => {
                let shed = *shed;
                let (slot, len) = (*slot, *len as usize);
                self.job = Job::Status;
                self.stats.rx_frames = self.stats.rx_frames.saturating_add(1);
                self.dispatch(slot, len, shed, pool);
            }
            Job::Write { slot, .. } => {
                let _ = pool.free(*slot);
                self.stats.tx_frames = self.stats.tx_frames.saturating_add(1);
                self.need_status = true;
                self.job = Job::None;
            }
            Job::Boot(b) => {
                match b.st {
                    BootSt::PowerUp => b.st = BootSt::Delay(now.after_us(2_000)),
                    BootSt::Delay(_) => b.st = BootSt::NextRecord,
                    BootSt::NextRecord => {}
                    BootSt::Head => {
                        let w = v.to_le_bytes();
                        let head = b.head as usize;
                        if let (Some(stage), Some(src)) = (b.stage, w.get(..head))
                            && let Some(dst) = pool.bytes_mut(stage).ok().and_then(|s| s.get_mut(..head)) {
                                dst.copy_from_slice(src);
                            }
                        b.st = if b.tail > 0 { BootSt::Tail } else { BootSt::Write };
                    }
                    BootSt::Tail => {
                        let w = v.to_le_bytes();
                        let (total, tail) = (b.total as usize, b.tail as usize);
                        if let (Some(stage), Some(src)) = (b.stage, w.get(4 - tail..))
                            && let Some(dst) = pool.bytes_mut(stage).ok().and_then(|s| s.get_mut(total - tail..total)) {
                                dst.copy_from_slice(src);
                            }
                        b.st = BootSt::Write;
                    }
                    BootSt::Write => {
                        let addr = b.start.wrapping_add(b.pos);
                        let room = BACKPLANE_WINDOW_SIZE - (addr & BACKPLANE_ADDRESS_MASK);
                        b.pos += (b.total - b.pos).min(BACKPLANE_MAX_TRANSFER as u32).min(room);
                    }
                    BootSt::Ready => {
                        if v != u32::MAX && v & BTSDIO_REG_FW_RDY_BITMASK != 0 {
                            b.st = BootSt::Base;
                        } else if now.reached(b.deadline) {
                            self.job = Job::None;
                            self.out = Some(Output::BtFailed(BtFault::NotReady));
                        } else {
                            b.st = BootSt::ReadyWait(poll_1ms);
                        }
                    }
                    BootSt::ReadyWait(_) => b.st = BootSt::Ready,
                    BootSt::Base => {
                        if v == 0 || v == u32::MAX || v.checked_add(0x2010).is_none() {
                            self.job = Job::None;
                            self.out = Some(Output::BtFailed(BtFault::NoRamBase));
                        } else {
                            b.base = v;
                            b.st = BootSt::Zero(0);
                        }
                    }
                    BootSt::Zero(i) => {
                        if i >= 3 {
                            b.deadline = now.after_us(timeout);
                            b.st = BootSt::Awake;
                        } else {
                            b.st = BootSt::Zero(i + 1);
                        }
                    }
                    BootSt::Awake => {
                        if v != u32::MAX && v & BTSDIO_REG_BT_AWAKE_BITMASK != 0 {
                            b.st = BootSt::HostRead;
                        } else if now.reached(b.deadline) {
                            self.job = Job::None;
                            self.out = Some(Output::BtFailed(BtFault::NotAwake));
                        } else {
                            b.st = BootSt::AwakeWait(poll_1ms);
                        }
                    }
                    BootSt::AwakeWait(_) => b.st = BootSt::Awake,
                    BootSt::HostRead => b.st = BootSt::HostWrite(v),
                    BootSt::HostWrite(_) => b.st = BootSt::ToggleRead,
                    BootSt::ToggleRead => b.st = BootSt::ToggleWrite(v),
                    BootSt::ToggleWrite(_) => {
                        self.bt = Some(BtLink { base: b.base, ring: Ring::new() });
                        self.job = Job::None;
                        self.out = Some(Output::BtReady);
                    }
                }
            }
            Job::BtTx { slot, kind, len, st, deadline, plan, spans } => match *st {
                TxSt::WakeRead => *st = TxSt::WakeWrite(v),
                TxSt::WakeWrite(_) => {
                    *deadline = now.after_us(timeout);
                    *st = TxSt::Awake;
                }
                TxSt::Awake => {
                    if v != u32::MAX && v & BTSDIO_REG_BT_AWAKE_BITMASK != 0 {
                        *st = TxSt::ReadOut;
                    } else if now.reached(*deadline) {
                        // The packet stays queued; report and retry later.
                        self.bt_retry_at = now.after_us(self.cfg.bt_poll_us);
                        self.job = Job::None;
                        self.out = Some(Output::BtFailed(BtFault::NotAwake));
                    } else {
                        *st = TxSt::AwakeWait(poll_1ms);
                    }
                }
                TxSt::AwakeWait(_) => *st = TxSt::Awake,
                TxSt::ReadOut => {
                    let (h, k, l) = (*slot, *kind, *len);
                    let Some(link) = self.bt else {
                        self.job = Job::None;
                        return;
                    };
                    match link.ring.plan_tx(link.base, k, l as u32, v) {
                        Ok(p) => {
                            let ok = pool.bytes_mut(h).ok().and_then(|s| s.get_mut(..4)).map(|d| d.copy_from_slice(&p.header));
                            if ok.is_none() {
                                self.bt_q.pop();
                                let _ = pool.free(h);
                                self.job = Job::None;
                                return;
                            }
                            let mut list = [(p.header_at, 0u16), (p.first, HCI_OFFSET as u16), (Span { addr: 0, len: 0 }, 0)];
                            let mut n = 2;
                            if let Some(s) = p.second {
                                if let Some(e) = list.get_mut(2) {
                                    *e = (s, (HCI_OFFSET as u32 + p.first.len) as u16);
                                }
                                n = 3;
                            }
                            *spans = Spans::new(list.get(..n).unwrap_or(&[]));
                            *plan = Some(p);
                            *st = TxSt::Write;
                        }
                        Err(RingError::Full) => {
                            self.stats.bt_tx_full = self.stats.bt_tx_full.saturating_add(1);
                            self.bt_retry_at = now.after_us(self.cfg.bt_poll_us);
                            self.job = Job::None;
                        }
                        Err(_) => {
                            self.bt_q.pop();
                            let _ = pool.free(h);
                            self.job = Job::None;
                        }
                    }
                }
                TxSt::Write => {
                    if let Some((_, l, _)) = spans.next() {
                        spans.advance(l);
                    }
                }
                TxSt::Commit => {
                    if let (Some(link), Some(p)) = (self.bt.as_mut(), plan.as_ref()) {
                        link.ring.commit_tx(p);
                    }
                    *st = TxSt::ToggleRead;
                }
                TxSt::ToggleRead => *st = TxSt::ToggleWrite(v),
                TxSt::ToggleWrite(_) => {
                    let h = *slot;
                    self.bt_q.pop();
                    let _ = pool.free(h);
                    self.stats.bt_tx = self.stats.bt_tx.saturating_add(1);
                    self.job = Job::None;
                }
            },
            Job::BtRx { st, slot, b2h_in, deliver, spans } => match *st {
                RxSt::IntStatus => {
                    *st = if v & I_HMB_FC_CHANGE != 0 && v != u32::MAX { RxSt::IntClear(v & I_HMB_FC_CHANGE) } else { RxSt::Ack };
                    if !matches!(*st, RxSt::IntClear(_)) {
                        self.job = Job::None;
                    }
                }
                RxSt::IntClear(_) => *st = RxSt::ReadIn,
                RxSt::ReadIn => {
                    let Some(link) = self.bt else {
                        self.job = Job::None;
                        return;
                    };
                    *b2h_in = v;
                    if link.ring.rx_header(link.base, v).is_none() {
                        self.bt_rx_pending = false;
                        self.job = Job::None;
                        return;
                    }
                    match pool.alloc(Class::BtRx) {
                        Ok(h) => {
                            *slot = Some(h);
                            *st = RxSt::Header;
                        }
                        Err(_) => {
                            self.stats.bt_rx_deferred = self.stats.bt_rx_deferred.saturating_add(1);
                            self.bt_rx_pending = true;
                            self.bt_rx_retry_at = now.after_us(self.cfg.bt_poll_us);
                            self.job = Job::None;
                        }
                    }
                }
                RxSt::Header => {
                    let Some(h) = *slot else {
                        self.job = Job::None;
                        return;
                    };
                    let mut header = [0u8; 4];
                    if let Some(src) = pool.bytes(h).ok().and_then(|s| s.get(..4)) {
                        header.copy_from_slice(src);
                    }
                    let cap = pool.slot_size().saturating_sub(HCI_OFFSET - 1);
                    let Some(link) = self.bt.as_mut() else {
                        let _ = pool.free(h);
                        self.job = Job::None;
                        return;
                    };
                    match link.ring.plan_rx(link.base, *b2h_in, header, cap) {
                        Ok(p) => {
                            let mut list = [(p.first, HCI_OFFSET as u16), (Span { addr: 0, len: 0 }, 0)];
                            let mut n = 1;
                            if let Some(s) = p.second {
                                if let Some(e) = list.get_mut(1) {
                                    *e = (s, (HCI_OFFSET as u32 + p.first.len) as u16);
                                }
                                n = 2;
                            }
                            *spans = Spans::new(list.get(..n).unwrap_or(&[]));
                            *deliver = Some((p.kind, p.len as u16));
                            link.ring.commit_rx(&p);
                            *st = RxSt::Payload;
                        }
                        Err(_) => {
                            // Corrupt or oversize record: the ring skipped it.
                            let _ = pool.free(h);
                            *slot = None;
                            self.stats.bt_rx_dropped = self.stats.bt_rx_dropped.saturating_add(1);
                            *st = RxSt::Ack;
                        }
                    }
                }
                RxSt::Payload => {
                    if let Some((_, l, _)) = spans.next() {
                        spans.advance(l);
                    }
                }
                RxSt::Ack => *st = RxSt::ToggleRead,
                RxSt::ToggleRead => *st = RxSt::ToggleWrite(v),
                RxSt::ToggleWrite(_) => {
                    if let (Some(h), Some((kind, len))) = (*slot, *deliver) {
                        let _ = pool.set_owner(h, Owner::Upper);
                        self.stats.bt_rx = self.stats.bt_rx.saturating_add(1);
                        self.out = Some(Output::Hci { slot: h, kind, len });
                    }
                    // More records may be waiting: continue without the
                    // interrupt-status check.
                    self.bt_rx_pending = true;
                    self.job = Job::None;
                }
            },
            Job::BusSleep { st } => match *st {
                BusSleepSt::BtRead => {
                    if v & BTSDIO_REG_WAKE_BT_BITMASK != 0 {
                        *st = BusSleepSt::BtClear(v);
                    } else {
                        *st = BusSleepSt::ClkClr;
                    }
                }
                BusSleepSt::BtClear(_) => *st = BusSleepSt::ClkClr,
                BusSleepSt::ClkClr => {
                    self.bus_sleeping = true;
                    self.stats.bus_sleeps = self.stats.bus_sleeps.saturating_add(1);
                    self.job = Job::None;
                }
            },
            Job::BusWake { st, deadline } => match *st {
                BusWakeSt::Req => *st = BusWakeSt::Poll,
                BusWakeSt::Poll => {
                    if v != u32::MAX && v & HT_AVAIL != 0 {
                        self.bus_sleeping = false;
                        self.stats.bus_wakes = self.stats.bus_wakes.saturating_add(1);
                        self.next_poll = now.after_us(self.cfg.poll_us);
                        self.next_bt_poll = now.after_us(self.cfg.bt_poll_us);
                        self.job = Job::None;
                    } else if now.reached(*deadline) {
                        self.stats.wake_timeouts = self.stats.wake_timeouts.saturating_add(1);
                        self.job = Job::None;
                        self.failed = true;
                    } else {
                        *st = BusWakeSt::Wait(now.after_us(250));
                    }
                }
                BusWakeSt::Wait(_) => *st = BusWakeSt::Poll,
            },
        }
    }

    /// Routes a received WLAN transfer.
    fn dispatch<const N: usize>(&mut self, slot: Handle, len: usize, shed: bool, pool: &mut FramePool<'_, N>) {
        let parsed = pool.bytes(slot).ok().and_then(|b| b.get(..len)).map(sdpcm::parse);
        let rx = match parsed {
            Some(Ok(rx)) => rx,
            _ => {
                self.stats.rx_errors = self.stats.rx_errors.saturating_add(1);
                let _ = pool.free(slot);
                return;
            }
        };
        self.credit.update(rx.channel, rx.credit);
        let out = match rx.payload {
            Payload::Control { id, status, data, .. } => match self.control.on_reply(id, status, data) {
                Some(c) => {
                    self.ctrl_ticket = None;
                    let keep = matches!(c.outcome, Outcome::Ok(_));
                    Some(Output::Control { completion: c, reply: keep.then_some(slot) })
                }
                None => None,
            },
            Payload::Event(range) => match pool.bytes(slot).map(|b| event::parse(b, range)) {
                Ok(Ok(event)) => Some(Output::Event { slot, event }),
                _ => {
                    self.stats.rx_errors = self.stats.rx_errors.saturating_add(1);
                    None
                }
            },
            Payload::Data(_) if shed => {
                self.stats.rx_shed = self.stats.rx_shed.saturating_add(1);
                None
            }
            Payload::Data(range) => Some(Output::Data { slot, range }),
            Payload::Empty => None,
        };
        match out {
            Some(o) => {
                let keeps_slot = !matches!(o, Output::Control { reply: None, .. });
                if keeps_slot {
                    let _ = pool.set_owner(slot, Owner::Upper);
                } else {
                    let _ = pool.free(slot);
                }
                self.out = Some(o);
            }
            None => {
                let _ = pool.free(slot);
            }
        }
    }
}
