//! Executes planned gSPI transactions on a [`Hw`] port.
//!
//! Every wait is bounded by a deadline derived from the transfer size. A
//! missed deadline aborts the DMA channel, records "stop requested" in the
//! [`Lease`], and confirms quiescence only once the channel reads idle. If
//! it never does, the engine refuses every further transaction (the lent
//! slot stays owned by the transport, so the core's pool keeps it
//! quarantined across `FramePool::reset`) until [`Engine::try_quiesce`]
//! succeeds — the caller escalates (resets the DMA block) otherwise.

use core::cell::UnsafeCell;

use tinycyw43::adapter::{BlockingBus, Transport, TransportError};
use tinycyw43::gspi::Op;
use tinycyw43::pool::{FramePool, Handle};
use tinycyw43::time::Instant;

use crate::hw::Hw;
use crate::lease::{Lease, State, Ticket};
use crate::plan::{Plan, RxData, TxData, plan};

/// Caller-owned DMA staging: one backplane chunk for firmware bytes that
/// are not word-aligned in flash (or end in a partial word), and the sink
/// word for discarded reads. Borrowed by the [`Engine`] for its lifetime so
/// that it cannot move while a transfer may still reach it.
#[repr(C, align(4))]
#[derive(Debug)]
pub struct DmaArea {
    stage: UnsafeCell<[u32; 16]>,
    sink: UnsafeCell<u32>,
}

impl Default for DmaArea {
    fn default() -> Self {
        Self::new()
    }
}

impl DmaArea {
    /// Zeroed staging (68 bytes).
    pub const fn new() -> Self {
        Self { stage: UnsafeCell::new([0; 16]), sink: UnsafeCell::new(0) }
    }
}

/// Timing bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineConfig {
    /// Fixed part of every transaction deadline.
    pub base_timeout_us: u32,
    /// Per-word part (32 bits at the slowest supported clock, with margin).
    pub ns_per_word: u32,
    /// How long to wait for the channel to read idle after an abort.
    pub stop_timeout_us: u32,
}

impl EngineConfig {
    /// 1 ms + 4 µs per word (8 MHz gSPI equivalent); 100 µs to quiesce.
    pub const DEFAULT: Self = Self { base_timeout_us: 1_000, ns_per_word: 4_000, stop_timeout_us: 100 };
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EngineStats {
    /// Transactions completed.
    pub ops: u32,
    /// Words moved by DMA.
    pub dma_words: u32,
    /// Image chunks staged (unaligned or partial).
    pub staged: u32,
    /// Ops rejected before touching the bus (bad length, alignment, range).
    pub invalid: u32,
    /// Deadlines missed.
    pub timeouts: u32,
    /// Aborts after which the channel did not read idle in time.
    pub unquiesced: u32,
    /// Ops refused because a stop has not been confirmed.
    pub refused: u32,
}

/// Result of [`Engine::stop`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StopReport {
    /// A transfer had been aborted and was still pending quiescence.
    pub was_pending: bool,
    /// No buffer is owned by the DMA engine any more.
    pub quiesced: bool,
}

/// The transport engine.
pub struct Engine<'f, H: Hw> {
    hw: H,
    fw: &'f [u8],
    nvram: &'f [u8],
    area: &'f mut DmaArea,
    lease: Lease,
    cfg: EngineConfig,
    status: u32,
    /// Counters.
    pub stats: EngineStats,
}

/// A DMA source: pointer or internal staging area, words, lent slot.
enum Src {
    None,
    Ptr(*const u32, u32, Option<Handle>),
    Stage(u32),
}

enum Dst {
    None,
    Value,
    Mem(*mut u32, u32, Option<Handle>),
    Sink(u32),
}

impl<'f, H: Hw> Engine<'f, H> {
    /// An engine over `hw`, streaming the Wi-Fi firmware and NVRAM images
    /// in place (flash / XIP).
    pub fn new(hw: H, fw: &'f [u8], nvram: &'f [u8], area: &'f mut DmaArea, cfg: EngineConfig) -> Self {
        Self { hw, fw, nvram, area, lease: Lease::new(), cfg, status: 0, stats: EngineStats::default() }
    }

    /// The port.
    pub fn hw(&mut self) -> &mut H {
        &mut self.hw
    }

    /// The DMA lease.
    pub fn lease(&self) -> &Lease {
        &self.lease
    }

    /// The gSPI status word of the last transaction.
    pub fn last_status(&self) -> u32 {
        self.status
    }

    /// Whether no buffer is owned by the DMA engine.
    pub fn quiesced(&self) -> bool {
        self.lease.is_idle()
    }

    /// The chip's host-wake event.
    pub fn event(&self) -> bool {
        self.hw.event()
    }

    /// Clears the host-wake event.
    pub fn clear_event(&mut self) {
        self.hw.clear_event();
    }

    /// Confirms quiescence if a stop is pending and the channel reads idle.
    pub fn try_quiesce(&mut self) -> bool {
        match self.lease.state() {
            State::Idle => true,
            State::StopRequested { .. } if !self.hw.dma_busy() => {
                let _ = self.lease.confirm_quiesced();
                true
            }
            _ => false,
        }
    }

    /// STOP: halts the state machine, releases CS and reports whether the
    /// DMA engine still owns a buffer (bounded wait).
    pub fn stop(&mut self) -> StopReport {
        self.hw.run(false);
        self.hw.select(false);
        let was_pending = !self.lease.is_idle();
        if was_pending {
            self.hw.dma_abort();
            self.lease.request_stop();
            let end = self.hw.now_us().saturating_add(self.cfg.stop_timeout_us as u64);
            while !self.try_quiesce() && self.hw.now_us() < end {}
        }
        StopReport { was_pending, quiesced: self.try_quiesce() }
    }

    fn deadline(&self, p: &Plan) -> u64 {
        let words = (p.tx_words() + p.rx_data_words() + 1) as u64;
        self.hw.now_us().saturating_add(self.cfg.base_timeout_us as u64).saturating_add(words * self.cfg.ns_per_word as u64 / 1000)
    }

    fn invalid(&mut self) -> TransportError {
        self.stats.invalid = self.stats.invalid.saturating_add(1);
        TransportError
    }

    /// Abort path: request the stop, wait (bounded) for quiescence, release
    /// the bus.
    fn abort(&mut self) -> TransportError {
        self.stats.timeouts = self.stats.timeouts.saturating_add(1);
        self.hw.dma_abort();
        self.lease.request_stop();
        let end = self.hw.now_us().saturating_add(self.cfg.stop_timeout_us as u64);
        while !self.try_quiesce() && self.hw.now_us() < end {}
        if !self.lease.is_idle() {
            self.stats.unquiesced = self.stats.unquiesced.saturating_add(1);
        }
        self.hw.run(false);
        self.hw.select(false);
        TransportError
    }

    fn wait_dma(&mut self, t: Ticket, words: u32, deadline: u64) -> Result<(), TransportError> {
        while self.hw.dma_busy() {
            if self.hw.now_us() >= deadline {
                return Err(self.abort());
            }
        }
        match self.lease.complete(t) {
            Ok(_) => {
                self.stats.dma_words = self.stats.dma_words.saturating_add(words);
                Ok(())
            }
            Err(_) => Err(self.abort()),
        }
    }

    fn pull(&mut self, deadline: u64) -> Result<u32, TransportError> {
        loop {
            if let Some(w) = self.hw.pull() {
                return Ok(w);
            }
            if self.hw.now_us() >= deadline {
                return Err(self.abort());
            }
        }
    }

    /// Source of the outgoing data.
    fn source(&mut self, tx: TxData, mem: Option<&mut [u8]>, slot: Option<Handle>) -> Result<Src, TransportError> {
        match tx {
            TxData::None => Ok(Src::None),
            TxData::Slot { offset, bytes } => {
                let b = mem.and_then(|m| m.get(offset as usize..offset as usize + bytes as usize)).ok_or_else(|| self.invalid())?;
                if !(b.as_ptr() as usize).is_multiple_of(4) {
                    return Err(self.invalid());
                }
                Ok(Src::Ptr(b.as_ptr().cast::<u32>(), bytes as u32 / 4, slot))
            }
            TxData::Image { firmware, offset, bytes } => {
                let img = if firmware { self.fw } else { self.nvram };
                let (start, n) = (offset as usize, bytes as usize);
                // Bytes past the end read as zero up to the next word.
                if start > img.len() || start + n > img.len().next_multiple_of(4) {
                    return Err(self.invalid());
                }
                let words = n.div_ceil(4) as u32;
                let avail = img.get(start..).unwrap_or(&[]);
                if avail.len() >= n && n % 4 == 0 && (avail.as_ptr() as usize).is_multiple_of(4) {
                    return Ok(Src::Ptr(avail.as_ptr().cast::<u32>(), words, None));
                }
                let stage = self.area.stage.get_mut();
                *stage = [0; 16];
                for (i, &b) in avail.iter().take(n).enumerate() {
                    if let Some(w) = stage.get_mut(i / 4) {
                        *w |= (b as u32) << (8 * (i % 4));
                    }
                }
                self.stats.staged = self.stats.staged.saturating_add(1);
                Ok(Src::Stage(words))
            }
        }
    }

    fn run(&mut self, op: Op, slot: Option<(Handle, &mut [u8])>) -> Result<u32, TransportError> {
        let p = plan(op).map_err(|_| self.invalid())?;
        if let Some(on) = p.power {
            self.hw.power(on);
            return Ok(0);
        }
        if !self.try_quiesce() {
            self.stats.refused = self.stats.refused.saturating_add(1);
            return Err(TransportError);
        }
        let (h, mut mem) = match slot {
            Some((h, m)) => (Some(h), Some(m)),
            None => (None, None),
        };
        let src = self.source(p.tx, mem.as_deref_mut(), h)?;
        let dst = match p.rx {
            RxData::None => Dst::None,
            RxData::Value => Dst::Value,
            RxData::Slot { offset, bytes } => {
                let b = mem.and_then(|m| m.get_mut(offset as usize..offset as usize + bytes as usize)).ok_or_else(|| self.invalid())?;
                if !(b.as_ptr() as usize).is_multiple_of(4) {
                    return Err(self.invalid());
                }
                Dst::Mem(b.as_mut_ptr().cast::<u32>(), bytes as u32 / 4, h)
            }
            RxData::Discard { words } => Dst::Sink(words as u32),
        };

        let deadline = self.deadline(&p);
        self.hw.prepare(p.write_bits(), p.read_bits());
        self.hw.select(true);
        for &w in p.head.iter().take(p.head_len as usize) {
            if !self.hw.push(w) {
                return Err(self.abort());
            }
        }
        match src {
            Src::Ptr(ptr, words, slot) => {
                let t = self.lease.arm(slot).map_err(|_| self.abort())?;
                // SAFETY: `ptr` is 4-aligned (checked above) and valid for
                // `words * 4` bytes inside the lent slot or `'f` firmware image.
                // `wait_dma` observes idle before return or `abort` leaves the
                // lease in `StopRequested` (slot remains quarantined).
                #[allow(unsafe_code)]
                unsafe {
                    self.hw.dma_to_pio(ptr, words);
                }
                self.hw.run(true);
                self.wait_dma(t, words, deadline)?;
            }
            Src::Stage(words) => {
                let t = self.lease.arm(None).map_err(|_| self.abort())?;
                let ptr = self.area.stage.get().cast::<u32>();
                // SAFETY: `ptr` points into `UnsafeCell<[u32; 16]>` inside `'f`
                // `DmaArea`, 4-aligned and valid for `words <= 16` words. No CPU
                // access to `stage` occurs while DMA is active.
                #[allow(unsafe_code)]
                unsafe {
                    self.hw.dma_to_pio(ptr, words);
                }
                self.hw.run(true);
                self.wait_dma(t, words, deadline)?;
            }
            Src::None => {
                self.hw.run(true);
            }
        }
        for _ in 0..p.skip {
            self.pull(deadline)?;
        }
        let value = match dst {
            Dst::None => 0,
            Dst::Value => self.pull(deadline)?,
            Dst::Mem(ptr, words, slot) => {
                let t = self.lease.arm(slot).map_err(|_| self.abort())?;
                // SAFETY: `ptr` is 4-aligned and valid for `words * 4` bytes in
                // the lent slot; the CPU does not access it until `wait_dma` returns.
                #[allow(unsafe_code)]
                unsafe {
                    self.hw.dma_from_pio(ptr, words, true);
                }
                self.wait_dma(t, words, deadline)?;
                0
            }
            Dst::Sink(words) => {
                let t = self.lease.arm(None).map_err(|_| self.abort())?;
                let ptr = self.area.sink.get();
                // SAFETY: `ptr` points to `UnsafeCell<u32>` inside `'f` `DmaArea`
                // with `incr = false`; no CPU access to `sink` occurs while DMA runs.
                #[allow(unsafe_code)]
                unsafe {
                    self.hw.dma_from_pio(ptr, words, false);
                }
                self.wait_dma(t, words, deadline)?;
                0
            }
        };
        self.status = self.pull(deadline)?;
        // Deassert CS while leaving the PIO SM enabled at `wait 1 pin 0; irq 0`
        // so it can detect WL_HOST_WAKE (DIO high while CS is high), matching
        // pico-sdk / Embassy `cyw43-pio`.
        self.hw.select(false);
        self.stats.ops = self.stats.ops.saturating_add(1);
        Ok(p.fix(value))
    }
}

impl<H: Hw> Transport for Engine<'_, H> {
    fn exec<const N: usize>(&mut self, op: Op, pool: &mut FramePool<'_, N>) -> Result<u32, TransportError> {
        match op.slot() {
            Some(h) => {
                let mem = pool.transport_bytes_mut(h).map_err(|_| self.invalid())?;
                self.run(op, Some((h, mem)))
            }
            None => self.run(op, None),
        }
    }
}

impl<H: Hw> BlockingBus for Engine<'_, H> {
    fn exec(&mut self, op: Op) -> Result<u32, TransportError> {
        if op.slot().is_some() {
            return Err(self.invalid());
        }
        self.run(op, None)
    }

    fn wait_until(&mut self, t: Instant) {
        while self.hw.now_us() < t.0 {}
    }

    fn now(&self) -> Instant {
        Instant(self.hw.now_us())
    }
}
