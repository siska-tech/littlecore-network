//! A borrowed HCI port over TinyCYW43's Bluetooth slots.
//!
//! The runner delivers each received HCI packet in a frame-pool slot of
//! class `BtRx` ([`Output::Hci`]); the port keeps only the slot handles, in
//! a fixed queue, and lends the bytes to the host in place. Commands and
//! ACL data are built by the host directly in a `BtTx` slot at
//! [`HCI_OFFSET`] and queued to the runner, which frees the slot once the
//! controller has the packet. Nothing is copied on either path.
//!
//! The port is executor-independent: it is a plain struct that the driver
//! loop feeds ([`HciPort::on_output`]) and the host borrows together with
//! the runner and the pool ([`HciPort::bind`]). With the `tinyble` feature
//! the bound port implements [`tinyble::io::Hci`].
//!
//! Lifecycle rules:
//! - Until [`Output::BtReady`] and after [`Output::BtFailed`] the port is
//!   *down*: sends fail with [`PortError::Down`], received packets are
//!   dropped (their slots freed).
//! - [`HciPort::reset`] (controller or pool reset) drops every queued
//!   handle and bumps the generation, so a packet received before the reset
//!   can never be delivered after it. Handles are also checked against the
//!   pool, so a slot recycled behind the port's back is skipped, not read.
//! - The RX queue is bounded. It never needs to be larger than the pool's
//!   `BtRx` capacity; if it is smaller, an overflowing packet is dropped and
//!   counted, the oldest packets are kept.

#![no_std]
#![forbid(unsafe_code)]

use tinycyw43::bt::Kind;
use tinycyw43::pool::{Class, FramePool, Handle};
use tinycyw43::runner::{HCI_OFFSET, Output, Runner, SendError};

/// Port failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortError {
    /// No `BtTx` slot or the runner's queue is full: retry later.
    Busy,
    /// The packet does not fit a slot.
    TooLong,
    /// Bluetooth is not running.
    Down,
}

/// Counters (saturating).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortStats {
    /// Packets queued to the runner.
    pub sent: u32,
    /// Packets lent to the host.
    pub received: u32,
    /// Received packets dropped: queue full or port down.
    pub dropped: u32,
    /// Queued handles found stale (slot recycled by a reset).
    pub stale: u32,
    /// Sends refused for lack of a slot or queue space.
    pub busy: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rx {
    slot: Handle,
    kind: Kind,
    len: u16,
}

/// The port: a fixed queue of received-packet handles.
#[derive(Debug)]
pub struct HciPort<const Q: usize> {
    q: [Option<Rx>; Q],
    head: usize,
    count: usize,
    up: bool,
    generation: u16,
    /// Counters.
    pub stats: PortStats,
}

impl<const Q: usize> Default for HciPort<Q> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const Q: usize> HciPort<Q> {
    /// A port that is down until [`Output::BtReady`].
    pub const fn new() -> Self {
        Self { q: [None; Q], head: 0, count: 0, up: false, generation: 0, stats: PortStats { sent: 0, received: 0, dropped: 0, stale: 0, busy: 0 } }
    }

    /// Whether Bluetooth is up.
    pub fn is_up(&self) -> bool {
        self.up
    }

    /// Reset generation (bumped by every reset or failure).
    pub fn generation(&self) -> u16 {
        self.generation
    }

    /// Packets waiting.
    pub fn pending(&self) -> usize {
        self.count
    }

    /// Feeds a runner output. Returns `true` if the port consumed it
    /// (`Hci`, `BtReady`, `BtFailed`); other outputs are the caller's.
    pub fn on_output<const N: usize>(&mut self, out: &Output, pool: &mut FramePool<'_, N>) -> bool {
        match *out {
            Output::Hci { slot, kind, len } => {
                if !self.up || self.count == Q {
                    self.stats.dropped = self.stats.dropped.saturating_add(1);
                    let _ = pool.free(slot);
                    return true;
                }
                let at = (self.head + self.count) % Q;
                if let Some(e) = self.q.get_mut(at) {
                    *e = Some(Rx { slot, kind, len });
                    self.count += 1;
                }
                true
            }
            Output::BtReady => {
                self.up = true;
                true
            }
            Output::BtFailed(tinycyw43::runner::BtFault::NotAwake) => {
                // Transient BT wake timeout: runner keeps BT up and retries.
                true
            }
            Output::BtFailed(_) => {
                self.reset(pool);
                true
            }
            _ => false,
        }
    }

    /// Drops every queued packet (freeing live slots) and goes down; call
    /// on controller reset, before or after `FramePool::reset`.
    pub fn reset<const N: usize>(&mut self, pool: &mut FramePool<'_, N>) {
        while let Some(rx) = self.pop() {
            let _ = pool.free(rx.slot);
        }
        self.up = false;
        self.head = 0;
        self.generation = self.generation.wrapping_add(1);
    }

    fn pop(&mut self) -> Option<Rx> {
        if self.count == 0 {
            return None;
        }
        let e = self.q.get_mut(self.head)?.take();
        self.head = (self.head + 1) % Q;
        self.count -= 1;
        e
    }

    /// Next live packet (skipping handles a pool reset made stale).
    fn next_live<const N: usize>(&mut self, pool: &FramePool<'_, N>) -> Option<Rx> {
        while let Some(rx) = self.pop() {
            if pool.is_live(rx.slot) {
                return Some(rx);
            }
            self.stats.stale = self.stats.stale.saturating_add(1);
        }
        None
    }

    /// Builds a packet of `kind` in a fresh `BtTx` slot and queues it.
    /// `build` returns the length, or `None` to abandon (slot freed).
    /// Returns `Ok(false)` when abandoned.
    pub fn send<const N: usize>(&mut self, runner: &mut Runner<'_>, pool: &mut FramePool<'_, N>, kind: Kind, build: impl FnOnce(&mut [u8]) -> Option<usize>) -> Result<bool, PortError> {
        if !self.up || !runner.bt_ready() {
            return Err(PortError::Down);
        }
        let Ok(h) = pool.alloc(Class::BtTx) else {
            self.stats.busy = self.stats.busy.saturating_add(1);
            return Err(PortError::Busy);
        };
        let n = match pool.bytes_mut(h).ok().and_then(|b| b.get_mut(HCI_OFFSET..)) {
            Some(buf) => build(buf),
            None => None,
        };
        self.queue(runner, pool, h, kind, n)
    }

    fn queue<const N: usize>(&mut self, runner: &mut Runner<'_>, pool: &mut FramePool<'_, N>, h: Handle, kind: Kind, n: Option<usize>) -> Result<bool, PortError> {
        let Some(n) = n else {
            let _ = pool.free(h);
            return Ok(false);
        };
        match runner.send_hci(pool, h, kind, n) {
            Ok(()) => {
                self.stats.sent = self.stats.sent.saturating_add(1);
                Ok(true)
            }
            Err(e) => {
                let _ = pool.free(h);
                Err(match e {
                    SendError::TooLong => PortError::TooLong,
                    SendError::NotReady => PortError::Down,
                    _ => {
                        self.stats.busy = self.stats.busy.saturating_add(1);
                        PortError::Busy
                    }
                })
            }
        }
    }

    /// Lends the next received packet to `handle`, then frees its slot.
    pub fn receive<const N: usize, R>(&mut self, pool: &mut FramePool<'_, N>, handle: impl FnOnce(Kind, &[u8]) -> R) -> Option<R> {
        let rx = self.next_live(pool)?;
        let r = pool.bytes(rx.slot).ok().and_then(|b| b.get(HCI_OFFSET..HCI_OFFSET + rx.len as usize)).map(|p| handle(rx.kind, p));
        let _ = pool.free(rx.slot);
        self.stats.received = self.stats.received.saturating_add(1);
        r
    }

    /// Lends the next received packet and a `BtTx` slot at once; `handle`
    /// returns `Some((kind, len))` to send the reply. Without a free TX
    /// slot the packet is still delivered with an empty TX buffer, and a
    /// reply then fails with [`PortError::Busy`].
    pub fn exchange<const N: usize>(&mut self, runner: &mut Runner<'_>, pool: &mut FramePool<'_, N>, handle: impl FnOnce(Kind, &[u8], &mut [u8]) -> Option<(Kind, usize)>) -> Option<Result<bool, PortError>> {
        let rx = self.next_live(pool)?;
        self.stats.received = self.stats.received.saturating_add(1);
        let tx = if self.up && runner.bt_ready() { pool.alloc(Class::BtTx).ok() } else { None };
        let end = HCI_OFFSET + rx.len as usize;
        let reply = match tx {
            Some(t) => match pool.pair(rx.slot, t) {
                Ok((src, dst)) => match (src.get(HCI_OFFSET..end), dst.get_mut(HCI_OFFSET..)) {
                    (Some(p), Some(b)) => handle(rx.kind, p, b),
                    _ => None,
                },
                Err(_) => None,
            },
            None => pool.bytes(rx.slot).ok().and_then(|b| b.get(HCI_OFFSET..end)).and_then(|p| handle(rx.kind, p, &mut [])),
        };
        let _ = pool.free(rx.slot);
        Some(match (tx, reply) {
            (Some(t), Some((kind, n))) => self.queue(runner, pool, t, kind, Some(n)),
            (Some(t), None) => {
                let _ = pool.free(t);
                Ok(false)
            }
            (None, Some(_)) => {
                if self.up && runner.bt_ready() {
                    self.stats.busy = self.stats.busy.saturating_add(1);
                    Err(PortError::Busy)
                } else {
                    Err(PortError::Down)
                }
            }
            (None, None) => Ok(false),
        })
    }

    /// Binds the port to the runner and pool for one host call sequence.
    pub fn bind<'p, 'a, 'm, const N: usize>(&'p mut self, runner: &'p mut Runner<'a>, pool: &'p mut FramePool<'m, N>) -> Bound<'p, 'a, 'm, Q, N> {
        Bound { port: self, runner, pool }
    }
}

/// A port bound to its runner and pool (implements TinyBLE's `Hci`).
pub struct Bound<'p, 'a, 'm, const Q: usize, const N: usize> {
    /// The port.
    pub port: &'p mut HciPort<Q>,
    /// The runner.
    pub runner: &'p mut Runner<'a>,
    /// The pool.
    pub pool: &'p mut FramePool<'m, N>,
}

#[cfg(feature = "tinyble")]
mod tinyble_impl {
    use super::{Bound, Kind, PortError};
    use tinyble::hci::Kind as BleKind;
    use tinyble::io::{Hci, IoError};

    fn to_cyw(k: BleKind) -> Kind {
        match k {
            BleKind::Command => Kind::Command,
            BleKind::Acl => Kind::Acl,
            BleKind::Sco => Kind::Sco,
            BleKind::Event => Kind::Event,
            BleKind::Iso => Kind::Iso,
        }
    }

    fn to_ble(k: Kind) -> BleKind {
        match k {
            Kind::Command => BleKind::Command,
            Kind::Acl => BleKind::Acl,
            Kind::Sco => BleKind::Sco,
            Kind::Event => BleKind::Event,
            Kind::Iso => BleKind::Iso,
        }
    }

    fn io(e: PortError) -> IoError {
        match e {
            PortError::Busy => IoError::Busy,
            PortError::TooLong => IoError::TooLong,
            PortError::Down => IoError::Down,
        }
    }

    impl<const Q: usize, const N: usize> Hci for Bound<'_, '_, '_, Q, N> {
        fn send(&mut self, kind: BleKind, build: impl FnOnce(&mut [u8]) -> Option<usize>) -> Result<bool, IoError> {
            self.port.send(self.runner, self.pool, to_cyw(kind), build).map_err(io)
        }

        fn receive<R>(&mut self, handle: impl FnOnce(BleKind, &[u8]) -> R) -> Option<R> {
            self.port.receive(self.pool, |k, p| handle(to_ble(k), p))
        }

        fn exchange(&mut self, handle: impl FnOnce(BleKind, &[u8], &mut [u8]) -> Option<(BleKind, usize)>) -> Option<Result<bool, IoError>> {
            self.port.exchange(self.runner, self.pool, |k, p, tx| handle(to_ble(k), p, tx).map(|(k, n)| (to_cyw(k), n))).map(|r| r.map_err(io))
        }
    }
}
