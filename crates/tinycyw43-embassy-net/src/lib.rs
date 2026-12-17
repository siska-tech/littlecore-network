//! [`embassy_net_driver::Driver`] (0.2) over TinyCYW43's Wi-Fi data path,
//! so embassy-net runs on the TinyCYW43 driver core.
//!
//! A `TxToken` lends a `WifiTx` pool slot at [`ETH_TX_OFFSET`] and queues it
//! to the runner: transmission is zero-copy. An `RxToken` copies the
//! received frame once, from its `WifiRx` slot into a single 1514-byte
//! scratch buffer, and frees the slot before the stack sees the frame.
//!
//! Why one copy on receive: smoltcp consumes the TX token *inside* the RX
//! token closure (a reply is built while the request is borrowed). Both
//! buffers live in the same pool behind one `RefCell`, so lending the RX
//! slot across that nested call would need two simultaneous mutable
//! borrows of the cell, which safe Rust cannot express; Embassy avoids it
//! with `unsafe` inside `zerocopy_channel`. This crate stays free of
//! `unsafe`, and pays one RX copy. (The LittleCore-Network glue has no
//! copy: its stack takes the frame and the reply buffer in one call.)
//! Embassy cyw43 copies once in each direction and keeps a channel of
//! 1514-byte buffers per direction.
//!
//! [`Shared`] keeps the runner, the pool, a fixed queue of received-frame
//! handles and the wakers in a `RefCell`: the driver loop and embassy-net
//! must run on the same executor (the normal Pico W setup), and the cell is
//! never borrowed across an `.await`. Like Embassy's channel driver,
//! `receive` only yields when a TX slot is also free (embassy-net may answer
//! from inside the RX token); otherwise it registers its waker and returns
//! `None` until a transmission completes.

#![no_std]
#![forbid(unsafe_code)]

use core::cell::RefCell;
use core::ops::Range;
use core::task::{Context, Waker};

use embassy_net_driver::{Capabilities, Driver, HardwareAddress, LinkState, RxToken, TxToken};
use tinycyw43::gspi::Op;
use tinycyw43::pool::{Class, FramePool, Handle};
use tinycyw43::runner::{Action, Output, Runner};
use tinycyw43::sdpcm::ETH_TX_OFFSET;
use tinycyw43::time::Instant;

/// Ethernet MTU handed to embassy-net (frame without FCS).
pub const MTU: usize = 1514;

/// Counters (saturating).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EthStats {
    /// Frames lent to the stack.
    pub rx: u32,
    /// Frames queued to the runner.
    pub tx: u32,
    /// Received frames dropped (queue full or token dropped unused).
    pub rx_dropped: u32,
    /// Frames the runner refused (queue full).
    pub tx_refused: u32,
}

/// What the driver loop does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// More work: step again.
    Again,
    /// Sleep until this time or until a waker fires.
    Idle(Instant),
    /// The transport failed.
    Failed,
}

#[derive(Default)]
struct Slot(Option<Waker>);

impl Slot {
    fn register(&mut self, w: &Waker) {
        match &self.0 {
            Some(old) if old.will_wake(w) => {}
            _ => self.0 = Some(w.clone()),
        }
    }
    fn wake(&mut self) {
        if let Some(w) = self.0.take() {
            w.wake();
        }
    }
}

/// The shared parts.
pub struct Parts<'a, 'm, const N: usize, const Q: usize> {
    /// The runner.
    pub runner: Runner<'a>,
    /// The pool.
    pub pool: FramePool<'m, N>,
    /// Counters.
    pub stats: EthStats,
    rxq: [Option<(Handle, Range<usize>)>; Q],
    head: usize,
    count: usize,
    link: LinkState,
    mac: [u8; 6],
    rx_waker: Slot,
    link_waker: Slot,
    driver_waker: Slot,
    work: bool,
}

impl<const N: usize, const Q: usize> Parts<'_, '_, N, Q> {
    /// Sets the link state (from the caller's `LinkTracker`) and wakes the
    /// stack.
    pub fn set_link(&mut self, up: bool) {
        self.link = if up { LinkState::Up } else { LinkState::Down };
        self.link_waker.wake();
        if !up {
            // Frames from the old association are not delivered.
            while let Some((h, _)) = self.pop() {
                let _ = self.pool.free(h);
            }
        }
    }

    /// Sets the hardware address (from the init procedure).
    pub fn set_mac(&mut self, mac: [u8; 6]) {
        self.mac = mac;
    }

    fn pop_live(&mut self) -> Option<(Handle, Range<usize>)> {
        while let Some((h, r)) = self.pop() {
            if self.pool.is_live(h) {
                return Some((h, r));
            }
            self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
        }
        None
    }

    fn pop(&mut self) -> Option<(Handle, Range<usize>)> {
        if self.count == 0 {
            return None;
        }
        let e = self.rxq.get_mut(self.head)?.take();
        self.head = (self.head + 1) % Q;
        self.count -= 1;
        e
    }
}

/// Runner, pool and queue shared by the driver loop and the stack.
pub struct Shared<'a, 'm, const N: usize, const Q: usize> {
    cell: RefCell<Parts<'a, 'm, N, Q>>,
    scratch: RefCell<[u8; MTU]>,
}

impl<'a, 'm, const N: usize, const Q: usize> Shared<'a, 'm, N, Q> {
    /// Wraps a runner and its pool.
    pub fn new(runner: Runner<'a>, pool: FramePool<'m, N>) -> Self {
        Self {
            cell: RefCell::new(Parts {
                runner,
                pool,
                stats: EthStats::default(),
                rxq: [const { None }; Q],
                head: 0,
                count: 0,
                link: LinkState::Down,
                mac: [0; 6],
                rx_waker: Slot::default(),
                link_waker: Slot::default(),
                driver_waker: Slot::default(),
                work: false,
            }),
            scratch: RefCell::new([0; MTU]),
        }
    }

    /// Runs `f` on the parts (control procedures, link updates). Must not
    /// be nested inside another call on the same `Shared`.
    pub fn with<R>(&self, f: impl FnOnce(&mut Parts<'a, 'm, N, Q>) -> R) -> R {
        f(&mut self.cell.borrow_mut())
    }

    /// The embassy-net driver.
    pub fn device(&self) -> Device<'_, 'a, 'm, N, Q> {
        Device { shared: self }
    }

    /// One driver round: `exec` runs a bus operation; outputs other than
    /// data frames go to `other` (events, ioctl replies, HCI).
    pub fn step(&self, now: Instant, exec: impl FnOnce(Op, &mut FramePool<'m, N>) -> Result<u32, ()>, other: impl FnOnce(Output, &mut Parts<'a, 'm, N, Q>)) -> Step {
        self.with(|p| {
            p.work = false;
            match p.runner.poll(now, &mut p.pool) {
                Action::Op(op) => {
                    let r = match exec(op, &mut p.pool) {
                        Ok(v) => {
                            p.runner.resume(v, &mut p.pool);
                            Step::Again
                        }
                        Err(()) => {
                            p.runner.transport_failed();
                            Step::Failed
                        }
                    };
                    // A finished transmission frees a TX slot: RX may go on.
                    p.rx_waker.wake();
                    r
                }
                Action::Out(Output::Data { slot, range }) => {
                    if p.link == LinkState::Down || p.count == Q {
                        p.stats.rx_dropped = p.stats.rx_dropped.saturating_add(1);
                        let _ = p.pool.free(slot);
                    } else {
                        let at = (p.head + p.count) % Q;
                        if let Some(e) = p.rxq.get_mut(at) {
                            *e = Some((slot, range));
                            p.count += 1;
                        }
                        p.rx_waker.wake();
                    }
                    Step::Again
                }
                Action::Out(o) => {
                    other(o, p);
                    Step::Again
                }
                Action::Idle(t) => Step::Idle(t),
            }
        })
    }

    /// Whether the stack queued a frame since the last step (the driver
    /// loop should not sleep). Registers `waker` otherwise.
    pub fn poll_work(&self, waker: &Waker) -> bool {
        self.with(|p| {
            if p.work {
                true
            } else {
                p.driver_waker.register(waker);
                false
            }
        })
    }
}

/// The driver handed to `embassy_net::new`.
pub struct Device<'s, 'a, 'm, const N: usize, const Q: usize> {
    shared: &'s Shared<'a, 'm, N, Q>,
}

/// A received frame, in its pool slot.
pub struct Rx<'s, 'a, 'm, const N: usize, const Q: usize> {
    shared: &'s Shared<'a, 'm, N, Q>,
    slot: Option<(Handle, Range<usize>)>,
}

/// A transmit slot.
pub struct Tx<'s, 'a, 'm, const N: usize, const Q: usize> {
    shared: &'s Shared<'a, 'm, N, Q>,
    slot: Option<Handle>,
}

impl<const N: usize, const Q: usize> RxToken for Rx<'_, '_, '_, N, Q> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, f: F) -> R {
        let Ok(mut scratch) = self.shared.scratch.try_borrow_mut() else {
            if let Some((h, _)) = self.slot.take() {
                self.shared.with(|p| {
                    p.stats.rx_dropped = p.stats.rx_dropped.saturating_add(1);
                    let _ = p.pool.free(h);
                });
            }
            return f(&mut []);
        };
        let Some((h, range)) = self.slot.take() else { return f(&mut []) };
        let n = self.shared.with(|p| {
            p.stats.rx = p.stats.rx.saturating_add(1);
            let n = match (p.pool.bytes(h).ok().and_then(|b| b.get(range)), scratch.len()) {
                (Some(frame), cap) if frame.len() <= cap => {
                    if let Some(d) = scratch.get_mut(..frame.len()) {
                        d.copy_from_slice(frame);
                    }
                    frame.len()
                }
                _ => 0,
            };
            let _ = p.pool.free(h);
            n
        });
        // The cell is released: the stack may use a TX token inside `f`.
        f(scratch.get_mut(..n).unwrap_or(&mut []))
    }
}

impl<const N: usize, const Q: usize> Drop for Rx<'_, '_, '_, N, Q> {
    fn drop(&mut self) {
        if let Some((h, _)) = self.slot.take() {
            self.shared.with(|p| {
                p.stats.rx_dropped = p.stats.rx_dropped.saturating_add(1);
                let _ = p.pool.free(h);
            });
        }
    }
}

impl<const N: usize, const Q: usize> TxToken for Tx<'_, '_, '_, N, Q> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, len: usize, f: F) -> R {
        let Some(h) = self.slot.take() else { return f(&mut []) };
        self.shared.with(|p| {
            let len = len.min(MTU);
            let r = match p.pool.bytes_mut(h).ok().and_then(|b| b.get_mut(ETH_TX_OFFSET..ETH_TX_OFFSET + len)) {
                Some(buf) => f(buf),
                None => f(&mut []),
            };
            match p.runner.send(&mut p.pool, h, len) {
                Ok(()) => {
                    p.stats.tx = p.stats.tx.saturating_add(1);
                    p.work = true;
                    p.driver_waker.wake();
                }
                Err(_) => {
                    p.stats.tx_refused = p.stats.tx_refused.saturating_add(1);
                    let _ = p.pool.free(h);
                    p.rx_waker.wake();
                }
            }
            r
        })
    }
}

impl<const N: usize, const Q: usize> Drop for Tx<'_, '_, '_, N, Q> {
    fn drop(&mut self) {
        if let Some(h) = self.slot.take() {
            self.shared.with(|p| {
                let _ = p.pool.free(h);
                p.rx_waker.wake();
            });
        }
    }
}

impl<'s, 'a, 'm, const N: usize, const Q: usize> Driver for Device<'s, 'a, 'm, N, Q> {
    type RxToken<'t>
        = Rx<'s, 'a, 'm, N, Q>
    where
        Self: 't;
    type TxToken<'t>
        = Tx<'s, 'a, 'm, N, Q>
    where
        Self: 't;

    fn receive(&mut self, cx: &mut Context<'_>) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let shared = self.shared;
        shared.with(|p| {
            let Some(rx) = p.pop_live() else {
                p.rx_waker.register(cx.waker());
                return None;
            };
            let Ok(t) = p.pool.alloc(Class::WifiTx) else {
                // Put the live RX entry back at the head so it is not lost.
                p.head = (p.head + Q - 1) % Q;
                if let Some(e) = p.rxq.get_mut(p.head) {
                    *e = Some(rx);
                    p.count += 1;
                }
                p.rx_waker.register(cx.waker());
                return None;
            };
            Some((Rx { shared, slot: Some(rx) }, Tx { shared, slot: Some(t) }))
        })
    }

    fn transmit(&mut self, cx: &mut Context<'_>) -> Option<Self::TxToken<'_>> {
        let shared = self.shared;
        shared.with(|p| match p.pool.alloc(Class::WifiTx) {
            Ok(t) => Some(Tx { shared, slot: Some(t) }),
            Err(_) => {
                p.rx_waker.register(cx.waker());
                None
            }
        })
    }

    fn link_state(&mut self, cx: &mut Context<'_>) -> LinkState {
        self.shared.with(|p| {
            p.link_waker.register(cx.waker());
            p.link
        })
    }

    fn capabilities(&self) -> Capabilities {
        let mut c = Capabilities::default();
        c.max_transmission_unit = MTU;
        c.max_burst_size = Some(1);
        c
    }

    fn hardware_address(&self) -> HardwareAddress {
        HardwareAddress::Ethernet(self.shared.with(|p| p.mac))
    }
}
