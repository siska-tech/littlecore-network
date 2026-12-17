//! Zero-copy glue between TinyCYW43's Wi-Fi data path and a
//! LittleCore-Network stack.
//!
//! LittleCore-Network's `littlecore_stack::Stack` is synchronous and owns no frame
//! buffers: `receive(now, frame, tx)` takes one received frame and may
//! write one reply, `transmit(now, rng, tx)` fills one frame. Both map onto
//! frame-pool slots directly:
//!
//! - a received frame is borrowed in place from its `WifiRx` slot
//!   ([`Output::Data`]); a reply (ARP, ICMP echo, TCP ACK/RST) is written
//!   into a fresh `WifiTx` slot at [`ETH_TX_OFFSET`] at the same time
//!   ([`FramePool::pair`]), then queued to the runner;
//! - outgoing frames are built in a `WifiTx` slot and queued.
//!
//! No frame is copied between the driver and the stack. When no `WifiTx`
//! slot is free the received frame is still delivered (with an empty reply
//! buffer, so the stack drops the reply and its protocol retries), and
//! [`NetPort::transmit`] stops early: Wi-Fi back-pressure never blocks
//! reception or the control path.
//!
//! The core functions take closures, so any stack with this shape can be
//! used; [`stack`] adds the `littlecore_stack::Stack` calls (feature `littlecore_stack`).

#![no_std]
#![forbid(unsafe_code)]

use tinycyw43::pool::{Class, FramePool};
use tinycyw43::runner::{Output, Runner};
use tinycyw43::sdpcm::ETH_TX_OFFSET;

/// Largest Ethernet frame (without FCS).
pub const ETH_MAX: usize = 1514;

/// Counters (saturating).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetStats {
    /// Frames delivered to the stack.
    pub rx: u32,
    /// Frames queued to the runner (replies included).
    pub tx: u32,
    /// Replies lost for lack of a `WifiTx` slot or queue space.
    pub reply_dropped: u32,
    /// Transmissions refused by the runner (queue full); the frame is lost
    /// and the protocol above retries.
    pub tx_refused: u32,
}

/// The glue state (counters only: frames live in the pool).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetPort {
    /// Counters.
    pub stats: NetStats,
}

impl NetPort {
    /// A port.
    pub const fn new() -> Self {
        Self { stats: NetStats { rx: 0, tx: 0, reply_dropped: 0, tx_refused: 0 } }
    }

    /// Feeds a runner output. For [`Output::Data`] the frame is lent to
    /// `ingest(frame, reply_buf)`, which returns the reply length; the RX
    /// slot is freed afterwards. Returns `false` for other outputs.
    pub fn on_output<const N: usize>(&mut self, out: &Output, runner: &mut Runner<'_>, pool: &mut FramePool<'_, N>, ingest: impl FnOnce(&[u8], &mut [u8]) -> Option<usize>) -> bool {
        let Output::Data { slot, range } = out else { return false };
        let (slot, range) = (*slot, range.clone());
        self.stats.rx = self.stats.rx.saturating_add(1);
        let tx = pool.alloc(Class::WifiTx).ok();
        let reply = match tx {
            Some(t) => match pool.pair(slot, t) {
                Ok((src, dst)) => {
                    let end = dst.len().min(ETH_TX_OFFSET + ETH_MAX);
                    match (src.get(range.clone()), dst.get_mut(ETH_TX_OFFSET..end)) {
                        (Some(frame), Some(buf)) => ingest(frame, buf),
                        (Some(frame), None) => ingest(frame, &mut []),
                        _ => None,
                    }
                }
                Err(_) => None,
            },
            None => match pool.bytes(slot).ok().and_then(|b| b.get(range)) {
                Some(frame) => ingest(frame, &mut []),
                None => None,
            },
        };
        let _ = pool.free(slot);
        match (tx, reply) {
            (Some(t), Some(n)) => {
                self.queue(runner, pool, t, n, true);
            }
            (Some(t), None) => {
                let _ = pool.free(t);
            }
            (None, Some(_)) => self.stats.reply_dropped = self.stats.reply_dropped.saturating_add(1),
            (None, None) => {}
        }
        true
    }

    fn queue<const N: usize>(&mut self, runner: &mut Runner<'_>, pool: &mut FramePool<'_, N>, t: tinycyw43::pool::Handle, n: usize, reply: bool) -> bool {
        match runner.send(pool, t, n) {
            Ok(()) => {
                self.stats.tx = self.stats.tx.saturating_add(1);
                true
            }
            Err(_) => {
                let _ = pool.free(t);
                if reply {
                    self.stats.reply_dropped = self.stats.reply_dropped.saturating_add(1);
                } else {
                    self.stats.tx_refused = self.stats.tx_refused.saturating_add(1);
                }
                false
            }
        }
    }

    /// Lets the stack fill up to `max` frames (`fill(buf)` returns the
    /// frame length, or `None` when it has nothing to send). Stops at the
    /// first missing slot or refused queue entry. Returns the frames queued.
    pub fn transmit<const N: usize>(&mut self, runner: &mut Runner<'_>, pool: &mut FramePool<'_, N>, max: usize, mut fill: impl FnMut(&mut [u8]) -> Option<usize>) -> usize {
        let mut sent = 0;
        while sent < max {
            let Ok(t) = pool.alloc(Class::WifiTx) else { break };
            let n = pool
                .bytes_mut(t)
                .ok()
                .and_then(|b| {
                    let end = b.len().min(ETH_TX_OFFSET + ETH_MAX);
                    b.get_mut(ETH_TX_OFFSET..end)
                })
                .and_then(&mut fill);
            let Some(n) = n else {
                let _ = pool.free(t);
                break;
            };
            if !self.queue(runner, pool, t, n, false) {
                break;
            }
            sent += 1;
        }
        sent
    }
}

/// `littlecore_stack::Stack` helpers.
#[cfg(feature = "littlecore-stack")]
pub mod stack {
    use super::{FramePool, NetPort, Output, Runner};
    use littlecore_rng::QualifiedRng;
    use littlecore_stack::Stack;

    /// The stack's millisecond clock from the driver's microsecond clock
    /// (wrapping, as `littlecore_net::Instant` is).
    pub fn now(t: tinycyw43::time::Instant) -> littlecore_net::Instant {
        littlecore_net::Instant((t.0 / 1000) as u32)
    }

    /// [`NetPort::on_output`] into `stack.receive`.
    #[allow(clippy::too_many_arguments)]
    pub fn receive<const N: usize, const T: usize, const U: usize, const A: usize, const D: usize>(port: &mut NetPort, out: &Output, runner: &mut Runner<'_>, pool: &mut FramePool<'_, N>, stack: &mut Stack<'_, T, U, A, D>, now: littlecore_net::Instant) -> bool {
        port.on_output(out, runner, pool, |frame, tx| stack.receive(now, frame, tx))
    }

    /// [`NetPort::transmit`] from `stack.transmit` (up to `max` frames).
    pub fn transmit<const N: usize, const T: usize, const U: usize, const A: usize, const D: usize, R: QualifiedRng>(port: &mut NetPort, runner: &mut Runner<'_>, pool: &mut FramePool<'_, N>, stack: &mut Stack<'_, T, U, A, D>, now: littlecore_net::Instant, rng: &mut R, max: usize) -> usize {
        port.transmit(runner, pool, max, |buf| stack.transmit(now, rng, buf))
    }
}
