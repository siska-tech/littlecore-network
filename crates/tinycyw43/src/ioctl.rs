//! The control path: one outstanding ioctl as an explicit state machine.
//!
//! cyw43 0.7.0 keeps the request in an `IoctlState` cell that holds a raw
//! pointer to the caller's buffer, copies the reply into it, has no
//! timeout (a lost reply blocks `Control` forever) and panics on a non-zero
//! firmware status. Here:
//!
//! - the request payload is written by the caller directly into a
//!   [`crate::pool::Class::Control`] slot at
//!   [`crate::sdpcm::CTRL_DATA_OFFSET`] and sealed in place;
//! - the reply is *not* copied: [`Completion`] gives the range inside the RX
//!   slot that carried it;
//! - every request has a deadline; a timeout, a cancellation and a
//!   controller reset all complete the ticket exactly once;
//! - replies are matched by request id **and** epoch; late replies to a
//!   cancelled or timed-out request and replies from before a reset are
//!   counted and dropped, never delivered to a newer request;
//! - a firmware error status is a value, not a panic.

use core::ops::Range;

use crate::sdpcm::{CTRL_DATA_OFFSET, FrameError, seal_control};
use crate::time::Instant;

/// ioctl direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Read.
    Get = 0,
    /// Write.
    Set = 2,
}

/// A request whose payload (`len` bytes) is already in the control slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    /// Direction.
    pub kind: Kind,
    /// ioctl command.
    pub cmd: u32,
    /// Interface (0 = STA, 1 = AP).
    pub iface: u32,
    /// Payload length at `CTRL_DATA_OFFSET`.
    pub len: usize,
}

/// Identifies one submitted request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    id: u16,
    epoch: u16,
}

/// How a request ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Reply data: a range in the RX slot that carried the reply.
    Ok(Range<usize>),
    /// Firmware returned an error status.
    Firmware(i32),
    /// No reply before the deadline.
    Timeout,
    /// Cancelled by the caller.
    Cancelled,
    /// Controller reset while pending.
    Reset,
}

/// A finished request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Completion {
    /// The request.
    pub ticket: Ticket,
    /// Its result.
    pub outcome: Outcome,
}

/// Control errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlError {
    /// A request is already outstanding.
    Busy,
    /// The ticket is not the outstanding request.
    NotPending,
    /// Framing failed (payload too long for the slot).
    Frame(FrameError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    Queued { ticket: Ticket, req: Request, deadline: Instant },
    Sent { ticket: Ticket, deadline: Instant },
    /// Finished locally (timeout/cancel/reset) — reported once by `poll`.
    Done { ticket: Ticket, why: u8 },
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ControlStats {
    /// Replies that matched no outstanding request (late, duplicate, or
    /// from an earlier epoch).
    pub stale: u32,
    /// Requests that timed out.
    pub timeouts: u32,
    /// Firmware error statuses.
    pub fw_errors: u32,
}

/// The control state machine.
#[derive(Clone, Debug)]
pub struct Control {
    state: State,
    next_id: u16,
    epoch: u16,
    timeout_us: u64,
    /// Ids of the last few abandoned requests, so a late reply is
    /// recognised as stale even if ids wrap.
    abandoned: [u16; 4],
    abandoned_next: u8,
    /// Counters.
    pub stats: ControlStats,
}

impl Control {
    /// New state machine; `timeout_us` bounds every request.
    pub const fn new(timeout_us: u64) -> Self {
        Self {
            state: State::Idle,
            next_id: 0,
            epoch: 0,
            timeout_us,
            abandoned: [u16::MAX; 4],
            abandoned_next: 0,
            stats: ControlStats { stale: 0, timeouts: 0, fw_errors: 0 },
        }
    }

    /// Whether a request is outstanding.
    pub fn busy(&self) -> bool {
        !matches!(self.state, State::Idle)
    }

    /// Whether a request waits to be framed and sent.
    pub fn has_tx(&self) -> bool {
        matches!(self.state, State::Queued { .. })
    }

    /// Timeout deadline of the active request, if any.
    pub fn deadline(&self) -> Option<Instant> {
        match self.state {
            State::Queued { deadline, .. } | State::Sent { deadline, .. } => Some(deadline),
            _ => None,
        }
    }

    /// Submits `req` (its payload must already be in the control slot).
    pub fn submit(&mut self, req: Request, now: Instant) -> Result<Ticket, ControlError> {
        if self.busy() {
            return Err(ControlError::Busy);
        }
        self.next_id = self.next_id.wrapping_add(1);
        let ticket = Ticket { id: self.next_id, epoch: self.epoch };
        self.state = State::Queued { ticket, req, deadline: now.after_us(self.timeout_us) };
        Ok(ticket)
    }

    /// Frames the queued request in `slot` with sequence `seq`; returns the
    /// byte count to clock out. Call only when a credit is available.
    pub fn take_tx(&mut self, slot: &mut [u8], seq: u8) -> Option<Result<usize, ControlError>> {
        let State::Queued { ticket, req, deadline } = self.state else {
            return None;
        };
        let flags = (req.kind as u16) | ((req.iface as u16 & 0xF) << 12);
        match seal_control(slot, req.cmd, flags, ticket.id, req.len, seq) {
            Ok(n) => {
                self.state = State::Sent { ticket, deadline };
                Some(Ok(n))
            }
            Err(e) => {
                self.state = State::Idle;
                Some(Err(ControlError::Frame(e)))
            }
        }
    }

    fn abandon(&mut self, id: u16) {
        if let Some(slot) = self.abandoned.get_mut(self.abandoned_next as usize % 4) {
            *slot = id;
        }
        self.abandoned_next = self.abandoned_next.wrapping_add(1);
    }

    /// A control reply arrived (`id`, firmware `status`, `data` range in
    /// the RX slot). Returns the completion if it answers the outstanding
    /// request; otherwise counts it as stale.
    pub fn on_reply(&mut self, id: u16, status: i32, data: Range<usize>) -> Option<Completion> {
        match self.state {
            State::Sent { ticket, .. } if ticket.id == id && ticket.epoch == self.epoch => {
                self.state = State::Idle;
                let outcome = if status == 0 {
                    Outcome::Ok(data)
                } else {
                    self.stats.fw_errors = self.stats.fw_errors.saturating_add(1);
                    Outcome::Firmware(status)
                };
                Some(Completion { ticket, outcome })
            }
            _ => {
                self.stats.stale = self.stats.stale.saturating_add(1);
                None
            }
        }
    }

    /// Whether `id` belongs to a recently abandoned request (diagnostics).
    pub fn is_abandoned(&self, id: u16) -> bool {
        self.abandoned.contains(&id)
    }

    /// Advances time: reports a timeout, or a locally finished request.
    pub fn poll(&mut self, now: Instant) -> Option<Completion> {
        match self.state {
            State::Queued { ticket, deadline, .. } | State::Sent { ticket, deadline } if now.reached(deadline) => {
                self.stats.timeouts = self.stats.timeouts.saturating_add(1);
                self.abandon(ticket.id);
                self.state = State::Idle;
                Some(Completion { ticket, outcome: Outcome::Timeout })
            }
            State::Done { ticket, why } => {
                self.state = State::Idle;
                let outcome = if why == 0 { Outcome::Cancelled } else { Outcome::Reset };
                Some(Completion { ticket, outcome })
            }
            _ => None,
        }
    }

    /// Cancels `ticket` (cancel-safe at any point: before framing it is
    /// simply dropped; after sending, the late reply will be discarded).
    pub fn cancel(&mut self, ticket: Ticket) -> Result<(), ControlError> {
        match self.state {
            State::Queued { ticket: t, .. } | State::Sent { ticket: t, .. } if t == ticket => {
                self.abandon(t.id);
                self.state = State::Done { ticket, why: 0 };
                Ok(())
            }
            _ => Err(ControlError::NotPending),
        }
    }

    /// Controller reset: the outstanding request (if any) completes with
    /// [`Outcome::Reset`]; replies from before the reset are stale.
    pub fn reset(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        match self.state {
            State::Queued { ticket, .. } | State::Sent { ticket, .. } => {
                self.abandon(ticket.id);
                self.state = State::Done { ticket, why: 1 };
            }
            _ => {}
        }
    }
}

/// Writes an iovar request `name\0value` into a control slot; returns the
/// payload length for [`Request::len`].
pub fn write_iovar(slot: &mut [u8], name: &str, value: &[u8]) -> Option<usize> {
    let n = name.len();
    let len = n.checked_add(1)?.checked_add(value.len())?;
    let dst = slot.get_mut(CTRL_DATA_OFFSET..CTRL_DATA_OFFSET.checked_add(len)?)?;
    let (name_dst, rest) = dst.split_at_mut(n);
    name_dst.copy_from_slice(name.as_bytes());
    let (nul, val) = rest.split_first_mut()?;
    *nul = 0;
    val.copy_from_slice(value);
    Some(len)
}

/// Writes an iovar *get* request: `name\0` padded to `reply_len` (the reply
/// overwrites the request buffer in the firmware).
pub fn write_iovar_get(slot: &mut [u8], name: &str, reply_len: usize) -> Option<usize> {
    let len = name.len().checked_add(1)?.max(reply_len);
    let dst = slot.get_mut(CTRL_DATA_OFFSET..CTRL_DATA_OFFSET.checked_add(len)?)?;
    dst.fill(0);
    dst.get_mut(..name.len())?.copy_from_slice(name.as_bytes());
    Some(len)
}
