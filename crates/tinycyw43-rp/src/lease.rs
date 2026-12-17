//! DMA buffer ownership.
//!
//! A [`Lease`] is armed before the transport hands a buffer to the DMA
//! engine and returns a generation-stamped [`Ticket`]. The buffer may only
//! be touched again (by the CPU, or by another transfer) after
//! [`Lease::complete`] with that ticket or after [`Lease::confirm_quiesced`].
//!
//! Stopping is two-phase: [`Lease::request_stop`] records that an abort was
//! issued (the generation moves on, so a completion that races the abort is
//! rejected as stale), but the buffer stays owned by the hardware until the
//! transport has observed the channel idle and calls
//! [`Lease::confirm_quiesced`]. "Stop requested" never implies "quiesced".

use tinycyw43::pool::Handle;

/// Proof of one armed transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    generation: u16,
}

impl Ticket {
    /// The generation stamp.
    pub const fn generation(&self) -> u16 {
        self.generation
    }
}

/// Lease state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// No buffer is lent to the DMA engine.
    Idle,
    /// A transfer is running on the buffer (a pool slot or, if `None`, a
    /// transport-owned staging buffer).
    Busy {
        /// Generation of the running transfer.
        generation: u16,
        /// The lent slot.
        slot: Option<Handle>,
    },
    /// An abort was issued; the hardware may still access the buffer.
    StopRequested {
        /// The slot that stays lent until quiescence.
        slot: Option<Handle>,
    },
}

/// Why a lease operation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseError {
    /// A transfer is running: its buffer cannot be reused.
    Busy,
    /// A stop is pending: nothing may start until quiescence is confirmed.
    Stopping,
    /// The ticket is not the running transfer's (late or foreign
    /// completion).
    Stale,
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LeaseStats {
    /// Transfers armed.
    pub armed: u32,
    /// Completions rejected as stale.
    pub stale: u32,
    /// Stops requested.
    pub stops: u32,
    /// Quiescence confirmations.
    pub quiesced: u32,
}

/// The DMA lease of one channel.
#[derive(Clone, Copy, Debug)]
pub struct Lease {
    generation: u16,
    state: State,
    /// Counters.
    pub stats: LeaseStats,
}

impl Default for Lease {
    fn default() -> Self {
        Self::new()
    }
}

impl Lease {
    /// An idle lease.
    pub const fn new() -> Self {
        Self { generation: 0, state: State::Idle, stats: LeaseStats { armed: 0, stale: 0, stops: 0, quiesced: 0 } }
    }

    /// Starts at generation `generation` (tests: wraparound).
    pub const fn with_generation(generation: u16) -> Self {
        let mut l = Self::new();
        l.generation = generation;
        l
    }

    /// Current state.
    pub const fn state(&self) -> State {
        self.state
    }

    /// Current generation.
    pub const fn generation(&self) -> u16 {
        self.generation
    }

    /// Whether no buffer is lent.
    pub const fn is_idle(&self) -> bool {
        matches!(self.state, State::Idle)
    }

    /// Whether `slot` is currently owned by the DMA engine.
    pub fn holds(&self, slot: Handle) -> bool {
        match self.state {
            State::Busy { slot: Some(s), .. } | State::StopRequested { slot: Some(s) } => s == slot,
            _ => false,
        }
    }

    /// Lends a buffer to the DMA engine.
    pub fn arm(&mut self, slot: Option<Handle>) -> Result<Ticket, LeaseError> {
        match self.state {
            State::Idle => {}
            State::Busy { .. } => return Err(LeaseError::Busy),
            State::StopRequested { .. } => return Err(LeaseError::Stopping),
        }
        self.generation = self.generation.wrapping_add(1);
        self.state = State::Busy { generation: self.generation, slot };
        self.stats.armed = self.stats.armed.wrapping_add(1);
        Ok(Ticket { generation: self.generation })
    }

    /// Ends the transfer of `t` (the hardware reported it complete).
    pub fn complete(&mut self, t: Ticket) -> Result<Option<Handle>, LeaseError> {
        match self.state {
            State::Busy { generation, slot } if generation == t.generation => {
                self.state = State::Idle;
                Ok(slot)
            }
            _ => {
                self.stats.stale = self.stats.stale.wrapping_add(1);
                Err(LeaseError::Stale)
            }
        }
    }

    /// Records that an abort was issued. The generation advances so that a
    /// completion of the aborted transfer is rejected. Idempotent.
    pub fn request_stop(&mut self) {
        if let State::Busy { slot, .. } = self.state {
            self.generation = self.generation.wrapping_add(1);
            self.state = State::StopRequested { slot };
            self.stats.stops = self.stats.stops.wrapping_add(1);
        }
    }

    /// The transport observed the channel idle after a stop: the buffer is
    /// released. Returns the slot that may be reused, if any.
    pub fn confirm_quiesced(&mut self) -> Option<Handle> {
        match self.state {
            State::StopRequested { slot } => {
                self.state = State::Idle;
                self.stats.quiesced = self.stats.quiesced.wrapping_add(1);
                slot
            }
            _ => None,
        }
    }
}
