//! HCI flow control with fixed capacity.
//!
//! - [`CmdFlow`]: Num_HCI_Command_Packets credits, one outstanding command
//!   per opcode tracked with a deadline (a lost Command Complete is a
//!   timeout, not a hang).
//! - [`AclFlow`]: the controller's LE ACL buffers (HCI_LE_Read_Buffer_Size)
//!   shared by up to `C` connections. Each connection may hold at most its
//!   fair share while others are waiting, so one busy link cannot take every
//!   buffer; buffers return on Number Of Completed Packets and, as the Core
//!   specification requires, on Disconnection Complete. A controller reset
//!   bumps the generation: tokens from before the reset are void.

use crate::hci::completed_packets;

/// Command flow state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CmdFlow {
    credits: u8,
    pending: Option<(u16, u64)>,
    timeout_us: u64,
    /// Commands that timed out.
    pub timeouts: u32,
}

/// Command-path results.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmdError {
    /// No credit or a command outstanding: retry after the next event.
    Busy,
    /// The outstanding command got no completion before its deadline.
    Timeout(u16),
}

impl CmdFlow {
    /// After reset the controller accepts one command.
    pub const fn new(timeout_us: u64) -> Self {
        Self { credits: 1, pending: None, timeout_us, timeouts: 0 }
    }

    /// Reserves the right to send `opcode` at time `now_us`.
    pub fn begin(&mut self, opcode: u16, now_us: u64) -> Result<(), CmdError> {
        if self.credits == 0 || self.pending.is_some() {
            return Err(CmdError::Busy);
        }
        self.credits -= 1;
        self.pending = Some((opcode, now_us.saturating_add(self.timeout_us)));
        Ok(())
    }

    /// Command Complete / Status for `opcode` with the controller's credits.
    /// Returns whether it completed the outstanding command.
    pub fn complete(&mut self, opcode: u16, credits: u8) -> bool {
        self.credits = credits;
        match self.pending {
            Some((op, _)) if op == opcode => {
                self.pending = None;
                true
            }
            _ => false,
        }
    }

    /// Checks the deadline.
    pub fn poll(&mut self, now_us: u64) -> Result<(), CmdError> {
        match self.pending {
            Some((op, deadline)) if now_us >= deadline => {
                self.pending = None;
                self.credits = 1;
                self.timeouts = self.timeouts.saturating_add(1);
                Err(CmdError::Timeout(op))
            }
            _ => Ok(()),
        }
    }

    /// Opcode awaiting completion.
    pub fn pending(&self) -> Option<u16> {
        self.pending.map(|p| p.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Link {
    handle: u16,
    in_flight: u16,
    waiting: bool,
}

/// Permission to send one ACL fragment on a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token {
    slot: u8,
    generation: u16,
}

/// ACL errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclError {
    /// No buffer for this connection now (its share is used or the
    /// controller is full); retry after Number Of Completed Packets.
    Busy,
    /// Unknown connection handle.
    NoLink,
    /// Connection table full.
    TooManyLinks,
    /// Token from before a reset or a disconnection.
    Stale,
}

/// Shared ACL buffer accounting for up to `C` connections.
#[derive(Clone, Debug)]
pub struct AclFlow<const C: usize> {
    total: u16,
    free: u16,
    max_len: u16,
    links: [Option<Link>; C],
    /// Per-slot generation: bumped when the slot is vacated (disconnect,
    /// reset), so only that link's tokens become stale.
    generations: [u16; C],
    /// Completed-packet reports for unknown handles or above in-flight
    /// (ignored; a buggy controller cannot inflate the credit count).
    pub bogus_completions: u32,
}

impl<const C: usize> AclFlow<C> {
    /// Unconfigured (no buffers until [`Self::configure`]).
    pub const fn new() -> Self {
        const { assert!(C <= 256, "AclFlow capacity exceeds u8 slot index") };
        Self { total: 0, free: 0, max_len: 0, links: [None; C], generations: [0; C], bogus_completions: 0 }
    }

    /// Applies HCI_LE_Read_Buffer_Size.
    pub fn configure(&mut self, max_len: u16, count: u8) {
        let in_flight: u16 = self.links.iter().flatten().fold(0u16, |acc, l| acc.saturating_add(l.in_flight));
        self.total = count as u16;
        self.free = self.total.saturating_sub(in_flight);
        self.max_len = max_len;
    }

    /// Largest ACL payload per fragment.
    pub fn max_len(&self) -> u16 {
        self.max_len
    }

    /// Free controller buffers.
    pub fn free(&self) -> u16 {
        self.free
    }

    /// Registers a new connection.
    pub fn connect(&mut self, handle: u16) -> Result<(), AclError> {
        if self.index(handle).is_some() {
            return Ok(());
        }
        let slot = self.links.iter_mut().find(|l| l.is_none()).ok_or(AclError::TooManyLinks)?;
        *slot = Some(Link { handle, in_flight: 0, waiting: false });
        Ok(())
    }

    /// Disconnection Complete: the controller flushed this link's packets,
    /// so its buffers are free again.
    pub fn disconnect(&mut self, handle: u16) {
        if let Some(i) = self.index(handle) {
            if let Some(Some(l)) = self.links.get(i) {
                self.free = self.free.saturating_add(l.in_flight).min(self.total);
            }
            if let Some(s) = self.links.get_mut(i) {
                *s = None;
            }
            if let Some(g) = self.generations.get_mut(i) {
                *g = g.wrapping_add(1);
            }
        }
    }

    fn index(&self, handle: u16) -> Option<usize> {
        self.links.iter().position(|l| l.is_some_and(|l| l.handle == handle))
    }

    fn share(&self) -> u16 {
        let contenders = self.links.iter().flatten().filter(|l| l.waiting || l.in_flight > 0).count().max(1) as u16;
        self.total.div_ceil(contenders).max(1)
    }

    /// Takes one buffer for `handle`.
    pub fn acquire(&mut self, handle: u16) -> Result<Token, AclError> {
        let i = self.index(handle).ok_or(AclError::NoLink)?;
        let share = self.share();
        let free = self.free;
        let generation = self.generations.get(i).copied().unwrap_or(0);
        let Some(Some(l)) = self.links.get_mut(i) else {
            return Err(AclError::NoLink);
        };
        if free == 0 || l.in_flight >= share {
            l.waiting = true;
            return Err(AclError::Busy);
        }
        l.in_flight += 1;
        l.waiting = false;
        self.free -= 1;
        Ok(Token { slot: i as u8, generation })
    }

    /// The fragment for `token` was not sent after all.
    pub fn release(&mut self, token: Token) -> Result<(), AclError> {
        if self.generations.get(token.slot as usize) != Some(&token.generation) {
            return Err(AclError::Stale);
        }
        match self.links.get_mut(token.slot as usize) {
            Some(Some(l)) if l.in_flight > 0 => {
                l.in_flight -= 1;
                self.free = self.free.saturating_add(1).min(self.total);
                Ok(())
            }
            _ => Err(AclError::Stale),
        }
    }

    /// Number Of Completed Packets.
    pub fn completed(&mut self, pairs: &[u8]) {
        for (handle, count) in completed_packets(pairs) {
            let Some(i) = self.index(handle) else {
                self.bogus_completions = self.bogus_completions.saturating_add(1);
                continue;
            };
            if let Some(Some(l)) = self.links.get_mut(i) {
                let n = count.min(l.in_flight);
                if n < count {
                    self.bogus_completions = self.bogus_completions.saturating_add(1);
                }
                l.in_flight -= n;
                self.free = self.free.saturating_add(n).min(self.total);
            }
        }
        if self.free == self.total {
            for l in self.links.iter_mut().flatten() {
                l.waiting = false;
            }
        }
    }

    /// Controller reset: every link and token is gone.
    pub fn reset(&mut self) {
        self.links = [None; C];
        self.free = self.total;
        for g in &mut self.generations {
            *g = g.wrapping_add(1);
        }
    }

    /// Buffers held by `handle` (diagnostics).
    pub fn in_flight(&self, handle: u16) -> u16 {
        self.index(handle).and_then(|i| self.links.get(i).copied().flatten()).map_or(0, |l| l.in_flight)
    }
}

impl<const C: usize> Default for AclFlow<C> {
    fn default() -> Self {
        Self::new()
    }
}
