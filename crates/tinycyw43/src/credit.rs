//! SDPCM sequence numbers and the firmware's credit window.
//!
//! Semantics follow cyw43 0.7.0 (`update_credit` / `has_credit`): the
//! firmware announces the highest sequence number the host may use; a window
//! wider than 0x40 is treated as bogus and clamped to two frames. The clamp
//! uses wrapping arithmetic (cyw43 0.7.0 computes `self.sdpcm_seq + 2` on a
//! `u8`, which overflows — a debug-build panic — when the sequence is 254 or
//! 255).

/// Sequence / credit state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Credit {
    seq: u8,
    max: u8,
    /// Bogus windows clamped.
    pub clamped: u32,
}

impl Default for Credit {
    fn default() -> Self {
        Self::new()
    }
}

impl Credit {
    /// After reset: one frame of credit.
    pub const fn new() -> Self {
        Self { seq: 0, max: 1, clamped: 0 }
    }

    /// Applies the credit field of a received header on `channel`.
    pub fn update(&mut self, channel: u8, credit: u8) {
        if channel & 0x0F < 3 {
            let mut max = credit;
            if max.wrapping_sub(self.seq) > 0x40 {
                max = self.seq.wrapping_add(2);
                self.clamped = self.clamped.saturating_add(1);
            }
            self.max = max;
        }
    }

    /// Whether a frame may be sent now.
    pub const fn available(&self) -> bool {
        self.seq != self.max && self.max.wrapping_sub(self.seq) & 0x80 == 0
    }

    /// Frames that may be sent before the next credit update.
    pub const fn window(&self) -> u8 {
        if self.available() { self.max.wrapping_sub(self.seq) } else { 0 }
    }

    /// Takes the next sequence number (call only when [`Self::available`]).
    pub fn take(&mut self) -> Option<u8> {
        if !self.available() {
            return None;
        }
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        Some(s)
    }

    /// Next sequence number that would be used.
    pub const fn seq(&self) -> u8 {
        self.seq
    }
}
