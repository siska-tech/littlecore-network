//! gSPI command words and the bus operations the core asks a transport to
//! perform.
//!
//! The core is sans-I/O: state machines return an [`Op`]; the transport
//! adapter executes it (PIO + DMA on RP2040 / RP2350, a model in tests) and
//! feeds the 32-bit result back. Data-bearing operations reference bytes the
//! adapter already holds (a pool slot or the firmware source) by offset, so
//! no operation carries a copy of the payload.

use crate::consts::{BACKPLANE_ADDRESS_32BIT_FLAG, BACKPLANE_ADDRESS_MASK, FUNC_BACKPLANE};
use crate::pool::Handle;

/// Builds a gSPI command word.
#[inline]
pub const fn cmd_word(write: bool, incr: bool, func: u32, addr: u32, len: u32) -> u32 {
    ((write as u32) << 31) | ((incr as u32) << 30) | ((func & 0b11) << 28) | ((addr & 0x1FFFF) << 11) | (len & 0x7FF)
}

/// Swaps the 16-bit halves (the bus is in 16-bit mode before init).
#[inline]
pub const fn swap16(x: u32) -> u32 {
    x.rotate_left(16)
}

/// A single register access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reg {
    /// gSPI function (bus, backplane, WLAN, BT).
    pub func: u32,
    /// Register address within the function (for the backplane: already
    /// windowed, i.e. masked to the 32 KiB window).
    pub addr: u32,
    /// Access width in bytes: 1, 2 or 4.
    pub len: u8,
    /// Whether the access uses the pre-init 16-bit swapped word format.
    pub swapped: bool,
}

impl Reg {
    /// Command word for this access.
    pub const fn cmd(&self, write: bool) -> u32 {
        let mut addr = self.addr;
        if self.func == FUNC_BACKPLANE && self.len == 4 {
            addr |= BACKPLANE_ADDRESS_32BIT_FLAG;
        }
        let c = cmd_word(write, true, self.func, addr, self.len as u32);
        if self.swapped { swap16(c) } else { c }
    }

    /// Words the transport must clock in after the command for a read: the
    /// backplane adds one response-delay word.
    pub const fn read_words(&self) -> usize {
        if self.func == FUNC_BACKPLANE { 2 } else { 1 }
    }
}

/// Where the bytes of a bulk write come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The Wi-Fi firmware image, at `offset`.
    WifiFirmware {
        /// Byte offset in the image.
        offset: u32,
    },
    /// The NVRAM image, at `offset` (zero-padded to a multiple of 4).
    Nvram {
        /// Byte offset in the image.
        offset: u32,
    },
    /// A frame-pool slot lent to the transport, at `offset` (4-aligned).
    Slot {
        /// The slot (owned by the transport for the duration of the op).
        slot: Handle,
        /// Byte offset in the slot.
        offset: u16,
    },
}

/// One bus operation. Results are returned to the issuing state machine as a
/// `u32` (register value or 0 for writes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Read a register.
    Read(Reg),
    /// Write a register.
    Write(Reg, u32),
    /// Write `len` bytes from `src` to backplane address `addr`
    /// (windowed, ≤ 64 B, never crossing a 32 KiB window).
    BulkWrite {
        /// Windowed backplane address.
        addr: u32,
        /// Byte count, ≤ [`crate::consts::BACKPLANE_MAX_TRANSFER`].
        len: u16,
        /// Data origin.
        src: Source,
    },
    /// Drive WL_ON (the chip's power / reset line).
    Power(bool),
    /// Read a `len`-byte WLAN (F2) packet into `slot[0..len]` (the
    /// transport clocks `len` rounded up to 4).
    WlanRead {
        /// Destination slot (owned by the transport for the op).
        slot: Handle,
        /// Packet length from the status register.
        len: u16,
    },
    /// Read and discard a `len`-byte WLAN packet (no slot large enough).
    WlanDrain {
        /// Packet length.
        len: u16,
    },
    /// Write `slot[0..len]` to F2. The slot starts with the gSPI command
    /// word (written by [`crate::sdpcm::seal_data`] / `seal_control`).
    WlanWrite {
        /// Source slot (owned by the transport for the op).
        slot: Handle,
        /// Bytes to clock out, command word included, multiple of 4.
        len: u16,
    },
    /// Read `len` bytes (≤ 64, not crossing a window) from windowed
    /// backplane address `addr` into `slot[offset..]`.
    BpRead {
        /// Windowed backplane address.
        addr: u32,
        /// Byte count, multiple of 4.
        len: u16,
        /// Destination slot.
        slot: Handle,
        /// Byte offset in the slot (4-aligned).
        offset: u16,
    },
}

impl Op {
    /// The pool slot this operation lends to the transport, if any.
    pub const fn slot(&self) -> Option<Handle> {
        match *self {
            Op::WlanRead { slot, .. } | Op::WlanWrite { slot, .. } | Op::BpRead { slot, .. } => Some(slot),
            Op::BulkWrite { src: Source::Slot { slot, .. }, .. } => Some(slot),
            _ => None,
        }
    }
}

/// Backplane window tracker: emits window register writes only when the
/// upper address bits change.
#[derive(Clone, Copy, Debug)]
pub struct Window {
    current: u32,
}

impl Default for Window {
    fn default() -> Self {
        Self::new()
    }
}

impl Window {
    /// Unknown window (the first access always programs all three bytes).
    pub const fn new() -> Self {
        Self { current: 0xAAAA_AAAA }
    }

    /// Forgets the programmed window (after a chip reset).
    pub fn invalidate(&mut self) {
        self.current = 0xAAAA_AAAA;
    }

    /// The next window register write needed before accessing `addr`, if
    /// any. Call repeatedly until `None`, executing each returned op.
    pub fn next_op(&mut self, addr: u32) -> Option<Op> {
        let want = addr & !BACKPLANE_ADDRESS_MASK;
        for (shift, reg) in [
            (24, crate::consts::REG_BACKPLANE_ADDRESS_HIGH),
            (16, crate::consts::REG_BACKPLANE_ADDRESS_MID),
            (8, crate::consts::REG_BACKPLANE_ADDRESS_LOW),
        ] {
            let w = (want >> shift) & 0xFF;
            if (self.current >> shift) & 0xFF != w {
                self.current = (self.current & !(0xFF << shift)) | (w << shift);
                return Some(Op::Write(Reg { func: FUNC_BACKPLANE, addr: reg, len: 1, swapped: false }, w));
            }
        }
        None
    }

    /// Windowed register for a backplane access to `addr`.
    pub const fn reg(addr: u32, len: u8) -> Reg {
        Reg { func: FUNC_BACKPLANE, addr: addr & BACKPLANE_ADDRESS_MASK, len, swapped: false }
    }
}
