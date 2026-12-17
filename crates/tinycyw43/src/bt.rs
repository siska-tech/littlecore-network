//! Bluetooth HCI over the CYW43439 shared-memory rings, and the borrowed
//! HCI packet handed to a host stack.
//!
//! The chip exposes two 4 KiB rings in WLAN RAM (host→BT and BT→host).
//! Each record is a 4-byte header (24-bit length excluding the H4 type
//! byte, then the type byte) followed by the payload rounded up to 4.
//! [`Ring`] plans the backplane accesses; the adapter DMAs the payload
//! directly between the ring and a pool slot whose first byte is the H4
//! type, so the host stack parses the controller's bytes in place:
//!
//! ```text
//! ring ──DMA──▶ slot[0]=type, slot[1..] = HCI packet ──&[u8]──▶ host
//! ```
//!
//! cyw43 0.7.0 instead copies ring → 1 KiB `BtPacketBuf` (×4 RX, ×4 TX,
//! 8.2 KiB static) → the host's own buffer, and panics if the controller
//! announces a record longer than 1,023 bytes.

use crate::consts::{BTSDIO_FWBUF_SIZE, BTSDIO_OFFSET_HOST_READ_BUF, BTSDIO_OFFSET_HOST_WRITE_BUF};

/// H4 packet indicators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// HCI command (host → controller).
    Command = 1,
    /// ACL data.
    Acl = 2,
    /// SCO data.
    Sco = 3,
    /// HCI event (controller → host).
    Event = 4,
    /// ISO data.
    Iso = 5,
}

impl Kind {
    /// From the H4 indicator byte.
    pub const fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Command),
            2 => Some(Self::Acl),
            3 => Some(Self::Sco),
            4 => Some(Self::Event),
            5 => Some(Self::Iso),
            _ => None,
        }
    }
}

/// A complete HCI packet borrowed from a pool slot (`[type][packet]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HciPacket<'a> {
    /// Packet type.
    pub kind: Kind,
    /// Packet bytes after the indicator.
    pub bytes: &'a [u8],
}

impl<'a> HciPacket<'a> {
    /// Views an H4 frame (`frame[0]` = indicator).
    pub fn from_h4(frame: &'a [u8]) -> Option<Self> {
        let (&t, bytes) = frame.split_first()?;
        Some(Self { kind: Kind::from_u8(t)?, bytes })
    }
}

/// Ring errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingError {
    /// Not enough room in the host→BT ring now (retry after the controller
    /// consumes: back-pressure, not an error of the packet).
    Full,
    /// Packet larger than the ring or the receiving slot.
    TooLong,
    /// Nothing to read.
    Empty,
    /// The controller announced more data than the ring holds (corrupt
    /// pointers); the reader resynchronises to the write pointer.
    Corrupt,
}

/// A contiguous piece of ring memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    /// Backplane address.
    pub addr: u32,
    /// Bytes.
    pub len: u32,
}

/// Planned write of one H4 packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxPlan {
    /// Header bytes to write first.
    pub header: [u8; 4],
    /// Header location.
    pub header_at: Span,
    /// Payload (packet without the indicator, rounded to 4), first part.
    pub first: Span,
    /// Second part after wrap-around.
    pub second: Option<Span>,
    /// New host→BT write pointer.
    pub new_ptr: u32,
}

/// Planned read of one record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxPlan {
    /// Packet type.
    pub kind: Kind,
    /// Packet length (without indicator).
    pub len: u32,
    /// Payload location, first part.
    pub first: Span,
    /// Second part after wrap-around.
    pub second: Option<Span>,
    /// New BT→host read pointer.
    pub new_ptr: u32,
}

fn split(base: u32, at: u32, len: u32) -> (Span, Option<Span>) {
    if at + len > BTSDIO_FWBUF_SIZE {
        let n = BTSDIO_FWBUF_SIZE - at;
        (Span { addr: base.wrapping_add(at), len: n }, Some(Span { addr: base, len: len - n }))
    } else {
        (Span { addr: base.wrapping_add(at), len }, None)
    }
}

/// Host-side ring pointers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ring {
    h2b_write: u32,
    b2h_read: u32,
    /// Resynchronisations after corrupt pointers.
    pub resyncs: u32,
}

impl Ring {
    /// Pointers after `init_bt_buffers` (all zero).
    pub const fn new() -> Self {
        Self { h2b_write: 0, b2h_read: 0, resyncs: 0 }
    }

    /// Plans writing a packet of `len` bytes (without the indicator) of
    /// `kind`, given the controller's read pointer `h2b_out` and the ring
    /// base address `wlan_ram_base`.
    pub fn plan_tx(&self, wlan_ram_base: u32, kind: Kind, len: u32, h2b_out: u32) -> Result<TxPlan, RingError> {
        if len > 0x00FF_FFFF || len >= BTSDIO_FWBUF_SIZE - 4 {
            return Err(RingError::TooLong);
        }
        let rounded = len.checked_add(3).ok_or(RingError::TooLong)? & !3;
        let total = 4 + rounded;
        if total >= BTSDIO_FWBUF_SIZE {
            return Err(RingError::TooLong);
        }
        let available = h2b_out.wrapping_sub(self.h2b_write.wrapping_add(4)) % BTSDIO_FWBUF_SIZE;
        if available < total {
            return Err(RingError::Full);
        }
        let base = wlan_ram_base.wrapping_add(BTSDIO_OFFSET_HOST_WRITE_BUF);
        let header_at = Span { addr: base.wrapping_add(self.h2b_write), len: 4 };
        let after_header = (self.h2b_write + 4) % BTSDIO_FWBUF_SIZE;
        let (first, second) = split(base, after_header, rounded);
        Ok(TxPlan {
            header: [len as u8, (len >> 8) as u8, (len >> 16) as u8, kind as u8],
            header_at,
            first,
            second,
            new_ptr: (after_header + rounded) % BTSDIO_FWBUF_SIZE,
        })
    }

    /// Commits a written packet.
    pub fn commit_tx(&mut self, plan: &TxPlan) {
        self.h2b_write = plan.new_ptr;
    }

    /// Location of the next record header, if the controller's write
    /// pointer `b2h_in` shows data.
    pub fn rx_header(&self, wlan_ram_base: u32, b2h_in: u32) -> Option<Span> {
        let available = b2h_in.wrapping_sub(self.b2h_read) % BTSDIO_FWBUF_SIZE;
        (available != 0).then_some(Span {
            addr: wlan_ram_base.wrapping_add(BTSDIO_OFFSET_HOST_READ_BUF).wrapping_add(self.b2h_read),
            len: 4,
        })
    }

    /// Plans reading the record whose `header` was read; `slot_cap` is the
    /// receiving slot size (indicator + packet).
    pub fn plan_rx(&mut self, wlan_ram_base: u32, b2h_in: u32, header: [u8; 4], slot_cap: usize) -> Result<RxPlan, RingError> {
        let available = b2h_in.wrapping_sub(self.b2h_read) % BTSDIO_FWBUF_SIZE;
        if available == 0 {
            return Err(RingError::Empty);
        }
        let len = header[0] as u32 | (header[1] as u32) << 8 | (header[2] as u32) << 16;
        let rounded = len.saturating_add(3) & !3;
        let corrupt = available < 4 || rounded > available - 4 || Kind::from_u8(header[3]).is_none();
        if corrupt {
            // Drop everything announced so far: the next record starts at
            // the controller's write pointer.
            self.b2h_read = b2h_in % BTSDIO_FWBUF_SIZE;
            self.resyncs = self.resyncs.saturating_add(1);
            return Err(RingError::Corrupt);
        }
        let kind = Kind::from_u8(header[3]).ok_or(RingError::Corrupt)?;
        let after_header = (self.b2h_read + 4) % BTSDIO_FWBUF_SIZE;
        let new_ptr = (after_header + rounded) % BTSDIO_FWBUF_SIZE;
        if (rounded as usize).saturating_add(1) > slot_cap {
            // Skip the record but keep the ring consistent.
            self.b2h_read = new_ptr;
            return Err(RingError::TooLong);
        }
        let base = wlan_ram_base.wrapping_add(BTSDIO_OFFSET_HOST_READ_BUF);
        let (first, second) = split(base, after_header, rounded);
        Ok(RxPlan { kind, len, first, second, new_ptr })
    }

    /// Commits a read record.
    pub fn commit_rx(&mut self, plan: &RxPlan) {
        self.b2h_read = plan.new_ptr;
    }

    /// Host→BT write pointer.
    pub fn h2b_write(&self) -> u32 {
        self.h2b_write
    }

    /// BT→host read pointer.
    pub fn b2h_read(&self) -> u32 {
        self.b2h_read
    }
}
