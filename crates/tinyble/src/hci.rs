//! HCI packets (Bluetooth Core 5.4, Vol 4, Part E).
//!
//! Commands are encoded straight into a buffer lent by the transport;
//! events and ACL headers are decoded as views of the received bytes.
//! Every decoder is bounds-checked and returns `None` / an error variant on
//! malformed input; nothing is copied.

use crate::bytes::{le16, put, put_le16, u8_at};

/// H4 packet indicator (also used by the borrowed interface).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// HCI command.
    Command = 1,
    /// ACL data.
    Acl = 2,
    /// SCO data.
    Sco = 3,
    /// HCI event.
    Event = 4,
    /// ISO data.
    Iso = 5,
}

impl Kind {
    /// From an H4 indicator.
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

/// An opcode (`OGF << 10 | OCF`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opcode(pub u16);

impl Opcode {
    /// HCI_Disconnect.
    pub const DISCONNECT: Self = Self::new(0x01, 0x0006);
    /// HCI_Set_Event_Mask.
    pub const SET_EVENT_MASK: Self = Self::new(0x03, 0x0001);
    /// HCI_Reset.
    pub const RESET: Self = Self::new(0x03, 0x0003);
    /// HCI_Read_BD_ADDR.
    pub const READ_BD_ADDR: Self = Self::new(0x04, 0x0009);
    /// HCI_LE_Set_Event_Mask.
    pub const LE_SET_EVENT_MASK: Self = Self::new(0x08, 0x0001);
    /// HCI_LE_Read_Buffer_Size \[v1\].
    pub const LE_READ_BUFFER_SIZE: Self = Self::new(0x08, 0x0002);
    /// HCI_LE_Set_Advertising_Parameters.
    pub const LE_SET_ADV_PARAMS: Self = Self::new(0x08, 0x0006);
    /// HCI_LE_Set_Advertising_Data.
    pub const LE_SET_ADV_DATA: Self = Self::new(0x08, 0x0008);
    /// HCI_LE_Set_Scan_Response_Data.
    pub const LE_SET_SCAN_RSP_DATA: Self = Self::new(0x08, 0x0009);
    /// HCI_LE_Set_Advertising_Enable.
    pub const LE_SET_ADV_ENABLE: Self = Self::new(0x08, 0x000A);
    /// HCI_LE_Set_Scan_Parameters.
    pub const LE_SET_SCAN_PARAMS: Self = Self::new(0x08, 0x000B);
    /// HCI_LE_Set_Scan_Enable.
    pub const LE_SET_SCAN_ENABLE: Self = Self::new(0x08, 0x000C);

    /// From OGF / OCF.
    pub const fn new(ogf: u16, ocf: u16) -> Self {
        Self((ogf << 10) | (ocf & 0x3FF))
    }
}

/// Encodes a command with `params` into `buf` (packet without the H4
/// indicator). Returns the packet length.
pub fn command(buf: &mut [u8], op: Opcode, params: &[u8]) -> Option<usize> {
    let n = u8::try_from(params.len()).ok()?;
    let ok = put_le16(buf, 0, op.0) && put(buf, 2, &[n]) && put(buf, 3, params);
    ok.then_some(3 + params.len())
}

/// Command encoders for the PoC's peripheral / observer flows.
pub mod cmd {
    use super::{Opcode, command};

    /// HCI_Reset.
    pub fn reset(buf: &mut [u8]) -> Option<usize> {
        command(buf, Opcode::RESET, &[])
    }

    /// HCI_LE_Read_Buffer_Size.
    pub fn le_read_buffer_size(buf: &mut [u8]) -> Option<usize> {
        command(buf, Opcode::LE_READ_BUFFER_SIZE, &[])
    }

    /// HCI_LE_Set_Advertising_Parameters: connectable undirected, public
    /// address, all channels, interval in 0.625 ms units.
    pub fn le_set_adv_params(buf: &mut [u8], interval_min: u16, interval_max: u16) -> Option<usize> {
        let a = interval_min.to_le_bytes();
        let b = interval_max.to_le_bytes();
        command(buf, Opcode::LE_SET_ADV_PARAMS, &[a[0], a[1], b[0], b[1], 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0x07, 0x00])
    }

    /// HCI_LE_Set_Advertising_Data (≤ 31 bytes of AD structures).
    pub fn le_set_adv_data(buf: &mut [u8], ad: &[u8]) -> Option<usize> {
        let n = u8::try_from(ad.len()).ok().filter(|&n| n <= 31)?;
        let mut p = [0u8; 32];
        p[0] = n;
        p.get_mut(1..1 + ad.len())?.copy_from_slice(ad);
        command(buf, Opcode::LE_SET_ADV_DATA, &p)
    }

    /// HCI_LE_Set_Advertising_Enable.
    pub fn le_set_adv_enable(buf: &mut [u8], on: bool) -> Option<usize> {
        command(buf, Opcode::LE_SET_ADV_ENABLE, &[on as u8])
    }

    /// HCI_LE_Set_Scan_Parameters (active / passive, 0.625 ms units).
    pub fn le_set_scan_params(buf: &mut [u8], active: bool, interval: u16, window: u16) -> Option<usize> {
        let i = interval.to_le_bytes();
        let w = window.to_le_bytes();
        command(buf, Opcode::LE_SET_SCAN_PARAMS, &[active as u8, i[0], i[1], w[0], w[1], 0x00, 0x00])
    }

    /// HCI_LE_Set_Scan_Enable.
    pub fn le_set_scan_enable(buf: &mut [u8], on: bool, filter_duplicates: bool) -> Option<usize> {
        command(buf, Opcode::LE_SET_SCAN_ENABLE, &[on as u8, filter_duplicates as u8])
    }

    /// HCI_Disconnect.
    pub fn disconnect(buf: &mut [u8], handle: u16, reason: u8) -> Option<usize> {
        let h = handle.to_le_bytes();
        command(buf, Opcode::DISCONNECT, &[h[0], h[1], reason])
    }
}

/// A decoded event (borrowed from the received packet).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// Command Complete: credits, opcode, return parameters.
    CommandComplete {
        /// Num_HCI_Command_Packets.
        credits: u8,
        /// Completed opcode.
        opcode: Opcode,
        /// Return parameters (status first for most commands).
        ret: &'a [u8],
    },
    /// Command Status.
    CommandStatus {
        /// Status.
        status: u8,
        /// Num_HCI_Command_Packets.
        credits: u8,
        /// Opcode.
        opcode: Opcode,
    },
    /// Number Of Completed Packets: `(handle, count)` pairs, iterate with
    /// [`completed_packets`].
    CompletedPackets(&'a [u8]),
    /// Disconnection Complete.
    Disconnected {
        /// Status.
        status: u8,
        /// Connection handle.
        handle: u16,
        /// Reason.
        reason: u8,
    },
    /// LE Connection Complete / Enhanced Connection Complete.
    LeConnected {
        /// Status.
        status: u8,
        /// Connection handle.
        handle: u16,
        /// 0 central, 1 peripheral.
        role: u8,
        /// Peer address type.
        peer_type: u8,
        /// Peer address.
        peer: [u8; 6],
    },
    /// LE Advertising Report (legacy), iterate with [`crate::adv::Reports`].
    LeAdvReports(&'a [u8]),
    /// LE Extended Advertising Report.
    LeExtAdvReports(&'a [u8]),
    /// Any other event (code, parameters).
    Other(u8, &'a [u8]),
}

/// Event decode errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventError {
    /// Header missing or parameter length disagrees with the packet.
    Length,
    /// A known event with truncated parameters.
    Truncated,
}

/// Decodes an event packet (without the H4 indicator).
pub fn event(p: &[u8]) -> Result<Event<'_>, EventError> {
    let (Some(code), Some(len)) = (u8_at(p, 0), u8_at(p, 1)) else {
        return Err(EventError::Length);
    };
    let par = p.get(2..).ok_or(EventError::Length)?;
    if par.len() != len as usize {
        return Err(EventError::Length);
    }
    let t = EventError::Truncated;
    Ok(match code {
        0x0E => Event::CommandComplete {
            credits: u8_at(par, 0).ok_or(t)?,
            opcode: Opcode(le16(par, 1).ok_or(t)?),
            ret: par.get(3..).ok_or(t)?,
        },
        0x0F => Event::CommandStatus { status: u8_at(par, 0).ok_or(t)?, credits: u8_at(par, 1).ok_or(t)?, opcode: Opcode(le16(par, 2).ok_or(t)?) },
        0x13 => {
            let n = u8_at(par, 0).ok_or(t)? as usize;
            let pairs = par.get(1..1 + 4 * n).ok_or(t)?;
            Event::CompletedPackets(pairs)
        }
        0x05 => Event::Disconnected { status: u8_at(par, 0).ok_or(t)?, handle: le16(par, 1).ok_or(t)? & 0x0FFF, reason: u8_at(par, 3).ok_or(t)? },
        0x3E => match u8_at(par, 0).ok_or(t)? {
            0x01 | 0x0A => {
                let mut peer = [0u8; 6];
                // subevent, status, handle(2), role, peer type, peer address(6).
                peer.copy_from_slice(par.get(6..12).ok_or(t)?);
                Event::LeConnected {
                    status: u8_at(par, 1).ok_or(t)?,
                    handle: le16(par, 2).ok_or(t)? & 0x0FFF,
                    role: u8_at(par, 4).ok_or(t)?,
                    peer_type: u8_at(par, 5).ok_or(t)?,
                    peer,
                }
            }
            0x02 => Event::LeAdvReports(par.get(1..).ok_or(t)?),
            0x0D => Event::LeExtAdvReports(par.get(1..).ok_or(t)?),
            _ => Event::Other(code, par),
        },
        _ => Event::Other(code, par),
    })
}

/// Iterates the `(handle, count)` pairs of Number Of Completed Packets.
pub fn completed_packets(pairs: &[u8]) -> impl Iterator<Item = (u16, u16)> + '_ {
    pairs.as_chunks::<4>().0.iter().filter_map(|c| Some((le16(c, 0)? & 0x0FFF, le16(c, 2)?)))
}

/// ACL packet boundary flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boundary {
    /// First (non-flushable or automatically flushable) fragment.
    First,
    /// Continuing fragment.
    Continuation,
}

/// An ACL data packet view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Acl<'a> {
    /// Connection handle.
    pub handle: u16,
    /// Packet boundary.
    pub boundary: Boundary,
    /// Payload.
    pub data: &'a [u8],
}

/// Decodes an ACL packet (without the H4 indicator).
pub fn acl(p: &[u8]) -> Option<Acl<'_>> {
    let hf = le16(p, 0)?;
    let len = le16(p, 2)? as usize;
    let data = p.get(4..)?;
    if data.len() != len {
        return None;
    }
    let pb = (hf >> 12) & 0x3;
    let bc = (hf >> 14) & 0x3;
    // Core Vol 4 Part E §5.4.2: LE-U uses BC=0b00 and PB in {0b00, 0b01, 0b10}; PB=0b11 is reserved.
    if bc != 0 || pb == 0x3 {
        return None;
    }
    let boundary = if pb == 0x1 { Boundary::Continuation } else { Boundary::First };
    Some(Acl { handle: hf & 0x0FFF, boundary, data })
}

/// Writes an ACL header for `len` payload bytes at `buf[0..4]`.
pub fn acl_header(buf: &mut [u8], handle: u16, boundary: Boundary, len: u16) -> bool {
    let pb: u16 = match boundary {
        Boundary::First => 0x0,
        Boundary::Continuation => 0x1,
    };
    put_le16(buf, 0, (handle & 0x0FFF) | (pb << 12)) && put_le16(buf, 2, len)
}

/// LE_Read_Buffer_Size return parameters: `(acl_len, acl_count)`.
pub fn le_buffer_size(ret: &[u8]) -> Option<(u16, u8)> {
    if u8_at(ret, 0)? != 0 {
        return None;
    }
    Some((le16(ret, 1)?, u8_at(ret, 3)?))
}
