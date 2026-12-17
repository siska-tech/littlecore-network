//! SDPCM / CDC / BDC framing, in place.
//!
//! A slot holds one bus transfer. For transmission the layout is
//!
//! ```text
//! [gSPI cmd 4][SDPCM 12][pad 2][BDC 4][Ethernet frame ...]      data
//! [gSPI cmd 4][SDPCM 12][CDC 16][ioctl payload ...]             control
//! ```
//!
//! The upper layer writes the Ethernet frame (or the ioctl payload) at
//! [`ETH_TX_OFFSET`] / [`CTRL_DATA_OFFSET`]; [`seal_data`] / [`seal_control`]
//! then fill the headers and the command word around it. The transport
//! clocks out `slot[..n]` directly: no staging copy (cyw43 0.7.0 copies a TX
//! frame twice, into the 2 KiB runner buffer and into a 2 KiB command
//! buffer).
//!
//! Received transfers are parsed where they landed; [`parse`] returns ranges
//! into the slot, so the Ethernet payload is handed to the IP stack by
//! handle + range (cyw43 0.7.0 copies every RX frame into the channel).

use core::ops::Range;

use crate::bytes::{le16, le32, put_le16, put_le32, round4, u8_at};
use crate::consts::{BDC_VERSION, BDC_VERSION_SHIFT, CHANNEL_TYPE_CONTROL, CHANNEL_TYPE_DATA, CHANNEL_TYPE_EVENT, FUNC_WLAN};
use crate::gspi::cmd_word;

/// gSPI command word in front of a TX transfer.
pub const CMD_LEN: usize = 4;
/// SDPCM header.
pub const SDPCM_LEN: usize = 12;
/// CDC (ioctl) header.
pub const CDC_LEN: usize = 16;
/// BDC header.
pub const BDC_LEN: usize = 4;
/// Padding the firmware requires between SDPCM and BDC on data frames.
pub const DATA_PAD: usize = 2;
/// Offset of the Ethernet frame in a TX slot.
pub const ETH_TX_OFFSET: usize = CMD_LEN + SDPCM_LEN + DATA_PAD + BDC_LEN;
/// Offset of the ioctl payload in a control slot.
pub const CTRL_DATA_OFFSET: usize = CMD_LEN + SDPCM_LEN + CDC_LEN;
/// Largest Ethernet frame (no FCS).
pub const MTU: usize = 1514;
/// Largest BDC data offset the firmware uses (in 4-byte words), as
/// accepted by Embassy main (BCM43430 sends three).
pub const MAX_BDC_DATA_OFFSET_WORDS: usize = 8;
/// Smallest slot that can hold any TX data frame.
pub const TX_SLOT_MIN: usize = round4(ETH_TX_OFFSET + MTU);
/// Smallest slot that can hold any RX data frame.
pub const RX_SLOT_MIN: usize = round4(SDPCM_LEN + DATA_PAD + BDC_LEN + MAX_BDC_DATA_OFFSET_WORDS * 4 + MTU);

/// Framing errors (all recoverable: the frame is dropped and counted).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Shorter than the SDPCM header.
    Short,
    /// `len != !len_inv`.
    LenCheck,
    /// Header length field disagrees with the transfer length.
    LenMismatch,
    /// `header_length` points before the end of the SDPCM header or past
    /// the frame (cyw43 0.7.0 subtracts without a check and panics).
    HeaderLength,
    /// CDC header incomplete, or its length field exceeds the frame.
    Cdc,
    /// BDC header incomplete or `data_offset` past the frame.
    Bdc,
    /// Unknown SDPCM channel.
    Channel,
    /// Payload does not fit the slot (TX).
    TooLong,
}

/// What a received transfer carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    /// ioctl / iovar reply.
    Control {
        /// Request id this answers.
        id: u16,
        /// Firmware status (0 = success; negative = error code).
        status: i32,
        /// Command echoed.
        cmd: u32,
        /// Reply data within the slot.
        data: Range<usize>,
    },
    /// Firmware event (Ethernet-encapsulated), within the slot.
    Event(Range<usize>),
    /// Ethernet frame, within the slot.
    Data(Range<usize>),
    /// Header-only transfer (credit update).
    Empty,
}

/// A parsed SDPCM transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rx {
    /// SDPCM sequence number.
    pub seq: u8,
    /// Channel (0 control, 1 event, 2 data).
    pub channel: u8,
    /// Firmware's credit (maximum sequence the host may send).
    pub credit: u8,
    /// Payload.
    pub payload: Payload,
}

/// Parses a received transfer `frame` (exactly the bytes read from F2).
pub fn parse(frame: &[u8]) -> Result<Rx, FrameError> {
    let (len, len_inv) = match (le16(frame, 0), le16(frame, 2)) {
        (Some(a), Some(b)) => (a, b),
        _ => return Err(FrameError::Short),
    };
    if frame.len() < SDPCM_LEN {
        return Err(FrameError::Short);
    }
    if len != !len_inv {
        return Err(FrameError::LenCheck);
    }
    let len = len as usize;
    if len != frame.len() {
        return Err(FrameError::LenMismatch);
    }
    let seq = u8_at(frame, 4).ok_or(FrameError::Short)?;
    let chan_flags = u8_at(frame, 5).ok_or(FrameError::Short)?;
    let hdr_len = u8_at(frame, 7).ok_or(FrameError::Short)? as usize;
    let credit = u8_at(frame, 9).ok_or(FrameError::Short)?;
    let channel = chan_flags & 0x0F;
    if len == SDPCM_LEN {
        return Ok(Rx { seq, channel, credit, payload: Payload::Empty });
    }
    if hdr_len < SDPCM_LEN || hdr_len > len {
        return Err(FrameError::HeaderLength);
    }
    let body = hdr_len..len;
    let payload = match channel {
        CHANNEL_TYPE_CONTROL => {
            let b = frame.get(body.clone()).ok_or(FrameError::Cdc)?;
            let (Some(cmd), Some(dlen), Some(id), Some(status)) = (le32(b, 0), le32(b, 4), le16(b, 10), le32(b, 12)) else {
                return Err(FrameError::Cdc);
            };
            let start = body.start + CDC_LEN;
            // The reply's length field is the request's buffer length; the
            // data actually present is the rest of the frame.
            let end = start.saturating_add(dlen as usize).min(len);
            if start > len {
                return Err(FrameError::Cdc);
            }
            Payload::Control { id, status: status as i32, cmd, data: start..end }
        }
        CHANNEL_TYPE_EVENT | CHANNEL_TYPE_DATA => {
            let off = u8_at(frame, body.start + 3).ok_or(FrameError::Bdc)? as usize;
            let start = body.start.saturating_add(BDC_LEN).saturating_add(off * 4);
            if body.start + BDC_LEN > len || start > len {
                return Err(FrameError::Bdc);
            }
            if channel == CHANNEL_TYPE_EVENT { Payload::Event(start..len) } else { Payload::Data(start..len) }
        }
        _ => return Err(FrameError::Channel),
    };
    Ok(Rx { seq, channel, credit, payload })
}

fn sdpcm(slot: &mut [u8], total: usize, seq: u8, channel: u8, hdr_len: usize) -> Result<(), FrameError> {
    let ok = put_le32(slot, 0, cmd_word(true, true, FUNC_WLAN, 0, total as u32))
        && put_le16(slot, CMD_LEN, total as u16)
        && put_le16(slot, CMD_LEN + 2, !(total as u16))
        && crate::bytes::put(slot, CMD_LEN + 4, &[seq, channel, 0, hdr_len as u8, 0, 0, 0, 0]);
    if ok { Ok(()) } else { Err(FrameError::TooLong) }
}

/// Seals an Ethernet frame of `eth_len` bytes already at [`ETH_TX_OFFSET`].
/// Returns the number of bytes to clock out from `slot[0]` (command word
/// included, rounded to 4).
pub fn seal_data(slot: &mut [u8], eth_len: usize, seq: u8) -> Result<usize, FrameError> {
    if eth_len > MTU {
        return Err(FrameError::TooLong);
    }
    let total = SDPCM_LEN + DATA_PAD + BDC_LEN + eth_len;
    let out = round4(CMD_LEN + total);
    if out > slot.len() {
        return Err(FrameError::TooLong);
    }
    sdpcm(slot, total, seq, CHANNEL_TYPE_DATA, SDPCM_LEN + DATA_PAD)?;
    let ok = crate::bytes::put(slot, CMD_LEN + SDPCM_LEN, &[0, 0])
        && crate::bytes::put(slot, CMD_LEN + SDPCM_LEN + DATA_PAD, &[BDC_VERSION << BDC_VERSION_SHIFT, 0, 0, 0]);
    if ok { Ok(out) } else { Err(FrameError::TooLong) }
}

/// Seals an ioctl whose `data_len` payload bytes are at [`CTRL_DATA_OFFSET`].
pub fn seal_control(slot: &mut [u8], cmd: u32, flags: u16, id: u16, data_len: usize, seq: u8) -> Result<usize, FrameError> {
    let Some(total) = (SDPCM_LEN + CDC_LEN).checked_add(data_len) else {
        return Err(FrameError::TooLong);
    };
    let Some(raw) = CMD_LEN.checked_add(total) else {
        return Err(FrameError::TooLong);
    };
    let out = round4(raw);
    if out > slot.len() || total > 2048 {
        return Err(FrameError::TooLong);
    }
    sdpcm(slot, total, seq, CHANNEL_TYPE_CONTROL, SDPCM_LEN)?;
    let base = CMD_LEN + SDPCM_LEN;
    let ok = put_le32(slot, base, cmd)
        && put_le32(slot, base + 4, data_len as u32)
        && put_le16(slot, base + 8, flags)
        && put_le16(slot, base + 10, id)
        && put_le32(slot, base + 12, 0);
    if ok { Ok(out) } else { Err(FrameError::TooLong) }
}
