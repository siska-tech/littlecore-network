//! Firmware events (Broadcom Ethernet-encapsulated) and the link state.

use core::ops::Range;

use crate::bytes::{be16, be32, u8_at};

/// Ethernet (14) + Broadcom event header (10) + event message (48).
pub const EVENT_HEADER_LEN: usize = 72;

/// Event types used by the driver (WLC_E_*).
#[allow(missing_docs)]
pub mod code {
    pub const SET_SSID: u32 = 0;
    pub const JOIN: u32 = 1;
    pub const AUTH: u32 = 3;
    pub const DEAUTH: u32 = 5;
    pub const DEAUTH_IND: u32 = 6;
    pub const DISASSOC: u32 = 11;
    pub const DISASSOC_IND: u32 = 12;
    pub const LINK: u32 = 16;
    pub const PSK_SUP: u32 = 46;
    pub const ESCAN_RESULT: u32 = 69;
}

/// Event status codes (WLC_E_STATUS_*).
#[allow(missing_docs)]
pub mod status {
    pub const SUCCESS: u32 = 0;
    pub const FAIL: u32 = 1;
    pub const TIMEOUT: u32 = 2;
    pub const NO_NETWORKS: u32 = 3;
    pub const ABORT: u32 = 4;
    pub const UNSOLICITED: u32 = 6;
    pub const PARTIAL: u32 = 8;
}

/// A validated event, by reference into the RX slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// WLC_E_* code.
    pub code: u32,
    /// WLC_E_STATUS_*.
    pub status: u32,
    /// Reason code.
    pub reason: u32,
    /// Flags.
    pub flags: u16,
    /// Authentication type.
    pub auth_type: u32,
    /// Interface index.
    pub ifidx: u8,
    /// Event data (absolute range in the slot).
    pub data: Range<usize>,
}

/// Event parse errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventError {
    /// Shorter than the headers.
    Short,
    /// Not ether type 0x886c / Broadcom OUI / vendor subtype / event.
    NotEvent,
    /// `datalen` exceeds the frame.
    DataLength,
}

/// Parses the event whose Ethernet frame occupies `range` of `slot`.
pub fn parse(slot: &[u8], range: Range<usize>) -> Result<Event, EventError> {
    let f = slot.get(range.clone()).ok_or(EventError::Short)?;
    if f.len() < EVENT_HEADER_LEN {
        return Err(EventError::Short);
    }
    let ether_type = be16(f, 12).ok_or(EventError::Short)?;
    let subtype = be16(f, 14).ok_or(EventError::Short)?;
    let oui = f.get(19..22).ok_or(EventError::Short)?;
    let user_subtype = be16(f, 22).ok_or(EventError::Short)?;
    if ether_type != 0x886c || oui != [0x00, 0x10, 0x18] || subtype != 0x8001 || user_subtype != 1 {
        return Err(EventError::NotEvent);
    }
    let m = 24;
    let (Some(flags), Some(code), Some(st), Some(reason), Some(auth_type), Some(datalen), Some(ifidx)) = (
        be16(f, m + 2),
        be32(f, m + 4),
        be32(f, m + 8),
        be32(f, m + 12),
        be32(f, m + 16),
        be32(f, m + 20),
        u8_at(f, m + 46),
    ) else {
        return Err(EventError::Short);
    };
    let start = range.start + EVENT_HEADER_LEN;
    let end = start.checked_add(datalen as usize).ok_or(EventError::DataLength)?;
    if end > range.end {
        return Err(EventError::DataLength);
    }
    Ok(Event { code, status: st, reason, flags, auth_type, ifidx, data: start..end })
}

/// Link state as seen by the network stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// Not associated / not keyed.
    Down,
    /// Associated (and keyed on a secure network).
    Up,
}

/// The link-state machine of cyw43 0.7.0 (`runner.rs`, event handling),
/// as a pure function of the event stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkTracker {
    join_ok: bool,
    auth_ok: bool,
    key_ok: bool,
    /// Whether the current network uses WPA/WPA2/WPA3.
    pub secure: bool,
}

impl LinkTracker {
    /// Feeds one event; returns the new link state if it may have changed.
    pub fn on_event(&mut self, ev: &Event) -> Option<Link> {
        use code::*;
        use status::*;
        let changed = match (ev.code, ev.status, ev.flags, ev.reason, ev.auth_type) {
            (LINK, SUCCESS, 0, ..) | (DEAUTH, SUCCESS, ..) | (AUTH, FAIL, _, 16, 3) => {
                self.join_ok = false;
                self.auth_ok = false;
                self.key_ok = false;
                true
            }
            (AUTH, s, ..) if s != UNSOLICITED => {
                self.auth_ok = s == SUCCESS;
                false
            }
            (JOIN, SUCCESS, ..) => {
                self.join_ok = true;
                true
            }
            (PSK_SUP, UNSOLICITED, 0, 0, _) => {
                if self.auth_ok {
                    self.key_ok = true;
                    true
                } else {
                    false
                }
            }
            (PSK_SUP, _, _, 14, _) => false,
            (PSK_SUP, ..) => {
                self.key_ok = false;
                true
            }
            _ => false,
        };
        changed.then_some(self.link())
    }

    /// Current link state.
    pub fn link(&self) -> Link {
        if self.join_ok && (!self.secure || self.key_ok) { Link::Up } else { Link::Down }
    }

    /// Forget everything (leave / reset).
    pub fn clear(&mut self) {
        *self = Self { secure: self.secure, ..Self::default() };
    }
}
