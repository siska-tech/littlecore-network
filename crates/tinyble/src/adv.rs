//! Streaming advertising reports.
//!
//! Reports are iterated where the controller's event landed; AD structures
//! are iterated inside each report. Nothing is copied or queued: the caller
//! decides what to keep. Malformed input ends the iteration (and is
//! counted by the caller via [`Reports::malformed`]).
//!
//! Legacy LE Advertising Report reports are parsed one after another
//! (event type, address type, address, data length, data, RSSI), the layout
//! controllers emit and Zephyr / BlueZ parse.

use crate::bytes::{le16, u8_at};

/// One advertising report, borrowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report<'a> {
    /// Event type (legacy: 0..=4; extended: the 16-bit properties).
    pub event_type: u16,
    /// Address type.
    pub addr_type: u8,
    /// Advertiser address (little-endian as on the air).
    pub addr: [u8; 6],
    /// RSSI in dBm (127 = unavailable).
    pub rssi: i8,
    /// AD structures.
    pub data: &'a [u8],
}

/// Iterator over the reports of one LE (Extended) Advertising Report event
/// (parameters after the subevent code).
#[derive(Clone, Debug)]
pub struct Reports<'a> {
    rest: &'a [u8],
    left: u8,
    extended: bool,
    /// The event ended early (truncated / inconsistent lengths).
    pub malformed: bool,
}

impl<'a> Reports<'a> {
    /// Legacy reports.
    pub fn legacy(params: &'a [u8]) -> Self {
        Self::new(params, false)
    }

    /// Extended reports.
    pub fn extended(params: &'a [u8]) -> Self {
        Self::new(params, true)
    }

    fn new(params: &'a [u8], extended: bool) -> Self {
        match params.split_first() {
            Some((&n, rest)) => Self { rest, left: n, extended, malformed: false },
            None => Self { rest: &[], left: 0, extended, malformed: true },
        }
    }

    fn next_legacy(&mut self) -> Option<Report<'a>> {
        let r = self.rest;
        let len = u8_at(r, 8)? as usize;
        let data = r.get(9..9 + len)?;
        let rssi = u8_at(r, 9 + len)? as i8;
        let mut addr = [0u8; 6];
        addr.copy_from_slice(r.get(2..8)?);
        self.rest = r.get(10 + len..)?;
        Some(Report { event_type: u8_at(r, 0)? as u16, addr_type: u8_at(r, 1)?, addr, rssi, data })
    }

    fn next_extended(&mut self) -> Option<Report<'a>> {
        // event_type(2) addr_type addr(6) primary_phy secondary_phy sid
        // tx_power rssi interval(2) direct_type direct_addr(6) len data
        let r = self.rest;
        let len = u8_at(r, 23)? as usize;
        let data = r.get(24..24 + len)?;
        let mut addr = [0u8; 6];
        addr.copy_from_slice(r.get(3..9)?);
        let rep = Report { event_type: le16(r, 0)?, addr_type: u8_at(r, 2)?, addr, rssi: u8_at(r, 13)? as i8, data };
        self.rest = r.get(24 + len..)?;
        Some(rep)
    }
}

impl<'a> Iterator for Reports<'a> {
    type Item = Report<'a>;

    fn next(&mut self) -> Option<Report<'a>> {
        if self.left == 0 || self.malformed {
            return None;
        }
        self.left -= 1;
        let r = if self.extended { self.next_extended() } else { self.next_legacy() };
        if r.is_none() {
            self.malformed = true;
        }
        r
    }
}

/// One AD structure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ad<'a> {
    /// AD type.
    pub ty: u8,
    /// Data.
    pub data: &'a [u8],
}

/// Iterator over AD structures; stops at a zero length (padding) or a
/// structure running past the end (`malformed`).
#[derive(Clone, Debug)]
pub struct AdStructs<'a> {
    rest: &'a [u8],
    /// A structure ran past the end of the data.
    pub malformed: bool,
}

impl<'a> AdStructs<'a> {
    /// Over `data`.
    pub fn new(data: &'a [u8]) -> Self {
        Self { rest: data, malformed: false }
    }
}

impl<'a> Iterator for AdStructs<'a> {
    type Item = Ad<'a>;

    fn next(&mut self) -> Option<Ad<'a>> {
        let (&len, r) = self.rest.split_first()?;
        if len == 0 {
            self.rest = &[];
            return None;
        }
        let Some((ty, data)) = r.get(..len as usize).and_then(|s| s.split_first()) else {
            self.malformed = true;
            self.rest = &[];
            return None;
        };
        self.rest = r.get(len as usize..).unwrap_or(&[]);
        Some(Ad { ty: *ty, data })
    }
}

/// AD type: Complete Local Name.
pub const AD_COMPLETE_NAME: u8 = 0x09;
/// AD type: Shortened Local Name.
pub const AD_SHORT_NAME: u8 = 0x08;
/// AD type: Complete List of 16-bit Service UUIDs.
pub const AD_UUID16_COMPLETE: u8 = 0x03;
/// AD type: Incomplete List of 16-bit Service UUIDs.
pub const AD_UUID16_INCOMPLETE: u8 = 0x02;

/// The local name, if present.
pub fn name(data: &[u8]) -> Option<&[u8]> {
    AdStructs::new(data).find(|a| a.ty == AD_COMPLETE_NAME || a.ty == AD_SHORT_NAME).map(|a| a.data)
}

/// Whether the 16-bit service `uuid` is advertised.
pub fn has_uuid16(data: &[u8], uuid: u16) -> bool {
    AdStructs::new(data)
        .filter(|a| a.ty == AD_UUID16_COMPLETE || a.ty == AD_UUID16_INCOMPLETE)
        .any(|a| a.data.as_chunks::<2>().0.iter().any(|c| le16(c, 0) == Some(uuid)))
}
