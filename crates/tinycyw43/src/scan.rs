//! Streaming scan results.
//!
//! Each ESCAN_RESULT event is parsed where it landed and handed to the
//! caller's sink as a borrowed [`Bss`]; nothing is queued. The caller keeps
//! what it wants (all, top-N by RSSI, the first match...). Optional
//! de-duplication keeps the last `D` BSSIDs (6 B each; exact comparison,
//! so two networks can never be merged by a hash collision); when it
//! overflows, the count is reported ([`ScanStats::dedup_evicted`]) so the caller knows a
//! duplicate may follow.
//!
//! cyw43 0.7.0 copies each 124-byte `BssInfo` into a pub-sub queue of 2
//! messages (`Message` ≈ 136 B each), then into the `Scanner` future's
//! output; the RAM is fixed but results are dropped silently when the
//! queue is full (`publish_immediate` overwrites).

use crate::bytes::{le16, le32, u8_at};
use crate::event::{Event, code, status};

/// One scan result, borrowed from the RX slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bss<'a> {
    /// BSSID.
    pub bssid: [u8; 6],
    /// SSID bytes (0..=32).
    pub ssid: &'a [u8],
    /// RSSI (dBm).
    pub rssi: i16,
    /// Primary channel.
    pub channel: u8,
    /// Capability field (bit 4 = privacy).
    pub capability: u16,
    /// Information elements (RSN / WPA / etc.).
    pub ies: &'a [u8],
}

/// What the sink wants next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// Keep delivering.
    Continue,
    /// Stop delivering (the scan keeps running in firmware; its remaining
    /// results are counted as skipped until it ends).
    Stop,
}

/// Result of feeding one event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Not a scan event (or no scan active).
    Ignored,
    /// Scan continues.
    Pending,
    /// Scan finished (`aborted` = firmware reported abort/failure).
    Done {
        /// Firmware status was not SUCCESS.
        aborted: bool,
    },
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScanStats {
    /// Results delivered to the sink.
    pub delivered: u32,
    /// Results suppressed as duplicates.
    pub duplicates: u32,
    /// BSSIDs evicted from the de-duplication window.
    pub dedup_evicted: u32,
    /// Results skipped after the sink said Stop.
    pub skipped: u32,
    /// Malformed results dropped.
    pub malformed: u32,
}

/// Offsets inside a firmware `wl_bss_info` record (as corrected on Embassy
/// main: `ie_length` and `snr` are 2 bytes later than in cyw43 0.7.0).
mod off {
    pub const LENGTH: usize = 4;
    pub const BSSID: usize = 8;
    pub const CAPABILITY: usize = 16;
    pub const SSID_LEN: usize = 18;
    pub const SSID: usize = 19;
    pub const CHANSPEC: usize = 72;
    pub const RSSI: usize = 78;
    pub const CTL_CH: usize = 88;
    pub const IE_OFFSET: usize = 116;
    pub const IE_LENGTH: usize = 120;
    pub const MIN: usize = 124;
}

/// Size of the escan result header before the first record.
const ESCAN_HDR: usize = 12;

/// Parses the single `wl_bss_info` record of an ESCAN_RESULT event.
pub fn parse_bss<'a>(slot: &'a [u8], ev: &Event) -> Option<Bss<'a>> {
    let d = slot.get(ev.data.clone())?;
    let bss_count = le16(d, 10)?;
    if bss_count == 0 {
        return None;
    }
    let r = d.get(ESCAN_HDR..)?;
    let rec_len = le32(r, off::LENGTH)? as usize;
    if rec_len < off::MIN || rec_len > r.len() {
        return None;
    }
    let r = r.get(..rec_len)?;
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(r.get(off::BSSID..off::BSSID + 6)?);
    let ssid_len = u8_at(r, off::SSID_LEN)? as usize;
    if ssid_len > 32 {
        return None;
    }
    let ssid = r.get(off::SSID..off::SSID + ssid_len)?;
    let ie_off = le16(r, off::IE_OFFSET)? as usize;
    let ie_len = le32(r, off::IE_LENGTH)? as usize;
    let ies = r.get(ie_off..ie_off.checked_add(ie_len)?)?;
    let ctl = u8_at(r, off::CTL_CH)?;
    let chanspec = le16(r, off::CHANSPEC)?;
    let channel = if ctl != 0 { ctl } else { (chanspec & 0xFF) as u8 };
    Some(Bss {
        bssid,
        ssid,
        rssi: le16(r, off::RSSI)? as i16,
        channel,
        capability: le16(r, off::CAPABILITY)?,
        ies,
    })
}

/// A scan in progress with a `D`-entry de-duplication window (0 = off).
#[derive(Clone, Debug)]
pub struct ScanStream<const D: usize> {
    seen: [[u8; 6]; D],
    n: usize,
    next: usize,
    active: bool,
    stopped: bool,
    /// Counters.
    pub stats: ScanStats,
}

impl<const D: usize> Default for ScanStream<D> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const D: usize> ScanStream<D> {
    /// Idle.
    pub const fn new() -> Self {
        Self { seen: [[0; 6]; D], n: 0, next: 0, active: false, stopped: false, stats: ScanStats { delivered: 0, duplicates: 0, dedup_evicted: 0, skipped: 0, malformed: 0 } }
    }

    /// Starts accepting results (call when the `escan` iovar was sent).
    pub fn start(&mut self) {
        *self = Self::new();
        self.active = true;
    }

    /// Abandons the scan (cancel / reset / disconnect): later results are
    /// ignored.
    pub fn cancel(&mut self) {
        self.active = false;
    }

    /// Whether a scan is active.
    pub fn active(&self) -> bool {
        self.active
    }

    fn seen_before(&mut self, bssid: &[u8; 6]) -> bool {
        if D == 0 {
            return false;
        }
        if self.seen.iter().take(self.n).any(|x| x == bssid) {
            return true;
        }
        if let Some(slot) = self.seen.get_mut(self.next) {
            *slot = *bssid;
        }
        self.next = (self.next + 1) % D;
        if self.n < D {
            self.n += 1;
        } else {
            self.stats.dedup_evicted = self.stats.dedup_evicted.saturating_add(1);
        }
        false
    }

    /// Feeds one event; calls `sink` for a new result.
    pub fn on_event(&mut self, slot: &[u8], ev: &Event, mut sink: impl FnMut(&Bss<'_>) -> Flow) -> Step {
        if !self.active || ev.code != code::ESCAN_RESULT {
            return Step::Ignored;
        }
        if ev.status != status::PARTIAL {
            self.active = false;
            return Step::Done { aborted: ev.status != status::SUCCESS };
        }
        let Some(bss) = parse_bss(slot, ev) else {
            self.stats.malformed = self.stats.malformed.saturating_add(1);
            return Step::Pending;
        };
        if self.seen_before(&bss.bssid) {
            self.stats.duplicates = self.stats.duplicates.saturating_add(1);
            return Step::Pending;
        }
        if self.stopped {
            self.stats.skipped = self.stats.skipped.saturating_add(1);
            return Step::Pending;
        }
        self.stats.delivered = self.stats.delivered.saturating_add(1);
        if sink(&bss) == Flow::Stop {
            self.stopped = true;
        }
        Step::Pending
    }
}
