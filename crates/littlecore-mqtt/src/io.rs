//! Zero-copy packet reader and outbound buffer over a non-blocking stream.

use littlecore_net::io::{IoError, NbStream};

use crate::MqttError;
use crate::codec::{self, Kind};

/// Move `buf[start..end]` to the front; returns the new end. Written so
/// that no bounds check can fail (link-time panic proof).
fn compact(buf: &mut [u8], start: usize, end: usize) -> usize {
    let Some(live) = buf.get_mut(..end) else { return 0 };
    if start > live.len() {
        return 0;
    }
    live.copy_within(start.., 0);
    live.len().saturating_sub(start)
}

/// A framed packet borrowed from the receive buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Frame<'r> {
    /// A complete packet: fixed-header byte and body.
    Whole {
        /// Fixed-header byte.
        header: u8,
        /// Body (remaining length bytes).
        body: &'r [u8],
    },
    /// A PUBLISH larger than the receive buffer: its first bytes (topic and
    /// packet identifier when they fit) and its full remaining length. The
    /// rest is discarded by the reader.
    Oversized {
        /// Fixed-header byte.
        header: u8,
        /// Leading body bytes.
        prefix: &'r [u8],
        /// Full remaining length.
        total: u32,
    },
}

/// Frames packets out of a caller-owned receive buffer.
///
/// Stream bytes are read into `rx` and packets are returned as slices of
/// it; a partial packet at the end is moved to the front before the next
/// read (the only copy besides the stream's own).
#[derive(Clone, Copy, Debug, Default)]
pub struct PacketReader {
    start: usize,
    end: usize,
    skip: u32,
    consumed: usize,
}

impl PacketReader {
    /// Empty reader.
    pub const fn new() -> Self {
        Self { start: 0, end: 0, skip: 0, consumed: 0 }
    }

    /// Drop buffered bytes (after a disconnect).
    pub fn clear(&mut self) {
        *self = Self::new();
    }

    /// LN6: zero every byte of `rx` outside the bytes not yet returned
    /// (packets already handled, stale bytes left by compaction). The stream
    /// position is kept: call it after handling each frame.
    pub fn scrub(&self, rx: &mut [u8]) {
        let end = self.end.min(rx.len());
        let live = self.start.saturating_add(self.consumed).min(end);
        if let Some(done) = rx.get_mut(..live) {
            done.fill(0);
        }
        if let Some(stale) = rx.get_mut(end..) {
            stale.fill(0);
        }
    }

    /// LN6: zero `rx` and drop buffered bytes (after a disconnect or a
    /// failure; the stream position is lost).
    pub fn wipe(&mut self, rx: &mut [u8]) {
        rx.fill(0);
        self.clear();
    }

    /// Bytes buffered but not yet returned.
    pub fn buffered(&self) -> usize {
        self.end.saturating_sub(self.start).saturating_sub(self.consumed)
    }

    /// Next packet, `Ok(None)` when the stream would block. `rx` must be the
    /// same buffer on every call and at least 5 bytes long; the returned
    /// frame is valid until the next call.
    pub fn next<'r, S: NbStream>(&mut self, stream: &mut S, rx: &'r mut [u8]) -> Result<Option<Frame<'r>>, MqttError> {
        if rx.len() < 5 || self.end > rx.len() {
            return Err(MqttError::InvalidState);
        }
        self.start = self.start.saturating_add(core::mem::take(&mut self.consumed)).min(self.end);
        loop {
            if self.skip > 0 {
                let avail = self.end.saturating_sub(self.start);
                let n = avail.min(usize::try_from(self.skip).unwrap_or(usize::MAX));
                self.start = self.start.saturating_add(n);
                self.skip = self.skip.saturating_sub(u32::try_from(n).unwrap_or(u32::MAX));
            }
            if self.skip == 0 {
                let win = rx.get(self.start..self.end).unwrap_or(&[]);
                if let Some((header, hl, rem)) = codec::fixed_header(win)? {
                    let total = usize::try_from(rem).ok().and_then(|r| r.checked_add(hl)).ok_or(MqttError::PacketTooLarge)?;
                    if total <= win.len() {
                        let body = self.start.saturating_add(hl)..self.start.saturating_add(total);
                        self.consumed = total;
                        let rx: &'r [u8] = rx;
                        return Ok(Some(Frame::Whole { header, body: rx.get(body).unwrap_or(&[]) }));
                    }
                    if total > rx.len() {
                        if Kind::from_header(header) != Some(Kind::Publish) {
                            return Err(MqttError::PacketTooLarge);
                        }
                        if self.start == 0 && self.end == rx.len() {
                            self.consumed = self.end;
                            self.skip = u32::try_from(total.saturating_sub(self.end)).unwrap_or(u32::MAX);
                            let rx: &'r [u8] = rx;
                            return Ok(Some(Frame::Oversized { header, prefix: rx.get(hl..).unwrap_or(&[]), total: rem }));
                        }
                    }
                }
            }
            if self.start > 0 {
                self.end = compact(rx, self.start, self.end);
                self.start = 0;
            }
            let free = rx.get_mut(self.end..).unwrap_or(&mut []);
            if free.is_empty() {
                // Only reachable while skipping (the buffer was consumed).
                return Err(MqttError::InvalidState);
            }
            match stream.read(free) {
                Ok(0) | Err(IoError::WouldBlock) => return Ok(None),
                Ok(n) => self.end = self.end.saturating_add(n).min(rx.len()),
                Err(IoError::Finished) => return Err(MqttError::Closed),
                Err(e) => return Err(MqttError::Io(e)),
            }
        }
    }
}

/// Outbound packets waiting to be written to the stream.
#[derive(Debug)]
pub struct Outbox<'b> {
    buf: &'b mut [u8],
    start: usize,
    end: usize,
}

impl<'b> Outbox<'b> {
    /// Empty outbox over `buf` (its length bounds one outbound packet).
    pub fn new(buf: &'b mut [u8]) -> Self {
        Self { buf, start: 0, end: 0 }
    }

    /// Free space (after compaction).
    pub fn free(&self) -> usize {
        self.buf.len().saturating_sub(self.pending())
    }

    /// Bytes waiting.
    pub fn pending(&self) -> usize {
        self.end.saturating_sub(self.start)
    }

    /// Discard waiting bytes (after a disconnect) and wipe the buffer.
    pub fn clear(&mut self) {
        self.buf.fill(0);
        self.start = 0;
        self.end = 0;
    }

    /// Append a packet produced by `f` (which gets the free space and
    /// returns the length written). On error nothing is appended.
    pub fn push(&mut self, f: impl FnOnce(&mut [u8]) -> Result<usize, MqttError>) -> Result<(), MqttError> {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        } else if self.start > 0 {
            self.end = compact(self.buf, self.start, self.end);
            self.start = 0;
        }
        let free = self.buf.get_mut(self.end..).unwrap_or(&mut []);
        let busy = self.end > 0;
        let n = f(free).map_err(|e| match e {
            MqttError::BufferFull if busy => MqttError::Busy,
            MqttError::BufferFull => MqttError::PacketTooLarge,
            e => e,
        })?;
        self.end = self.end.saturating_add(n).min(self.buf.len());
        Ok(())
    }

    /// LN6: zero the bytes already written to the stream (and the free
    /// tail); waiting bytes are kept. CONNECT credentials and PUBLISH
    /// payloads otherwise stay in the buffer until overwritten.
    pub fn scrub(&mut self) {
        let end = self.end.min(self.buf.len());
        let start = self.start.min(end);
        if let Some(sent) = self.buf.get_mut(..start) {
            sent.fill(0);
        }
        if let Some(free) = self.buf.get_mut(end..) {
            free.fill(0);
        }
    }

    /// Write as much as the stream takes. `Ok(true)` when empty.
    pub fn flush<S: NbStream>(&mut self, stream: &mut S) -> Result<bool, MqttError> {
        while let Some(rest) = self.buf.get(self.start..self.end).filter(|r| !r.is_empty()) {
            match stream.write(rest) {
                Ok(0) | Err(IoError::WouldBlock) => return Ok(false),
                Ok(n) => self.start = self.start.saturating_add(n.min(rest.len())),
                Err(e) => return Err(MqttError::Io(e)),
            }
        }
        Ok(true)
    }
}
