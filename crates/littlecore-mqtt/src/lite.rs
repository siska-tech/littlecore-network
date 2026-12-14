//! Minimal subscribe-only MQTT 3.1.1 client, QoS 0 (LN5).
//!
//! [`Subscriber`] is a separate, much smaller state machine than
//! [`crate::Session`] for devices that only receive: CONNECT, SUBSCRIBE at
//! QoS 0, keep-alive, and incoming QoS 0 PUBLISH. It shares the topic rules
//! and the [`Frame`] type with the full client but not its session tables,
//! its all-packet decoder or its buffers, so a program that uses only this
//! module does not link them.
//!
//! I/O: [`LiteReader`] reads the fixed header and then exactly the packet
//! body into the caller's receive buffer, so no bytes of the next packet are
//! ever buffered and nothing is moved (one copy, stream → rx, as with
//! [`crate::PacketReader`]). [`LiteOutbox`] appends whole packets to the
//! caller's transmit buffer and never compacts: when a packet does not fit
//! behind unsent bytes the call returns [`MqttError::Busy`] (flush and
//! retry).
//!
//! Decoding stays strict (the same rules as [`crate::codec::decode`] for
//! the packets accepted here): reserved flags, minimal remaining length,
//! valid UTF-8 topic without U+0000 or wildcards, exact lengths, matching
//! SUBACK identifier and code count. Because only QoS 0 is requested, the
//! server must not deliver QoS 1/2 (MQTT 3.1.1 §3.8.4): such a PUBLISH, and
//! any packet type other than CONNACK, SUBACK, PUBLISH and PINGRESP, is a
//! protocol error. Nothing is acknowledged, so no packet identifier state
//! survives a reconnect; subscribe again after each CONNACK unless the
//! server reports a present session.

use littlecore_net::Instant;
use littlecore_net::io::{IoError, NbStream};

use crate::codec::MAX_REMAINING;
use crate::io::Frame;
use crate::{MqttError, Timing};

/// Exact-length framing over a caller-owned receive buffer.
#[derive(Clone, Copy, Debug, Default)]
pub struct LiteReader {
    /// Bytes of the current packet in `rx` (header and body).
    have: usize,
    /// Header length once the remaining length is complete, else 0.
    hl: usize,
    /// Remaining length.
    rem: u32,
    /// Bytes of an oversized packet still to discard.
    skip: u32,
}

impl LiteReader {
    /// Empty reader.
    pub const fn new() -> Self {
        Self { have: 0, hl: 0, rem: 0, skip: 0 }
    }

    /// Drop the partial packet (after a disconnect).
    pub fn clear(&mut self) {
        *self = Self::new();
    }

    /// LN6: zero every byte of `rx` except a partial packet being read
    /// (each packet is read to the front of `rx`, so this erases the last
    /// returned packet). The stream position is kept: call it after
    /// handling each frame.
    pub fn scrub(&self, rx: &mut [u8]) {
        let keep = if self.skip > 0 { 0 } else { self.have };
        if let Some(rest) = rx.get_mut(keep..) {
            rest.fill(0);
        }
    }

    /// LN6: zero `rx` and drop the partial packet (after a disconnect or a
    /// failure; the stream position is lost).
    pub fn wipe(&mut self, rx: &mut [u8]) {
        rx.fill(0);
        self.clear();
    }

    /// Next packet, `Ok(None)` when the stream would block. `rx` must be the
    /// same buffer on every call and at least 5 bytes long; the frame is
    /// valid until the next call. A packet larger than `rx` is returned as
    /// [`Frame::Oversized`] (with an empty prefix) and discarded.
    pub fn next<'r, S: NbStream>(&mut self, stream: &mut S, rx: &'r mut [u8]) -> Result<Option<Frame<'r>>, MqttError> {
        if rx.len() < 5 {
            return Err(MqttError::InvalidState);
        }
        loop {
            // How many bytes to read next.
            let want = if self.skip > 0 {
                rx.len().min(usize::try_from(self.skip).unwrap_or(usize::MAX))
            } else if self.hl == 0 {
                // Fixed header: one byte at a time until the length ends.
                1
            } else {
                let total = usize::try_from(self.rem).ok().and_then(|r| r.checked_add(self.hl)).ok_or(MqttError::PacketTooLarge)?;
                if self.have >= total {
                    let header = rx.first().copied().unwrap_or(0);
                    let body = rx.get(self.hl..total).unwrap_or(&[]);
                    *self = Self::new();
                    return Ok(Some(Frame::Whole { header, body }));
                }
                total.saturating_sub(self.have)
            };
            let start = if self.skip > 0 { 0 } else { self.have };
            let end = start.saturating_add(want);
            let dst = rx.get_mut(start..end).ok_or(MqttError::InvalidState)?;
            let n = match stream.read(dst) {
                Ok(0) | Err(IoError::WouldBlock) => return Ok(None),
                Ok(n) => n.min(want),
                Err(IoError::Finished) => return Err(MqttError::Closed),
                Err(e) => return Err(MqttError::Io(e)),
            };
            if self.skip > 0 {
                self.skip = self.skip.saturating_sub(u32::try_from(n).unwrap_or(u32::MAX));
                continue;
            }
            self.have = self.have.saturating_add(n);
            if self.hl == 0 && self.have >= 2 {
                // Remaining length: minimal form, at most 4 bytes.
                let b = rx.get(self.have.saturating_sub(1)).copied().unwrap_or(0);
                let shift: u32 = match self.have {
                    2 => 0,
                    3 => 7,
                    4 => 14,
                    _ => 21,
                };
                self.rem |= u32::from(b & 0x7f) << shift;
                if b & 0x80 == 0 {
                    if self.have > 2 && b == 0 {
                        return Err(MqttError::Malformed);
                    }
                    self.hl = self.have;
                    let total = usize::try_from(self.rem).ok().and_then(|r| r.checked_add(self.hl));
                    if total.is_none_or(|t| t > rx.len()) {
                        let header = rx.first().copied().unwrap_or(0);
                        if header & 0xf0 != 0x30 {
                            return Err(MqttError::PacketTooLarge);
                        }
                        let rem = self.rem;
                        *self = Self { skip: rem, ..Self::new() };
                        return Ok(Some(Frame::Oversized { header, prefix: &[], total: rem }));
                    }
                } else if self.have == 5 {
                    return Err(MqttError::Malformed);
                }
            }
        }
    }
}

/// Append-only transmit buffer for the minimal client.
#[derive(Debug)]
pub struct LiteOutbox<'b> {
    buf: &'b mut [u8],
    start: usize,
    end: usize,
}

impl<'b> LiteOutbox<'b> {
    /// Empty outbox over `buf` (its length bounds one outbound packet).
    pub fn new(buf: &'b mut [u8]) -> Self {
        Self { buf, start: 0, end: 0 }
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

    /// LN6: zero the bytes already written (and the free tail); waiting
    /// bytes are kept (see [`crate::Outbox::scrub`]).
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

    /// Writer over the free tail; nothing is committed until [`W::commit`].
    fn writer(&mut self) -> W<'_> {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
        let busy = self.end > 0;
        W { buf: self.buf.get_mut(self.end..).unwrap_or(&mut []), len: 0, busy, end: &mut self.end }
    }
}

/// CONNECT parameters of the minimal client (MQTT 3.1.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LiteConnect<'a> {
    /// Client identifier. Empty requires `clean_session`.
    pub client_id: &'a str,
    /// Keep-alive (s); 0 disables.
    pub keep_alive_s: u16,
    /// Clean session.
    pub clean_session: bool,
    /// User name.
    pub username: Option<&'a str>,
    /// Password (requires a user name).
    pub password: Option<&'a [u8]>,
}

/// What a handled packet means to the application.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LiteEvent<'a> {
    /// CONNACK accepted.
    Connected {
        /// The server resumed a stored session.
        session_present: bool,
    },
    /// SUBACK: `granted` filters were accepted (code 0), the rest refused
    /// (code 0x80).
    Subscribed {
        /// Packet identifier.
        pid: u16,
        /// Number of accepted filters.
        granted: u16,
    },
    /// QoS 0 application message (borrowed from the receive buffer).
    Message {
        /// Topic.
        topic: &'a str,
        /// Payload.
        payload: &'a [u8],
        /// Retained message.
        retain: bool,
    },
    /// A QoS 0 PUBLISH larger than the receive buffer was discarded.
    Oversized {
        /// Its remaining length.
        total: u32,
    },
    /// PINGRESP.
    Pong,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Disconnected,
    Connecting,
    Connected,
}

/// Subscribe-only MQTT 3.1.1 client at QoS 0. 28 bytes on a 32-bit target.
#[derive(Clone, Copy, Debug)]
pub struct Subscriber {
    state: State,
    /// CONNACK or PINGRESP deadline.
    deadline: Option<Instant>,
    last_tx: Instant,
    keep_alive_ms: u32,
    ping_timeout_ms: u32,
    next_pid: u16,
    /// Outstanding SUBSCRIBE: identifier and number of filters.
    pending: Option<(u16, u16)>,
}

impl Default for Subscriber {
    fn default() -> Self {
        Self::new()
    }
}

/// Bounded writer for one packet into a [`LiteOutbox`].
struct W<'b> {
    buf: &'b mut [u8],
    len: usize,
    /// Unsent bytes precede the free tail (a full tail is then `Busy`).
    busy: bool,
    end: &'b mut usize,
}

impl W<'_> {
    fn full(&self) -> MqttError {
        if self.busy { MqttError::Busy } else { MqttError::PacketTooLarge }
    }
    fn commit(self) {
        *self.end = self.end.saturating_add(self.len);
    }
    fn put(&mut self, s: &[u8]) -> Result<(), MqttError> {
        let end = self.len.checked_add(s.len()).ok_or(MqttError::TooLong)?;
        let full = self.full();
        let dst = self.buf.get_mut(self.len..end).ok_or(full)?;
        if dst.len() != s.len() {
            return Err(full);
        }
        dst.copy_from_slice(s);
        self.len = end;
        Ok(())
    }
    fn bin(&mut self, s: &[u8]) -> Result<(), MqttError> {
        let n = u16::try_from(s.len()).map_err(|_| MqttError::TooLong)?;
        self.put(&n.to_be_bytes())?;
        self.put(s)
    }
    /// Fixed header with a minimal remaining length.
    fn header(&mut self, first: u8, rem: usize) -> Result<(), MqttError> {
        let mut v = u32::try_from(rem).map_err(|_| MqttError::TooLong)?;
        if v > MAX_REMAINING {
            return Err(MqttError::TooLong);
        }
        self.put(&[first])?;
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v > 0 {
                b |= 0x80;
            }
            self.put(&[b])?;
            if v == 0 {
                return Ok(());
            }
        }
    }
}

/// Length of a length-prefixed field.
fn field(n: usize) -> Result<usize, MqttError> {
    if n > usize::from(u16::MAX) {
        return Err(MqttError::TooLong);
    }
    n.checked_add(2).ok_or(MqttError::TooLong)
}

fn sum(parts: &[usize]) -> Result<usize, MqttError> {
    parts.iter().try_fold(0usize, |a, &p| a.checked_add(p)).ok_or(MqttError::TooLong)
}

impl Subscriber {
    /// New disconnected client.
    pub const fn new() -> Self {
        Self {
            state: State::Disconnected,
            deadline: None,
            last_tx: Instant(0),
            keep_alive_ms: 0,
            ping_timeout_ms: 15_000,
            next_pid: 1,
            pending: None,
        }
    }

    /// True after CONNACK until a disconnect.
    pub fn is_connected(&self) -> bool {
        self.state == State::Connected
    }

    /// Queue CONNECT on a freshly connected stream.
    pub fn connect(&mut self, now: Instant, c: &LiteConnect<'_>, timing: Timing, out: &mut LiteOutbox<'_>) -> Result<(), MqttError> {
        if self.state != State::Disconnected {
            return Err(MqttError::InvalidState);
        }
        if (c.password.is_some() && c.username.is_none()) || (c.client_id.is_empty() && !c.clean_session) {
            return Err(MqttError::InvalidArgument);
        }
        let user = c.username.map(|u| field(u.len())).transpose()?.unwrap_or(0);
        let pass = c.password.map(|p| field(p.len())).transpose()?.unwrap_or(0);
        let rem = sum(&[10, field(c.client_id.len())?, user, pass])?;
        let flags = u8::from(c.username.is_some()) << 7 | u8::from(c.password.is_some()) << 6 | u8::from(c.clean_session) << 1;
        let mut w = out.writer();
        w.header(0x10, rem)?;
        w.put(&[0, 4, b'M', b'Q', b'T', b'T', 4, flags])?;
        w.put(&c.keep_alive_s.to_be_bytes())?;
        w.bin(c.client_id.as_bytes())?;
        if let Some(u) = c.username {
            w.bin(u.as_bytes())?;
        }
        if let Some(p) = c.password {
            w.bin(p)?;
        }
        w.commit();
        // At most 65,535,000: no overflow (and no 64-bit multiply on Armv6-M).
        self.keep_alive_ms = u32::from(c.keep_alive_s).wrapping_mul(1000);
        self.ping_timeout_ms = timing.ping_timeout_ms;
        self.last_tx = now;
        self.pending = None;
        self.deadline = Some(now.add_ms(timing.connect_timeout_ms));
        self.state = State::Connecting;
        Ok(())
    }

    /// Queue SUBSCRIBE for `filters` at QoS 0 (one request outstanding at a
    /// time). Returns its packet identifier.
    pub fn subscribe(&mut self, now: Instant, filters: &[&str], out: &mut LiteOutbox<'_>) -> Result<u16, MqttError> {
        if self.state != State::Connected {
            return Err(MqttError::NotConnected);
        }
        if self.pending.is_some() {
            return Err(MqttError::InflightFull);
        }
        let count = u16::try_from(filters.len()).map_err(|_| MqttError::TooLong)?;
        if count == 0 {
            return Err(MqttError::InvalidArgument);
        }
        let mut rem = 2usize;
        for f in filters {
            crate::topic::check_filter(f)?;
            rem = sum(&[rem, field(f.len())?, 1])?;
        }
        let pid = self.next_pid;
        let mut w = out.writer();
        w.header(0x82, rem)?;
        w.put(&pid.to_be_bytes())?;
        for f in filters {
            w.bin(f.as_bytes())?;
            w.put(&[0])?;
        }
        w.commit();
        self.next_pid = self.next_pid.checked_add(1).unwrap_or(1);
        self.pending = Some((pid, count));
        self.last_tx = now;
        Ok(pid)
    }

    /// Next instant [`Subscriber::poll`] has work.
    pub fn poll_at(&self) -> Option<Instant> {
        match self.state {
            State::Disconnected => None,
            State::Connecting => self.deadline,
            State::Connected => {
                let ping = (self.keep_alive_ms > 0 && self.deadline.is_none()).then(|| self.last_tx.add_ms(self.keep_alive_ms));
                Instant::min_opt(ping, self.deadline)
            }
        }
    }

    /// Run timers: CONNACK and PINGRESP deadlines (errors; the connection is
    /// then lost) and the keep-alive PINGREQ.
    pub fn poll(&mut self, now: Instant, out: &mut LiteOutbox<'_>) -> Result<(), MqttError> {
        if self.state == State::Disconnected {
            return Ok(());
        }
        if self.deadline.is_some_and(|d| now.reached(d)) {
            let e = if self.state == State::Connecting { MqttError::TimedOut } else { MqttError::KeepAliveTimeout };
            self.connection_lost();
            return Err(e);
        }
        if self.state == State::Connected && self.keep_alive_ms > 0 && self.deadline.is_none() && now.since(self.last_tx) >= self.keep_alive_ms {
            let mut w = out.writer();
            w.put(&[0xc0, 0])?;
            w.commit();
            self.last_tx = now;
            self.deadline = Some(now.add_ms(self.ping_timeout_ms));
        }
        Ok(())
    }

    /// Handle a received frame. Errors are fatal for the connection
    /// ([`Subscriber::connection_lost`] has been applied).
    pub fn handle<'a>(&mut self, frame: Frame<'a>) -> Result<LiteEvent<'a>, MqttError> {
        let r = self.dispatch(frame);
        if r.is_err() {
            self.connection_lost();
        }
        r
    }

    fn dispatch<'a>(&mut self, frame: Frame<'a>) -> Result<LiteEvent<'a>, MqttError> {
        let (header, body) = match frame {
            Frame::Whole { header, body } => (header, body),
            Frame::Oversized { header, total, .. } => {
                // Only QoS 0 may arrive (flags 0 or retain).
                if self.state != State::Connected || header & 0xfe != 0x30 {
                    return Err(MqttError::ProtocolError);
                }
                return Ok(LiteEvent::Oversized { total });
            }
        };
        match (self.state, header) {
            (State::Connecting, 0x20) => {
                let [flags, code] = *body else { return Err(MqttError::Malformed) };
                if flags & 0xfe != 0 || (code != 0 && flags != 0) || code > 5 {
                    return Err(MqttError::Malformed);
                }
                if code != 0 {
                    return Err(MqttError::Refused(code));
                }
                self.state = State::Connected;
                self.deadline = None;
                Ok(LiteEvent::Connected { session_present: flags == 1 })
            }
            (State::Connected, 0x90) => {
                let Some(([p0, p1], codes)) = body.split_first_chunk::<2>().map(|(p, c)| (*p, c)) else {
                    return Err(MqttError::Malformed);
                };
                let pid = u16::from_be_bytes([p0, p1]);
                if pid == 0 || codes.is_empty() || !codes.iter().all(|&c| matches!(c, 0..=2 | 0x80)) {
                    return Err(MqttError::Malformed);
                }
                let (want, count) = self.pending.ok_or(MqttError::ProtocolError)?;
                // QoS 0 was requested: a higher grant is a protocol error.
                if pid != want || codes.len() != usize::from(count) || codes.iter().any(|&c| matches!(c, 1 | 2)) {
                    return Err(MqttError::ProtocolError);
                }
                self.pending = None;
                let granted = codes.iter().filter(|&&c| c == 0).count();
                Ok(LiteEvent::Subscribed { pid, granted: u16::try_from(granted).unwrap_or(u16::MAX) })
            }
            (State::Connected, 0x30 | 0x31) => {
                let Some(([l0, l1], rest)) = body.split_first_chunk::<2>().map(|(p, c)| (*p, c)) else {
                    return Err(MqttError::Malformed);
                };
                let Some((topic, payload)) = rest.split_at_checked(usize::from(u16::from_be_bytes([l0, l1]))) else {
                    return Err(MqttError::Malformed);
                };
                let topic = core::str::from_utf8(topic).map_err(|_| MqttError::Malformed)?;
                crate::topic::check_topic_name(topic).map_err(|_| MqttError::Malformed)?;
                Ok(LiteEvent::Message { topic, payload, retain: header & 1 != 0 })
            }
            (State::Connected, 0xd0) => {
                if !body.is_empty() {
                    return Err(MqttError::Malformed);
                }
                if self.deadline.is_some() {
                    self.deadline = None;
                }
                Ok(LiteEvent::Pong)
            }
            _ => Err(MqttError::ProtocolError),
        }
    }

    /// The connection is gone (I/O error, timeout, server close).
    pub fn connection_lost(&mut self) {
        self.state = State::Disconnected;
        self.deadline = None;
        self.pending = None;
    }

    /// Queue DISCONNECT and end the connection.
    pub fn disconnect(&mut self, out: &mut LiteOutbox<'_>) -> Result<(), MqttError> {
        if self.state == State::Disconnected {
            return Err(MqttError::NotConnected);
        }
        let mut w = out.writer();
        w.put(&[0xe0, 0])?;
        w.commit();
        self.connection_lost();
        Ok(())
    }
}
