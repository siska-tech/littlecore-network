//! MQTT control packet encoding and decoding (MQTT 3.1.1 §2–3, MQTT 5.0
//! §2–3 subset).
//!
//! Decoding is strict: reserved fixed-header flags, minimal variable byte
//! integers, valid UTF-8 without U+0000, non-zero packet identifiers, and
//! exact lengths are required.

use crate::{MqttError, QoS, Version};

/// Largest remaining length (MQTT §1.5.5 / §2.2.3).
pub const MAX_REMAINING: u32 = 268_435_455;

/// Packet types (fixed header high nibble).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(missing_docs)]
pub enum Kind {
    Connect = 1,
    Connack = 2,
    Publish = 3,
    Puback = 4,
    Pubrec = 5,
    Pubrel = 6,
    Pubcomp = 7,
    Subscribe = 8,
    Suback = 9,
    Unsubscribe = 10,
    Unsuback = 11,
    Pingreq = 12,
    Pingresp = 13,
    Disconnect = 14,
    Auth = 15,
}

impl Kind {
    /// Type from a fixed-header byte, checking the reserved flag bits.
    pub fn from_header(b: u8) -> Option<Kind> {
        let flags = b & 0x0f;
        let k = match b >> 4 {
            1 => Kind::Connect,
            2 => Kind::Connack,
            3 => return Some(Kind::Publish),
            4 => Kind::Puback,
            5 => Kind::Pubrec,
            6 => Kind::Pubrel,
            7 => Kind::Pubcomp,
            8 => Kind::Subscribe,
            9 => Kind::Suback,
            10 => Kind::Unsubscribe,
            11 => Kind::Unsuback,
            12 => Kind::Pingreq,
            13 => Kind::Pingresp,
            14 => Kind::Disconnect,
            15 => Kind::Auth,
            _ => return None,
        };
        let want = if matches!(k, Kind::Pubrel | Kind::Subscribe | Kind::Unsubscribe) { 2 } else { 0 };
        (flags == want).then_some(k)
    }
}

/// Byte sink used twice per packet: once to count (`buf` is `None`),
/// once to write. A concrete type, not a trait object, so every call is
/// statically resolved (bounded stack).
pub(crate) struct Sink<'b> {
    buf: Option<&'b mut [u8]>,
    len: usize,
}

impl Sink<'_> {
    fn put(&mut self, s: &[u8]) -> Result<(), MqttError> {
        let end = self.len.checked_add(s.len()).ok_or(MqttError::TooLong)?;
        if let Some(buf) = self.buf.as_deref_mut() {
            let dst = buf.get_mut(self.len..end).ok_or(MqttError::BufferFull)?;
            if dst.len() != s.len() {
                return Err(MqttError::BufferFull);
            }
            dst.copy_from_slice(s);
        }
        self.len = end;
        Ok(())
    }
    fn u8(&mut self, v: u8) -> Result<(), MqttError> {
        self.put(&[v])
    }
    fn u16(&mut self, v: u16) -> Result<(), MqttError> {
        self.put(&v.to_be_bytes())
    }
    fn u32(&mut self, v: u32) -> Result<(), MqttError> {
        self.put(&v.to_be_bytes())
    }
    /// Length-prefixed bytes (≤ 65,535).
    fn bin(&mut self, s: &[u8]) -> Result<(), MqttError> {
        let n = u16::try_from(s.len()).map_err(|_| MqttError::TooLong)?;
        self.u16(n)?;
        self.put(s)
    }
    fn varint(&mut self, v: u32) -> Result<(), MqttError> {
        let mut t = [0u8; 4];
        let n = encode_varint(v, &mut t).ok_or(MqttError::TooLong)?;
        self.put(t.get(..n).unwrap_or(&[]))
    }
}

/// Variable byte integer, minimal form. Returns its length.
pub fn encode_varint(mut v: u32, out: &mut [u8; 4]) -> Option<usize> {
    if v > MAX_REMAINING {
        return None;
    }
    for (i, slot) in out.iter_mut().enumerate() {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v > 0 {
            b |= 0x80;
        }
        *slot = b;
        if v == 0 {
            return Some(i.saturating_add(1));
        }
    }
    None
}

/// Write a packet: fixed header byte, remaining length, then `body` (run
/// once to count and once to write). Returns the packet length; nothing is
/// written past `out` and the packet must not exceed `max_packet`.
pub(crate) fn packet(out: &mut [u8], max_packet: u32, header: u8, body: impl Fn(&mut Sink<'_>) -> Result<(), MqttError>) -> Result<usize, MqttError> {
    let mut c = Sink { buf: None, len: 0 };
    body(&mut c)?;
    let rem = u32::try_from(c.len).map_err(|_| MqttError::TooLong)?;
    let mut b = Sink { buf: Some(out), len: 0 };
    b.u8(header)?;
    b.varint(rem)?;
    let total = u32::try_from(b.len).ok().and_then(|h| h.checked_add(rem)).ok_or(MqttError::TooLong)?;
    if total > max_packet {
        return Err(MqttError::TooLong);
    }
    body(&mut b)?;
    Ok(b.len)
}

/// Strict reader over a packet body.
#[derive(Clone, Copy, Debug)]
pub struct Rd<'a> {
    b: &'a [u8],
}

impl<'a> Rd<'a> {
    /// Reader over `b`.
    pub fn new(b: &'a [u8]) -> Self {
        Self { b }
    }
    /// Remaining bytes.
    pub fn rest(&self) -> &'a [u8] {
        self.b
    }
    /// True when consumed.
    pub fn is_empty(&self) -> bool {
        self.b.is_empty()
    }
    /// Take `n` bytes.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], MqttError> {
        if n > self.b.len() {
            return Err(MqttError::Malformed);
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    /// One byte.
    pub fn u8(&mut self) -> Result<u8, MqttError> {
        let [v] = *self.take(1)? else { return Err(MqttError::Malformed) };
        Ok(v)
    }
    /// Two-byte integer.
    pub fn u16(&mut self) -> Result<u16, MqttError> {
        let [a, b] = *self.take(2)? else { return Err(MqttError::Malformed) };
        Ok(u16::from_be_bytes([a, b]))
    }
    /// Four-byte integer.
    pub fn u32(&mut self) -> Result<u32, MqttError> {
        let [a, b, c, d] = *self.take(4)? else { return Err(MqttError::Malformed) };
        Ok(u32::from_be_bytes([a, b, c, d]))
    }
    /// Non-zero packet identifier.
    pub fn pid(&mut self) -> Result<u16, MqttError> {
        let v = self.u16()?;
        if v == 0 { Err(MqttError::Malformed) } else { Ok(v) }
    }
    /// Length-prefixed binary data.
    pub fn bin(&mut self) -> Result<&'a [u8], MqttError> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }
    /// UTF-8 string (MQTT §1.5.3: valid UTF-8, no U+0000).
    pub fn str(&mut self) -> Result<&'a str, MqttError> {
        let s = core::str::from_utf8(self.bin()?).map_err(|_| MqttError::Malformed)?;
        if s.contains('\0') {
            return Err(MqttError::Malformed);
        }
        Ok(s)
    }
    /// Variable byte integer, minimal form.
    pub fn varint(&mut self) -> Result<u32, MqttError> {
        let mut v = 0u32;
        for shift in [0u32, 7, 14, 21] {
            let b = self.u8()?;
            v |= u32::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                if shift > 0 && b == 0 {
                    return Err(MqttError::Malformed);
                }
                return Ok(v);
            }
        }
        Err(MqttError::Malformed)
    }
}

/// Parse a fixed header from the start of `b`: `(header byte, header
/// length, remaining length)`, or `Ok(None)` when more bytes are needed.
pub fn fixed_header(b: &[u8]) -> Result<Option<(u8, usize, u32)>, MqttError> {
    let Some(&first) = b.first() else { return Ok(None) };
    let mut v = 0u32;
    for (i, shift) in [0u32, 7, 14, 21].into_iter().enumerate() {
        let Some(&byte) = b.get(i.saturating_add(1)) else { return Ok(None) };
        v |= u32::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            if i > 0 && byte == 0 {
                return Err(MqttError::Malformed);
            }
            return Ok(Some((first, i.saturating_add(2), v)));
        }
    }
    Err(MqttError::Malformed)
}

/// Will message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Will<'a> {
    /// Topic name.
    pub topic: &'a str,
    /// Payload.
    pub payload: &'a [u8],
    /// QoS.
    pub qos: QoS,
    /// Retain.
    pub retain: bool,
}

/// CONNECT parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Connect<'a> {
    /// Protocol version.
    pub version: Version,
    /// Client identifier (1–23 `[0-9a-zA-Z]` is always accepted; servers
    /// may accept more). Empty requires a clean session in 3.1.1.
    pub client_id: &'a str,
    /// Keep-alive (s); 0 disables.
    pub keep_alive_s: u16,
    /// Clean session (3.1.1) / clean start (5.0).
    pub clean_session: bool,
    /// User name.
    pub username: Option<&'a str>,
    /// Password (3.1.1 requires a user name with it).
    pub password: Option<&'a [u8]>,
    /// Will.
    pub will: Option<Will<'a>>,
    /// 5.0: session expiry interval (s).
    pub session_expiry_s: u32,
    /// 5.0: receive maximum advertised (in-flight QoS 1/2 the server may
    /// send at once).
    pub receive_maximum: u16,
    /// 5.0: maximum packet size the client accepts.
    pub maximum_packet_size: u32,
}

/// Write CONNECT.
pub fn connect(c: &Connect<'_>, out: &mut [u8]) -> Result<usize, MqttError> {
    crate::topic::check_topic_name_opt(c.will.map(|w| w.topic))?;
    let v5 = c.version.is_v5();
    if !v5 && c.password.is_some() && c.username.is_none() {
        return Err(MqttError::InvalidArgument);
    }
    if !v5 && c.client_id.is_empty() && !c.clean_session {
        return Err(MqttError::InvalidArgument);
    }
    let mut flags = 0u8;
    if c.username.is_some() {
        flags |= 0x80;
    }
    if c.password.is_some() {
        flags |= 0x40;
    }
    if let Some(w) = c.will {
        flags |= 0x04 | ((w.qos as u8) << 3) | if w.retain { 0x20 } else { 0 };
    }
    if c.clean_session {
        flags |= 0x02;
    }
    packet(out, MAX_REMAINING, 0x10, |s| {
        s.bin(b"MQTT")?;
        s.u8(if v5 { 5 } else { 4 })?;
        s.u8(flags)?;
        s.u16(c.keep_alive_s)?;
        if v5 {
            // Properties: session expiry (0x11), receive maximum (0x21),
            // maximum packet size (0x27). Topic alias maximum stays 0.
            let mut n = 0u32;
            if c.session_expiry_s != 0 {
                n = n.saturating_add(5);
            }
            if c.receive_maximum != 0 && c.receive_maximum != u16::MAX {
                n = n.saturating_add(3);
            }
            if c.maximum_packet_size != 0 {
                n = n.saturating_add(5);
            }
            s.varint(n)?;
            if c.session_expiry_s != 0 {
                s.u8(0x11)?;
                s.u32(c.session_expiry_s)?;
            }
            if c.receive_maximum != 0 && c.receive_maximum != u16::MAX {
                s.u8(0x21)?;
                s.u16(c.receive_maximum)?;
            }
            if c.maximum_packet_size != 0 {
                s.u8(0x27)?;
                s.u32(c.maximum_packet_size)?;
            }
        }
        s.bin(c.client_id.as_bytes())?;
        if let Some(w) = c.will {
            if v5 {
                s.varint(0)?;
            }
            s.bin(w.topic.as_bytes())?;
            s.bin(w.payload)?;
        }
        if let Some(u) = c.username {
            s.bin(u.as_bytes())?;
        }
        if let Some(p) = c.password {
            s.bin(p)?;
        }
        Ok(())
    })
}

/// PUBLISH header fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublishHeader<'a> {
    /// Topic name.
    pub topic: &'a str,
    /// QoS.
    pub qos: QoS,
    /// Retain flag.
    pub retain: bool,
    /// Duplicate delivery flag.
    pub dup: bool,
    /// Packet identifier (QoS 1/2).
    pub pid: Option<u16>,
}

/// Write PUBLISH.
pub fn publish(version: Version, h: &PublishHeader<'_>, payload: &[u8], max_packet: u32, out: &mut [u8]) -> Result<usize, MqttError> {
    crate::topic::check_topic_name(h.topic)?;
    if (h.qos == QoS::AtMostOnce) != h.pid.is_none() || h.pid == Some(0) || (h.qos == QoS::AtMostOnce && h.dup) {
        return Err(MqttError::InvalidArgument);
    }
    let header = 0x30 | (u8::from(h.dup) << 3) | ((h.qos as u8) << 1) | u8::from(h.retain);
    packet(out, max_packet, header, |s| {
        s.bin(h.topic.as_bytes())?;
        if let Some(p) = h.pid {
            s.u16(p)?;
        }
        if version.is_v5() {
            s.varint(0)?;
        }
        s.put(payload)
    })
}

/// Write PUBACK / PUBREC / PUBREL / PUBCOMP (success, short form).
pub fn ack(kind: Kind, pid: u16, out: &mut [u8]) -> Result<usize, MqttError> {
    let header = match kind {
        Kind::Puback => 0x40,
        Kind::Pubrec => 0x50,
        Kind::Pubrel => 0x62,
        Kind::Pubcomp => 0x70,
        _ => return Err(MqttError::InvalidArgument),
    };
    packet(out, MAX_REMAINING, header, |s| s.u16(pid))
}

/// Subscription options (MQTT 5.0 §3.8.3.1; only QoS is sent in 3.1.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubOptions {
    /// Maximum QoS.
    pub qos: QoS,
    /// 5.0: no local.
    pub no_local: bool,
    /// 5.0: retain as published.
    pub retain_as_published: bool,
    /// 5.0: retain handling (0–2).
    pub retain_handling: u8,
}

impl SubOptions {
    /// Options with only a QoS.
    pub const fn qos(qos: QoS) -> Self {
        Self { qos, no_local: false, retain_as_published: false, retain_handling: 0 }
    }
}

/// Write SUBSCRIBE.
pub fn subscribe(version: Version, pid: u16, filters: &[(&str, SubOptions)], max_packet: u32, out: &mut [u8]) -> Result<usize, MqttError> {
    if filters.is_empty() || pid == 0 {
        return Err(MqttError::InvalidArgument);
    }
    for (f, o) in filters {
        crate::topic::check_filter(f)?;
        if o.retain_handling > 2 || (!version.is_v5() && (o.no_local || o.retain_as_published || o.retain_handling != 0)) {
            return Err(MqttError::InvalidArgument);
        }
        // MQTT 5.0 §3.8.3.1: no local on a shared subscription is an error.
        if o.no_local && f.starts_with("$share/") {
            return Err(MqttError::InvalidArgument);
        }
    }
    packet(out, max_packet, 0x82, |s| {
        s.u16(pid)?;
        if version.is_v5() {
            s.varint(0)?;
        }
        for (f, o) in filters {
            s.bin(f.as_bytes())?;
            s.u8((o.qos as u8) | (u8::from(o.no_local) << 2) | (u8::from(o.retain_as_published) << 3) | (o.retain_handling << 4))?;
        }
        Ok(())
    })
}

/// Write UNSUBSCRIBE.
pub fn unsubscribe(version: Version, pid: u16, filters: &[&str], max_packet: u32, out: &mut [u8]) -> Result<usize, MqttError> {
    if filters.is_empty() || pid == 0 {
        return Err(MqttError::InvalidArgument);
    }
    for f in filters {
        crate::topic::check_filter(f)?;
    }
    packet(out, max_packet, 0xa2, |s| {
        s.u16(pid)?;
        if version.is_v5() {
            s.varint(0)?;
        }
        for f in filters {
            s.bin(f.as_bytes())?;
        }
        Ok(())
    })
}

/// Write PINGREQ.
pub fn pingreq(out: &mut [u8]) -> Result<usize, MqttError> {
    packet(out, MAX_REMAINING, 0xc0, |_| Ok(()))
}

/// Write DISCONNECT (normal disconnection).
pub fn disconnect(out: &mut [u8]) -> Result<usize, MqttError> {
    packet(out, MAX_REMAINING, 0xe0, |_| Ok(()))
}

/// MQTT 5.0 properties the client acts on (others are validated and
/// skipped).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Props<'a> {
    /// 0x11 session expiry interval.
    pub session_expiry: Option<u32>,
    /// 0x21 receive maximum.
    pub receive_maximum: Option<u16>,
    /// 0x24 maximum QoS.
    pub maximum_qos: Option<u8>,
    /// 0x25 retain available.
    pub retain_available: Option<bool>,
    /// 0x27 maximum packet size.
    pub maximum_packet_size: Option<u32>,
    /// 0x12 assigned client identifier.
    pub assigned_client_id: Option<&'a str>,
    /// 0x13 server keep alive.
    pub server_keep_alive: Option<u16>,
    /// 0x23 topic alias (PUBLISH).
    pub topic_alias: Option<u16>,
    /// 0x22 topic alias maximum.
    pub topic_alias_maximum: Option<u16>,
    /// 0x1f reason string.
    pub reason_string: Option<&'a str>,
}

/// Parse a 5.0 property block (length prefix included) for packet `kind`.
/// Unknown identifiers, identifiers not allowed in `kind`, and duplicates
/// of single-valued properties are malformed.
pub fn props<'a>(r: &mut Rd<'a>, kind: Kind) -> Result<Props<'a>, MqttError> {
    let n = r.varint()?;
    let mut p = Rd::new(r.take(usize::try_from(n).map_err(|_| MqttError::Malformed)?)?);
    let mut out = Props::default();
    let mut seen = 0u64;
    while !p.is_empty() {
        let id = p.varint()?;
        let bit = 1u64.checked_shl(id).unwrap_or(0);
        // 0x26 user property and 0x0b subscription identifier may repeat.
        if id != 0x26 && id != 0x0b {
            if bit == 0 || seen & bit != 0 {
                return Err(MqttError::Malformed);
            }
            seen |= bit;
        }
        let allowed = match kind {
            Kind::Connack => matches!(id, 0x11 | 0x21 | 0x24 | 0x25 | 0x27 | 0x12 | 0x22 | 0x1f | 0x26 | 0x28 | 0x29 | 0x2a | 0x13 | 0x1a | 0x1c | 0x15 | 0x16),
            Kind::Publish => matches!(id, 0x01 | 0x02 | 0x23 | 0x08 | 0x09 | 0x26 | 0x0b | 0x03),
            Kind::Puback | Kind::Pubrec | Kind::Pubrel | Kind::Pubcomp | Kind::Suback | Kind::Unsuback => matches!(id, 0x1f | 0x26),
            Kind::Disconnect => matches!(id, 0x11 | 0x1f | 0x26 | 0x1c),
            _ => false,
        };
        if !allowed {
            return Err(MqttError::Malformed);
        }
        match id {
            0x01 | 0x17 | 0x19 | 0x24 | 0x25 | 0x28 | 0x29 | 0x2a => {
                let v = p.u8()?;
                if v > 1 {
                    return Err(MqttError::Malformed);
                }
                match id {
                    0x24 => out.maximum_qos = Some(v),
                    0x25 => out.retain_available = Some(v == 1),
                    _ => {}
                }
            }
            0x13 | 0x21 | 0x22 | 0x23 => {
                let v = p.u16()?;
                match id {
                    0x13 => out.server_keep_alive = Some(v),
                    0x21 if v == 0 => return Err(MqttError::Malformed),
                    0x21 => out.receive_maximum = Some(v),
                    0x22 => out.topic_alias_maximum = Some(v),
                    _ => out.topic_alias = Some(v),
                }
            }
            0x02 | 0x11 | 0x18 | 0x27 => {
                let v = p.u32()?;
                match id {
                    0x11 => out.session_expiry = Some(v),
                    0x27 if v == 0 => return Err(MqttError::Malformed),
                    0x27 => out.maximum_packet_size = Some(v),
                    _ => {}
                }
            }
            0x0b => {
                if p.varint()? == 0 {
                    return Err(MqttError::Malformed);
                }
            }
            0x03 | 0x08 | 0x12 | 0x15 | 0x1a | 0x1c | 0x1f => {
                let s = p.str()?;
                match id {
                    0x12 => out.assigned_client_id = Some(s),
                    0x1f => out.reason_string = Some(s),
                    _ => {}
                }
            }
            0x09 | 0x16 => {
                p.bin()?;
            }
            0x26 => {
                p.str()?;
                p.str()?;
            }
            _ => return Err(MqttError::Malformed),
        }
    }
    Ok(out)
}

/// A decoded server-to-client packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Packet<'a> {
    /// CONNACK.
    Connack {
        /// Session present.
        session_present: bool,
        /// Return code (3.1.1) or reason code (5.0); 0 is success.
        code: u8,
        /// 5.0 properties.
        props: Props<'a>,
    },
    /// PUBLISH.
    Publish {
        /// Header fields.
        header: PublishHeader<'a>,
        /// Payload (borrowed).
        payload: &'a [u8],
        /// 5.0 properties.
        props: Props<'a>,
    },
    /// PUBACK, PUBREC, PUBREL or PUBCOMP.
    Ack {
        /// Which acknowledgement.
        kind: Kind,
        /// Packet identifier.
        pid: u16,
        /// 5.0 reason code (0 in 3.1.1).
        reason: u8,
    },
    /// SUBACK.
    Suback {
        /// Packet identifier.
        pid: u16,
        /// One return/reason code per filter.
        codes: &'a [u8],
    },
    /// UNSUBACK.
    Unsuback {
        /// Packet identifier.
        pid: u16,
        /// 5.0 reason codes (empty in 3.1.1).
        codes: &'a [u8],
    },
    /// PINGRESP.
    Pingresp,
    /// 5.0 server DISCONNECT.
    Disconnect {
        /// Reason code.
        reason: u8,
    },
}

/// Decode a complete packet received by a client.
pub fn decode(version: Version, header: u8, body: &[u8]) -> Result<Packet<'_>, MqttError> {
    let kind = Kind::from_header(header).ok_or(MqttError::Malformed)?;
    let v5 = version.is_v5();
    let mut r = Rd::new(body);
    let p = match kind {
        Kind::Connack => {
            let flags = r.u8()?;
            let code = r.u8()?;
            if flags & 0xfe != 0 || (code != 0 && flags != 0) {
                return Err(MqttError::Malformed);
            }
            let props = if v5 { props(&mut r, kind)? } else { Props::default() };
            if !v5 && code > 5 {
                return Err(MqttError::Malformed);
            }
            Packet::Connack { session_present: flags == 1, code, props }
        }
        Kind::Publish => {
            let qos = QoS::from_bits((header >> 1) & 3).ok_or(MqttError::Malformed)?;
            let dup = header & 0x08 != 0;
            if qos == QoS::AtMostOnce && dup {
                return Err(MqttError::Malformed);
            }
            let topic = r.str()?;
            let pid = if qos == QoS::AtMostOnce { None } else { Some(r.pid()?) };
            let props = if v5 { props(&mut r, kind)? } else { Props::default() };
            // Topic aliases are not supported (alias maximum 0 is
            // advertised), so the topic must be present and valid.
            if props.topic_alias.is_some() {
                return Err(MqttError::ProtocolError);
            }
            crate::topic::check_topic_name(topic).map_err(|_| MqttError::Malformed)?;
            let payload = r.rest();
            r = Rd::new(&[]);
            Packet::Publish { header: PublishHeader { topic, qos, retain: header & 1 != 0, dup, pid }, payload, props }
        }
        Kind::Puback | Kind::Pubrec | Kind::Pubrel | Kind::Pubcomp => {
            let pid = r.pid()?;
            let mut reason = 0;
            if v5 && !r.is_empty() {
                reason = r.u8()?;
                if !r.is_empty() {
                    props(&mut r, kind)?;
                }
            }
            Packet::Ack { kind, pid, reason }
        }
        Kind::Suback => {
            let pid = r.pid()?;
            if v5 {
                props(&mut r, kind)?;
            }
            let codes = r.rest();
            let ok = |c: &u8| if v5 { matches!(c, 0..=2 | 0x80 | 0x83 | 0x87 | 0x8f | 0x91 | 0x97 | 0x9e | 0xa1 | 0xa2) } else { matches!(c, 0..=2 | 0x80) };
            if codes.is_empty() || !codes.iter().all(ok) {
                return Err(MqttError::Malformed);
            }
            r = Rd::new(&[]);
            Packet::Suback { pid, codes }
        }
        Kind::Unsuback => {
            let pid = r.pid()?;
            let codes = if v5 {
                props(&mut r, kind)?;
                let c = r.rest();
                if c.is_empty() || !c.iter().all(|c| matches!(c, 0 | 0x11 | 0x80 | 0x83 | 0x87 | 0x8f | 0x91)) {
                    return Err(MqttError::Malformed);
                }
                r = Rd::new(&[]);
                c
            } else {
                &[]
            };
            Packet::Unsuback { pid, codes }
        }
        Kind::Pingresp => Packet::Pingresp,
        Kind::Disconnect if v5 => {
            let reason = if r.is_empty() { 0 } else { r.u8()? };
            if !r.is_empty() {
                props(&mut r, kind)?;
            }
            Packet::Disconnect { reason }
        }
        // AUTH (enhanced authentication) is not supported; the others are
        // client-to-server only.
        _ => return Err(MqttError::ProtocolError),
    };
    if !r.is_empty() {
        return Err(MqttError::Malformed);
    }
    Ok(p)
}
