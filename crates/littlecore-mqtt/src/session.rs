//! Client session state machine (sans I/O): CONNECT/CONNACK, QoS 0/1/2
//! flows, SUBSCRIBE/UNSUBSCRIBE, keep-alive, resend after reconnect.

use littlecore_net::Instant;

use crate::codec::{self, Connect, Kind, Packet, PublishHeader, Rd, SubOptions};
use crate::io::{Frame, Outbox};
use crate::{MqttError, QoS, Version};

/// Outstanding SUBSCRIBE/UNSUBSCRIBE requests.
pub const MAX_PENDING: usize = 4;

/// Timing parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timing {
    /// CONNACK must arrive within this (ms).
    pub connect_timeout_ms: u32,
    /// PINGRESP must arrive within this after PINGREQ (ms).
    pub ping_timeout_ms: u32,
}

impl Default for Timing {
    fn default() -> Self {
        Self { connect_timeout_ms: 15_000, ping_timeout_ms: 15_000 }
    }
}

/// What a handled packet means to the application.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event<'a> {
    /// Nothing to report (acknowledgement bookkeeping, suppressed duplicate).
    None,
    /// CONNACK accepted.
    Connected {
        /// The server resumed a stored session.
        session_present: bool,
    },
    /// Application message (payload borrowed from the receive buffer). For
    /// QoS 1/2 the acknowledgement is already queued in the outbox.
    Message {
        /// Topic.
        topic: &'a str,
        /// Payload.
        payload: &'a [u8],
        /// Delivery QoS.
        qos: QoS,
        /// Retained message.
        retain: bool,
    },
    /// A PUBLISH larger than the receive buffer was discarded (and
    /// acknowledged).
    Oversized {
        /// Its topic, when it fit in the buffer.
        topic: Option<&'a str>,
        /// Its remaining length.
        total: u32,
    },
    /// An incoming QoS 2 message was dropped because the dedupe table is
    /// full; it was not acknowledged, so the server redelivers it after a
    /// reconnect.
    Dropped,
    /// Outgoing QoS 1/2 publish completed (PUBACK / PUBCOMP).
    Published {
        /// Packet identifier.
        pid: u16,
    },
    /// 5.0: the server rejected an outgoing publish (reason ≥ 0x80).
    PublishRejected {
        /// Packet identifier.
        pid: u16,
        /// Reason code.
        reason: u8,
    },
    /// SUBACK.
    Subscribed {
        /// Packet identifier.
        pid: u16,
        /// Granted QoS or failure code per filter.
        codes: &'a [u8],
    },
    /// UNSUBACK.
    Unsubscribed {
        /// Packet identifier.
        pid: u16,
    },
    /// PINGRESP.
    Pong,
    /// 5.0: the server disconnected with this reason code.
    ServerDisconnect {
        /// Reason code.
        reason: u8,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Out {
    /// QoS 1 sent, waiting for PUBACK.
    Puback,
    /// QoS 2 sent, waiting for PUBREC.
    Pubrec,
    /// PUBREL sent, waiting for PUBCOMP.
    Pubcomp,
    /// PUBLISH must be resent by the application after reconnect.
    Resend,
    /// PUBREL must be resent after reconnect.
    Pubrel,
    /// The new connection has no session: the message was lost.
    Lost,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Inflight {
    pid: u16,
    qos: QoS,
    state: Out,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pending {
    pid: u16,
    count: u16,
    unsubscribe: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Disconnected,
    Connecting { deadline: Instant, clean: bool },
    Connected,
}

/// MQTT client session with `N` outgoing in-flight QoS 1/2 messages and a
/// dedupe table of `M` incoming QoS 2 packet identifiers.
///
/// Persistent session state (in-flight table, incoming QoS 2 identifiers)
/// lives in this value across reconnects; it is not stored elsewhere.
#[derive(Clone, Debug)]
pub struct Session<const N: usize, const M: usize> {
    version: Version,
    state: State,
    next_pid: u16,
    inflight: [Option<Inflight>; N],
    inbound: [u16; M],
    pending: [Option<Pending>; MAX_PENDING],
    timing: Timing,
    keep_alive_ms: u32,
    last_tx: Instant,
    ping_deadline: Option<Instant>,
    server_receive_max: u16,
    server_max_packet: u32,
    server_max_qos: u8,
    retain_available: bool,
}

impl<const N: usize, const M: usize> Session<N, M> {
    /// New disconnected session.
    pub const fn new(version: Version) -> Self {
        Self {
            version,
            state: State::Disconnected,
            next_pid: 1,
            inflight: [None; N],
            inbound: [0; M],
            pending: [None; MAX_PENDING],
            timing: Timing { connect_timeout_ms: 15_000, ping_timeout_ms: 15_000 },
            keep_alive_ms: 0,
            last_tx: Instant(0),
            ping_deadline: None,
            server_receive_max: u16::MAX,
            server_max_packet: codec::MAX_REMAINING,
            server_max_qos: 2,
            retain_available: true,
        }
    }

    /// True after CONNACK until a disconnect.
    pub fn is_connected(&self) -> bool {
        self.state == State::Connected
    }

    /// Protocol version.
    pub fn version(&self) -> Version {
        self.version
    }

    /// Outgoing QoS 1/2 messages not yet completed.
    pub fn inflight(&self) -> usize {
        self.inflight.iter().flatten().count()
    }

    /// Queue CONNECT. The stream must be freshly connected and `out` empty.
    pub fn connect(&mut self, now: Instant, c: &Connect<'_>, timing: Timing, out: &mut Outbox<'_>) -> Result<(), MqttError> {
        if self.state != State::Disconnected || c.version != self.version {
            return Err(MqttError::InvalidState);
        }
        out.push(|b| codec::connect(c, b))?;
        self.timing = timing;
        self.keep_alive_ms = u32::from(c.keep_alive_s).saturating_mul(1000);
        self.last_tx = now;
        self.ping_deadline = None;
        self.pending = [None; MAX_PENDING];
        self.state = State::Connecting { deadline: now.add_ms(timing.connect_timeout_ms), clean: c.clean_session };
        Ok(())
    }

    /// The connection is gone (I/O error, timeout, server close). Unfinished
    /// QoS 1/2 messages wait for a resend after the next CONNACK.
    pub fn connection_lost(&mut self) {
        self.state = State::Disconnected;
        self.ping_deadline = None;
        self.pending = [None; MAX_PENDING];
        for e in self.inflight.iter_mut().flatten() {
            e.state = match e.state {
                Out::Puback | Out::Pubrec => Out::Resend,
                Out::Pubcomp => Out::Pubrel,
                s => s,
            };
        }
    }

    /// Queue DISCONNECT and end the session's connection.
    pub fn disconnect(&mut self, out: &mut Outbox<'_>) -> Result<(), MqttError> {
        if self.state == State::Disconnected {
            return Err(MqttError::NotConnected);
        }
        out.push(codec::disconnect)?;
        self.connection_lost();
        Ok(())
    }

    /// Next instant [`Session::poll`] has work.
    pub fn poll_at(&self) -> Option<Instant> {
        match self.state {
            State::Disconnected => None,
            State::Connecting { deadline, .. } => Some(deadline),
            State::Connected => {
                let ping = (self.keep_alive_ms > 0 && self.ping_deadline.is_none()).then(|| self.last_tx.add_ms(self.keep_alive_ms));
                Instant::min_opt(ping, self.ping_deadline)
            }
        }
    }

    /// Run timers: CONNACK and PINGRESP deadlines (errors; the connection
    /// is then lost), keep-alive PINGREQ, and PUBREL resends.
    pub fn poll(&mut self, now: Instant, out: &mut Outbox<'_>) -> Result<(), MqttError> {
        match self.state {
            State::Disconnected => Ok(()),
            State::Connecting { deadline, .. } => {
                if now.reached(deadline) {
                    self.connection_lost();
                    return Err(MqttError::TimedOut);
                }
                Ok(())
            }
            State::Connected => {
                if self.ping_deadline.is_some_and(|d| now.reached(d)) {
                    self.connection_lost();
                    return Err(MqttError::KeepAliveTimeout);
                }
                for i in 0..N {
                    if let Some(e) = self.inflight.get(i).copied().flatten().filter(|e| e.state == Out::Pubrel) {
                        out.push(|b| codec::ack(Kind::Pubrel, e.pid, b))?;
                        self.set_state(i, Out::Pubcomp);
                        self.last_tx = now;
                    }
                }
                if self.keep_alive_ms > 0 && self.ping_deadline.is_none() && now.since(self.last_tx) >= self.keep_alive_ms {
                    out.push(codec::pingreq)?;
                    self.last_tx = now;
                    self.ping_deadline = Some(now.add_ms(self.timing.ping_timeout_ms));
                }
                Ok(())
            }
        }
    }

    fn set_state(&mut self, i: usize, s: Out) {
        if let Some(Some(e)) = self.inflight.get_mut(i) {
            e.state = s;
        }
    }

    fn find(&self, pid: u16) -> Option<usize> {
        self.inflight.iter().position(|e| e.is_some_and(|e| e.pid == pid))
    }

    fn pid_in_use(&self, pid: u16) -> bool {
        self.find(pid).is_some() || self.pending.iter().flatten().any(|p| p.pid == pid)
    }

    fn alloc_pid(&mut self) -> Result<u16, MqttError> {
        for _ in 0..u16::MAX {
            let p = self.next_pid;
            self.next_pid = self.next_pid.checked_add(1).unwrap_or(1);
            if p != 0 && !self.pid_in_use(p) {
                return Ok(p);
            }
        }
        Err(MqttError::InflightFull)
    }

    fn check_publish(&self, qos: QoS, retain: bool) -> Result<(), MqttError> {
        if self.state != State::Connected {
            return Err(MqttError::NotConnected);
        }
        if qos as u8 > self.server_max_qos {
            return Err(MqttError::QosNotSupported);
        }
        if retain && !self.retain_available {
            return Err(MqttError::RetainNotSupported);
        }
        Ok(())
    }

    /// Queue PUBLISH. Returns the packet identifier for QoS 1/2. Keep (or be
    /// able to regenerate) the payload until [`Event::Published`]: after a
    /// reconnect it must be resent with [`Session::republish`].
    pub fn publish(&mut self, now: Instant, topic: &str, payload: &[u8], qos: QoS, retain: bool, out: &mut Outbox<'_>) -> Result<Option<u16>, MqttError> {
        self.check_publish(qos, retain)?;
        let mut slot = None;
        let mut pid = None;
        if qos != QoS::AtMostOnce {
            let limit = usize::from(self.server_receive_max).min(N);
            if self.inflight() >= limit {
                return Err(MqttError::InflightFull);
            }
            slot = Some(self.inflight.iter().position(Option::is_none).ok_or(MqttError::InflightFull)?);
            pid = Some(self.alloc_pid()?);
        }
        let h = PublishHeader { topic, qos, retain, dup: false, pid };
        let (version, max) = (self.version, self.server_max_packet);
        out.push(|b| codec::publish(version, &h, payload, max, b))?;
        if let (Some(i), Some(p)) = (slot, pid)
            && let Some(e) = self.inflight.get_mut(i)
        {
            *e = Some(Inflight { pid: p, qos, state: if qos == QoS::AtLeastOnce { Out::Puback } else { Out::Pubrec } });
        }
        self.last_tx = now;
        Ok(pid)
    }

    /// The next message to resend after a reconnect: `(pid, qos)`.
    pub fn next_resend(&self) -> Option<(u16, QoS)> {
        if self.state != State::Connected {
            return None;
        }
        self.inflight.iter().flatten().find(|e| e.state == Out::Resend).map(|e| (e.pid, e.qos))
    }

    /// Resend a message reported by [`Session::next_resend`] (DUP set). The
    /// topic and payload must be those of the original publish.
    pub fn republish(&mut self, now: Instant, pid: u16, topic: &str, payload: &[u8], retain: bool, out: &mut Outbox<'_>) -> Result<(), MqttError> {
        let i = self.find(pid).ok_or(MqttError::InvalidArgument)?;
        let e = self.inflight.get(i).copied().flatten().ok_or(MqttError::InvalidArgument)?;
        if e.state != Out::Resend {
            return Err(MqttError::InvalidState);
        }
        self.check_publish(e.qos, retain)?;
        let h = PublishHeader { topic, qos: e.qos, retain, dup: true, pid: Some(pid) };
        let (version, max) = (self.version, self.server_max_packet);
        out.push(|b| codec::publish(version, &h, payload, max, b))?;
        self.set_state(i, if e.qos == QoS::AtLeastOnce { Out::Puback } else { Out::Pubrec });
        self.last_tx = now;
        Ok(())
    }

    /// Take one message lost because the server had no session.
    pub fn take_lost(&mut self) -> Option<u16> {
        let e = self.inflight.iter_mut().find(|e| e.is_some_and(|e| e.state == Out::Lost))?;
        e.take().map(|e| e.pid)
    }

    fn add_pending(&mut self, count: usize) -> Result<(usize, u16), MqttError> {
        if self.state != State::Connected {
            return Err(MqttError::NotConnected);
        }
        if count > usize::from(u16::MAX) {
            return Err(MqttError::TooLong);
        }
        let slot = self.pending.iter().position(Option::is_none).ok_or(MqttError::InflightFull)?;
        let pid = self.alloc_pid()?;
        Ok((slot, pid))
    }

    /// Queue SUBSCRIBE. Returns its packet identifier.
    pub fn subscribe(&mut self, now: Instant, filters: &[(&str, SubOptions)], out: &mut Outbox<'_>) -> Result<u16, MqttError> {
        let (slot, pid) = self.add_pending(filters.len())?;
        let (version, max) = (self.version, self.server_max_packet);
        out.push(|b| codec::subscribe(version, pid, filters, max, b))?;
        if let Some(p) = self.pending.get_mut(slot) {
            *p = Some(Pending { pid, count: u16::try_from(filters.len()).unwrap_or(u16::MAX), unsubscribe: false });
        }
        self.last_tx = now;
        Ok(pid)
    }

    /// Queue UNSUBSCRIBE. Returns its packet identifier.
    pub fn unsubscribe(&mut self, now: Instant, filters: &[&str], out: &mut Outbox<'_>) -> Result<u16, MqttError> {
        let (slot, pid) = self.add_pending(filters.len())?;
        let (version, max) = (self.version, self.server_max_packet);
        out.push(|b| codec::unsubscribe(version, pid, filters, max, b))?;
        if let Some(p) = self.pending.get_mut(slot) {
            *p = Some(Pending { pid, count: u16::try_from(filters.len()).unwrap_or(u16::MAX), unsubscribe: true });
        }
        self.last_tx = now;
        Ok(pid)
    }

    /// Handle a received frame. If it fails with [`MqttError::Busy`] (no
    /// room for the acknowledgement), flush the outbox and call again with
    /// the same frame. Any other error is fatal for the connection: drop
    /// the stream; [`Session::connection_lost`] has been applied.
    pub fn handle<'a>(&mut self, now: Instant, frame: Frame<'a>, out: &mut Outbox<'_>) -> Result<Event<'a>, MqttError> {
        if out.free() < 4 {
            return Err(MqttError::Busy);
        }
        match self.dispatch(now, frame, out) {
            Err(MqttError::Busy) => Err(MqttError::Busy),
            Err(e) => {
                self.connection_lost();
                Err(e)
            }
            Ok(ev) => Ok(ev),
        }
    }

    fn dispatch<'a>(&mut self, now: Instant, frame: Frame<'a>, out: &mut Outbox<'_>) -> Result<Event<'a>, MqttError> {
        let (header, body) = match frame {
            Frame::Whole { header, body } => (header, body),
            Frame::Oversized { header, prefix, total } => return self.oversized(now, header, prefix, total, out),
        };
        let packet = codec::decode(self.version, header, body)?;
        if let State::Connecting { clean, .. } = self.state {
            let Packet::Connack { session_present, code, props } = packet else { return Err(MqttError::ProtocolError) };
            if code != 0 {
                return Err(MqttError::Refused(code));
            }
            if clean && session_present {
                return Err(MqttError::ProtocolError);
            }
            self.server_receive_max = props.receive_maximum.unwrap_or(u16::MAX);
            self.server_max_packet = props.maximum_packet_size.unwrap_or(codec::MAX_REMAINING).min(codec::MAX_REMAINING);
            self.server_max_qos = props.maximum_qos.unwrap_or(2);
            self.retain_available = props.retain_available.unwrap_or(true);
            if let Some(ka) = props.server_keep_alive {
                self.keep_alive_ms = u32::from(ka).saturating_mul(1000);
            }
            if !session_present {
                self.inbound = [0; M];
                for e in self.inflight.iter_mut().flatten() {
                    e.state = Out::Lost;
                }
            }
            self.state = State::Connected;
            return Ok(Event::Connected { session_present });
        }
        if self.state != State::Connected {
            return Err(MqttError::InvalidState);
        }
        match packet {
            Packet::Connack { .. } => Err(MqttError::ProtocolError),
            Packet::Publish { header, payload, .. } => self.incoming(now, header, out, Event::Message { topic: header.topic, payload, qos: header.qos, retain: header.retain }),
            Packet::Ack { kind, pid, reason } => self.ack(now, kind, pid, reason, out),
            Packet::Suback { pid, codes } => {
                self.take_pending(pid, false, codes.len())?;
                Ok(Event::Subscribed { pid, codes })
            }
            Packet::Unsuback { pid, codes } => {
                let n = if self.version.is_v5() { codes.len() } else { usize::MAX };
                self.take_pending(pid, true, n)?;
                Ok(Event::Unsubscribed { pid })
            }
            Packet::Pingresp => {
                self.ping_deadline = None;
                Ok(Event::Pong)
            }
            Packet::Disconnect { reason } => {
                self.connection_lost();
                Ok(Event::ServerDisconnect { reason })
            }
        }
    }

    fn take_pending(&mut self, pid: u16, unsubscribe: bool, count: usize) -> Result<(), MqttError> {
        let slot = self.pending.iter_mut().find(|p| p.is_some_and(|p| p.pid == pid && p.unsubscribe == unsubscribe)).ok_or(MqttError::ProtocolError)?;
        let p = slot.take().ok_or(MqttError::ProtocolError)?;
        if count != usize::MAX && count != usize::from(p.count) {
            return Err(MqttError::ProtocolError);
        }
        Ok(())
    }

    /// Acknowledge an incoming PUBLISH and decide whether to deliver.
    fn incoming<'a>(&mut self, now: Instant, h: PublishHeader<'_>, out: &mut Outbox<'_>, deliver: Event<'a>) -> Result<Event<'a>, MqttError> {
        match (h.qos, h.pid) {
            (QoS::AtMostOnce, _) => Ok(deliver),
            (QoS::AtLeastOnce, Some(pid)) => {
                out.push(|b| codec::ack(Kind::Puback, pid, b))?;
                self.last_tx = now;
                Ok(deliver)
            }
            (QoS::ExactlyOnce, Some(pid)) => {
                let seen = self.inbound.contains(&pid);
                if !seen && !self.inbound.contains(&0) {
                    return Ok(Event::Dropped);
                }
                out.push(|b| codec::ack(Kind::Pubrec, pid, b))?;
                self.last_tx = now;
                if seen {
                    return Ok(Event::None);
                }
                if let Some(s) = self.inbound.iter_mut().find(|s| **s == 0) {
                    *s = pid;
                }
                Ok(deliver)
            }
            _ => Err(MqttError::Malformed),
        }
    }

    fn oversized<'a>(&mut self, now: Instant, header: u8, prefix: &'a [u8], total: u32, out: &mut Outbox<'_>) -> Result<Event<'a>, MqttError> {
        // 5.0 advertises the maximum packet size, so this is a violation.
        if self.version.is_v5() || self.state != State::Connected {
            return Err(MqttError::PacketTooLarge);
        }
        let qos = QoS::from_bits((header >> 1) & 3).ok_or(MqttError::Malformed)?;
        let mut r = Rd::new(prefix);
        let topic = r.str().ok();
        let pid = match qos {
            QoS::AtMostOnce => None,
            // Without the identifier the message cannot be acknowledged.
            _ => Some(r.pid().map_err(|_| MqttError::PacketTooLarge)?),
        };
        let h = PublishHeader { topic: topic.unwrap_or(""), qos, retain: header & 1 != 0, dup: header & 8 != 0, pid };
        self.incoming(now, h, out, Event::Oversized { topic, total })
    }

    fn ack<'a>(&mut self, now: Instant, kind: Kind, pid: u16, reason: u8, out: &mut Outbox<'_>) -> Result<Event<'a>, MqttError> {
        if kind == Kind::Pubrel {
            out.push(|b| codec::ack(Kind::Pubcomp, pid, b))?;
            self.last_tx = now;
            if let Some(s) = self.inbound.iter_mut().find(|s| **s == pid) {
                *s = 0;
            }
            return Ok(Event::None);
        }
        // Acknowledgements for unknown identifiers (late duplicates) are
        // ignored.
        let Some(i) = self.find(pid) else { return Ok(Event::None) };
        let Some(e) = self.inflight.get(i).copied().flatten() else { return Ok(Event::None) };
        let done = |s: &mut Self| {
            if let Some(slot) = s.inflight.get_mut(i) {
                *slot = None;
            }
        };
        match (kind, e.qos, e.state) {
            (Kind::Puback, QoS::AtLeastOnce, Out::Puback) | (Kind::Pubcomp, QoS::ExactlyOnce, Out::Pubcomp) => {
                done(self);
                Ok(if reason >= 0x80 { Event::PublishRejected { pid, reason } } else { Event::Published { pid } })
            }
            (Kind::Pubrec, QoS::ExactlyOnce, Out::Pubrec | Out::Pubcomp) => {
                if reason >= 0x80 {
                    done(self);
                    return Ok(Event::PublishRejected { pid, reason });
                }
                out.push(|b| codec::ack(Kind::Pubrel, pid, b))?;
                self.set_state(i, Out::Pubcomp);
                self.last_tx = now;
                Ok(Event::None)
            }
            _ => Err(MqttError::ProtocolError),
        }
    }
}
