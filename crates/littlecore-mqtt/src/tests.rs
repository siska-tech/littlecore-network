#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
extern crate std;
use std::vec::Vec;

use crate::codec::{self, Kind, Packet, SubOptions};
use crate::io::{Frame, Outbox, PacketReader};
use crate::session::{Event, Session, Timing};
use crate::topic;
use crate::{Backoff, Connect, MqttError, QoS, Version};
use littlecore_rng::test::DeterministicRng;
use littlecore_net::Instant;
use littlecore_net::io::{IoError, NbStream};

// ---- independent server-side packet builder ----

fn varint(mut v: usize) -> Vec<u8> {
    let mut o = Vec::new();
    loop {
        let mut b = (v % 128) as u8;
        v /= 128;
        if v > 0 {
            b |= 0x80;
        }
        o.push(b);
        if v == 0 {
            return o;
        }
    }
}

fn pkt(header: u8, body: &[u8]) -> Vec<u8> {
    let mut o = std::vec![header];
    o.extend(varint(body.len()));
    o.extend_from_slice(body);
    o
}

fn s(v: &str) -> Vec<u8> {
    let mut o = (v.len() as u16).to_be_bytes().to_vec();
    o.extend_from_slice(v.as_bytes());
    o
}

fn connack(sp: bool, code: u8) -> Vec<u8> {
    pkt(0x20, &[u8::from(sp), code])
}

fn publish(topic: &str, qos: u8, pid: u16, payload: &[u8], dup: bool) -> Vec<u8> {
    let mut b = s(topic);
    if qos > 0 {
        b.extend(pid.to_be_bytes());
    }
    b.extend_from_slice(payload);
    pkt(0x30 | (u8::from(dup) << 3) | (qos << 1), &b)
}

fn ack(header: u8, pid: u16) -> Vec<u8> {
    pkt(header, &pid.to_be_bytes())
}

/// Scripted stream: reads return queued server bytes `piece` at a time.
struct Pipe {
    rx: Vec<u8>,
    pos: usize,
    piece: usize,
    tx: Vec<u8>,
}

impl Pipe {
    fn new(piece: usize) -> Self {
        Self { rx: Vec::new(), pos: 0, piece, tx: Vec::new() }
    }
    fn feed(&mut self, b: &[u8]) {
        self.rx.extend_from_slice(b);
    }
    /// Client packets written so far, framed independently.
    fn sent(&mut self) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.tx.len() {
            let h = self.tx[i];
            let (mut len, mut mult, mut j) = (0usize, 1usize, i + 1);
            loop {
                let b = self.tx[j];
                len += usize::from(b & 0x7f) * mult;
                mult *= 128;
                j += 1;
                if b & 0x80 == 0 {
                    break;
                }
            }
            out.push((h, self.tx[j..j + len].to_vec()));
            i = j + len;
        }
        self.tx.clear();
        out
    }
}

impl NbStream for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
        if self.pos == self.rx.len() {
            return Err(IoError::WouldBlock);
        }
        let n = self.piece.min(buf.len()).min(self.rx.len() - self.pos);
        buf[..n].copy_from_slice(&self.rx[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
    fn write(&mut self, data: &[u8]) -> Result<usize, IoError> {
        self.tx.extend_from_slice(data);
        Ok(data.len())
    }
    fn close(&mut self) {}
}

fn cfg(clean: bool) -> Connect<'static> {
    Connect {
        version: Version::V3,
        client_id: "lcn1",
        keep_alive_s: 10,
        clean_session: clean,
        username: None,
        password: None,
        will: None,
        session_expiry_s: 0,
        receive_maximum: 0,
        maximum_packet_size: 0,
    }
}

/// Session + reader + buffers, driven against a Pipe.
struct Rig {
    s: Session<2, 2>,
    r: PacketReader,
    rx: [u8; 64],
    tx: [u8; 128],
    pipe: Pipe,
    now: Instant,
}

impl Rig {
    fn new(piece: usize) -> Self {
        Self { s: Session::new(Version::V3), r: PacketReader::new(), rx: [0; 64], tx: [0; 128], pipe: Pipe::new(piece), now: Instant(1000) }
    }
    fn with<T>(&mut self, f: impl FnOnce(&mut Session<2, 2>, Instant, &mut Outbox<'_>) -> T) -> T {
        let mut out = Outbox::new(&mut self.tx);
        let r = f(&mut self.s, self.now, &mut out);
        assert!(out.flush(&mut self.pipe).unwrap());
        r
    }
    /// Feed server bytes and collect events (owned copies).
    fn pump(&mut self, server: &[u8]) -> Result<Vec<std::string::String>, MqttError> {
        self.pipe.feed(server);
        let mut events = Vec::new();
        loop {
            let frame = self.r.next(&mut self.pipe, &mut self.rx)?;
            let Some(frame) = frame else { return Ok(events) };
            let mut out = Outbox::new(&mut self.tx);
            let ev = self.s.handle(self.now, frame, &mut out)?;
            events.push(std::format!("{ev:?}"));
            assert!(out.flush(&mut self.pipe).unwrap());
        }
    }
    fn connected(clean: bool) -> Self {
        let mut r = Self::new(64);
        r.with(|s, now, out| s.connect(now, &cfg(clean), Timing::default(), out)).unwrap();
        r.pipe.sent();
        assert_eq!(r.pump(&connack(false, 0)).unwrap(), ["Connected { session_present: false }"]);
        r
    }
}

#[test]
fn connect_encoding_matches_spec_layout() {
    let mut b = [0u8; 128];
    let mut c = cfg(true);
    c.username = Some("u");
    c.password = Some(b"pw");
    c.will = Some(crate::Will { topic: "w/t", payload: b"bye", qos: QoS::AtLeastOnce, retain: true });
    let n = codec::connect(&c, &mut b).unwrap();
    let mut body = s("MQTT");
    body.extend([4, 0x80 | 0x40 | 0x20 | 0x08 | 0x04 | 0x02, 0, 10]);
    body.extend(s("lcn1"));
    body.extend(s("w/t"));
    body.extend(s("bye"));
    body.extend(s("u"));
    body.extend(s("pw"));
    assert_eq!(&b[..n], pkt(0x10, &body));
    // 3.1.1 rules: password needs a user name; empty id needs clean session.
    c.username = None;
    assert_eq!(codec::connect(&c, &mut b), Err(MqttError::InvalidArgument));
    let mut c = cfg(false);
    c.client_id = "";
    assert_eq!(codec::connect(&c, &mut b), Err(MqttError::InvalidArgument));
    // Fixed packets.
    assert_eq!(codec::pingreq(&mut b).unwrap(), 2);
    assert_eq!(&b[..2], [0xc0, 0]);
    assert_eq!(codec::disconnect(&mut b).unwrap(), 2);
    assert_eq!(&b[..2], [0xe0, 0]);
    assert_eq!(codec::connect(&cfg(true), &mut b[..10]), Err(MqttError::BufferFull));
}

#[test]
fn varint_boundaries() {
    for (v, len) in [(0u32, 1), (127, 1), (128, 2), (16_383, 2), (16_384, 3), (2_097_151, 3), (2_097_152, 4), (268_435_455, 4)] {
        let mut t = [0u8; 4];
        assert_eq!(codec::encode_varint(v, &mut t), Some(len));
        assert_eq!(t[..len], varint(v as usize)[..]);
        let mut hdr = std::vec![0x30];
        hdr.extend_from_slice(&t[..len]);
        assert_eq!(codec::fixed_header(&hdr).unwrap(), Some((0x30, 1 + len, v)));
    }
    let mut t = [0u8; 4];
    assert_eq!(codec::encode_varint(268_435_456, &mut t), None);
    assert_eq!(codec::fixed_header(&[0x30, 0x80, 0x00]), Err(MqttError::Malformed), "non-minimal");
    assert_eq!(codec::fixed_header(&[0x30, 0xff, 0xff, 0xff, 0xff]), Err(MqttError::Malformed));
    assert_eq!(codec::fixed_header(&[0x30, 0xff]), Ok(None));
}

#[test]
fn decode_rejects_malformed_packets() {
    let v = Version::V3;
    let bad: [(u8, Vec<u8>); 12] = [
        (0x21, std::vec![0, 0]),                     // reserved flags
        (0x20, std::vec![2, 0]),                     // ack flags
        (0x20, std::vec![1, 5]),                     // refused with session present
        (0x20, std::vec![0, 6]),                     // unknown return code
        (0x36, [s("a"), std::vec![0, 1]].concat()),  // QoS 3
        (0x38, s("a")),                              // QoS 0 with DUP
        (0x32, [s("a"), std::vec![0, 0]].concat()),  // packet id 0
        (0x30, s("a/+")),                            // wildcard topic
        (0x30, std::vec![0, 2, 0xc3, 0x28]),         // invalid UTF-8
        (0x30, std::vec![0, 1, 0]),                  // U+0000
        (0x90, std::vec![0, 1, 3]),                  // bad SUBACK code
        (0x40, std::vec![0, 1, 0]),                  // trailing byte
    ];
    for (h, b) in bad {
        assert!(codec::decode(v, h, &b).is_err(), "{h:#x} {b:?}");
    }
    assert_eq!(codec::decode(v, 0xf0, &[]), Err(MqttError::ProtocolError), "AUTH unsupported");
    assert_eq!(codec::decode(v, 0x10, &[]), Err(MqttError::ProtocolError), "CONNECT from server");
    assert_eq!(codec::decode(v, 0x62, &[0, 7]).unwrap(), Packet::Ack { kind: Kind::Pubrel, pid: 7, reason: 0 });
    assert!(codec::decode(v, 0x60, &[0, 7]).is_err(), "PUBREL needs flags 0010");
}

#[test]
fn topic_rules() {
    for ok in ["a", "a/b", "/", "a//b", "$SYS/x", "日本/語"] {
        topic::check_topic_name(ok).unwrap();
    }
    for bad in ["", "a/+", "#", "a\0b"] {
        assert!(topic::check_topic_name(bad).is_err(), "{bad}");
    }
    for ok in ["#", "+", "a/#", "+/+/c", "a/+/#", "/+"] {
        topic::check_filter(ok).unwrap();
    }
    for bad in ["", "a#", "a/#/b", "a+/b", "a/b+", "##"] {
        assert!(topic::check_filter(bad).is_err(), "{bad}");
    }
    let cases = [
        ("sport/tennis/#", "sport/tennis", true),
        ("sport/tennis/#", "sport/tennis/p1/r", true),
        ("sport/+", "sport", false),
        ("sport/+", "sport/", true),
        ("+/+", "/finance", true),
        ("/+", "/finance", true),
        ("+", "/finance", false),
        ("#", "$SYS/x", false),
        ("+/monitor", "$SYS/monitor", false),
        ("$SYS/#", "$SYS/monitor", true),
        ("a/b", "a/b/c", false),
    ];
    for (f, t, want) in cases {
        assert_eq!(topic::matches(f, t), want, "{f} {t}");
    }
}

#[test]
fn qos_flows_outbound() {
    let mut r = Rig::connected(true);
    // QoS 0: no state.
    assert_eq!(r.with(|s, now, out| s.publish(now, "t", b"0", QoS::AtMostOnce, false, out)).unwrap(), None);
    // QoS 1.
    let p1 = r.with(|s, now, out| s.publish(now, "t", b"1", QoS::AtLeastOnce, false, out)).unwrap().unwrap();
    // QoS 2.
    let p2 = r.with(|s, now, out| s.publish(now, "t", b"2", QoS::ExactlyOnce, true, out)).unwrap().unwrap();
    assert_ne!(p1, p2);
    assert_eq!(r.with(|s, now, out| s.publish(now, "t", b"x", QoS::AtLeastOnce, false, out)), Err(MqttError::InflightFull));
    let sent = r.pipe.sent();
    assert_eq!(sent[0], (0x30, [s("t"), b"0".to_vec()].concat()));
    assert_eq!(sent[1], (0x32, [s("t"), p1.to_be_bytes().to_vec(), b"1".to_vec()].concat()));
    assert_eq!(sent[2].0, 0x35);
    assert_eq!(r.pump(&ack(0x40, p1)).unwrap(), [std::format!("Published {{ pid: {p1} }}")]);
    assert_eq!(r.pump(&ack(0x50, p2)).unwrap(), ["None"]);
    assert_eq!(r.pipe.sent(), [(0x62, p2.to_be_bytes().to_vec())]);
    // Duplicate PUBREC: PUBREL again.
    assert_eq!(r.pump(&ack(0x50, p2)).unwrap(), ["None"]);
    assert_eq!(r.pipe.sent(), [(0x62, p2.to_be_bytes().to_vec())]);
    assert_eq!(r.pump(&ack(0x70, p2)).unwrap(), [std::format!("Published {{ pid: {p2} }}")]);
    assert_eq!(r.s.inflight(), 0);
    // Late duplicate acknowledgement: ignored.
    assert_eq!(r.pump(&ack(0x40, p1)).unwrap(), ["None"]);
    // Wrong acknowledgement type for the flow: protocol error.
    let p = r.with(|s, now, out| s.publish(now, "t", b"1", QoS::AtLeastOnce, false, out)).unwrap().unwrap();
    assert_eq!(r.pump(&ack(0x70, p)), Err(MqttError::ProtocolError));
    assert!(!r.s.is_connected());
}

#[test]
fn qos_flows_inbound_and_dedupe() {
    let mut r = Rig::connected(true);
    let ev = r.pump(&publish("a/b", 1, 9, b"hi", false)).unwrap();
    assert_eq!(ev, [r#"Message { topic: "a/b", payload: [104, 105], qos: AtLeastOnce, retain: false }"#]);
    assert_eq!(r.pipe.sent(), [(0x40, std::vec![0, 9])]);
    // QoS 2: delivered once, PUBREC for each copy, PUBCOMP on PUBREL.
    assert_eq!(r.pump(&publish("q", 2, 5, b"x", false)).unwrap().len(), 1);
    assert_eq!(r.pump(&publish("q", 2, 5, b"x", true)).unwrap(), ["None"]);
    assert_eq!(r.pipe.sent(), [(0x50, std::vec![0, 5]), (0x50, std::vec![0, 5])]);
    // Table holds 2: a third distinct identifier is dropped unacknowledged.
    assert_eq!(r.pump(&publish("q", 2, 6, b"y", false)).unwrap().len(), 1);
    assert_eq!(r.pump(&publish("q", 2, 7, b"z", false)).unwrap(), ["Dropped"]);
    assert_eq!(r.pipe.sent(), [(0x50, std::vec![0, 6])]);
    assert_eq!(r.pump(&ack(0x62, 5)).unwrap(), ["None"]);
    assert_eq!(r.pipe.sent(), [(0x70, std::vec![0, 5])]);
    // Identifier 5 is free again: a new message with it is delivered.
    assert_eq!(r.pump(&publish("q", 2, 5, b"n", false)).unwrap().len(), 1);
}

#[test]
fn reader_splits_and_oversized_publish() {
    for piece in [1, 3, 7, 64] {
        let mut r = Rig::new(piece);
        r.with(|s, now, out| s.connect(now, &cfg(true), Timing::default(), out)).unwrap();
        let mut wire = connack(false, 0);
        wire.extend(publish("t", 0, 0, b"one", false));
        wire.extend(publish("t", 1, 3, b"two", false));
        let ev = r.pump(&wire).unwrap();
        assert_eq!(ev.len(), 3, "piece {piece}");
        // Larger than the 64-byte receive buffer: discarded and acknowledged.
        let big = [7u8; 200];
        let ev = r.pump(&publish("big/topic", 1, 11, &big, false)).unwrap();
        assert_eq!(ev, ["Oversized { topic: Some(\"big/topic\"), total: 213 }"], "piece {piece}");
        let ev = r.pump(&publish("t", 0, 0, b"after", false)).unwrap();
        assert_eq!(ev.len(), 1, "stream stays framed after skipping");
        let sent = r.pipe.sent();
        assert!(sent.contains(&(0x40, std::vec![0, 11])));
    }
    // Oversized non-PUBLISH is fatal.
    let mut r = Rig::connected(true);
    let mut huge = std::vec![0x90];
    huge.extend(varint(100));
    huge.extend([0u8; 100]);
    assert_eq!(r.pump(&huge), Err(MqttError::PacketTooLarge));
}

#[test]
fn subscribe_tracking() {
    let mut r = Rig::connected(true);
    let f = [("a/#", SubOptions::qos(QoS::AtLeastOnce)), ("b", SubOptions::qos(QoS::AtMostOnce))];
    let pid = r.with(|s, now, out| s.subscribe(now, &f, out)).unwrap();
    let sent = r.pipe.sent();
    assert_eq!(sent, [(0x82, [pid.to_be_bytes().to_vec(), s("a/#"), std::vec![1], s("b"), std::vec![0]].concat())]);
    assert_eq!(r.pump(&pkt(0x90, &[(pid >> 8) as u8, pid as u8, 1, 0x80])).unwrap(), [std::format!("Subscribed {{ pid: {pid}, codes: [1, 128] }}")]);
    let pid = r.with(|s, now, out| s.unsubscribe(now, &["a/#"], out)).unwrap();
    assert_eq!(r.pump(&ack(0xb0, pid)).unwrap(), [std::format!("Unsubscribed {{ pid: {pid} }}")]);
    // Count mismatch and unknown identifiers are protocol errors.
    let pid = r.with(|s, now, out| s.subscribe(now, &f, out)).unwrap();
    assert_eq!(r.pump(&pkt(0x90, &[(pid >> 8) as u8, pid as u8, 1])), Err(MqttError::ProtocolError));
    let mut r = Rig::connected(true);
    assert_eq!(r.pump(&ack(0xb0, 77)), Err(MqttError::ProtocolError));
    let mut r = Rig::connected(true);
    let bad = [("a/#/b", SubOptions::qos(QoS::AtMostOnce))];
    assert_eq!(r.with(|s, now, out| s.subscribe(now, &bad, out)), Err(MqttError::InvalidTopic));
}

#[test]
fn keepalive_ping_and_timeout() {
    let mut r = Rig::connected(true);
    assert_eq!(r.s.poll_at(), Some(r.now.add_ms(10_000)));
    r.now = r.now.add_ms(9_999);
    r.with(|s, now, out| s.poll(now, out)).unwrap();
    assert!(r.pipe.sent().is_empty());
    r.now = r.now.add_ms(1);
    r.with(|s, now, out| s.poll(now, out)).unwrap();
    assert_eq!(r.pipe.sent(), [(0xc0, Vec::new())]);
    assert_eq!(r.s.poll_at(), Some(r.now.add_ms(15_000)));
    assert_eq!(r.pump(&pkt(0xd0, &[])).unwrap(), ["Pong"]);
    // The answered ping's deadline no longer applies: at that instant the
    // session is alive and simply due for the next ping.
    r.now = r.now.add_ms(15_000);
    r.with(|s, now, out| s.poll(now, out)).unwrap();
    assert_eq!(r.pipe.sent(), [(0xc0, Vec::new())]);
    assert_eq!(r.pump(&pkt(0xd0, &[])).unwrap(), ["Pong"]);
    // No answer this time.
    r.now = r.now.add_ms(10_000);
    r.with(|s, now, out| s.poll(now, out)).unwrap();
    r.pipe.sent();
    r.now = r.now.add_ms(15_000);
    assert_eq!(r.with(|s, now, out| s.poll(now, out)), Err(MqttError::KeepAliveTimeout));
    assert!(!r.s.is_connected());
    // CONNACK timeout and refusal.
    let mut r = Rig::new(64);
    r.with(|s, now, out| s.connect(now, &cfg(true), Timing::default(), out)).unwrap();
    r.now = r.now.add_ms(15_000);
    assert_eq!(r.with(|s, now, out| s.poll(now, out)), Err(MqttError::TimedOut));
    let mut r = Rig::new(64);
    r.with(|s, now, out| s.connect(now, &cfg(true), Timing::default(), out)).unwrap();
    assert_eq!(r.pump(&connack(false, 5)), Err(MqttError::Refused(5)));
    // Anything before CONNACK, and session present with clean session.
    let mut r = Rig::new(64);
    r.with(|s, now, out| s.connect(now, &cfg(true), Timing::default(), out)).unwrap();
    assert_eq!(r.pump(&pkt(0xd0, &[])), Err(MqttError::ProtocolError));
    let mut r = Rig::new(64);
    r.with(|s, now, out| s.connect(now, &cfg(true), Timing::default(), out)).unwrap();
    assert_eq!(r.pump(&connack(true, 0)), Err(MqttError::ProtocolError));
}

#[test]
fn reconnect_resends_or_reports_loss() {
    let mut r = Rig::connected(false);
    let p1 = r.with(|s, now, out| s.publish(now, "t", b"1", QoS::AtLeastOnce, false, out)).unwrap().unwrap();
    let p2 = r.with(|s, now, out| s.publish(now, "t", b"2", QoS::ExactlyOnce, false, out)).unwrap().unwrap();
    r.pipe.sent();
    assert_eq!(r.pump(&ack(0x50, p2)).unwrap(), ["None"]);
    r.pipe.sent();
    r.s.connection_lost();
    r.r.clear();
    assert_eq!(r.s.next_resend(), None, "not before CONNACK");
    r.with(|s, now, out| s.connect(now, &cfg(false), Timing::default(), out)).unwrap();
    r.pipe.sent();
    assert_eq!(r.pump(&connack(true, 0)).unwrap(), ["Connected { session_present: true }"]);
    assert_eq!(r.s.next_resend(), Some((p1, QoS::AtLeastOnce)));
    r.with(|s, now, out| s.republish(now, p1, "t", b"1", false, out)).unwrap();
    assert_eq!(r.s.next_resend(), None);
    r.with(|s, now, out| s.poll(now, out)).unwrap();
    let sent = r.pipe.sent();
    assert_eq!(sent[0].0, 0x3a, "DUP + QoS 1");
    assert_eq!(sent[1], (0x62, p2.to_be_bytes().to_vec()), "PUBREL resent");
    assert_eq!(r.with(|s, now, out| s.republish(now, p1, "t", b"1", false, out)), Err(MqttError::InvalidState));

    // Session lost on the server: messages are reported, not resent.
    r.s.connection_lost();
    r.with(|s, now, out| s.connect(now, &cfg(false), Timing::default(), out)).unwrap();
    r.pipe.sent();
    r.pump(&connack(false, 0)).unwrap();
    let mut lost = [r.s.take_lost(), r.s.take_lost(), r.s.take_lost()];
    lost[..2].sort();
    assert_eq!(lost, [Some(p1.min(p2)), Some(p1.max(p2)), None]);
    assert_eq!(r.s.inflight(), 0);
}

#[test]
fn not_connected_and_busy() {
    let mut s: Session<1, 1> = Session::new(Version::V3);
    let mut b = [0u8; 8];
    let mut out = Outbox::new(&mut b);
    assert_eq!(s.publish(Instant(0), "t", b"", QoS::AtMostOnce, false, &mut out), Err(MqttError::NotConnected));
    assert_eq!(s.connect(Instant(0), &cfg(true), Timing::default(), &mut out), Err(MqttError::PacketTooLarge));
    // A full outbox reports Busy for acknowledgements without consuming.
    let mut r = Rig::connected(true);
    let mut small = [0u8; 6];
    let mut out = Outbox::new(&mut small);
    out.push(codec::pingreq).unwrap();
    out.push(codec::pingreq).unwrap();
    r.pipe.feed(&publish("t", 1, 4, b"x", false));
    let f = r.r.next(&mut r.pipe, &mut r.rx).unwrap().unwrap();
    assert_eq!(r.s.handle(r.now, f, &mut out), Err(MqttError::Busy));
    assert!(r.s.is_connected());
    let mut big = [0u8; 16];
    let mut out = Outbox::new(&mut big);
    assert!(matches!(r.s.handle(r.now, f, &mut out), Ok(Event::Message { .. })));
}

#[test]
fn backoff_is_bounded_and_grows() {
    let mut b = Backoff::new(1_000, 30_000);
    let mut rng = DeterministicRng::from_seed(5);
    let mut prev_ceiling = 0;
    for i in 0..10u32 {
        let d = b.next_delay_ms_with_test_rng(&mut rng).unwrap();
        let ceiling = (1_000u32 << i).min(30_000);
        assert!(d >= ceiling / 2 && d <= ceiling, "{i}: {d}");
        assert!(ceiling >= prev_ceiling);
        prev_ceiling = ceiling;
    }
    b.reset();
    assert!(b.next_delay_ms_with_test_rng(&mut rng).unwrap() <= 1_000);
}

#[test]
fn random_server_bytes_never_panic() {
    let mut rng = DeterministicRng::from_seed(77);
    let seeds: [Vec<u8>; 5] = [connack(false, 0), publish("a/b", 2, 3, b"pay", false), ack(0x40, 1), pkt(0x90, &[0, 1, 1]), pkt(0xd0, &[])];
    for i in 0..20_000usize {
        let mut r = Rig::connected(i % 2 == 0);
        let _ = r.with(|s, now, out| s.publish(now, "t", b"1", QoS::ExactlyOnce, false, out));
        let mut w = seeds[i % seeds.len()].clone();
        let mut n = [0u8; 6];
        littlecore_rng::Randomness::try_fill(&mut rng, &mut n).unwrap();
        let pos = usize::from(n[0]) % w.len();
        w[pos] ^= n[1] | 1;
        if n[2] & 1 == 0 {
            w.truncate(usize::from(n[3]) % (w.len() + 1));
        } else {
            w.extend_from_slice(&n[3..]);
        }
        let _ = r.pump(&w);
    }
}

#[test]
fn frames_are_borrowed_not_copied() {
    let mut pipe = Pipe::new(64);
    pipe.feed(&publish("t", 0, 0, b"payload", false));
    let mut rx = [0u8; 32];
    let mut rd = PacketReader::new();
    let addr = rx.as_ptr() as usize;
    let Some(Frame::Whole { body, .. }) = rd.next(&mut pipe, &mut rx).unwrap() else { panic!() };
    let p = body.as_ptr() as usize;
    assert!(p >= addr && p < addr + 32, "body points into rx");
}

#[cfg(feature = "v5")]
mod v5 {
    use super::*;

    fn cfg5() -> Connect<'static> {
        Connect { version: Version::V5, session_expiry_s: 60, receive_maximum: 2, maximum_packet_size: 64, ..cfg(true) }
    }

    fn rig5() -> Rig {
        let mut r = Rig::new(64);
        r.s = Session::new(Version::V5);
        r.with(|s, now, out| s.connect(now, &cfg5(), Timing::default(), out)).unwrap();
        r
    }

    #[test]
    fn connect_properties() {
        let mut b = [0u8; 64];
        let n = codec::connect(&cfg5(), &mut b).unwrap();
        let mut body = s("MQTT");
        body.extend([5, 0x02, 0, 10, 13, 0x11, 0, 0, 0, 60, 0x21, 0, 2, 0x27, 0, 0, 0, 64]);
        body.extend(s("lcn1"));
        assert_eq!(&b[..n], pkt(0x10, &body));
    }

    #[test]
    fn connack_limits_apply() {
        let mut r = rig5();
        r.pipe.sent();
        // receive maximum 1, maximum QoS 1, retain unavailable, max packet 20.
        let props = [0x21, 0, 1, 0x24, 1, 0x25, 0, 0x27, 0, 0, 0, 20];
        let mut body = std::vec![0, 0, props.len() as u8];
        body.extend(props);
        assert_eq!(r.pump(&pkt(0x20, &body)).unwrap(), ["Connected { session_present: false }"]);
        assert_eq!(r.with(|s, now, out| s.publish(now, "t", b"", QoS::ExactlyOnce, false, out)), Err(MqttError::QosNotSupported));
        assert_eq!(r.with(|s, now, out| s.publish(now, "t", b"", QoS::AtMostOnce, true, out)), Err(MqttError::RetainNotSupported));
        assert_eq!(r.with(|s, now, out| s.publish(now, "t", &[0; 32], QoS::AtMostOnce, false, out)), Err(MqttError::TooLong));
        let p = r.with(|s, now, out| s.publish(now, "t", b"a", QoS::AtLeastOnce, false, out)).unwrap().unwrap();
        assert_eq!(r.with(|s, now, out| s.publish(now, "t", b"b", QoS::AtLeastOnce, false, out)), Err(MqttError::InflightFull));
        // PUBACK with a failure reason.
        let mut a = p.to_be_bytes().to_vec();
        a.push(0x87);
        assert_eq!(r.pump(&pkt(0x40, &a)).unwrap(), [std::format!("PublishRejected {{ pid: {p}, reason: 135 }}")]);
    }

    #[test]
    fn protocol_violations() {
        // Duplicate property, unknown property, receive maximum 0, U+0000
        // in a reason string.
        for props in [&[0x21u8, 0, 1, 0x21, 0, 2][..], &[0x7f, 0], &[0x21, 0, 0], &[0x1f, 0, 2, b'a', 0]] {
            let mut r = rig5();
            let mut body = std::vec![0, 0, props.len() as u8];
            body.extend_from_slice(props);
            assert_eq!(r.pump(&pkt(0x20, &body)), Err(MqttError::Malformed), "{props:?}");
        }
        let mut r = rig5();
        r.pump(&pkt(0x20, &[0, 0, 0])).unwrap();
        let mut b = s("t");
        b.extend([3, 0x23, 0, 1]);
        assert_eq!(r.pump(&pkt(0x30, &b)), Err(MqttError::ProtocolError));
        // Server DISCONNECT.
        let mut r = rig5();
        r.pump(&pkt(0x20, &[0, 0, 0])).unwrap();
        assert_eq!(r.pump(&pkt(0xe0, &[0x8b])).unwrap(), ["ServerDisconnect { reason: 139 }"]);
        assert!(!r.s.is_connected());
    }
}
