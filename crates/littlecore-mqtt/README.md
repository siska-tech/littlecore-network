# littlecore-mqtt

**Status: Experimental — not for products** (reconnect jitter requires the unfinished production RNG). MQTT client for 3.1.1 (protocol level 4), with a selected MQTT 5.0 subset behind feature `v5`. `no_std`, no allocation, no `unsafe`, sans-I/O.

| Layer | API | Role |
| --- | --- | --- |
| session | `Session<N, M>::new(version)` | State machine; `N` outgoing QoS 1/2 in-flight slots, `M` incoming QoS 2 dedupe slots |
| session | `connect`, `poll`, `poll_at`, `handle(now, Frame, &mut out) -> Event` | CONNACK and PINGRESP deadlines, keep-alive; topic and payload of `Event::Message` borrow the receive buffer |
| session | `publish`, `subscribe`, `unsubscribe`, `disconnect` | Packet identifiers are assigned by the session |
| session | `connection_lost`, `next_resend`, `republish`, `take_lost` | Redelivery with DUP after reconnect; the caller supplies the original payload |
| io | `PacketReader::next(stream, rx)` | Zero-copy framing inside the caller's buffer; oversized PUBLISH packets are skipped as `Frame::Oversized` |
| io | `Outbox` | Fixed transmit buffer flushed to a non-blocking stream |
| io | `PacketReader::scrub(rx)`, `wipe(rx)`, `Outbox::scrub()` | Zero handled packets and stale bytes in `rx` (stream position kept), or all of `rx` after a disconnect; zero bytes already written (credentials, payloads) |
| lite | `Subscriber`, `LiteReader`, `LiteOutbox` | Minimal 3.1.1 QoS 0 subscriber that links neither `Session` nor the general codec; the same `scrub` / `wipe` helpers |
| codec | `connect`, `publish`, `ack`, `subscribe`, `unsubscribe`, `pingreq`, `disconnect`, `decode` | Strict encoder and decoder |
| topic | `check_topic_name`, `check_filter`, `matches` | Wildcard and `$`-topic rules |
| reconnect | `Backoff::next_delay_ms<R: QualifiedRng>` | Exponential backoff with jitter; product entry accepts only `QualifiedRng` |

## Transport security

MQTT over plain TCP sends credentials, topics and payloads in plaintext. For encrypted MQTT the application supplies an authenticated, already-established NbStream, such as the [Experimental littlecore-tls](https://docs.rs/littlecore-tls/0.1.0) stream adapter. This crate handles MQTT framing and sessions. The application owns the TLS handshake, peer identity verification and entropy source. The published workspace has no approved entropy source for product TLS startup.

## Design contract

- Strict decoding: reserved flags, non-minimal variable-length integers, invalid UTF-8 or U+0000, packet identifier 0, disallowed or duplicate MQTT 5.0 properties are errors. MQTT 5.0 AUTH and topic aliases are reported as protocol errors.
- Fixed capacity: a full in-flight table is an error; a full incoming QoS 2 table drops without acknowledging (redelivered after reconnect); a full outbox makes `handle` return `Busy` rather than dropping acknowledgements.
- Without feature `v5` the MQTT 5.0 paths are not compiled.
- Received and sent plaintext stays in the caller's buffers until overwritten unless the caller uses the `scrub` / `wipe` helpers.

License: MIT OR Apache-2.0.
