# Changelog

## TinyTLS (Experimental)

- Add the TLS 1.3 client with pin and WebPKI trust profiles. TLS startup requires an approved `QualifiedRng`.

## TinyBLE (Experimental)

- Add the LE host and the TinyCYW43 HCI adapters. The SMP state machine requires qualified randomness in library builds.

## TinyCYW43 (Experimental)

- Add the CYW43439 driver, RP PIO/DMA transport, LittleCore stack adapter and Embassy network adapter. Supply firmware and board configuration separately.

## Experimental HMAC_DRBG (GitHub source)

- Publish HMAC_DRBG with SHA-256 in littlecore-rng, with NIST test vectors and the sealed product randomness contract. No platform entropy source is approved.

## 0.1.0 — 2026-12-14 (crates.io)

First crates.io release of six crates: littlecore-wire, littlecore-json, littlecore-der and littlecore-uri (Stable), and littlecore-net and littlecore-http (Experimental — not for products). The other crates stay in this repository only (`publish = false`). TLS, the production DRBG and entropy sources are not published.

- READMEs: crates.io and docs.rs links, usage, supported and unsupported features, ARM resource figures and their measurement conditions.
- littlecore-json: the crates.io package leaves out the integration test that needs the unpublished test simulator.
- littlecore-http: `Exchange::scrub` / `Exchange::wipe` erase received plaintext (rx and the response head). Response head decoding scans the head in one pass with a 256-bit token-character table (2.6–3.3× faster on the host; accepted set unchanged).
- littlecore-mqtt: minimal QoS 0 subscriber (`Subscriber`, `LiteReader`, `LiteOutbox`) that links neither `Session` nor the general codec; `scrub` / `wipe` erasure helpers for readers and outboxes; topic filter check in one pass.
- littlecore-net: Internet checksum sums 32-bit words (RFC 1071), about 3.4× faster on the host.

## Earlier (repository only)

- Staged publication of littlecore-http, littlecore-mqtt and littlecore-sntp (Experimental). TLS remains unpublished.
- First staged publication: littlecore-wire, littlecore-json, littlecore-der and littlecore-uri (Stable); littlecore-rng, littlecore-net, littlecore-tcp, littlecore-dns, littlecore-dhcp, littlecore-stack and littlecore-netsim (Experimental). Not yet on crates.io.
