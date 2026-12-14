# LittleCore-Network

Resource-efficient, pure-Rust network protocol libraries for small microcontrollers (RP2040 / RP2350 class). Every crate is `no_std`, allocation-free and `forbid(unsafe_code)`: buffers are owned by the caller, time is passed in by the caller, and nothing blocks or allocates internally.

> **Staged publication.** This repository is published crate by crate as each part is completed. Parsers are **Stable**; the IPv4/TCP/DNS/DHCP/HTTP/MQTT/SNTP crates are **Experimental** because the production random-number generator (DRBG and assessed entropy source) is not finished. **Do not use the Experimental crates in products yet.** TLS is not published, so the HTTP and MQTT crates are published for plaintext transports only. See [CRATES.md](CRATES.md).

| Crate | Status | Use |
| --- | --- | --- |
| [littlecore-wire](crates/littlecore-wire) | Stable | Checked byte cursor and endian codec |
| [littlecore-json](crates/littlecore-json) | Stable | Incremental RFC 8259 JSON decoder, path selector, fixed-capacity encoder |
| [littlecore-der](crates/littlecore-der) | Stable | Strict DER reader with SPKI and X.509 structure parsing (no trust decisions) |
| [littlecore-uri](crates/littlecore-uri) | Stable | RFC 3986 parser, normalization, reference resolution, destination policy |
| [littlecore-rng](crates/littlecore-rng) | Experimental | `QualifiedRng` type contract and SP 800-90B health tests (no DRBG yet) |
| [littlecore-net](crates/littlecore-net) | Experimental | Ethernet, ARP, IPv4 (no fragments), ICMP echo, UDP |
| [littlecore-tcp](crates/littlecore-tcp) | Experimental | RFC 9293 TCP state machine over caller-owned buffers |
| [littlecore-dns](crates/littlecore-dns) | Experimental | DNS stub resolver (A records) with strict matching and rebinding protection |
| [littlecore-dhcp](crates/littlecore-dhcp) | Experimental | DHCPv4 client (lease, renew, rebind) |
| [littlecore-stack](crates/littlecore-stack) | Experimental | Fixed-capacity composition of the crates above |
| [littlecore-http](crates/littlecore-http) | Experimental | HTTP/1.1 client: strict incremental response decoder, borrowed bodies |
| [littlecore-mqtt](crates/littlecore-mqtt) | Experimental | MQTT 3.1.1 client (optional 5.0 subset), QoS 0/1/2 session |
| [littlecore-sntp](crates/littlecore-sntp) | Experimental | SNTPv4 client with strict matching (unauthenticated time) |
| [littlecore-netsim](crates/littlecore-netsim) | Test support | Deterministic transport simulator for tests (never a product dependency) |

The crates are not yet on crates.io. Use them from this repository:

```sh
cargo test --workspace --locked
node ci/qualify.mjs   # format, Clippy, tests, ARM builds, test-RNG separation, docs
```

The toolchain is pinned to Rust 1.99.0 (`rust-toolchain.toml`).

## Design contract

- **No panics in library code.** `unwrap`, `expect`, `panic!` and `unreachable!` are denied by lints, and the network crates also deny indexing and unchecked arithmetic. Panicking core helpers (`copy_from_slice`, `split_at`, `clamp`) are avoided. For the measured configurations, the absence of panic paths was also proven at link time on ARM during development qualification (`littlecore-json`'s `parse_f64` uses core's float parser and is excluded; use `parse_decimal`).
- **Bounded resources.** Capacities are const generics or caller-provided slices. Failure is an explicit error, never truncation.
- **Synchronous state machines.** Protocol crates expose `poll_at` / `process` / `dispatch` style APIs and take the current time as an argument.
- **Randomness is a type distinction.** Product entry points (TCP ISN, ephemeral ports, DNS IDs, DHCP xid, SNTP nonces, MQTT reconnect jitter) require `QualifiedRng`, which is sealed and can only be built from an approved DRBG over an assessed entropy source. Deterministic test generators exist only behind the `test-rng` feature and are rejected by the type system elsewhere. Because no DRBG is shipped yet, a product build of the network crates cannot currently be constructed — by design.
- **Cryptographic primitives are never implemented here.** Future TLS work will use RustCrypto.

## Verification

During development each crate was checked against independent implementations (differential tests against serde_json, x509-cert/der, fluent-uri, smoltcp, hickory-proto, dhcproto and httparse), interoperability with curl, Python http.server, mosquitto and chronyd, coverage-guided fuzzing, interoperability with the Linux TCP stack under loss, and link-time no-panic proofs with Flash/stack measurement for thumbv6m and thumbv8m. Those harnesses depend on third-party crates and are kept in the development repository; this public workspace contains the crates' own unit and integration tests, which run without network access or external dependencies.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option. See [NOTICE](NOTICE) for attribution.
