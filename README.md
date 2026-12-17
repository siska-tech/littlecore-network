# LittleCore-Network

Resource-efficient, pure-Rust network protocol libraries for small microcontrollers (RP2040 / RP2350 class). Every crate is `no_std`, allocation-free and `forbid(unsafe_code)`: buffers are owned by the caller, time is passed in by the caller, and nothing blocks or allocates internally.

> **Staged publication.** This repository is published crate by crate as each part is completed. Parsers are **Stable**; the IPv4/TCP/DNS/DHCP/HTTP/MQTT/SNTP crates are **Experimental** while production entropy-source qualification is pending. **Do not use the Experimental crates in products yet.** The experimental TLS 1.3 client can be reviewed in this tree. Product TLS startup requires a qualified entropy source. See [CRATES.md](CRATES.md).

| Crate | Status | Published | Use |
| --- | --- | --- | --- |
| [littlecore-wire](crates/littlecore-wire) | Stable | [crates.io](https://crates.io/crates/littlecore-wire) · [docs](https://docs.rs/littlecore-wire) | Checked byte cursor and endian codec |
| [littlecore-json](crates/littlecore-json) | Stable | [crates.io](https://crates.io/crates/littlecore-json) · [docs](https://docs.rs/littlecore-json) | Incremental RFC 8259 JSON decoder, path selector, fixed-capacity encoder |
| [littlecore-der](crates/littlecore-der) | Stable | [crates.io](https://crates.io/crates/littlecore-der) · [docs](https://docs.rs/littlecore-der) | Strict DER reader with SPKI and X.509 structure parsing (no trust decisions) |
| [littlecore-uri](crates/littlecore-uri) | Stable | [crates.io](https://crates.io/crates/littlecore-uri) · [docs](https://docs.rs/littlecore-uri) | RFC 3986 parser, normalization, reference resolution, destination policy |
| [littlecore-rng](crates/littlecore-rng) | Experimental | repository only | HMAC_DRBG (SHA-256), entropy health tests and the `QualifiedRng` type contract |
| [littlecore-net](crates/littlecore-net) | Experimental | [crates.io](https://crates.io/crates/littlecore-net) · [docs](https://docs.rs/littlecore-net) | Ethernet, ARP, IPv4 (no fragments), ICMP echo, UDP |
| [littlecore-tcp](crates/littlecore-tcp) | Experimental | repository only | RFC 9293 TCP state machine over caller-owned buffers |
| [littlecore-dns](crates/littlecore-dns) | Experimental | repository only | DNS stub resolver (A records) with strict matching and rebinding protection |
| [littlecore-dhcp](crates/littlecore-dhcp) | Experimental | repository only | DHCPv4 client (lease, renew, rebind) |
| [littlecore-stack](crates/littlecore-stack) | Experimental | repository only | Fixed-capacity composition of the crates above |
| [littlecore-http](crates/littlecore-http) | Experimental | [crates.io](https://crates.io/crates/littlecore-http) · [docs](https://docs.rs/littlecore-http) | HTTP/1.1 client: strict incremental response decoder, borrowed bodies |
| [littlecore-mqtt](crates/littlecore-mqtt) | Experimental | repository only | MQTT 3.1.1 client (optional 5.0 subset), QoS 0/1/2 session |
| [littlecore-sntp](crates/littlecore-sntp) | Experimental | repository only | SNTPv4 client with strict matching (unauthenticated time) |
| [tinycyw43](crates/tinycyw43) | Experimental | repository only | CYW43439 host driver and [RP transport](crates/tinycyw43-rp), [network](crates/tinycyw43-lcn) and [Embassy adapters](crates/tinycyw43-embassy-net) |
| [tinyble](crates/tinyble) | Experimental | repository only | LE host, [borrowed HCI bridge](crates/tinycyw43-hci) and [bt-hci adapter](crates/tinycyw43-bt-hci) |
| [littlecore-tls](crates/littlecore-tls) | Experimental | repository only | TLS 1.3 client with SPKI pin and constrained WebPKI profiles |
| [littlecore-netsim](crates/littlecore-netsim) | Test support | repository only | Deterministic transport simulator for tests (never a product dependency) |

Six crates are on crates.io at 0.1.0: littlecore-wire, littlecore-json, littlecore-der, littlecore-uri (Stable) and littlecore-net, littlecore-http (Experimental — not for products). Each depends only on other littlecore crates and builds on its own:

```toml
[dependencies]
littlecore-json = "0.1"
littlecore-uri = "0.1"
```

Each crate's README gives usage, supported and unsupported features, and Flash/stack figures for RP2040 and RP2350 with their measurement conditions (static analysis; not measured on hardware). The remaining crates are used from this repository:

```sh
cargo test --workspace --locked
cargo fetch --locked
node ci/qualify.mjs   # Clippy, tests, ARM builds, test-RNG separation, docs
```

The toolchain is pinned to Rust 1.99.0 (`rust-toolchain.toml`).

## Design contract

- **No panics in library code.** `unwrap`, `expect`, `panic!` and `unreachable!` are denied by lints, and the network crates also deny indexing and unchecked arithmetic. Panicking core helpers (`copy_from_slice`, `split_at`, `clamp`) are avoided. For the measured configurations, the absence of panic paths was also proven at link time on ARM during development qualification (`littlecore-json`'s `parse_f64` uses core's float parser and is excluded; use `parse_decimal`).
- **Bounded resources.** Capacities are const generics or caller-provided slices. Failure is an explicit error, never truncation.
- **Synchronous state machines.** Protocol crates expose `poll_at` / `process` / `dispatch` style APIs and take the current time as an argument.
- **Randomness is a type distinction.** Product entry points (TCP ISN, ephemeral ports, DNS IDs, DHCP xid, SNTP nonces, MQTT reconnect jitter) require `QualifiedRng`, which is sealed and can only be built from an approved DRBG over an assessed entropy source. Deterministic test generators exist only behind the `test-rng` feature and are rejected by the type system elsewhere. The implementation ships without an approved entropy-source type.
- **Cryptographic primitives are never implemented here.** The DRBG uses RustCrypto HMAC and SHA-256.

## Qualification

Software qualification and product security qualification are separate:

- **Software qualification: passed.** Unit, integration, differential and interoperability tests, fuzzing, link-time no-panic proofs and static Flash/stack bounds for thumbv6m and thumbv8m.
- **Product security qualification: not granted.** Entropy-source assessment and independent security review are pending. The RNG README records the remaining software verification limits. Product entry points that need randomness take `QualifiedRng`, which cannot be constructed yet; the `test-rng` generators are for tests only and are rejected by the type system elsewhere.

## Verification

During development each crate was checked against independent implementations (differential tests against serde_json, x509-cert/der, fluent-uri, smoltcp, hickory-proto, dhcproto and httparse), interoperability with curl, Python http.server, mosquitto and chronyd, coverage-guided fuzzing, interoperability with the Linux TCP stack under loss, and link-time no-panic proofs with Flash/stack measurement for thumbv6m and thumbv8m. Those harnesses depend on third-party crates and are kept in the development repository; this public workspace contains the crates' own unit and integration tests, which run offline after fetching the locked dependencies.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option. See [NOTICE](NOTICE) for attribution.
