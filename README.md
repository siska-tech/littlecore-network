# LittleCore-Network

Pure-Rust, allocation-free networking for small microcontrollers. The core libraries are no_std and use caller-owned buffers. The RP transport has a documented unsafe hardware boundary. See the crate READMEs for scope and platform requirements.

> The wireless drivers, BLE host, RNG and TLS client are Experimental and available for review and testing. Product qualification is tracked separately. Pico W development hardware results are recorded in the [TinyCYW43 README](crates/tinycyw43); Pico 2 W is HW-PENDING. Product TLS startup requires a qualified entropy source. See [CRATES.md](CRATES.md).

| Crate | Status | Published | Use |
| --- | --- | --- | --- |
| [littlecore-wire](crates/littlecore-wire) | Stable | [crates.io](https://crates.io/crates/littlecore-wire) · [docs](https://docs.rs/littlecore-wire) | Checked byte cursor and endian codec |
| [littlecore-json](crates/littlecore-json) | Stable | [crates.io](https://crates.io/crates/littlecore-json) · [docs](https://docs.rs/littlecore-json) | Incremental RFC 8259 JSON decoder, path selector, fixed-capacity encoder |
| [littlecore-der](crates/littlecore-der) | Stable | [crates.io](https://crates.io/crates/littlecore-der) · [docs](https://docs.rs/littlecore-der) | Strict DER reader with SPKI and X.509 structure parsing (no trust decisions) |
| [littlecore-uri](crates/littlecore-uri) | Stable | [crates.io](https://crates.io/crates/littlecore-uri) · [docs](https://docs.rs/littlecore-uri) | RFC 3986 parser, normalization, reference resolution, destination policy |
| [littlecore-rng](crates/littlecore-rng) | Experimental | [0.1.0](https://crates.io/crates/littlecore-rng/0.1.0) · [docs.rs](https://docs.rs/littlecore-rng/0.1.0) | HMAC_DRBG (SHA-256), entropy health tests and the `QualifiedRng` type contract |
| [littlecore-net](crates/littlecore-net) | Experimental | [crates.io](https://crates.io/crates/littlecore-net) · [docs](https://docs.rs/littlecore-net) | Ethernet, ARP, IPv4 (no fragments), ICMP echo, UDP |
| [littlecore-tcp](crates/littlecore-tcp) | Experimental | [0.1.0](https://crates.io/crates/littlecore-tcp/0.1.0) · [docs.rs](https://docs.rs/littlecore-tcp/0.1.0) | RFC 9293 TCP state machine over caller-owned buffers |
| [littlecore-dns](crates/littlecore-dns) | Experimental | [0.1.0](https://crates.io/crates/littlecore-dns/0.1.0) · [docs.rs](https://docs.rs/littlecore-dns/0.1.0) | DNS stub resolver (A records) with strict matching and rebinding protection |
| [littlecore-dhcp](crates/littlecore-dhcp) | Experimental | [0.1.0](https://crates.io/crates/littlecore-dhcp/0.1.0) · [docs.rs](https://docs.rs/littlecore-dhcp/0.1.0) | DHCPv4 client (lease, renew, rebind) |
| [littlecore-stack](crates/littlecore-stack) | Experimental | [0.1.0](https://crates.io/crates/littlecore-stack/0.1.0) · [docs.rs](https://docs.rs/littlecore-stack/0.1.0) | Fixed-capacity composition of the crates above |
| [littlecore-http](crates/littlecore-http) | Experimental | [crates.io](https://crates.io/crates/littlecore-http) · [docs](https://docs.rs/littlecore-http) | HTTP/1.1 client: strict incremental response decoder, borrowed bodies |
| [littlecore-mqtt](crates/littlecore-mqtt) | Experimental | [0.1.0](https://crates.io/crates/littlecore-mqtt/0.1.0) · [docs.rs](https://docs.rs/littlecore-mqtt/0.1.0) | MQTT 3.1.1 client (optional 5.0 subset), QoS 0/1/2 session |
| [littlecore-sntp](crates/littlecore-sntp) | Experimental | [0.1.0](https://crates.io/crates/littlecore-sntp/0.1.0) · [docs.rs](https://docs.rs/littlecore-sntp/0.1.0) | SNTPv4 client with strict matching (unauthenticated time) |
| [tinycyw43](crates/tinycyw43) | Experimental | [0.1.0](https://crates.io/crates/tinycyw43/0.1.0) · [docs.rs](https://docs.rs/tinycyw43/0.1.0) | CYW43439 Wi-Fi and Bluetooth controller driver; firmware supplied separately |
| [tinycyw43-rp](crates/tinycyw43-rp) | Experimental | [0.1.0](https://crates.io/crates/tinycyw43-rp/0.1.0) · [docs.rs](https://docs.rs/tinycyw43-rp/0.1.0) | PIO gSPI and DMA transport on RP2040 and RP2350 |
| [tinycyw43-lcn](crates/tinycyw43-lcn) | Experimental | [0.1.0](https://crates.io/crates/tinycyw43-lcn/0.1.0) · [docs.rs](https://docs.rs/tinycyw43-lcn/0.1.0) | LittleCore stack adapter |
| [tinycyw43-embassy-net](crates/tinycyw43-embassy-net) | Experimental | [0.1.0](https://crates.io/crates/tinycyw43-embassy-net/0.1.0) · [docs.rs](https://docs.rs/tinycyw43-embassy-net/0.1.0) | Embassy network adapter |
| [tinyble](crates/tinyble) | Experimental | [0.1.0](https://crates.io/crates/tinyble/0.1.0) · [docs.rs](https://docs.rs/tinyble/0.1.0) | Basic Bluetooth LE host |
| [tinycyw43-hci](crates/tinycyw43-hci) | Experimental | [0.1.0](https://crates.io/crates/tinycyw43-hci/0.1.0) · [docs.rs](https://docs.rs/tinycyw43-hci/0.1.0) | Borrowed HCI port for TinyBLE |
| [tinycyw43-bt-hci](crates/tinycyw43-bt-hci) | Experimental | [0.1.0](https://crates.io/crates/tinycyw43-bt-hci/0.1.0) · [docs.rs](https://docs.rs/tinycyw43-bt-hci/0.1.0) | Transport for the Rust bt-hci ecosystem |
| [littlecore-tls](crates/littlecore-tls) | Experimental | [0.1.0](https://crates.io/crates/littlecore-tls/0.1.0) · [docs.rs](https://docs.rs/littlecore-tls/0.1.0) | TLS 1.3 client with SPKI pin and constrained WebPKI profiles |
| [littlecore-netsim](crates/littlecore-netsim) | Test support | repository only | Deterministic transport simulator for tests (never a product dependency) |

The table lists the available registry versions. This example adds two stable parsers.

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

## Transport security

HTTP and MQTT over a plain TCP stream send application data in plaintext. Applications can supply an authenticated TLS stream through NbStream. The Experimental littlecore-tls crate provides a TLS 1.3 client and stream adapter. Product TLS startup requires an approved entropy source, which this workspace does not supply. See the [HTTP](crates/littlecore-http), [MQTT](crates/littlecore-mqtt) and [TLS](crates/littlecore-tls) READMEs.

## Design contract

- **Panic avoidance.** The library lints deny explicit panic macros and unchecked unwraps. ARM link-time proofs apply to the measured development configurations. The public TinyTLS build uses registry RustCrypto dependencies and has no strict panic-free link proof. The JSON float parser is outside the measured configurations.
- **Bounded resources.** Capacities are const generics or caller-provided slices. Failure is an explicit error, never truncation.
- **Synchronous state machines.** Protocol crates expose `poll_at` / `process` / `dispatch` style APIs and take the current time as an argument.
- **Randomness is a type distinction.** Product entry points (TCP ISN, ephemeral ports, DNS IDs, DHCP xid, SNTP nonces, MQTT reconnect jitter) require `QualifiedRng`, which is sealed and can only be built from an approved DRBG over an assessed entropy source. Deterministic test generators exist only behind the `test-rng` feature and are rejected by the type system elsewhere. The implementation ships without an approved entropy-source type.
- **Cryptographic primitives are never implemented here.** The DRBG uses RustCrypto HMAC and SHA-256.

## Qualification

Software qualification and product security qualification are separate:

- **Software evidence.** Unit, integration, differential, interoperability, ARM build and resource results are scoped to the configurations documented by the respective crates.
- **Product security qualification: not granted.** Entropy-source assessment and independent security review are pending. The RNG README records the remaining software verification limits. Product entry points that need randomness take `QualifiedRng`, which cannot be constructed yet; the `test-rng` generators are for tests only and are rejected by the type system elsewhere.

## Verification

During development each crate was checked against independent implementations (differential tests against serde_json, x509-cert/der, fluent-uri, smoltcp, hickory-proto, dhcproto and httparse), interoperability with curl, Python http.server, mosquitto and chronyd, coverage-guided fuzzing, interoperability with the Linux TCP stack under loss, and link-time no-panic proofs with Flash/stack measurement for thumbv6m and thumbv8m. Those harnesses depend on third-party crates and are kept in the development repository; this public workspace contains the crates' own unit and integration tests, which run offline after fetching the locked dependencies.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option. See [NOTICE](NOTICE) for attribution.
