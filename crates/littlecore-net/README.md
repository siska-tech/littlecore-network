# littlecore-net

[crates.io](https://crates.io/crates/littlecore-net) · [docs.rs](https://docs.rs/littlecore-net) · [repository](https://github.com/siska-tech/littlecore-network) · MSRV 1.99

**Status: Experimental.** IPv4-only network layer: Ethernet II, ARP, IPv4, ICMP echo, UDP, RFC 1071 checksum and an `Interface` that ties them together. `no_std`, no allocation, no `unsafe`. Depends only on `littlecore-wire`.

- Caller-supplied time (`Instant`, wrap-safe), address types (`Ipv4Addr`, `Mac`, `Endpoint`, `Ipv4Cidr`).
- Borrowed header views (`parse`) and in-place `write_header` at fixed frame offsets, so payloads are not copied.
- `arp::ArpCache<N>`: fixed-capacity cache with pending entries, expiry and re-request.
- `io::{NbStream, NbDatagram}`: non-blocking stream and datagram traits for upper layers.

Limitations: IPv4 fragments are rejected, not reassembled.

## Usage

```toml
[dependencies]
littlecore-net = "0.1"
```

```rust,ignore
use littlecore_net::checksum::checksum;
let sum = checksum(&header_bytes); // RFC 1071
```

**Supported:** Ethernet II, ARP with a fixed-size cache, IPv4 (DF=1, ID=0 on send), ICMP echo replies, UDP, the Internet checksum, caller-supplied wrapping time, non-blocking stream and datagram traits.

**Not supported:** IPv6, fragment reassembly (fragments are rejected), IP options on send, VLAN, multicast, ICMP other than echo. TCP, DNS and DHCP are in separate crates that are not on crates.io.

## Resources

| Image | Flash, B (RP2040 / RP2350) | Stack bound, B (RP2040 / RP2350) |
| --- | --: | --: |
| ARP and ICMP replies, UDP receive and send | 6,680 / 6,083 | 1,908 / 1,740 |

Static RAM (data + bss) is 0 for these images; buffers are the caller's and are counted in the stack bound. Measured with Rust 1.99.0, `opt-level = "s"`, fat LTO, `codegen-units = 1`, `panic = "abort"`, linked as a whole `no_std` image (vector table and panic handler included; an empty image is 44 B Flash / 16 B stack) for `thumbv6m-none-eabi` (RP2040) and `thumbv8m.main-none-eabihf` (RP2350). Flash and RAM from `llvm-size`; stack is a static upper bound from LLVM stack-size sections and the call graph (closed graph, no recursion or indirect calls left open). Every image above links with no panic path reachable. Figures are from static analysis only: they were **not** measured on hardware, and real-hardware qualification has not been done.

License: MIT OR Apache-2.0.
