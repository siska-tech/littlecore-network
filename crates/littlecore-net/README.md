# littlecore-net

**Status: Experimental.** IPv4-only network layer: Ethernet II, ARP, IPv4, ICMP echo, UDP, RFC 1071 checksum and an `Interface` that ties them together. `no_std`, no allocation, no `unsafe`. Depends only on `littlecore-wire`.

- Caller-supplied time (`Instant`, wrap-safe), address types (`Ipv4Addr`, `Mac`, `Endpoint`, `Ipv4Cidr`).
- Borrowed header views (`parse`) and in-place `write_header` at fixed frame offsets, so payloads are not copied.
- `arp::ArpCache<N>`: fixed-capacity cache with pending entries, expiry and re-request.
- `io::{NbStream, NbDatagram}`: non-blocking stream and datagram traits for upper layers.

Limitations: IPv4 fragments are rejected, not reassembled.

License: MIT OR Apache-2.0.
