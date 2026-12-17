# TinyBLE

**Experimental.** Controller-independent, no_std, allocation-free LE host over borrowed HCI buffers. The crate forbids unsafe code.

| Layer | Supported scope |
|---|---|
| HCI and GAP | Command/event handling, flow control, advertising reports, scanning and central/peripheral connection lifecycle |
| ATT and GATT | Static attribute table, server, client discovery/read/write, notification and indication |
| L2CAP | Basic framing/reassembly and bounded LE credit-based channels |
| SMP | LE Secure Connections state machine, Just Works, Numeric Comparison and Passkey Entry; host tests exercise success and failure. Legacy pairing and out-of-band pairing are outside scope |
| Bonding | Caller-owned storage contract; persistent security depends on storage integration and review |
| Privacy Address | RPA resolution primitive with an externally supplied IRK. Address generation, rotation, resolving-list policy and product privacy are outside scope |

SMP calls that consume randomness accept only a sealed qualified RNG in library builds. No entropy source is approved in this release. The low-level HCI encoders and cryptographic helpers are building blocks. They do not confer a trusted link, authenticated peer identity or qualification on externally supplied keys. The `minimal_gatt` example is a host-only plaintext protocol example. `cargo run -p tinyble --example minimal_gatt --locked` runs it.

Public and static random addresses can allow observers to track a device. Advertising payloads and timing can also link observations when addresses rotate. This release provides no product privacy guarantee. The Pico W campaign exercised advertising, connection, ATT/GATT reads/writes/notify/indicate and Wi-Fi coexistence. Live Secure Connections, bonding and privacy qualification are pending. Pico 2 W is HW-PENDING.

Wire encodings were implemented using Core Specification 5.4 as a technical reference. The SIG lists 5.4 as withdrawn. Reassess the applicable active specification, errata, implementation conformance and test scope for a product submission. The source license covers these source files. Bluetooth SIG Patent/Copyright and Trademark agreements and the product Qualification Process apply independently. Product qualification, membership and permitted branding must be confirmed for the product. [Core 5.4](https://www.bluetooth.com/specifications/specs/core-specification-5-4/) · [Qualification](https://www.bluetooth.com/develop-with-bluetooth/qualify/) · [Trademark guidance](https://www.bluetooth.com/develop-with-bluetooth/marketing-branding/)
