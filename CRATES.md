# Crate status

| Status | Meaning |
| --- | --- |
| **Stable** | Completed and qualified. API changes follow semver from 0.1.0. Published on crates.io. |
| **Experimental** | Source is public for review and testing. Product use is pending and the API may change. Registry availability is listed for each crate. |
| **Unreleased** | Not in this repository. Published only after it is completed and audited. |

| Crate | Development name | Status | crates.io | Reason |
| --- | --- | --- | --- | --- |
| littlecore-wire | lcn-wire | Stable | [0.1.0](https://crates.io/crates/littlecore-wire) | Qualified (LN1) |
| littlecore-json | TinyJSON | Stable | [0.1.0](https://crates.io/crates/littlecore-json) | Qualified (LN1) |
| littlecore-der | TinyDER | Stable | [0.1.0](https://crates.io/crates/littlecore-der) | Qualified (LN1) |
| littlecore-uri | TinyURI | Stable | [0.1.0](https://crates.io/crates/littlecore-uri) | Qualified (LN1) |
| littlecore-rng | lcn-rng | Experimental | [0.1.0](https://crates.io/crates/littlecore-rng/0.1.0) · [docs.rs](https://docs.rs/littlecore-rng/0.1.0) | HMAC_DRBG and health tests. No entropy source approved for product use |
| tinycyw43 | TinyCYW43 | Experimental | [0.1.0](https://crates.io/crates/tinycyw43/0.1.0) · [docs.rs](https://docs.rs/tinycyw43/0.1.0) | Wi-Fi/controller core. Firmware supplied separately |
| tinycyw43-rp | TinyCYW43 RP transport | Experimental | [0.1.0](https://crates.io/crates/tinycyw43-rp/0.1.0) · [docs.rs](https://docs.rs/tinycyw43-rp/0.1.0) | Pico W tested; Pico 2 W HW-PENDING |
| tinycyw43-lcn | TinyCYW43 LittleCore adapter | Experimental | repository only | Registry publication requires littlecore-stack and its unpublished protocol dependencies |
| tinycyw43-embassy-net | TinyCYW43 Embassy adapter | Experimental | [0.1.0](https://crates.io/crates/tinycyw43-embassy-net/0.1.0) · [docs.rs](https://docs.rs/tinycyw43-embassy-net/0.1.0) | Embassy network integration |
| tinyble | TinyBLE | Experimental | [0.1.0](https://crates.io/crates/tinyble/0.1.0) · [docs.rs](https://docs.rs/tinyble/0.1.0) | Basic LE communication. Product pairing and privacy pending |
| tinycyw43-hci | TinyCYW43 HCI port | Experimental | [0.1.0](https://crates.io/crates/tinycyw43-hci/0.1.0) · [docs.rs](https://docs.rs/tinycyw43-hci/0.1.0) | Optional TinyBLE integration |
| tinycyw43-bt-hci | TinyCYW43 bt-hci adapter | Experimental | [0.1.0](https://crates.io/crates/tinycyw43-bt-hci/0.1.0) · [docs.rs](https://docs.rs/tinycyw43-bt-hci/0.1.0) | bt-hci 0.8 transport |
| littlecore-netsim | lcn-sim | Experimental (test support) | no | Test-only simulator; never a product dependency |
| littlecore-net | TinyNet | Experimental | [0.1.0](https://crates.io/crates/littlecore-net) | Qualified (LN2) |
| littlecore-tcp | TinyTCP | Experimental | no | Qualified (LN2); requires the unfinished production RNG |
| littlecore-dns | TinyDNS | Experimental | no | Qualified (LN2); requires the unfinished production RNG |
| littlecore-dhcp | TinyDHCP | Experimental | no | Qualified (LN2); requires the unfinished production RNG |
| littlecore-stack | TinyStack | Experimental | no | Qualified (LN2); requires the unfinished production RNG |
| littlecore-tls | TinyTLS | Experimental | [0.1.0](https://crates.io/crates/littlecore-tls/0.1.0) · [docs.rs](https://docs.rs/littlecore-tls/0.1.0) | TLS 1.3 client. Product startup requires qualified randomness |
| — | Platform entropy sources | Unreleased | no | Product assessment pending |
| littlecore-http | TinyHTTP | Experimental | [0.1.0](https://crates.io/crates/littlecore-http) | Qualified (LN4); versioned with littlecore-net |
| littlecore-mqtt | TinyMQTT | Experimental | no | Qualified (LN4); requires the unfinished production RNG |
| littlecore-sntp | TinySNTP | Experimental | no | Qualified (LN4); requires the unfinished production RNG; time is unauthenticated |

littlecore-net and littlecore-http have no randomness dependency of their own but are versioned with the stack they serve; they move to Stable together with the RNG work.

Known limitations of the Experimental network crates: IPv4 only, no IPv4 fragment reassembly, no TCP window scaling or SACK, no DHCP DECLINE/INFORM.

## Qualification

Development evidence covers tests, fuzzing, ARM builds and resource measurements for specific configurations. Strict panic-free linkage is unverified for the public TinyTLS dependency set. The experimental RNG has open resource and dependency state-erasure limits. Product security qualification requires a reviewed entropy source and real-hardware evaluation.
