# Crate status

| Status | Meaning |
| --- | --- |
| **Stable** | Completed and qualified. API changes follow semver from 0.1.0. Published on crates.io. |
| **Experimental** | Source is public for review and testing. Not for products; the API may change. `publish = false`, except littlecore-net and littlecore-http, which are on crates.io as Experimental (they have no randomness dependency). |
| **Unreleased** | Not in this repository. Published only after it is completed and audited. |

| Crate | Development name | Status | crates.io | Reason |
| --- | --- | --- | --- | --- |
| littlecore-wire | lcn-wire | Stable | [0.1.0](https://crates.io/crates/littlecore-wire) | Qualified (LN1) |
| littlecore-json | TinyJSON | Stable | [0.1.0](https://crates.io/crates/littlecore-json) | Qualified (LN1) |
| littlecore-der | TinyDER | Stable | [0.1.0](https://crates.io/crates/littlecore-der) | Qualified (LN1) |
| littlecore-uri | TinyURI | Stable | [0.1.0](https://crates.io/crates/littlecore-uri) | Qualified (LN1) |
| littlecore-rng | lcn-rng | Experimental | no | HMAC_DRBG and health tests. No entropy source approved for product use |
| tinycyw43, tinycyw43-rp | TinyCYW43 | Experimental | no | Wi-Fi/controller transport and RP backend. Firmware supplied separately |
| tinycyw43-lcn, tinycyw43-embassy-net | TinyCYW43 adapters | Experimental | no | Stack and Embassy network adapters |
| tinyble, tinycyw43-hci, tinycyw43-bt-hci | TinyBLE and HCI adapters | Experimental | no | Basic LE communication. Product pairing and privacy pending |
| littlecore-netsim | lcn-sim | Experimental (test support) | no | Test-only simulator; never a product dependency |
| littlecore-net | TinyNet | Experimental | [0.1.0](https://crates.io/crates/littlecore-net) | Qualified (LN2) |
| littlecore-tcp | TinyTCP | Experimental | no | Qualified (LN2); requires the unfinished production RNG |
| littlecore-dns | TinyDNS | Experimental | no | Qualified (LN2); requires the unfinished production RNG |
| littlecore-dhcp | TinyDHCP | Experimental | no | Qualified (LN2); requires the unfinished production RNG |
| littlecore-stack | TinyStack | Experimental | no | Qualified (LN2); requires the unfinished production RNG |
| littlecore-tls | TinyTLS | Experimental | no | TLS 1.3 client. Product startup requires qualified randomness |
| — | Platform entropy sources | Unreleased | no | Product assessment pending |
| littlecore-http | TinyHTTP | Experimental | [0.1.0](https://crates.io/crates/littlecore-http) | Qualified (LN4); versioned with littlecore-net |
| littlecore-mqtt | TinyMQTT | Experimental | no | Qualified (LN4); requires the unfinished production RNG |
| littlecore-sntp | TinySNTP | Experimental | no | Qualified (LN4); requires the unfinished production RNG; time is unauthenticated |

littlecore-net and littlecore-http have no randomness dependency of their own but are versioned with the stack they serve; they move to Stable together with the RNG work.

Known limitations of the Experimental network crates: IPv4 only, no IPv4 fragment reassembly, no TCP window scaling or SACK, no DHCP DECLINE/INFORM.

## Qualification

Development evidence covers tests, fuzzing, strict ARM links and resource measurements. The experimental RNG has open resource and dependency state-erasure limits. Product security qualification requires a reviewed entropy source and real-hardware evaluation.
