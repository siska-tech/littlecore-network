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
| littlecore-rng | lcn-rng | Experimental | no | Contract and health tests only; no approved DRBG or assessed entropy source yet |
| littlecore-netsim | lcn-sim | Experimental (test support) | no | Test-only simulator; never a product dependency |
| littlecore-net | TinyNet | Experimental | [0.1.0](https://crates.io/crates/littlecore-net) | Qualified (LN2) |
| littlecore-tcp | TinyTCP | Experimental | no | Qualified (LN2); requires the unfinished production RNG |
| littlecore-dns | TinyDNS | Experimental | no | Qualified (LN2); requires the unfinished production RNG |
| littlecore-dhcp | TinyDHCP | Experimental | no | Qualified (LN2); requires the unfinished production RNG |
| littlecore-stack | TinyStack | Experimental | no | Qualified (LN2); requires the unfinished production RNG |
| — | TinyTLS, production DRBG, entropy sources | Unreleased | no | Not audited; not published |
| littlecore-http | TinyHTTP | Experimental | [0.1.0](https://crates.io/crates/littlecore-http) | Qualified (LN4); versioned with littlecore-net |
| littlecore-mqtt | TinyMQTT | Experimental | no | Qualified (LN4); requires the unfinished production RNG |
| littlecore-sntp | TinySNTP | Experimental | no | Qualified (LN4); requires the unfinished production RNG; time is unauthenticated |

littlecore-net and littlecore-http have no randomness dependency of their own but are versioned with the stack they serve; they move to Stable together with the RNG work.

Known limitations of the Experimental network crates: IPv4 only, no IPv4 fragment reassembly, no TCP window scaling or SACK, no DHCP DECLINE/INFORM.

## Qualification

*Software qualification* (tests, differential tests, fuzzing, link-time no-panic proofs and static resource bounds on ARM) passed during development for every crate listed here. *Product security qualification* has **not** been granted: the production RNG, its entropy source, an independent security audit and real-hardware qualification are outstanding. A crates.io release is not a statement of product security qualification.
