# Crate status

| Status | Meaning |
| --- | --- |
| **Stable** | Completed and qualified. API changes follow semver from 0.1.0. Candidate for crates.io (registration not yet done). |
| **Experimental** | Source is public for review and testing. Not for products; the API may change. `publish = false`. |
| **Unreleased** | Not in this repository. Published only after it is completed and audited. |

| Crate | Development name | Status | Reason |
| --- | --- | --- | --- |
| littlecore-wire | lcn-wire | Stable | Qualified (LN1) |
| littlecore-json | TinyJSON | Stable | Qualified (LN1) |
| littlecore-der | TinyDER | Stable | Qualified (LN1) |
| littlecore-uri | TinyURI | Stable | Qualified (LN1) |
| littlecore-rng | lcn-rng | Experimental | Contract and health tests only; no approved DRBG or assessed entropy source yet |
| littlecore-netsim | lcn-sim | Experimental (test support) | Test-only simulator; never a product dependency |
| littlecore-net | TinyNet | Experimental | Qualified (LN2) |
| littlecore-tcp | TinyTCP | Experimental | Qualified (LN2); requires the unfinished production RNG |
| littlecore-dns | TinyDNS | Experimental | Qualified (LN2); requires the unfinished production RNG |
| littlecore-dhcp | TinyDHCP | Experimental | Qualified (LN2); requires the unfinished production RNG |
| littlecore-stack | TinyStack | Experimental | Qualified (LN2); requires the unfinished production RNG |
| — | TinyTLS, production DRBG, entropy sources | Unreleased | In development |
| — | TinyHTTP, TinyMQTT, TinySNTP | Unreleased | Planned |

littlecore-net has no randomness dependency of its own but is versioned with the stack it serves; it moves to Stable together with the RNG work.

Known limitations of the Experimental network crates: IPv4 only, no IPv4 fragment reassembly, no TCP window scaling or SACK, no DHCP DECLINE/INFORM.
