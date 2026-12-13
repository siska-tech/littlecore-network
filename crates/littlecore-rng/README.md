# littlecore-rng

**Status: Experimental.** The randomness *type contract* for LittleCore-Network. `no_std`, no allocation, no `unsafe`.

> This crate ships **no DRBG and no entropy source**. No production `QualifiedRng` can be constructed with this release. Do not use the network crates in products until the production RNG is published.

| Item | Role |
| --- | --- |
| `Randomness` | Minimal fill interface that protocol logic is written against |
| `QualifiedRng` | **Sealed.** Only implementation is `QualifiedDrbg<E, D>`; product entry points bound on it |
| `AssessedEntropy` | Declaration of an SP 800-90B assessed noise source and its raw samples |
| `Drbg` | **Sealed** interface for an approved DRBG (no implementation yet) |
| `QualifiedDrbg::instantiate` | Startup health test, entropy absorption and DRBG instantiation; continuous health tests on every later sample |
| `health::{RepetitionCountTest, AdaptiveProportionTest}` | SP 800-90B §4.4 RCT and APT; failures latch until re-instantiation |
| `test::DeterministicRng` | Feature `test-rng` only. Fixed-seed generator for tests; never implements `QualifiedRng` |

License: MIT OR Apache-2.0.
