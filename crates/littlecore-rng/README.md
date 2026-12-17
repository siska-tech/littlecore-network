# littlecore-rng

**Experimental.** HMAC_DRBG with SHA-256, entropy health tests, and a sealed randomness contract for LittleCore-Network. The implementation is `no_std`, allocation-free, and uses RustCrypto primitives.

No entropy source is approved for product use. All protocol entry points requiring `QualifiedRng` therefore remain unavailable with the sources in this tree. The public `AssessedEntropy` interface can drive research instances. Product qualification requires a reviewed assessment for a specific source and configuration and admission of the concrete source type in this crate.

| Item | Role |
| --- | --- |
| `HmacDrbg` | 256-bit HMAC_DRBG with SHA-256 Hash_df conditioning and state erasure on drop |
| `QualifiedDrbg` | Health-checked seeding and generation with a 64 KiB request limit and at most 65,536 calls between reseeds |
| `health_test` | On-demand startup-equivalent health tests |
| `try_fill_with_prediction_resistance` | Reseed with fresh entropy before the request |
| `test::DeterministicRng` | Fixed-seed test generator, available with `test-rng` |

### Verification and limits

The DRBG matched all 720 SHA-256 HMAC_DRBG test cases in the NIST DRBGVS data. Dependency scratch buffers and temporary compiler copies are outside the verified state-erasure guarantee. Measured ARM Flash and stack use exceed the provisional targets. Hardware entropy assessment and independent security qualification are pending. [NIST DRBG test data](tests/data/README.md)

### Proposing a product entropy source

Submit the exact board and silicon range, clock and register settings, sampling path, environment, and implementation revision. Include sequential and restart evidence, a conservative entropy estimate, health test parameters and fault behavior, and startup and reseed timing. The acceptance change binds a reviewed assessment to a concrete type, checks configuration mismatches and failures, and preserves the separation of research and test inputs from product entry points.

License: MIT OR Apache-2.0.
