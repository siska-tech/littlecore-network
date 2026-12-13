# littlecore-netsim

**Status: Experimental (test support).** Deterministic transport simulator for protocol tests. Its only randomness is `littlecore_rng::test::DeterministicRng`; **it must never be a product dependency.** `no_std`, no allocation, no `unsafe`.

- `ChunkPlan` / `SplitMode`: arbitrary splitting of a byte stream (empty reads, single bytes, random or fixed lengths).
- `StreamSim`: delivers a borrowed stream according to a plan, with `StreamFault` truncation or single-byte corruption.
- `LinkSim<SLOTS, MTU>`: fixed-capacity datagram link with loss, duplication, reordering and corruption (`Impairment`).

The same seed yields the same delivery, so failures reproduce exactly.

License: MIT OR Apache-2.0.
