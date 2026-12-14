# littlecore-sntp

**Status: Experimental — not for products** (nonces and source ports require the unfinished production RNG). SNTPv4 client (RFC 4330, client side of RFC 5905). `no_std`, no allocation, no `unsafe`, sans-I/O.

> **The time from this crate is not authenticated.** An on-path attacker can forge SNTP responses within the configured bounds. `Estimate` cannot be converted into a trusted time and must not be used unconditionally for certificate validity checks.

| API | Role |
| --- | --- |
| `SntpClient::new()` | Per-attempt nonce and source port, per-server samples, result |
| `start<R: QualifiedRng>(&mut rng)` | Start a round; draws a 64-bit nonce and a source port (49152–65535) per attempt |
| `poll_at()` / `poll(now, cfg, servers)` | When to transmit next |
| `transmit(now, cfg, servers, out)` | Write the 48-byte request into a caller buffer |
| `accept(now, cfg, src, dst_port, msg)` | Match and validate a response: `Ignored`, `Rejected`, `Kiss`, `Sample`, `Synchronized` |
| `result()` / `estimate(now, cfg)` | `None` once `max_age_ms` has passed |
| `Estimate::{unauthenticated_unix_ms_at, error_ms_at, corroborated_by}` | Extrapolated time, drift-inclusive error bound, agreement with a trusted reference |

Design contract:

- Only responses matching source address and port, destination port, mode 4, version 3/4 and the echoed nonce are samples; anything else (including replays) is ignored without changing state.
- Unsynchronized servers, zero timestamps, negative or oversized round trips, excessive root distance and times outside `[floor, floor + 2^31 s)` are rejected. Kiss-o'-death excludes the server for the round.
- Steps beyond `max_step_ms`, and the first synchronization, require agreeing samples from distinct servers.
- Time is passed in by the caller.

License: MIT OR Apache-2.0.
