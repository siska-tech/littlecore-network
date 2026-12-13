# littlecore-dns

**Status: Experimental — not for products** (requires the unfinished production RNG). DNS stub resolver for A records: message codec, name compression, query/response matching, retries and the TCP fallback boundary. `no_std`, no allocation, no `unsafe`.

| API | Role |
| --- | --- |
| `DnsClient<NAME = 64, ADDRS = 2>` | Fixed name buffer and result capacity |
| `start<R: QualifiedRng>(name, rng)` | Fresh transaction ID and source port per attempt (RFC 5452) |
| `transmit` / `accept` | UDP exchange; responses must match server, port, ID and question |
| `poll_at` / `poll`, `result()` | Retries across servers; results with TTL |
| `RebindPolicy` | Rejects answers whose addresses fall in disallowed classes (for example private ranges), against DNS rebinding |

License: MIT OR Apache-2.0.
