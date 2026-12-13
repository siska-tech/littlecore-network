# littlecore-dhcp

**Status: Experimental — not for products** (requires the unfinished production RNG). DHCPv4 client (RFC 2131/2132): lease, renew, rebind and option parsing. `no_std`, no allocation, no `unsafe`.

| API | Role |
| --- | --- |
| `DhcpClient<DNS = 2>::new(mac)`, `start(now)` / `stop()` | INIT → SELECTING → REQUESTING → BOUND → RENEWING → REBINDING |
| `poll<R: QualifiedRng>(now, rng)` | Timers; a fresh xid per transaction |
| `transmit` / `process` | Build requests; match replies on xid, chaddr, op, message type and server id |
| `lease()`, `poll_at` | Address, prefix, router, DNS servers, T1/T2/expiry |

Not implemented: DECLINE (ARP conflict check), INFORM.

License: MIT OR Apache-2.0.
