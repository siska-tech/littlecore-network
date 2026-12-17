# littlecore-stack

Run simulator-backed unit tests from the GitHub workspace. Cargo omits the path-only test fixture when it packages this crate.

**Status: Experimental — not for products** (requires the unfinished production RNG). Fixed-capacity IPv4 stack composing `littlecore-net`, `littlecore-tcp`, `littlecore-dns` and `littlecore-dhcp`. It owns no frame or socket buffers: the driver hands in one received frame at a time and lends a transmit buffer. Every call returns immediately. `no_std`, no allocation, no `unsafe`.

| API | Role |
| --- | --- |
| `Stack<'a, TCP, UDP, ARP = 4, DNS = 2>::new(cfg, tcp, udp)` | Socket count, ARP table and DNS servers fixed by const generics; sockets borrow caller buffers |
| `receive(now, frame, tx)` | Process one frame; returns the length of an immediate reply (ARP, ICMP, RST) if any. Uses no randomness |
| `transmit<R: QualifiedRng>(now, rng, tx)` | Produce one outgoing frame (DHCP, DNS, UDP, then TCP round-robin); repeat until `None` |
| `poll_at(now)` | Next deadline, so the caller can sleep until then or until a frame arrives |
| `tcp_connect`, `dns_query` | Open connections and resolve names |

License: MIT OR Apache-2.0.
