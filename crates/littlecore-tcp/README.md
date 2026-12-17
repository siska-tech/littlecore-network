# littlecore-tcp

Run simulator-backed unit tests from the GitHub workspace. Cargo omits the path-only test fixture when it packages this crate.

**Status: Experimental — not for products** (requires the unfinished production RNG). RFC 9293 TCP state machine. Socket buffers are owned by the caller and time is passed in; it never waits and has no futures. `no_std`, no allocation, no `unsafe`.

| API | Role |
| --- | --- |
| `TcpSocket<'a, const OOO = 2>::new(rx, tx)` | Borrows caller receive and transmit buffers; `OOO` is the number of out-of-order ranges |
| `connect<R: QualifiedRng>` / `listen<R: QualifiedRng>` | Draw the ISN from a `QualifiedRng` (test variants exist only with feature `test-rng`) |
| `accepts` / `process(now, cfg, src, dst, repr, payload)` | Demultiplex and process an incoming segment |
| `poll_at(cfg)` / `dispatch(now, cfg, buf)` | Next deadline; build one outgoing segment |
| `send_slice` / `send_with`, `recv_slice` / `recv_with`, `close` / `abort` | Stream API; `*_with` borrows the ring directly |

Not supported: window scaling, SACK.

License: MIT OR Apache-2.0.
