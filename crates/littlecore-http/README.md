# littlecore-http

[crates.io](https://crates.io/crates/littlecore-http) · [docs.rs](https://docs.rs/littlecore-http) · [repository](https://github.com/siska-tech/littlecore-network) · MSRV 1.99

**Status: Experimental — not for products** (versioned with littlecore-net, which waits for the production RNG). HTTP/1.1 client (RFC 9110 / 9112). `no_std`, no allocation, no `unsafe`. It owns no transport, randomness or TLS: it writes requests into and decodes responses from caller buffers, over any non-blocking `NbStream`.

| API | Role |
| --- | --- |
| `Request::get(&uri, &rules)` / `Request::post(&uri, &rules, len)` | Build a request from a littlecore-uri reference and destination policy |
| `Request::with_headers`, `write_head(&mut out)` | Checked extra fields; `Host` derived from the origin |
| `ResponseDecoder::new(head_buf, limits, head_request)` | Incremental decoder: `decode(input) -> (consumed, Event)`, `finish()` for close-delimited bodies |
| `Event::{NeedMore, Head, Body(&[u8]), End}` | Body slices are borrowed from the input (no copy) |
| `Exchange` | One request/response over an `NbStream` with a deadline and keep-alive reuse |
| `Exchange::scrub(rx)`, `Exchange::wipe(rx)` | Zero delivered and stale bytes in `rx` while the exchange continues; zero `rx` and the response head when it completes or fails (reports whether the connection is reusable) |
| `Limits` | Body, chunk-extension, trailer and interim-response bounds; the head is bounded by `head_buf` |
| `json::{is_json, feed, finish}` (feature `json`) | Stream body fragments into the littlecore-json decoder |

Design contract:

- Ambiguous framing is an error (RFC 9112 §6.3): `Transfer-Encoding` with `Content-Length`, conflicting lengths, transfer codings other than `chunked`, obs-fold, bare CR or LF, versions other than HTTP/1.1, and `101`.
- A close-delimited body completes only when the stream reports an orderly finish; any other end is `Truncated`. Failures over TLS are never retried in plaintext.
- Results are independent of how the input is split. The only receive copy is stream → caller `rx`.
- Not supported (errors, not silent fallbacks): HTTP/0.9 and 2, upgrade, content-coding decompression, pipelining, automatic redirects, cookies, authentication.
- Plaintext left in caller buffers is the caller's to clear; `scrub` and `wipe` do it for `rx` and the head buffer. The request buffer is the caller's own.

## Usage

```toml
[dependencies]
littlecore-http = "0.1"  # add features = ["json"] for the JSON bridge
```

```rust,ignore
use littlecore_http::{Event, Limits, ResponseDecoder};
let mut head = [0u8; 256];
let mut d = ResponseDecoder::new(&mut head, Limits::default(), false);
let mut input: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
loop {
    let (used, ev) = d.decode(input)?;
    input = &input[used..];
    match ev {
        Event::Head => assert_eq!(d.head().map(|h| h.status), Some(200)),
        Event::Body(bytes) => { /* borrowed from input */ }
        Event::End | Event::NeedMore => break,
    }
}
```

**Supported:** HTTP/1.1 GET/POST request heads, Content-Length, chunked and close-delimited bodies, interim 1xx, keep-alive reuse, a deadline-driven exchange over any `NbStream`, feature `json`.

HTTP over a plain TCP stream sends headers and bodies in plaintext. For HTTPS the application supplies an authenticated, already-established TLS stream. The Experimental [littlecore-tls](https://docs.rs/littlecore-tls/0.1.0) stream adapter implements NbStream. TLS setup, peer identity verification and the entropy source remain application integration requirements. The published workspace has no approved entropy source for product TLS startup.

**Unsupported HTTP features:** HTTP/0.9 and 2, upgrades, content-coding decompression, pipelining, redirects, cookies and authentication.

## Resources

| Image | Flash, B (RP2040 / RP2350) | Stack bound, B (RP2040 / RP2350) |
| --- | --: | --: |
| One GET over a stub stream (1 KiB rx) | 18,326 / 17,078 | 2,276 / 2,104 |
| Same, body fed to littlecore-json | 21,542 / 20,610 | 2,372 / 2,200 |

Static RAM (data + bss) is 0 for these images; buffers are the caller's and are counted in the stack bound. Measured with Rust 1.99.0, `opt-level = "s"`, fat LTO, `codegen-units = 1`, `panic = "abort"`, linked as a whole `no_std` image (vector table and panic handler included; an empty image is 44 B Flash / 16 B stack) for `thumbv6m-none-eabi` (RP2040) and `thumbv8m.main-none-eabihf` (RP2350). Flash and RAM from `llvm-size`; stack is a static upper bound from LLVM stack-size sections and the call graph (closed graph, no recursion or indirect calls left open). Every image above links with no panic path reachable. Figures are from static analysis only: they were **not** measured on hardware, and real-hardware qualification has not been done.

License: MIT OR Apache-2.0.
