# littlecore-http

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

License: MIT OR Apache-2.0.
