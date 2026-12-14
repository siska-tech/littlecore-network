# littlecore-uri

[crates.io](https://crates.io/crates/littlecore-uri) · [docs.rs](https://docs.rs/littlecore-uri) · [repository](https://github.com/siska-tech/littlecore-network) · MSRV 1.99

**Status: Stable.** Borrowing RFC 3986 URI handling split into three layers: syntax, transformation and destination policy. `no_std`, no allocation, no `unsafe`, no recursion. Depends only on `littlecore-wire`.

| Layer | API |
| --- | --- |
| Syntax | `UriRef::parse` / `parse_absolute` validate against the ABNF and record component boundaries (no copies); borrowed views for each component and `Host::{RegName, Ipv4, Ipv6, IpFuture}` |
| Transformation | `percent` encoding per component, `normalize` (§6.2.2 and §6.2.3), reference `resolve` (§5.2) into caller buffers |
| Policy | `policy::Origin` and request-target rules that decide whether a destination is allowed, including private and special-purpose IP classes |

## Usage

```toml
[dependencies]
littlecore-uri = "0.1"
```

```rust,ignore
let uri = littlecore_uri::UriRef::parse("https://example.com:8443/x?q")?;
assert_eq!(uri.scheme(), Some("https"));
assert_eq!(uri.host_str(), Some("example.com"));
assert_eq!(uri.path(), "/x");
```

**Supported:** RFC 3986 URI-reference syntax, IPv4/IPv6/IPvFuture/reg-name hosts, per-component percent encoding, normalization (§6.2.2, §6.2.3), reference resolution (§5.2), a destination policy layer.

**Not supported:** IDNA/Unicode host conversion, URL Standard (WHATWG) leniency, ports above 65,535, URIs longer than 65,535 bytes. The documented deviations are listed in the crate docs.

## Resources

| Image | Flash, B (RP2040 / RP2350) | Stack bound, B (RP2040 / RP2350) |
| --- | --: | --: |
| Parse + components | 4,568 / 4,584 | 284 / 256 |
| Origin policy + request target | 7,304 / 7,250 | 524 / 460 |
| Resolve + normalize (2 × 128 B output buffers) | 11,056 / 10,594 | 980 / 908 |

Static RAM (data + bss) is 0 for these images; buffers are the caller's and are counted in the stack bound. Measured with Rust 1.99.0, `opt-level = "s"`, fat LTO, `codegen-units = 1`, `panic = "abort"`, linked as a whole `no_std` image (vector table and panic handler included; an empty image is 44 B Flash / 16 B stack) for `thumbv6m-none-eabi` (RP2040) and `thumbv8m.main-none-eabihf` (RP2350). Flash and RAM from `llvm-size`; stack is a static upper bound from LLVM stack-size sections and the call graph (closed graph, no recursion or indirect calls left open). Every image above links with no panic path reachable. Figures are from static analysis only: they were **not** measured on hardware, and real-hardware qualification has not been done.

License: MIT OR Apache-2.0. Derived in part from KotoOS; RFC 3986 examples in tests (see NOTICE).
