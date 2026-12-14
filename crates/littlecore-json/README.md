# littlecore-json

[crates.io](https://crates.io/crates/littlecore-json) · [docs.rs](https://docs.rs/littlecore-json) · [repository](https://github.com/siska-tech/littlecore-network) · MSRV 1.99

**Status: Stable.** Bounded, allocation-free, incremental RFC 8259 JSON decoder, field selector and fixed-capacity encoder. `no_std`, no `unsafe`, no dependencies.

| API | Role |
| --- | --- |
| `Decoder::new(&mut [u8])` / `with_limits(scratch, Limits)` | Decoder working in caller-owned scratch |
| `Decoder::next(&[u8]) -> Result<(usize, Event), Error>` | Consumes input split at any position and returns one event; `NeedMore` means the input was fully consumed |
| `Decoder::finish()` | End of input: completes a trailing number, then `EndDocument` or `UnexpectedEnd` |
| `Decoder::token()` / `token_str()` | Decoded bytes of the last key, string, string part or number |
| `Decoder::skip_value()` / `skip_rest()` | Skip the next value or the rest of the container, still validating grammar |
| `Selector` | Fixed path matching such as `data.items[*].name`, with skip advice for unneeded parts |
| `number::{parse_u64, parse_i64, parse_decimal, parse_f64}` | Number conversion; `parse_decimal` is exact fixed point (`Inexact` otherwise) |
| `Encoder::new(&mut [u8], max_depth)` | Structurally valid JSON into a fixed buffer; each call is atomic and can be retried after `BufferFull` |

Contract: the whole document is never held — scratch holds only the current token, and long string values can be delivered in fragments. Results are independent of where the input is split. Grammar errors, invalid UTF-8, unpaired surrogates, depth and capacity overflow are errors with byte offsets. Duplicate keys are passed through. A BOM is rejected (RFC 8259 §8.1).

`parse_f64` uses core's `f64::from_str`, which retains bounds-check panic paths; panic-free builds should use `parse_decimal`. Feature `core-float-format` enables `Encoder::number_f64` via core's float formatter.

## Usage

```toml
[dependencies]
littlecore-json = "0.1"
```

```rust,ignore
use littlecore_json::{Decoder, Event};
let mut scratch = [0u8; 64];
let mut d = Decoder::new(&mut scratch);
let mut input: &[u8] = br#"{"a":[1,2,3]}"#; // may arrive in any number of pieces
loop {
    let (used, ev) = d.next(input)?;
    input = &input[used..];
    match ev {
        Event::Number => { /* d.token_str() holds the number */ }
        Event::NeedMore => break, // feed the next piece here
        _ => {}
    }
}
assert_eq!(d.finish()?, Event::EndDocument);
```

**Supported:** RFC 8259 decoding with input split anywhere, string fragments, value skipping, fixed path selection, exact fixed-point numbers, a fixed-buffer encoder. Feature `core-float-format` adds `Encoder::number_f64`.

**Not supported:** Building a document tree, serde integration, allocation. Duplicate keys are passed through, not rejected. `parse_f64` and `core-float-format` use core's float code and are outside the no-panic proof; use `parse_decimal`.

## Resources

| Image | Flash, B (RP2040 / RP2350) | Stack bound, B (RP2040 / RP2350) |
| --- | --: | --: |
| 3 values extracted, `parse_decimal` | 6,558 / 6,330 | 368 / 308 |
| 4-member object encoded | 4,200 / 3,784 | 424 / 316 |

Static RAM (data + bss) is 0 for these images; buffers are the caller's and are counted in the stack bound. Measured with Rust 1.99.0, `opt-level = "s"`, fat LTO, `codegen-units = 1`, `panic = "abort"`, linked as a whole `no_std` image (vector table and panic handler included; an empty image is 44 B Flash / 16 B stack) for `thumbv6m-none-eabi` (RP2040) and `thumbv8m.main-none-eabihf` (RP2350). Flash and RAM from `llvm-size`; stack is a static upper bound from LLVM stack-size sections and the call graph (closed graph, no recursion or indirect calls left open). Every image above links with no panic path reachable. Figures are from static analysis only: they were **not** measured on hardware, and real-hardware qualification has not been done.

License: MIT OR Apache-2.0. Derived in part from KotoOS (see NOTICE).
