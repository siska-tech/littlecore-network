# littlecore-json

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

License: MIT OR Apache-2.0. Derived in part from KotoOS (see NOTICE).
