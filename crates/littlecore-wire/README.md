# littlecore-wire

**Status: Stable.** Checked byte cursor and minimal endian codec shared by the LittleCore-Network crates. `no_std`, no allocation, no `unsafe`, no dependencies.

- `Reader<'a>` borrows the input and never reads past its end: `take`, `skip`, `array`, `u8`, `be_u16/u24/u32/u64`, `le_u16/u32`, `sub` (length-delimited sub-reader) and `finish` (rejects unconsumed data). Every call returns `Result<_, WireError>`.
- `Writer<'b>` writes into a caller-owned buffer. If a value does not fit it writes **nothing** and returns `WireError::BufferFull`. `reserve`, `patch` (back-fill lengths), `truncate`, `written_mut`.
- `copy(dst, src)`: element copy without the length-mismatch panic path of `copy_from_slice`.

Only the integer widths network protocols need are provided; variable-length integers and TLV live in each protocol crate.

License: MIT OR Apache-2.0.
