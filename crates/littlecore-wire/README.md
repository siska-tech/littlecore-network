# littlecore-wire

[crates.io](https://crates.io/crates/littlecore-wire) · [docs.rs](https://docs.rs/littlecore-wire) · [repository](https://github.com/siska-tech/littlecore-network) · MSRV 1.99

**Status: Stable.** Checked byte cursor and minimal endian codec shared by the LittleCore-Network crates. `no_std`, no allocation, no `unsafe`, no dependencies.

- `Reader<'a>` borrows the input and never reads past its end: `take`, `skip`, `array`, `u8`, `be_u16/u24/u32/u64`, `le_u16/u32`, `sub` (length-delimited sub-reader) and `finish` (rejects unconsumed data). Every call returns `Result<_, WireError>`.
- `Writer<'b>` writes into a caller-owned buffer. If a value does not fit it writes **nothing** and returns `WireError::BufferFull`. `reserve`, `patch` (back-fill lengths), `truncate`, `written_mut`.
- `copy(dst, src)`: element copy without the length-mismatch panic path of `copy_from_slice`.

Only the integer widths network protocols need are provided; variable-length integers and TLV live in each protocol crate.

## Usage

```toml
[dependencies]
littlecore-wire = "0.1"
```

```rust,ignore
let mut r = littlecore_wire::Reader::new(&[0, 2, b'h', b'i']);
let len = r.be_u16()?;
let field = r.take(usize::from(len))?;
r.finish()?; // rejects trailing bytes
assert_eq!(field, b"hi");
```

**Supported:** Big- and little-endian 8/16/24/32/64-bit integers, length-delimited sub-readers, back-patching of lengths.

**Not supported:** Variable-length integers, TLV and any protocol framing (each protocol crate owns its own).

## Resources

No image of its own; it is linked into every image of the other crates.

License: MIT OR Apache-2.0.
