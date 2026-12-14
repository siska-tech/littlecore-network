# littlecore-der

[crates.io](https://crates.io/crates/littlecore-der) · [docs.rs](https://docs.rs/littlecore-der) · [repository](https://github.com/siska-tech/littlecore-network) · MSRV 1.99

**Status: Stable.** Borrowing, bounded, strict DER (ITU-T X.690) reader with SPKI and X.509 certificate structure parsing. `no_std`, no allocation, no `unsafe`, no recursion. Depends only on `littlecore-wire`.

- `Reader` walks TLVs; every `Tlv` borrows the input and carries its absolute offset. `validate_tree(input, max_depth)` validates a whole tree iteratively.
- `types::{Integer, Oid, BitString, DateTime}` and the primitive decoders enforce DER canonical forms.
- `x509::SubjectPublicKeyInfo::parse` and certificate structure parsing expose fields for a caller's verifier.

**This crate makes no trust decisions.** It does not verify signatures, chains, names or validity periods; it only parses structure strictly.

## Usage

```toml
[dependencies]
littlecore-der = "0.1"
```

```rust,ignore
let cert = littlecore_der::x509::Certificate::parse(der_bytes)?;
let key_algorithm = cert.spki.algorithm.algorithm; // OID, borrowed from der_bytes
let key = cert.spki.public_key; // BIT STRING for your verifier
```

**Supported:** Strict DER (definite minimal lengths up to 4 octets, low tags), INTEGER, OID, BIT STRING, BOOLEAN, NULL, OCTET STRING, UTCTime/GeneralizedTime, string types, SPKI, RFC 5280 certificate fields and common extensions, iterative whole-tree validation.

**Not supported:** BER/CER, encoding (writing DER), signature verification, chain building, name, time or revocation checks. This crate makes no trust decisions.

## Resources

| Image | Flash, B (RP2040 / RP2350) | Stack bound, B (RP2040 / RP2350) |
| --- | --: | --: |
| Whole certificate + SAN + P-256 key | 7,794 / 7,276 | 920 / 848 |
| SPKI parse | 867 / 761 | 216 / 180 |

Static RAM (data + bss) is 0 for these images; buffers are the caller's and are counted in the stack bound. Measured with Rust 1.99.0, `opt-level = "s"`, fat LTO, `codegen-units = 1`, `panic = "abort"`, linked as a whole `no_std` image (vector table and panic handler included; an empty image is 44 B Flash / 16 B stack) for `thumbv6m-none-eabi` (RP2040) and `thumbv8m.main-none-eabihf` (RP2350). Flash and RAM from `llvm-size`; stack is a static upper bound from LLVM stack-size sections and the call graph (closed graph, no recursion or indirect calls left open). Every image above links with no panic path reachable. Figures are from static analysis only: they were **not** measured on hardware, and real-hardware qualification has not been done.

License: MIT OR Apache-2.0. Derived in part from KotoOS (see NOTICE).
