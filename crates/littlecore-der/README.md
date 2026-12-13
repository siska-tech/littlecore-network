# littlecore-der

**Status: Stable.** Borrowing, bounded, strict DER (ITU-T X.690) reader with SPKI and X.509 certificate structure parsing. `no_std`, no allocation, no `unsafe`, no recursion. Depends only on `littlecore-wire`.

- `Reader` walks TLVs; every `Tlv` borrows the input and carries its absolute offset. `validate_tree(input, max_depth)` validates a whole tree iteratively.
- `types::{Integer, Oid, BitString, DateTime}` and the primitive decoders enforce DER canonical forms.
- `x509::SubjectPublicKeyInfo::parse` and certificate structure parsing expose fields for a caller's verifier.

**This crate makes no trust decisions.** It does not verify signatures, chains, names or validity periods; it only parses structure strictly.

License: MIT OR Apache-2.0. Derived in part from KotoOS (see NOTICE).
