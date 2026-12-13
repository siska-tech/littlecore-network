//! TLV reader.

/// Universal and context tags used by this crate (single-octet form).
pub mod tag {
    /// BOOLEAN
    pub const BOOLEAN: u8 = 0x01;
    /// INTEGER
    pub const INTEGER: u8 = 0x02;
    /// BIT STRING
    pub const BIT_STRING: u8 = 0x03;
    /// OCTET STRING
    pub const OCTET_STRING: u8 = 0x04;
    /// NULL
    pub const NULL: u8 = 0x05;
    /// OBJECT IDENTIFIER
    pub const OID: u8 = 0x06;
    /// UTF8String
    pub const UTF8_STRING: u8 = 0x0c;
    /// PrintableString
    pub const PRINTABLE_STRING: u8 = 0x13;
    /// IA5String
    pub const IA5_STRING: u8 = 0x16;
    /// UTCTime
    pub const UTC_TIME: u8 = 0x17;
    /// GeneralizedTime
    pub const GENERALIZED_TIME: u8 = 0x18;
    /// SEQUENCE / SEQUENCE OF (constructed)
    pub const SEQUENCE: u8 = 0x30;
    /// SET / SET OF (constructed)
    pub const SET: u8 = 0x31;
    /// Constructed bit.
    pub const CONSTRUCTED: u8 = 0x20;
    /// `[n]` context-specific, constructed (EXPLICIT or constructed IMPLICIT).
    pub const fn context_constructed(n: u8) -> u8 {
        0xa0 | (n & 0x1f)
    }
    /// `[n]` context-specific, primitive (IMPLICIT of a primitive type).
    pub const fn context_primitive(n: u8) -> u8 {
        0x80 | (n & 0x1f)
    }
}

/// Maximum nesting accepted by [`validate_tree`].
pub const MAX_TREE_DEPTH: usize = 32;

/// Failure category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ErrorKind {
    /// The TLV extends past the end of its enclosing input.
    Truncated = 1,
    /// Indefinite length (BER only).
    IndefiniteLength = 2,
    /// Long-form length that is not minimal (leading zero, or < 128).
    NonMinimalLength = 3,
    /// Length field longer than 4 octets or the reserved `0xFF` form.
    LengthTooLarge = 4,
    /// High tag number form (tag number ≥ 31); unused by X.509.
    HighTagNumber = 5,
    /// A different tag was required here.
    UnexpectedTag = 6,
    /// Bytes remained after the last expected element.
    TrailingData = 7,
    /// A value has a non-DER encoding (for example a non-minimal INTEGER,
    /// BOOLEAN other than 00/FF, nonzero unused bits, a DEFAULT value
    /// encoded explicitly, or an unsorted SET OF).
    NonCanonical = 8,
    /// Empty INTEGER.
    InvalidInteger = 9,
    /// The integer does not fit the requested type.
    IntegerOverflow = 10,
    /// Malformed OBJECT IDENTIFIER.
    InvalidOid = 11,
    /// Malformed BIT STRING.
    InvalidBitString = 12,
    /// Malformed BOOLEAN or NULL.
    InvalidPrimitive = 13,
    /// Malformed or out-of-range time.
    InvalidTime = 14,
    /// String bytes outside the type's character set.
    InvalidString = 15,
    /// Nesting deeper than the limit.
    DepthExceeded = 16,
    /// Certificate version is not v1, v2 or v3.
    UnsupportedVersion = 17,
    /// TBSCertificate.signature differs from Certificate.signatureAlgorithm.
    AlgorithmMismatch = 18,
    /// The same extension OID occurs twice.
    DuplicateExtension = 19,
    /// A field is not allowed for this certificate version, or an extension
    /// value is malformed.
    InvalidField = 20,
}

/// Error with the absolute offset (from the start of the outermost input)
/// of the TLV or byte at fault.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error {
    /// What went wrong.
    pub kind: ErrorKind,
    /// Where.
    pub offset: u32,
}

impl Error {
    pub(crate) const fn at(kind: ErrorKind, offset: u32) -> Self {
        Self { kind, offset }
    }
}

/// One tag-length-value element, borrowed from the input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tlv<'a> {
    /// Tag octet.
    pub tag: u8,
    /// Absolute offset of the tag octet.
    pub offset: u32,
    /// Header (tag + length) size.
    pub header_len: u8,
    /// Contents octets.
    pub value: &'a [u8],
    /// The whole element (header and contents).
    pub raw: &'a [u8],
}

impl<'a> Tlv<'a> {
    /// True for constructed encodings.
    pub const fn is_constructed(&self) -> bool {
        self.tag & tag::CONSTRUCTED != 0
    }

    /// Absolute offset of the contents.
    pub fn value_offset(&self) -> u32 {
        self.offset.saturating_add(u32::from(self.header_len))
    }

    /// Reader over the contents (for constructed types).
    pub fn contents(&self) -> Reader<'a> {
        Reader { input: self.value, pos: 0, base: self.value_offset() }
    }

    /// Error located at this element.
    pub const fn error(&self, kind: ErrorKind) -> Error {
        Error::at(kind, self.offset)
    }

    /// Require a specific tag.
    pub const fn expect(self, t: u8) -> Result<Self, Error> {
        if self.tag == t { Ok(self) } else { Err(self.error(ErrorKind::UnexpectedTag)) }
    }
}

/// Forward reader over a sequence of DER elements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
    base: u32,
}

impl<'a> Reader<'a> {
    /// Reader over a complete input.
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0, base: 0 }
    }

    /// Reader over `input` whose first byte is at absolute offset `base`
    /// (for nested DER carried in OCTET STRINGs).
    pub const fn with_base(input: &'a [u8], base: u32) -> Self {
        Self { input, pos: 0, base }
    }

    /// Absolute offset of the next element.
    pub fn offset(&self) -> u32 {
        self.base.saturating_add(u32::try_from(self.pos).unwrap_or(u32::MAX))
    }

    /// True when no element remains.
    pub fn is_empty(&self) -> bool {
        self.pos >= self.input.len()
    }

    /// Tag of the next element, if any.
    pub fn peek_tag(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    /// Fail with [`ErrorKind::TrailingData`] unless exhausted.
    pub fn finish(&self) -> Result<(), Error> {
        if self.is_empty() { Ok(()) } else { Err(Error::at(ErrorKind::TrailingData, self.offset())) }
    }

    /// Read the next element of any tag.
    pub fn read(&mut self) -> Result<Tlv<'a>, Error> {
        let start = self.offset();
        let rest = self.input.get(self.pos..).unwrap_or(&[]);
        let mut cur = littlecore_wire::Reader::new(rest);
        let trunc = |_| Error::at(ErrorKind::Truncated, start);
        let t = cur.u8().map_err(trunc)?;
        if t & 0x1f == 0x1f {
            return Err(Error::at(ErrorKind::HighTagNumber, start));
        }
        let first = cur.u8().map_err(trunc)?;
        let len = match first {
            0x00..=0x7f => usize::from(first),
            0x80 => return Err(Error::at(ErrorKind::IndefiniteLength, start)),
            0xff => return Err(Error::at(ErrorKind::LengthTooLarge, start)),
            _ => {
                let n = usize::from(first & 0x7f);
                if n > 4 {
                    return Err(Error::at(ErrorKind::LengthTooLarge, start));
                }
                let octets = cur.take(n).map_err(trunc)?;
                if octets.first() == Some(&0) {
                    return Err(Error::at(ErrorKind::NonMinimalLength, start));
                }
                let mut v = 0u32;
                for &o in octets {
                    v = (v << 8) | u32::from(o);
                }
                if v < 0x80 {
                    return Err(Error::at(ErrorKind::NonMinimalLength, start));
                }
                usize::try_from(v).map_err(|_| Error::at(ErrorKind::Truncated, start))?
            }
        };
        let header_len = cur.position();
        let value = cur.take(len).map_err(trunc)?;
        let total = cur.position();
        let raw = rest.get(..total).unwrap_or(&[]);
        self.pos = self.pos.saturating_add(total);
        Ok(Tlv { tag: t, offset: start, header_len: header_len as u8, value, raw })
    }

    /// Read the next element and require tag `t`.
    pub fn read_tag(&mut self, t: u8) -> Result<Tlv<'a>, Error> {
        let at = self.offset();
        match self.peek_tag() {
            Some(found) if found != t => Err(Error::at(ErrorKind::UnexpectedTag, at)),
            _ => self.read(),
        }
    }

    /// Read the next element only if it has tag `t`.
    pub fn read_optional(&mut self, t: u8) -> Result<Option<Tlv<'a>>, Error> {
        if self.peek_tag() == Some(t) { self.read().map(Some) } else { Ok(None) }
    }

    /// Read a SEQUENCE and return a reader over its contents.
    pub fn sequence(&mut self) -> Result<Reader<'a>, Error> {
        self.read_tag(tag::SEQUENCE).map(|t| t.contents())
    }

    /// Read exactly one element spanning the whole remaining input.
    pub fn single(&mut self) -> Result<Tlv<'a>, Error> {
        let t = self.read()?;
        self.finish()?;
        Ok(t)
    }
}

/// X.690 8.1.2.5 / 10.2: universal-class elements must use their type's
/// only DER form. SEQUENCE, SET, EXTERNAL, EMBEDDED PDV and CHARACTER
/// STRING are constructed; every other universal type (including all string
/// types, for which DER forbids the constructed form) is primitive. Tag 0
/// (end-of-contents) and the reserved tag 15 never appear in DER.
fn check_universal_form(t: &Tlv<'_>) -> Result<(), Error> {
    if t.tag & 0xc0 != 0 {
        return Ok(());
    }
    let ok = match t.tag & 0x1f {
        0 | 15 => false,
        8 | 11 | 16 | 17 | 29 => t.is_constructed(),
        _ => !t.is_constructed(),
    };
    if ok { Ok(()) } else { Err(t.error(ErrorKind::UnexpectedTag)) }
}

/// Validate that `input` is exactly one well-formed DER element whose
/// constructed descendants are all well-formed TLV sequences, with nesting
/// at most `max_depth` (≤ [`MAX_TREE_DEPTH`]). Iterative: a fixed stack of
/// `MAX_TREE_DEPTH` end offsets, no recursion. Primitive contents are not
/// interpreted.
/// Universal-class elements must use their DER form (see
/// `check_universal_form`).
pub fn validate_tree(input: &[u8], max_depth: usize) -> Result<(), Error> {
    let max_depth = max_depth.min(MAX_TREE_DEPTH);
    let root = Reader::new(input).single()?;
    check_universal_form(&root)?;
    if !root.is_constructed() {
        return Ok(());
    }
    if max_depth == 0 {
        return Err(root.error(ErrorKind::DepthExceeded));
    }
    let mut ends = [0usize; MAX_TREE_DEPTH];
    let mut depth = 1usize;
    if let Some(e) = ends.get_mut(0) {
        *e = root.raw.len();
    }
    let mut pos = usize::from(root.header_len);
    loop {
        while let Some(&end) = depth.checked_sub(1).and_then(|d| ends.get(d)) {
            if pos < end {
                break;
            }
            depth -= 1;
        }
        let Some(&end) = depth.checked_sub(1).and_then(|d| ends.get(d)) else {
            return Ok(());
        };
        let mut r = Reader { input: input.get(..end).unwrap_or(&[]), pos, base: 0 };
        let t = r.read()?;
        check_universal_form(&t)?;
        if t.is_constructed() {
            if depth >= max_depth {
                return Err(t.error(ErrorKind::DepthExceeded));
            }
            if let Some(e) = ends.get_mut(depth) {
                *e = pos.saturating_add(t.raw.len());
            }
            depth += 1;
            pos = pos.saturating_add(usize::from(t.header_len));
        } else {
            pos = pos.saturating_add(t.raw.len());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_must_be_definite_minimal_and_bounded() {
        assert_eq!(Reader::new(&[0x04, 0x01, 0xaa]).single().unwrap().value, &[0xaa]);
        let long: [u8; 3 + 200] = core::array::from_fn(|i| match i {
            0 => 0x04,
            1 => 0x81,
            2 => 200,
            _ => 0,
        });
        assert_eq!(Reader::new(&long).single().unwrap().value.len(), 200);
        let cases: &[(&[u8], ErrorKind)] = &[
            (&[0x04, 0x80, 0x00, 0x00], ErrorKind::IndefiniteLength),
            (&[0x04, 0x81, 0x05, 0, 0, 0, 0, 0], ErrorKind::NonMinimalLength),
            (&[0x04, 0x82, 0x00, 0x80], ErrorKind::NonMinimalLength),
            (&[0x04, 0x85, 1, 0, 0, 0, 0], ErrorKind::LengthTooLarge),
            (&[0x04, 0xff], ErrorKind::LengthTooLarge),
            (&[0x04, 0x84, 0xff, 0xff, 0xff, 0xff], ErrorKind::Truncated),
            (&[0x04, 0x02, 0x00], ErrorKind::Truncated),
            (&[0x04], ErrorKind::Truncated),
            (&[0x1f, 0x81, 0x00, 0x00], ErrorKind::HighTagNumber),
            (&[0x04, 0x00, 0x00], ErrorKind::TrailingData),
        ];
        for (input, kind) in cases {
            assert_eq!(Reader::new(input).single().unwrap_err().kind, *kind, "{input:x?}");
        }
    }

    #[test]
    fn tree_depth_is_limited_without_recursion() {
        // 40 nested SEQUENCEs: 30 30 ... 30 00 with lengths fixed up.
        let mut buf = [0u8; 80];
        for i in 0..40 {
            buf[2 * i] = 0x30;
            buf[2 * i + 1] = (80 - 2 * i - 2) as u8;
        }
        assert_eq!(validate_tree(&buf, 32).unwrap_err().kind, ErrorKind::DepthExceeded);
        assert_eq!(validate_tree(&buf[2 * 9..], 32), Ok(()));
        assert_eq!(validate_tree(&buf[2 * 9..], 30).unwrap_err().kind, ErrorKind::DepthExceeded);
        // A malformed descendant is found.
        let bad = [0x30, 0x04, 0x30, 0x02, 0x02, 0x05];
        assert_eq!(validate_tree(&bad, 8).unwrap_err(), Error::at(ErrorKind::Truncated, 4));
    }
}

#[cfg(test)]
mod form_tests {
    use super::*;

    #[test]
    fn universal_form_is_enforced() {
        // Constructed RELATIVE-OID, constructed OCTET STRING, primitive
        // SEQUENCE, end-of-contents and reserved tag 15 are rejected.
        for bad in [&[0x30, 0x02, 0x2d, 0x00][..], &[0x30, 0x02, 0x24, 0x00], &[0x30, 0x02, 0x10, 0x00], &[0x30, 0x02, 0x00, 0x00], &[0x30, 0x02, 0x0f, 0x00], &[0x10, 0x00]] {
            assert_eq!(validate_tree(bad, 8).map_err(|e| e.kind), Err(ErrorKind::UnexpectedTag), "{bad:02x?}");
        }
        // Unknown-but-valid universal primitives, EXTERNAL, and any
        // non-universal class are accepted.
        for good in [&[0x30, 0x04, 0x0e, 0x00, 0x07, 0x00][..], &[0x30, 0x02, 0x28, 0x00], &[0x30, 0x04, 0xbd, 0x00, 0x7e, 0x00]] {
            assert!(validate_tree(good, 8).is_ok(), "{good:02x?}");
        }
    }
}
