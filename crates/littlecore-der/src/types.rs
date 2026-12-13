//! Validated views of DER primitive types.

use crate::reader::{Error, ErrorKind, Reader, Tlv, tag};

/// A minimally encoded two's-complement INTEGER.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Integer<'a> {
    bytes: &'a [u8],
}

impl<'a> Integer<'a> {
    /// Validate an INTEGER element.
    pub fn from_tlv(t: Tlv<'a>) -> Result<Self, Error> {
        let t = t.expect(tag::INTEGER)?;
        Self::from_contents(t.value).map_err(|k| t.error(k))
    }

    /// Validate INTEGER contents (also used for IMPLICIT-tagged integers).
    pub fn from_contents(bytes: &'a [u8]) -> Result<Self, ErrorKind> {
        match bytes {
            [] => Err(ErrorKind::InvalidInteger),
            [0x00, b, ..] if *b < 0x80 => Err(ErrorKind::NonCanonical),
            [0xff, b, ..] if *b >= 0x80 => Err(ErrorKind::NonCanonical),
            _ => Ok(Self { bytes }),
        }
    }

    /// Two's-complement contents.
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// True for negative values.
    pub fn is_negative(&self) -> bool {
        self.bytes.first().is_some_and(|b| b & 0x80 != 0)
    }

    /// Magnitude bytes of a non-negative value without the sign octet
    /// (`None` for negative values).
    pub fn unsigned_bytes(&self) -> Option<&'a [u8]> {
        if self.is_negative() {
            return None;
        }
        match self.bytes {
            [0x00, rest @ ..] if !rest.is_empty() => Some(rest),
            b => Some(b),
        }
    }

    /// Value as `u64`.
    pub fn to_u64(&self) -> Result<u64, ErrorKind> {
        let mag = self.unsigned_bytes().ok_or(ErrorKind::IntegerOverflow)?;
        if mag.len() > 8 {
            return Err(ErrorKind::IntegerOverflow);
        }
        Ok(mag.iter().fold(0u64, |v, &b| (v << 8) | u64::from(b)))
    }

    /// Value as `i64`.
    pub fn to_i64(&self) -> Result<i64, ErrorKind> {
        if self.bytes.len() > 8 {
            return Err(ErrorKind::IntegerOverflow);
        }
        let init: i64 = if self.is_negative() { -1 } else { 0 };
        Ok(self.bytes.iter().fold(init, |v, &b| (v << 8) | i64::from(b)))
    }
}

/// A structurally valid OBJECT IDENTIFIER (compared by its DER contents).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Oid<'a> {
    bytes: &'a [u8],
}

impl<'a> Oid<'a> {
    /// Validate an OBJECT IDENTIFIER element.
    pub fn from_tlv(t: Tlv<'a>) -> Result<Self, Error> {
        let t = t.expect(tag::OID)?;
        Self::from_contents(t.value).map_err(|k| t.error(k))
    }

    /// Validate OID contents: non-empty, each sub-identifier minimally
    /// encoded (no leading 0x80) and terminated.
    pub fn from_contents(bytes: &'a [u8]) -> Result<Self, ErrorKind> {
        if bytes.is_empty() || bytes.last().is_some_and(|b| b & 0x80 != 0) {
            return Err(ErrorKind::InvalidOid);
        }
        let mut at_start = true;
        for &b in bytes {
            if at_start && b == 0x80 {
                return Err(ErrorKind::InvalidOid);
            }
            at_start = b & 0x80 == 0;
        }
        Ok(Self { bytes })
    }

    /// DER contents (compare with the constants in [`oid`]).
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// True if this OID equals the given DER contents.
    pub fn is(&self, der_contents: &[u8]) -> bool {
        self.bytes == der_contents
    }

    /// Arcs as `u64`s; `None` items mark arcs too large for `u64`.
    pub fn arcs(&self) -> Arcs<'a> {
        Arcs { bytes: self.bytes, first_pending: None, started: false }
    }

    /// Write dotted-decimal form; fails if an arc exceeds `u64`.
    pub fn write_dotted(&self, w: &mut impl core::fmt::Write) -> core::fmt::Result {
        for (i, arc) in self.arcs().enumerate() {
            let arc = arc.ok_or(core::fmt::Error)?;
            if i > 0 {
                w.write_char('.')?;
            }
            write!(w, "{arc}")?;
        }
        Ok(())
    }
}

/// Iterator over OID arcs.
#[derive(Clone, Debug)]
pub struct Arcs<'a> {
    bytes: &'a [u8],
    first_pending: Option<u64>,
    started: bool,
}

impl Iterator for Arcs<'_> {
    type Item = Option<u64>;

    fn next(&mut self) -> Option<Option<u64>> {
        if let Some(second) = self.first_pending.take() {
            return Some(Some(second));
        }
        if self.bytes.is_empty() {
            return None;
        }
        let mut v: Option<u64> = Some(0);
        let mut used = 0usize;
        for &b in self.bytes {
            used += 1;
            v = v.and_then(|v| v.checked_mul(128)).and_then(|v| v.checked_add(u64::from(b & 0x7f)));
            if b & 0x80 == 0 {
                break;
            }
        }
        self.bytes = self.bytes.get(used..).unwrap_or(&[]);
        if self.started {
            return Some(v);
        }
        self.started = true;
        // First sub-identifier encodes two arcs (X.690 8.19.4).
        Some(match v {
            Some(x) if x < 40 => {
                self.first_pending = Some(x);
                Some(0)
            }
            Some(x) if x < 80 => {
                self.first_pending = Some(x - 40);
                Some(1)
            }
            Some(x) => {
                self.first_pending = Some(x - 80);
                Some(2)
            }
            None => {
                self.first_pending = None;
                None
            }
        })
    }
}

/// DER contents of well-known OIDs.
pub mod oid {
    /// 1.2.840.10045.2.1 id-ecPublicKey
    pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    /// 1.2.840.10045.3.1.7 secp256r1 / prime256v1
    pub const SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    /// 1.3.132.0.34 secp384r1
    pub const SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    /// 1.2.840.113549.1.1.1 rsaEncryption
    pub const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    /// 1.2.840.113549.1.1.11 sha256WithRSAEncryption
    pub const SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    /// 1.2.840.113549.1.1.10 RSASSA-PSS
    pub const RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
    /// 1.2.840.10045.4.3.2 ecdsa-with-SHA256
    pub const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    /// 1.2.840.10045.4.3.3 ecdsa-with-SHA384
    pub const ECDSA_WITH_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
    /// 1.3.101.112 Ed25519
    pub const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
    /// 2.5.4.3 commonName
    pub const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
    /// 2.5.29.15 keyUsage
    pub const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
    /// 2.5.29.17 subjectAltName
    pub const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
    /// 2.5.29.19 basicConstraints
    pub const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
    /// 2.5.29.37 extKeyUsage
    pub const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
}

/// A BIT STRING with DER-zero unused bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BitString<'a> {
    unused: u8,
    data: &'a [u8],
}

impl<'a> BitString<'a> {
    /// Validate a BIT STRING element.
    pub fn from_tlv(t: Tlv<'a>) -> Result<Self, Error> {
        let t = t.expect(tag::BIT_STRING)?;
        Self::from_contents(t.value).map_err(|k| t.error(k))
    }

    /// Validate BIT STRING contents.
    pub fn from_contents(bytes: &'a [u8]) -> Result<Self, ErrorKind> {
        let (&unused, data) = bytes.split_first().ok_or(ErrorKind::InvalidBitString)?;
        if unused > 7 || (data.is_empty() && unused != 0) {
            return Err(ErrorKind::InvalidBitString);
        }
        if let Some(&last) = data.last() {
            let mask = (1u16 << unused) as u8;
            if last & mask.wrapping_sub(1) != 0 {
                return Err(ErrorKind::NonCanonical);
            }
        }
        Ok(Self { unused, data })
    }

    /// Unused bits in the last octet.
    pub const fn unused_bits(&self) -> u8 {
        self.unused
    }

    /// Data octets (excluding the unused-bits octet).
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Data octets of an octet-aligned string (keys, signatures).
    pub fn octets(&self) -> Result<&'a [u8], ErrorKind> {
        if self.unused == 0 { Ok(self.data) } else { Err(ErrorKind::InvalidBitString) }
    }

    /// Bit `n` (0 = most significant bit of the first octet).
    pub fn bit(&self, n: usize) -> bool {
        let bits = self.data.len().saturating_mul(8).saturating_sub(usize::from(self.unused));
        if n >= bits {
            return false;
        }
        self.data.get(n / 8).is_some_and(|b| (b >> (7 - (n % 8))) & 1 == 1)
    }

    /// Validate as a DER *named bit list* (X.690 11.2.2): no trailing zero
    /// bits, so the last bit present must be 1 (or the string is empty).
    pub fn require_named_bits_canonical(&self) -> Result<(), ErrorKind> {
        match self.data.last() {
            None => Ok(()),
            Some(&last) => {
                if (last >> self.unused) & 1 == 1 { Ok(()) } else { Err(ErrorKind::NonCanonical) }
            }
        }
    }
}

/// Decode a DER BOOLEAN (only 0x00 and 0xFF are canonical).
pub fn boolean(t: Tlv<'_>) -> Result<bool, Error> {
    let t = t.expect(tag::BOOLEAN)?;
    match t.value {
        [0x00] => Ok(false),
        [0xff] => Ok(true),
        [_] => Err(t.error(ErrorKind::NonCanonical)),
        _ => Err(t.error(ErrorKind::InvalidPrimitive)),
    }
}

/// Require a DER NULL.
pub fn null(t: Tlv<'_>) -> Result<(), Error> {
    let t = t.expect(tag::NULL)?;
    if t.value.is_empty() { Ok(()) } else { Err(t.error(ErrorKind::InvalidPrimitive)) }
}

/// OCTET STRING contents.
pub fn octet_string<'a>(t: Tlv<'a>) -> Result<&'a [u8], Error> {
    Ok(t.expect(tag::OCTET_STRING)?.value)
}

/// Character-string contents for PrintableString, IA5String and
/// UTF8String, validated against the type's character set.
pub fn string<'a>(t: Tlv<'a>) -> Result<&'a str, Error> {
    let ok = match t.tag {
        tag::PRINTABLE_STRING => t.value.iter().all(|&b| {
            b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&b)
        }),
        tag::IA5_STRING => t.value.is_ascii(),
        tag::UTF8_STRING => true,
        _ => return Err(t.error(ErrorKind::UnexpectedTag)),
    };
    if !ok {
        return Err(t.error(ErrorKind::InvalidString));
    }
    core::str::from_utf8(t.value).map_err(|_| t.error(ErrorKind::InvalidString))
}

/// A calendar time from UTCTime or GeneralizedTime, always UTC.
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub struct DateTime {
    /// Year (1950..=9999).
    pub year: u16,
    /// Month 1..=12.
    pub month: u8,
    /// Day 1..=31 (validated against the month).
    pub day: u8,
    /// Hour 0..=23.
    pub hour: u8,
    /// Minute 0..=59.
    pub minute: u8,
    /// Second 0..=59.
    pub second: u8,
}

impl DateTime {
    /// Parse a UTCTime or GeneralizedTime in the RFC 5280 §4.1.2.5 profile:
    /// `YYMMDDHHMMSSZ` / `YYYYMMDDHHMMSSZ`, seconds present, `Z` suffix, no
    /// fractional seconds. UTCTime years 50–99 map to 19xx, 00–49 to 20xx.
    pub fn from_tlv(t: Tlv<'_>) -> Result<Self, Error> {
        Self::parse(t.tag, t.value).map_err(|k| t.error(k))
    }

    fn parse(t: u8, v: &[u8]) -> Result<Self, ErrorKind> {
        let (year, rest) = match (t, v.len()) {
            (tag::UTC_TIME, 13) => {
                let yy = two(v, 0)?;
                (if yy >= 50 { 1900 + u16::from(yy) } else { 2000 + u16::from(yy) }, v.get(2..).unwrap_or(&[]))
            }
            (tag::GENERALIZED_TIME, 15) => {
                let y = u16::from(two(v, 0)?) * 100 + u16::from(two(v, 2)?);
                (y, v.get(4..).unwrap_or(&[]))
            }
            (tag::UTC_TIME | tag::GENERALIZED_TIME, _) => return Err(ErrorKind::InvalidTime),
            _ => return Err(ErrorKind::UnexpectedTag),
        };
        if rest.get(10) != Some(&b'Z') {
            return Err(ErrorKind::InvalidTime);
        }
        let dt = DateTime {
            year,
            month: two(rest, 0)?,
            day: two(rest, 2)?,
            hour: two(rest, 4)?,
            minute: two(rest, 6)?,
            second: two(rest, 8)?,
        };
        let dim = days_in_month(dt.year, dt.month);
        if dt.month == 0 || dt.month > 12 || dt.day == 0 || dt.day > dim || dt.hour > 23 || dt.minute > 59 || dt.second > 59 {
            return Err(ErrorKind::InvalidTime);
        }
        Ok(dt)
    }

    /// Seconds since 1970-01-01T00:00:00Z (proleptic Gregorian).
    pub fn unix_seconds(&self) -> i64 {
        // Howard Hinnant's days_from_civil.
        let y = i64::from(self.year) - i64::from(self.month <= 2);
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let m = i64::from(self.month);
        let mp = if m > 2 { m - 3 } else { m + 9 };
        let doy = (153 * mp + 2) / 5 + i64::from(self.day) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        days * 86_400 + i64::from(self.hour) * 3600 + i64::from(self.minute) * 60 + i64::from(self.second)
    }
}

fn two(v: &[u8], at: usize) -> Result<u8, ErrorKind> {
    match (v.get(at), v.get(at + 1)) {
        (Some(a @ b'0'..=b'9'), Some(b @ b'0'..=b'9')) => Ok((a - b'0') * 10 + (b - b'0')),
        _ => Err(ErrorKind::InvalidTime),
    }
}

const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) { 29 } else { 28 }
        }
        _ => 0,
    }
}

/// Typed convenience reads.
impl<'a> Reader<'a> {
    /// Next element as an INTEGER.
    pub fn integer(&mut self) -> Result<Integer<'a>, Error> {
        Integer::from_tlv(self.read()?)
    }

    /// Next element as an OBJECT IDENTIFIER.
    pub fn oid(&mut self) -> Result<Oid<'a>, Error> {
        Oid::from_tlv(self.read()?)
    }

    /// Next element as a BIT STRING.
    pub fn bit_string(&mut self) -> Result<BitString<'a>, Error> {
        BitString::from_tlv(self.read()?)
    }

    /// Next element as an OCTET STRING.
    pub fn octet_string(&mut self) -> Result<&'a [u8], Error> {
        octet_string(self.read()?)
    }

    /// Next element as a BOOLEAN.
    pub fn boolean(&mut self) -> Result<bool, Error> {
        boolean(self.read()?)
    }

    /// Next element as UTCTime/GeneralizedTime.
    pub fn time(&mut self) -> Result<DateTime, Error> {
        DateTime::from_tlv(self.read()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(bytes: &[u8]) -> Tlv<'_> {
        Reader::new(bytes).single().unwrap()
    }

    #[test]
    fn integers_are_minimal() {
        assert_eq!(Integer::from_tlv(tlv(&[2, 1, 0])).unwrap().to_u64(), Ok(0));
        assert_eq!(Integer::from_tlv(tlv(&[2, 2, 0, 0x80])).unwrap().to_u64(), Ok(128));
        assert_eq!(Integer::from_tlv(tlv(&[2, 1, 0xff])).unwrap().to_i64(), Ok(-1));
        assert_eq!(Integer::from_tlv(tlv(&[2, 2, 0xff, 0x7f])).unwrap().to_i64(), Ok(-129));
        assert_eq!(Integer::from_tlv(tlv(&[2, 2, 0, 0x7f])).unwrap_err().kind, ErrorKind::NonCanonical);
        assert_eq!(Integer::from_tlv(tlv(&[2, 2, 0xff, 0x80])).unwrap_err().kind, ErrorKind::NonCanonical);
        assert_eq!(Integer::from_tlv(tlv(&[2, 0])).unwrap_err().kind, ErrorKind::InvalidInteger);
        let nine = [2, 9, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(Integer::from_tlv(tlv(&nine)).unwrap().to_u64(), Ok(u64::MAX));
        assert_eq!(Integer::from_tlv(tlv(&nine)).unwrap().to_i64(), Err(ErrorKind::IntegerOverflow));
        assert_eq!(Integer::from_tlv(tlv(&[2, 1, 0x80])).unwrap().to_u64(), Err(ErrorKind::IntegerOverflow));
        assert_eq!(Integer::from_tlv(tlv(&[2, 8, 0x80, 0, 0, 0, 0, 0, 0, 0])).unwrap().to_i64(), Ok(i64::MIN));
    }

    #[test]
    fn oids_validate_and_print() {
        let o = Oid::from_tlv(tlv(&[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07])).unwrap();
        assert!(o.is(oid::SECP256R1));
        let mut s = FixedStr::default();
        o.write_dotted(&mut s).unwrap();
        assert_eq!(s.as_str(), "1.2.840.10045.3.1.7");
        // 2.999.3 → first subid 1079 = 0x88 0x37
        let o = Oid::from_tlv(tlv(&[6, 3, 0x88, 0x37, 0x03])).unwrap();
        let mut s = FixedStr::default();
        o.write_dotted(&mut s).unwrap();
        assert_eq!(s.as_str(), "2.999.3");
        for bad in [&[6u8, 0][..], &[6, 1, 0x80], &[6, 2, 0x80, 0x01], &[6, 2, 0x2a, 0x86]] {
            assert_eq!(Oid::from_tlv(tlv(bad)).unwrap_err().kind, ErrorKind::InvalidOid, "{bad:x?}");
        }
        // Arc larger than u64 is valid DER but not printable.
        let mut huge = [0x86u8; 12];
        huge[0] = 6;
        huge[1] = 10;
        huge[11] = 0x01;
        let o = Oid::from_tlv(tlv(&huge)).unwrap();
        assert!(o.write_dotted(&mut FixedStr::default()).is_err());
    }

    #[test]
    fn bit_strings_and_primitives() {
        let b = BitString::from_tlv(tlv(&[3, 2, 1, 0xfe])).unwrap();
        assert_eq!((b.unused_bits(), b.data()), (1, &[0xfe][..]));
        assert!(b.bit(0) && b.bit(6) && !b.bit(7));
        assert_eq!(BitString::from_tlv(tlv(&[3, 2, 1, 0xff])).unwrap_err().kind, ErrorKind::NonCanonical);
        assert_eq!(BitString::from_tlv(tlv(&[3, 1, 1])).unwrap_err().kind, ErrorKind::InvalidBitString);
        assert_eq!(BitString::from_tlv(tlv(&[3, 2, 8, 0])).unwrap_err().kind, ErrorKind::InvalidBitString);
        assert_eq!(BitString::from_tlv(tlv(&[3, 0])).unwrap_err().kind, ErrorKind::InvalidBitString);
        assert_eq!(BitString::from_tlv(tlv(&[3, 2, 1, 0xfe])).unwrap().octets(), Err(ErrorKind::InvalidBitString));
        // Named bit list: digitalSignature|keyCertSign = 1000 0100 → 03 02 02 84
        let ku = BitString::from_tlv(tlv(&[3, 2, 2, 0x84])).unwrap();
        assert_eq!(ku.require_named_bits_canonical(), Ok(()));
        let ku = BitString::from_tlv(tlv(&[3, 2, 1, 0x84])).unwrap();
        assert_eq!(ku.require_named_bits_canonical(), Err(ErrorKind::NonCanonical));
        assert_eq!(boolean(tlv(&[1, 1, 0xff])), Ok(true));
        assert_eq!(boolean(tlv(&[1, 1, 0x01])).unwrap_err().kind, ErrorKind::NonCanonical);
        assert_eq!(boolean(tlv(&[1, 2, 0, 0])).unwrap_err().kind, ErrorKind::InvalidPrimitive);
        assert_eq!(null(tlv(&[5, 0])), Ok(()));
        assert_eq!(null(tlv(&[5, 1, 0])).unwrap_err().kind, ErrorKind::InvalidPrimitive);
        assert_eq!(string(tlv(b"\x13\x03a*b")).unwrap_err().kind, ErrorKind::InvalidString);
        assert_eq!(string(tlv(b"\x0c\x02\xc3\xa9")), Ok("\u{e9}"));
        assert_eq!(string(tlv(b"\x0c\x01\xff")).unwrap_err().kind, ErrorKind::InvalidString);
        assert_eq!(string(tlv(b"\x16\x01\x80")).unwrap_err().kind, ErrorKind::InvalidString);
    }

    #[test]
    fn times_follow_rfc5280_profile() {
        let t = DateTime::from_tlv(tlv(b"\x17\x0d491231235959Z")).unwrap();
        assert_eq!((t.year, t.unix_seconds()), (2049, 2_524_607_999));
        let t = DateTime::from_tlv(tlv(b"\x17\x0d500101000000Z")).unwrap();
        assert_eq!(t.year, 1950);
        let t = DateTime::from_tlv(tlv(b"\x18\x0f20000229120000Z")).unwrap();
        assert_eq!(t.unix_seconds(), 951_825_600);
        assert_eq!(DateTime::from_tlv(tlv(b"\x18\x0f19700101000000Z")).unwrap().unix_seconds(), 0);
        for bad in [
            &b"\x18\x0f21000229120000Z"[..],
            b"\x17\x0d491231235960Z",
            b"\x17\x0d491331235959Z",
            b"\x17\x0b4912312359Z",
            b"\x17\x0d4912312359590",
            b"\x18\x1120000101000000.5Z",
            b"\x18\x0f2000010100000+Z",
            b"\x17\x0d000431000000Z",
        ] {
            assert_eq!(DateTime::from_tlv(tlv(bad)).unwrap_err().kind, ErrorKind::InvalidTime, "{bad:?}");
        }
    }

    struct FixedStr {
        buf: [u8; 64],
        len: usize,
    }
    impl Default for FixedStr {
        fn default() -> Self {
            Self { buf: [0; 64], len: 0 }
        }
    }
    impl FixedStr {
        fn as_str(&self) -> &str {
            core::str::from_utf8(&self.buf[..self.len]).unwrap()
        }
    }
    impl core::fmt::Write for FixedStr {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let end = self.len + s.len();
            self.buf.get_mut(self.len..end).ok_or(core::fmt::Error)?.copy_from_slice(s.as_bytes());
            self.len = end;
            Ok(())
        }
    }
}
