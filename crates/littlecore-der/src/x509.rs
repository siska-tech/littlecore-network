//! RFC 5280 structure: SubjectPublicKeyInfo and Certificate views.
//!
//! Every field is borrowed from the caller's certificate bytes. Parsing
//! enforces DER and the RFC 5280 §4.1 field order/version rules; it does
//! **not** verify signatures, names, validity periods or chains.

use crate::reader::{Error, ErrorKind, Reader, Tlv, tag, validate_tree};
use crate::types::{BitString, DateTime, Integer, Oid, oid};

/// Nesting limit applied to whole certificates (real certificates need ~6).
pub const MAX_CERT_DEPTH: usize = 12;
/// Extensions examined for duplicates (more is an error).
pub const MAX_EXTENSIONS: usize = 64;

/// AlgorithmIdentifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AlgorithmIdentifier<'a> {
    /// Algorithm OID.
    pub algorithm: Oid<'a>,
    /// Optional parameters element (any type).
    pub parameters: Option<Tlv<'a>>,
    /// The whole SEQUENCE element.
    pub raw: &'a [u8],
}

impl<'a> AlgorithmIdentifier<'a> {
    /// Read from the next element of `r`.
    pub fn read(r: &mut Reader<'a>) -> Result<Self, Error> {
        let t = r.read_tag(tag::SEQUENCE)?;
        let mut c = t.contents();
        let algorithm = c.oid()?;
        let parameters = if c.is_empty() { None } else { Some(c.read()?) };
        c.finish()?;
        Ok(Self { algorithm, parameters, raw: t.raw })
    }
}

/// SubjectPublicKeyInfo.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubjectPublicKeyInfo<'a> {
    /// Key algorithm.
    pub algorithm: AlgorithmIdentifier<'a>,
    /// subjectPublicKey.
    pub public_key: BitString<'a>,
    /// The whole SEQUENCE element (input to SPKI pin hashes).
    pub raw: &'a [u8],
}

impl<'a> SubjectPublicKeyInfo<'a> {
    /// Parse a standalone SPKI (exactly one element).
    pub fn parse(der: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(der);
        let s = Self::read(&mut r)?;
        r.finish()?;
        Ok(s)
    }

    /// Read from the next element of `r`.
    pub fn read(r: &mut Reader<'a>) -> Result<Self, Error> {
        let t = r.read_tag(tag::SEQUENCE)?;
        let mut c = t.contents();
        let algorithm = AlgorithmIdentifier::read(&mut c)?;
        let public_key = c.bit_string()?;
        c.finish()?;
        Ok(Self { algorithm, public_key, raw: t.raw })
    }

    /// The uncompressed SEC1 point of a P-256 key, or `None` for any other
    /// algorithm, curve or point form.
    pub fn ec_p256_uncompressed(&self) -> Option<&'a [u8; 65]> {
        let curve_ok = self.algorithm.algorithm.is(oid::EC_PUBLIC_KEY)
            && self.algorithm.parameters.is_some_and(|p| p.tag == tag::OID && p.value == oid::SECP256R1);
        if !curve_ok {
            return None;
        }
        let key = self.public_key.octets().ok()?;
        if key.first() != Some(&0x04) {
            return None;
        }
        key.try_into().ok()
    }
}

/// A Name (issuer/subject) as its raw SEQUENCE OF RDN.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Name<'a> {
    /// The whole element (compare issuer/subject by these bytes).
    pub raw: &'a [u8],
    contents: Reader<'a>,
}

/// One AttributeTypeAndValue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Attribute<'a> {
    /// Attribute type.
    pub oid: Oid<'a>,
    /// Attribute value element (use [`crate::types::string`]).
    pub value: Tlv<'a>,
}

impl<'a> Name<'a> {
    /// Read and fully validate a Name: every RDN is a non-empty SET OF
    /// AttributeTypeAndValue in DER order.
    pub fn read(r: &mut Reader<'a>) -> Result<Self, Error> {
        let t = r.read_tag(tag::SEQUENCE)?;
        let name = Self { raw: t.raw, contents: t.contents() };
        let mut it = name.contents;
        while !it.is_empty() {
            let set = it.read_tag(tag::SET)?;
            let mut members = set.contents();
            if members.is_empty() {
                return Err(set.error(ErrorKind::InvalidField));
            }
            let mut prev: Option<&[u8]> = None;
            while !members.is_empty() {
                let atv = members.read_tag(tag::SEQUENCE)?;
                let mut a = atv.contents();
                a.oid()?;
                a.read()?;
                a.finish()?;
                // X.690 11.6: SET OF components in ascending encoding order.
                if prev.is_some_and(|p| p > atv.raw) {
                    return Err(atv.error(ErrorKind::NonCanonical));
                }
                prev = Some(atv.raw);
            }
        }
        Ok(name)
    }

    /// All attributes in order (RDN boundaries flattened).
    pub fn attributes(&self) -> Attributes<'a> {
        Attributes { rdns: self.contents, set: Reader::new(&[]) }
    }

    /// First attribute value of the given type.
    pub fn find(&self, oid_contents: &[u8]) -> Option<Tlv<'a>> {
        self.attributes().find(|a| a.oid.is(oid_contents)).map(|a| a.value)
    }
}

/// Iterator over a validated Name's attributes.
#[derive(Clone, Debug)]
pub struct Attributes<'a> {
    rdns: Reader<'a>,
    set: Reader<'a>,
}

impl<'a> Iterator for Attributes<'a> {
    type Item = Attribute<'a>;

    fn next(&mut self) -> Option<Attribute<'a>> {
        while self.set.is_empty() {
            if self.rdns.is_empty() {
                return None;
            }
            self.set = self.rdns.read().ok()?.contents();
        }
        let mut a = self.set.read().ok()?.contents();
        Some(Attribute { oid: a.oid().ok()?, value: a.read().ok()? })
    }
}

/// One extension.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extension<'a> {
    /// extnID.
    pub oid: Oid<'a>,
    /// critical (DEFAULT FALSE).
    pub critical: bool,
    /// extnValue contents (DER of the extension-specific type).
    pub value: &'a [u8],
    /// Absolute offset of extnValue contents.
    pub value_offset: u32,
}

impl<'a> Extension<'a> {
    fn read(r: &mut Reader<'a>) -> Result<Self, Error> {
        let mut c = r.sequence()?;
        let oid = c.oid()?;
        let critical = match c.read_optional(tag::BOOLEAN)? {
            Some(t) => {
                let v = crate::types::boolean(t)?;
                if !v {
                    // DEFAULT FALSE must be omitted in DER.
                    return Err(t.error(ErrorKind::NonCanonical));
                }
                true
            }
            None => false,
        };
        let v = c.read_tag(tag::OCTET_STRING)?;
        c.finish()?;
        Ok(Self { oid, critical, value: v.value, value_offset: v.value_offset() })
    }

    fn value_reader(&self) -> Reader<'a> {
        Reader::with_base(self.value, self.value_offset)
    }

    /// Decode as subjectAltName.
    pub fn subject_alt_name(&self) -> Result<GeneralNames<'a>, Error> {
        let mut r = self.value_reader();
        let t = r.read_tag(tag::SEQUENCE)?;
        r.finish()?;
        let names = GeneralNames { r: t.contents() };
        if t.value.is_empty() {
            return Err(t.error(ErrorKind::InvalidField));
        }
        // Validate every entry up front so iteration cannot fail later.
        let mut check = names.r;
        while !check.is_empty() {
            GeneralName::read(&mut check)?;
        }
        Ok(names)
    }

    /// Decode as basicConstraints: `(cA, pathLenConstraint)`.
    pub fn basic_constraints(&self) -> Result<(bool, Option<u64>), Error> {
        let mut r = self.value_reader();
        let mut c = r.sequence()?;
        r.finish()?;
        let ca = match c.read_optional(tag::BOOLEAN)? {
            Some(t) => {
                if !crate::types::boolean(t)? {
                    return Err(t.error(ErrorKind::NonCanonical));
                }
                true
            }
            None => false,
        };
        let path_len = match c.read_optional(tag::INTEGER)? {
            Some(t) => {
                let i = Integer::from_tlv(t)?;
                Some(i.to_u64().map_err(|k| t.error(k))?)
            }
            None => None,
        };
        c.finish()?;
        Ok((ca, path_len))
    }

    /// Decode as keyUsage: bit `n` of the result is KeyUsage bit `n`
    /// (0 = digitalSignature … 8 = decipherOnly).
    pub fn key_usage(&self) -> Result<u16, Error> {
        let mut r = self.value_reader();
        let t = r.read()?;
        r.finish()?;
        let bits = BitString::from_tlv(t)?;
        bits.require_named_bits_canonical().map_err(|k| t.error(k))?;
        if bits.data().len() > 2 {
            return Err(t.error(ErrorKind::InvalidField));
        }
        Ok((0..9).filter(|&n| bits.bit(n)).fold(0u16, |m, n| m | (1 << n)))
    }
}

/// One GeneralName (RFC 5280 §4.2.1.6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GeneralName<'a> {
    /// `[1] rfc822Name` (IA5String).
    Email(&'a str),
    /// `[2] dNSName` (IA5String).
    Dns(&'a str),
    /// `[6] uniformResourceIdentifier` (IA5String).
    Uri(&'a str),
    /// `[7] iPAddress`: 4 or 16 octets.
    Ip(&'a [u8]),
    /// Any other choice, unparsed.
    Other(Tlv<'a>),
}

impl<'a> GeneralName<'a> {
    fn read(r: &mut Reader<'a>) -> Result<Self, Error> {
        let t = r.read()?;
        let ia5 = |t: Tlv<'a>| -> Result<&'a str, Error> {
            if !t.value.is_ascii() {
                return Err(t.error(ErrorKind::InvalidString));
            }
            core::str::from_utf8(t.value).map_err(|_| t.error(ErrorKind::InvalidString))
        };
        Ok(match t.tag {
            0x81 => GeneralName::Email(ia5(t)?),
            0x82 => GeneralName::Dns(ia5(t)?),
            0x86 => GeneralName::Uri(ia5(t)?),
            0x87 => {
                if t.value.len() != 4 && t.value.len() != 16 {
                    return Err(t.error(ErrorKind::InvalidField));
                }
                GeneralName::Ip(t.value)
            }
            0xa0 | 0xa3 | 0xa4 | 0xa5 | 0x88 => GeneralName::Other(t),
            _ => return Err(t.error(ErrorKind::UnexpectedTag)),
        })
    }
}

/// Validated GeneralNames sequence.
#[derive(Clone, Copy, Debug)]
pub struct GeneralNames<'a> {
    r: Reader<'a>,
}

impl<'a> Iterator for GeneralNames<'a> {
    type Item = GeneralName<'a>;

    fn next(&mut self) -> Option<GeneralName<'a>> {
        if self.r.is_empty() {
            return None;
        }
        GeneralName::read(&mut self.r).ok()
    }
}

/// Validated Extensions sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extensions<'a> {
    r: Reader<'a>,
}

impl<'a> Extensions<'a> {
    /// Find an extension by OID.
    pub fn get(&self, oid_contents: &[u8]) -> Option<Extension<'a>> {
        self.iter().find(|e| e.oid.is(oid_contents))
    }

    /// All extensions in order.
    pub fn iter(&self) -> ExtensionIter<'a> {
        ExtensionIter { r: self.r }
    }
}

/// Iterator over validated extensions.
#[derive(Clone, Debug)]
pub struct ExtensionIter<'a> {
    r: Reader<'a>,
}

impl<'a> Iterator for ExtensionIter<'a> {
    type Item = Extension<'a>;

    fn next(&mut self) -> Option<Extension<'a>> {
        if self.r.is_empty() {
            return None;
        }
        Extension::read(&mut self.r).ok()
    }
}

/// Borrowed X.509 v1–v3 certificate structure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Certificate<'a> {
    /// Whole certificate.
    pub raw: &'a [u8],
    /// TBSCertificate element (the signed bytes).
    pub tbs_raw: &'a [u8],
    /// 0 = v1, 1 = v2, 2 = v3.
    pub version: u8,
    /// serialNumber.
    pub serial: Integer<'a>,
    /// TBSCertificate.signature (equal to `signature_algorithm`).
    pub signature_algorithm: AlgorithmIdentifier<'a>,
    /// issuer.
    pub issuer: Name<'a>,
    /// notBefore.
    pub not_before: DateTime,
    /// notAfter.
    pub not_after: DateTime,
    /// subject.
    pub subject: Name<'a>,
    /// subjectPublicKeyInfo.
    pub spki: SubjectPublicKeyInfo<'a>,
    /// issuerUniqueID / subjectUniqueID (v2/v3).
    pub unique_ids: (Option<BitString<'a>>, Option<BitString<'a>>),
    /// extensions (v3).
    pub extensions: Option<Extensions<'a>>,
    /// signatureValue.
    pub signature: BitString<'a>,
}

impl<'a> Certificate<'a> {
    /// Parse a DER certificate occupying exactly `der`.
    pub fn parse(der: &'a [u8]) -> Result<Self, Error> {
        validate_tree(der, MAX_CERT_DEPTH)?;
        let mut top = Reader::new(der);
        let cert = top.read_tag(tag::SEQUENCE)?;
        top.finish()?;
        let mut c = cert.contents();
        let tbs = c.read_tag(tag::SEQUENCE)?;
        let outer_alg = AlgorithmIdentifier::read(&mut c)?;
        let signature = c.bit_string()?;
        c.finish()?;

        let mut t = tbs.contents();
        let version = match t.read_optional(tag::context_constructed(0))? {
            Some(v) => {
                let mut vr = v.contents();
                let int = vr.integer()?;
                vr.finish()?;
                match int.to_u64() {
                    Ok(0) => return Err(v.error(ErrorKind::NonCanonical)),
                    Ok(n @ 1..=2) => n as u8,
                    _ => return Err(v.error(ErrorKind::UnsupportedVersion)),
                }
            }
            None => 0,
        };
        let serial = t.integer()?;
        let signature_algorithm = AlgorithmIdentifier::read(&mut t)?;
        if signature_algorithm.raw != outer_alg.raw {
            return Err(Error::at(ErrorKind::AlgorithmMismatch, outer_alg_offset(cert, tbs)));
        }
        let issuer = Name::read(&mut t)?;
        let mut validity = t.sequence()?;
        let not_before = validity.time()?;
        let not_after = validity.time()?;
        validity.finish()?;
        let subject = Name::read(&mut t)?;
        let spki = SubjectPublicKeyInfo::read(&mut t)?;
        let mut unique = (None, None);
        for (n, slot) in [(1u8, &mut unique.0), (2u8, &mut unique.1)] {
            if let Some(u) = t.read_optional(tag::context_primitive(n))? {
                if version < 1 {
                    return Err(u.error(ErrorKind::InvalidField));
                }
                *slot = Some(BitString::from_contents(u.value).map_err(|k| u.error(k))?);
            }
        }
        let extensions = match t.read_optional(tag::context_constructed(3))? {
            Some(e) => {
                if version < 2 {
                    return Err(e.error(ErrorKind::InvalidField));
                }
                let mut er = e.contents();
                let seq = er.read_tag(tag::SEQUENCE)?;
                er.finish()?;
                if seq.value.is_empty() {
                    return Err(seq.error(ErrorKind::InvalidField));
                }
                check_extensions(seq.contents())?;
                Some(Extensions { r: seq.contents() })
            }
            None => None,
        };
        t.finish()?;
        Ok(Self {
            raw: cert.raw,
            tbs_raw: tbs.raw,
            version,
            serial,
            signature_algorithm,
            issuer,
            not_before,
            not_after,
            subject,
            spki,
            unique_ids: unique,
            extensions,
            signature,
        })
    }
}

fn outer_alg_offset(cert: Tlv<'_>, tbs: Tlv<'_>) -> u32 {
    tbs.offset.saturating_add(u32::try_from(tbs.raw.len()).unwrap_or(u32::MAX)).max(cert.offset)
}

/// Validate every extension and reject duplicate OIDs (RFC 5280 §4.2).
fn check_extensions(r: Reader<'_>) -> Result<(), Error> {
    let mut outer = r;
    let mut count = 0usize;
    while !outer.is_empty() {
        let at = outer.offset();
        let ext = Extension::read(&mut outer)?;
        count += 1;
        if count > MAX_EXTENSIONS {
            return Err(Error::at(ErrorKind::InvalidField, at));
        }
        let mut earlier = r;
        while earlier.offset() < at {
            if Extension::read(&mut earlier)?.oid == ext.oid {
                return Err(Error::at(ErrorKind::DuplicateExtension, at));
            }
        }
    }
    Ok(())
}
