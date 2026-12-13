//! Certificate structure tests. Real certificates come from
//! scripts/gen-test-certs.sh (OpenSSL 3.5.7); negative cases are built with
//! the small DER builder below so each violates exactly one rule.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use littlecore_der::types::{DateTime, oid, string};
use littlecore_der::x509::{Certificate, GeneralName, SubjectPublicKeyInfo};
use littlecore_der::{ErrorKind, Reader, tag, validate_tree};

/// Fixtures are embedded so the test binary is self-contained (it is also
/// cross-built for Linux and run where the source tree path differs).
fn data(name: &str) -> Vec<u8> {
    let bytes: &[u8] = match name {
        "p256-ca.der" => include_bytes!("data/p256-ca.der"),
        "p256-leaf.der" => include_bytes!("data/p256-leaf.der"),
        "p256-gentime.der" => include_bytes!("data/p256-gentime.der"),
        "p384.der" => include_bytes!("data/p384.der"),
        "rsa2048.der" => include_bytes!("data/rsa2048.der"),
        "ed25519.der" => include_bytes!("data/ed25519.der"),
        other => panic!("unknown fixture {other}"),
    };
    bytes.to_vec()
}

/// Encode one TLV with a minimal definite length.
fn der(t: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body: Vec<u8> = parts.concat();
    let mut out = vec![t];
    let n = body.len();
    match n {
        0..=0x7f => out.push(n as u8),
        0x80..=0xff => out.extend([0x81, n as u8]),
        _ => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(body);
    out
}

#[test]
fn real_certificates_parse() {
    for (file, alg, key_alg) in [
        ("p256-ca.der", oid::ECDSA_WITH_SHA256, oid::EC_PUBLIC_KEY),
        ("p256-leaf.der", oid::ECDSA_WITH_SHA256, oid::EC_PUBLIC_KEY),
        ("p256-gentime.der", oid::ECDSA_WITH_SHA256, oid::EC_PUBLIC_KEY),
        ("p384.der", oid::ECDSA_WITH_SHA384, oid::EC_PUBLIC_KEY),
        ("rsa2048.der", oid::SHA256_WITH_RSA, oid::RSA_ENCRYPTION),
        ("ed25519.der", oid::ED25519, oid::ED25519),
    ] {
        let bytes = data(file);
        let c = Certificate::parse(&bytes).unwrap_or_else(|e| panic!("{file}: {e:?}"));
        assert_eq!(c.version, 2, "{file}");
        assert!(c.signature_algorithm.algorithm.is(alg), "{file}");
        assert!(c.spki.algorithm.algorithm.is(key_alg), "{file}");
        assert!(c.not_before < c.not_after, "{file}");
        assert_eq!(c.raw, &bytes[..]);
        assert!(bytes.windows(c.tbs_raw.len()).any(|w| w == c.tbs_raw));
        assert!(c.signature.octets().is_ok());
    }
}

#[test]
fn p256_ca_fields_and_extensions() {
    let bytes = data("p256-ca.der");
    let c = Certificate::parse(&bytes).unwrap();
    assert_eq!(c.serial.to_u64(), Ok(0xf1));
    assert_eq!(c.serial.as_bytes(), &[0x00, 0xf1]);
    assert_eq!(c.issuer.raw, c.subject.raw);
    let cn = c.subject.find(oid::COMMON_NAME).unwrap();
    assert_eq!(string(cn), Ok("p256 root"));
    assert_eq!(c.subject.attributes().count(), 3);
    assert!(c.spki.ec_p256_uncompressed().is_some());
    let standalone = SubjectPublicKeyInfo::parse(c.spki.raw).unwrap();
    assert_eq!((standalone.raw, standalone.public_key), (c.spki.raw, c.spki.public_key));

    let ext = c.extensions.unwrap();
    let bc = ext.get(oid::BASIC_CONSTRAINTS).unwrap();
    assert!(bc.critical);
    assert_eq!(bc.basic_constraints(), Ok((true, Some(1))));
    let ku = ext.get(oid::KEY_USAGE).unwrap();
    assert!(ku.critical);
    // digitalSignature (bit 0) | keyCertSign (bit 5)
    assert_eq!(ku.key_usage(), Ok(0b10_0001));
    let san: Vec<GeneralName<'_>> = ext.get(oid::SUBJECT_ALT_NAME).unwrap().subject_alt_name().unwrap().collect();
    assert_eq!(
        san,
        [
            GeneralName::Dns("example.com"),
            GeneralName::Dns("*.example.net"),
            GeneralName::Ip(&[192, 0, 2, 7]),
            GeneralName::Ip(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            GeneralName::Email("a@example.com"),
            GeneralName::Uri("https://example.com/"),
        ]
    );
    let leaf = data("p256-leaf.der");
    let l = Certificate::parse(&leaf).unwrap();
    let e = l.extensions.unwrap();
    // CA:FALSE is DEFAULT and therefore omitted: empty SEQUENCE.
    assert_eq!(e.get(oid::BASIC_CONSTRAINTS).unwrap().basic_constraints(), Ok((false, None)));
    assert_eq!(e.get(oid::KEY_USAGE).unwrap().key_usage(), Ok(1));
}

#[test]
fn generalized_time_after_2049() {
    let bytes = data("p256-gentime.der");
    let c = Certificate::parse(&bytes).unwrap();
    assert_eq!(
        c.not_before,
        DateTime { year: 2049, month: 12, day: 31, hour: 0, minute: 0, second: 0 }
    );
    assert_eq!(c.not_after.year, 2051);
}

#[test]
fn every_truncation_and_every_trailing_byte_is_rejected() {
    let bytes = data("p256-ca.der");
    for n in 0..bytes.len() {
        assert!(Certificate::parse(&bytes[..n]).is_err(), "prefix {n}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(Certificate::parse(&longer).unwrap_err().kind, ErrorKind::TrailingData);
}

/// Build a certificate from parts.
struct Parts {
    version: Option<Vec<u8>>,
    serial: Vec<u8>,
    alg: Vec<u8>,
    outer_alg: Option<Vec<u8>>,
    issuer: Vec<u8>,
    validity: Vec<u8>,
    subject: Vec<u8>,
    spki: Vec<u8>,
    unique: Vec<u8>,
    extensions: Option<Vec<u8>>,
}

impl Parts {
    fn v1() -> Self {
        let p256 = data("p256-leaf.der");
        let spki = Certificate::parse(&p256).unwrap().spki.raw.to_vec();
        let alg = der(tag::SEQUENCE, &[&der(tag::OID, &[oid::ECDSA_WITH_SHA256])]);
        let cn = |s: &str| {
            der(tag::SEQUENCE, &[&der(tag::SET, &[&der(tag::SEQUENCE, &[&der(tag::OID, &[oid::COMMON_NAME]), &der(tag::UTF8_STRING, &[s.as_bytes()])])])])
        };
        Self {
            version: None,
            serial: der(tag::INTEGER, &[&[0x01]]),
            alg,
            outer_alg: None,
            issuer: cn("issuer"),
            validity: der(tag::SEQUENCE, &[&der(tag::UTC_TIME, &[b"260101000000Z"]), &der(tag::UTC_TIME, &[b"270101000000Z"])]),
            subject: cn("subject"),
            spki,
            unique: vec![],
            extensions: None,
        }
    }

    fn v3(exts: &[Vec<u8>]) -> Self {
        let mut p = Self::v1();
        p.version = Some(der(0xa0, &[&der(tag::INTEGER, &[&[2]])]));
        p.extensions = Some(der(0xa3, &[&der(tag::SEQUENCE, &exts.iter().map(Vec::as_slice).collect::<Vec<_>>())]));
        p
    }

    fn build(&self) -> Vec<u8> {
        let mut tbs_parts: Vec<&[u8]> = vec![];
        if let Some(v) = &self.version {
            tbs_parts.push(v);
        }
        tbs_parts.extend([&self.serial[..], &self.alg, &self.issuer, &self.validity, &self.subject, &self.spki, &self.unique]);
        if let Some(e) = &self.extensions {
            tbs_parts.push(e);
        }
        let tbs = der(tag::SEQUENCE, &tbs_parts);
        let outer = self.outer_alg.clone().unwrap_or_else(|| self.alg.clone());
        der(tag::SEQUENCE, &[&tbs, &outer, &der(tag::BIT_STRING, &[&[0, 0x30, 0x00]])])
    }
}

fn ext(oid_contents: &[u8], critical: Option<bool>, value: &[u8]) -> Vec<u8> {
    let mut parts = vec![der(tag::OID, &[oid_contents])];
    if let Some(c) = critical {
        parts.push(der(tag::BOOLEAN, &[&[if c { 0xff } else { 0x00 }]]));
    }
    parts.push(der(tag::OCTET_STRING, &[value]));
    der(tag::SEQUENCE, &parts.iter().map(Vec::as_slice).collect::<Vec<_>>())
}

#[test]
fn builder_v1_and_v3_baselines_parse() {
    let c = Parts::v1().build();
    let p = Certificate::parse(&c).unwrap();
    assert_eq!((p.version, p.extensions.is_none()), (0, true));
    let san = der(tag::SEQUENCE, &[&der(0x82, &[b"a.example"])]);
    let c = Parts::v3(&[ext(oid::SUBJECT_ALT_NAME, None, &san)]).build();
    assert_eq!(Certificate::parse(&c).unwrap().version, 2);
}

#[test]
fn rfc5280_and_der_violations_are_rejected() {
    let san = der(tag::SEQUENCE, &[&der(0x82, &[b"a.example"])]);
    let ok_ext = ext(oid::SUBJECT_ALT_NAME, None, &san);
    let mut cases: Vec<(&str, Vec<u8>, ErrorKind)> = vec![];

    let mut p = Parts::v1();
    p.version = Some(der(0xa0, &[&der(tag::INTEGER, &[&[0]])]));
    cases.push(("explicit DEFAULT v1", p.build(), ErrorKind::NonCanonical));

    let mut p = Parts::v1();
    p.version = Some(der(0xa0, &[&der(tag::INTEGER, &[&[3]])]));
    cases.push(("version 4", p.build(), ErrorKind::UnsupportedVersion));

    let mut p = Parts::v1();
    p.extensions = Some(der(0xa3, &[&der(tag::SEQUENCE, &[&ok_ext])]));
    cases.push(("extensions in v1", p.build(), ErrorKind::InvalidField));

    let mut p = Parts::v1();
    p.unique = der(0x81, &[&[0, 0xaa]]);
    cases.push(("unique id in v1", p.build(), ErrorKind::InvalidField));

    let mut p = Parts::v1();
    p.outer_alg = Some(der(tag::SEQUENCE, &[&der(tag::OID, &[oid::ECDSA_WITH_SHA384])]));
    cases.push(("algorithm mismatch", p.build(), ErrorKind::AlgorithmMismatch));

    cases.push(("duplicate extension", Parts::v3(&[ok_ext.clone(), ok_ext.clone()]).build(), ErrorKind::DuplicateExtension));
    cases.push(("critical FALSE encoded", Parts::v3(&[ext(oid::SUBJECT_ALT_NAME, Some(false), &san)]).build(), ErrorKind::NonCanonical));
    cases.push(("empty extensions", Parts::v3(&[]).build(), ErrorKind::InvalidField));

    let mut p = Parts::v1();
    p.serial = der(tag::INTEGER, &[&[0x00, 0x01]]);
    cases.push(("non-minimal serial", p.build(), ErrorKind::NonCanonical));

    let mut p = Parts::v1();
    p.validity = der(tag::SEQUENCE, &[&der(tag::UTC_TIME, &[b"260101000000Z"])]);
    cases.push(("validity missing notAfter", p.build(), ErrorKind::Truncated));

    let mut p = Parts::v1();
    p.validity = der(tag::SEQUENCE, &[&der(tag::UTC_TIME, &[b"260230000000Z"]), &der(tag::UTC_TIME, &[b"270101000000Z"])]);
    cases.push(("Feb 30", p.build(), ErrorKind::InvalidTime));

    // Multi-valued RDN with members out of DER order.
    let atv = |s: &[u8]| der(tag::SEQUENCE, &[&der(tag::OID, &[oid::COMMON_NAME]), &der(tag::UTF8_STRING, &[s])]);
    let mut p = Parts::v1();
    p.subject = der(tag::SEQUENCE, &[&der(tag::SET, &[&atv(b"b"), &atv(b"a")])]);
    cases.push(("unsorted SET OF", p.build(), ErrorKind::NonCanonical));
    let mut p = Parts::v1();
    p.subject = der(tag::SEQUENCE, &[&der(tag::SET, &[])]);
    cases.push(("empty RDN", p.build(), ErrorKind::InvalidField));

    for (name, bytes, kind) in cases {
        assert_eq!(Certificate::parse(&bytes).map(|_| ()).unwrap_err().kind, kind, "{name}");
    }

    // Sorted multi-valued RDN is accepted.
    let mut p = Parts::v1();
    p.subject = der(tag::SEQUENCE, &[&der(tag::SET, &[&atv(b"a"), &atv(b"b")])]);
    assert!(Certificate::parse(&p.build()).is_ok());
}

#[test]
fn extension_value_decoders_reject_malformed_contents() {
    let c = Parts::v3(&[
        ext(oid::BASIC_CONSTRAINTS, Some(true), &der(tag::SEQUENCE, &[&der(tag::BOOLEAN, &[&[0]])])),
        ext(oid::KEY_USAGE, None, &der(tag::BIT_STRING, &[&[1, 0x84]])),
        ext(oid::SUBJECT_ALT_NAME, None, &der(tag::SEQUENCE, &[&der(0x87, &[&[1, 2, 3]])])),
    ])
    .build();
    let p = Certificate::parse(&c).unwrap();
    let e = p.extensions.unwrap();
    assert_eq!(e.get(oid::BASIC_CONSTRAINTS).unwrap().basic_constraints().unwrap_err().kind, ErrorKind::NonCanonical);
    assert_eq!(e.get(oid::KEY_USAGE).unwrap().key_usage().unwrap_err().kind, ErrorKind::NonCanonical);
    assert_eq!(e.get(oid::SUBJECT_ALT_NAME).unwrap().subject_alt_name().unwrap_err().kind, ErrorKind::InvalidField);
    // Errors inside extnValue report offsets into the certificate.
    let err = e.get(oid::KEY_USAGE).unwrap().key_usage().unwrap_err();
    assert_eq!(c[err.offset as usize], tag::BIT_STRING);
}

#[test]
fn kotoos_minimal_spki_vector() {
    // KotoOS fetch.rs test vector (d67632b): the SPKI parses, while the
    // surrounding synthetic certificate (empty AlgorithmIdentifier, empty
    // Validity) is rejected by the stricter RFC 5280 structure check.
    const CERTIFICATE: &[u8] = &[
        0x30, 0x23, 0x30, 0x1b, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01, 0x30, 0x00, 0x30, 0x00,
        0x30, 0x00, 0x30, 0x00, 0x30, 0x09, 0x30, 0x03, 0x06, 0x01, 0x2a, 0x03, 0x02, 0x00, 0xaa, 0x30,
        0x00, 0x03, 0x02, 0x00, 0xaa,
    ];
    let spki = SubjectPublicKeyInfo::parse(&CERTIFICATE[20..31]).unwrap();
    assert_eq!(spki.public_key.octets(), Ok(&[0xaa][..]));
    assert!(spki.ec_p256_uncompressed().is_none());
    assert_eq!(Certificate::parse(CERTIFICATE).unwrap_err().kind, ErrorKind::Truncated);
    assert_eq!(validate_tree(CERTIFICATE, 8), Ok(()));
    let mut indefinite = CERTIFICATE.to_vec();
    indefinite[1] = 0x80;
    assert_eq!(Reader::new(&indefinite).read().unwrap_err().kind, ErrorKind::IndefiniteLength);
}
