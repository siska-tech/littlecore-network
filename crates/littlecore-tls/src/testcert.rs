//! Test-only X.509 builder: DER written by hand, signed with RustCrypto
//! (deterministic RFC 6979 ECDSA), so every field and fault is explicit.

extern crate std;

use std::string::String;
use std::vec::Vec;

use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::Signer;

pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = std::vec![tag];
    let n = content.len();
    if n < 0x80 {
        v.push(n as u8);
    } else if n < 0x100 {
        v.extend_from_slice(&[0x81, n as u8]);
    } else {
        v.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    v.extend_from_slice(content);
    v
}

pub(crate) fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn int(n: u64) -> Vec<u8> {
    let mut b: Vec<u8> = n
        .to_be_bytes()
        .iter()
        .copied()
        .skip_while(|&x| x == 0)
        .collect();
    if b.is_empty() || b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    tlv(0x02, &b)
}

fn oid(c: &[u8]) -> Vec<u8> {
    tlv(0x06, c)
}

pub(crate) const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
pub(crate) const ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
pub(crate) const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
pub(crate) const CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

pub(crate) fn name(cn: &str) -> Vec<u8> {
    seq(&[&tlv(
        0x31,
        &seq(&[&oid(&[0x55, 0x04, 0x03]), &tlv(0x0c, cn.as_bytes())]),
    )])
}

pub(crate) fn spki(key: &SigningKey) -> Vec<u8> {
    let point = key.verifying_key().to_sec1_point(false);
    let alg = seq(&[
        &oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
        &oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ]);
    let mut bits = std::vec![0u8];
    bits.extend_from_slice(point.as_bytes());
    seq(&[&alg, &tlv(0x03, &bits)])
}

/// KeyUsage bits (bit n = 1 << n) as a canonical named-bit BIT STRING.
fn key_usage(mask: u16) -> Vec<u8> {
    let mut bytes = [0u8; 2];
    for n in 0..9 {
        if mask & (1 << n) != 0 {
            bytes[n / 8] |= 0x80 >> (n % 8);
        }
    }
    let used = if bytes[1] != 0 { 2 } else { 1 };
    let last = bytes[used - 1];
    let unused = if last == 0 {
        0
    } else {
        last.trailing_zeros() as u8
    };
    let mut v = std::vec![unused];
    v.extend_from_slice(&bytes[..used]);
    tlv(0x03, &v)
}

fn ext(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    if critical {
        seq(&[&oid(id), &[0x01, 0x01, 0xff], &tlv(0x04, value)])
    } else {
        seq(&[&oid(id), &tlv(0x04, value)])
    }
}

/// One certificate to build. Defaults: v3, valid 2025..2030, no extensions.
#[derive(Clone)]
pub(crate) struct Spec {
    pub subject: String,
    pub issuer: String,
    pub not_before: &'static str,
    pub not_after: &'static str,
    pub version3: bool,
    pub sig_alg: &'static [u8],
    /// basicConstraints: None = absent; Some((ca, pathLen)).
    pub ca: Option<(bool, Option<u64>)>,
    pub key_usage: Option<u16>,
    pub eku: Option<Vec<&'static [u8]>>,
    pub san_dns: Option<Vec<String>>,
    pub san_ip: Option<[u8; 4]>,
    /// nameConstraints dNSName (permitted, excluded).
    pub name_constraints: Option<(Vec<&'static str>, Vec<&'static str>)>,
    pub unknown_critical: bool,
}

impl Spec {
    pub(crate) fn new(subject: &str, issuer: &str) -> Self {
        Self {
            subject: subject.into(),
            issuer: issuer.into(),
            not_before: "20250101000000Z",
            not_after: "20300101000000Z",
            version3: true,
            sig_alg: ECDSA_SHA256,
            ca: None,
            key_usage: None,
            eku: None,
            san_dns: None,
            san_ip: None,
            name_constraints: None,
            unknown_critical: false,
        }
    }

    pub(crate) fn ca(subject: &str, issuer: &str) -> Self {
        Self {
            ca: Some((true, None)),
            key_usage: Some(1 << 5 | 1 << 6),
            ..Self::new(subject, issuer)
        }
    }

    pub(crate) fn leaf(issuer: &str, dns: &str) -> Self {
        Self {
            san_dns: Some(std::vec![dns.into()]),
            key_usage: Some(1),
            eku: Some(std::vec![SERVER_AUTH]),
            ..Self::new("leaf", issuer)
        }
    }

    pub(crate) fn build(&self, key: &SigningKey, issuer_key: &SigningKey) -> Vec<u8> {
        let alg = seq(&[&oid(self.sig_alg)]);
        let mut exts: Vec<Vec<u8>> = Vec::new();
        if let Some((ca, path)) = self.ca {
            let mut body = Vec::new();
            if ca {
                body.extend_from_slice(&[0x01, 0x01, 0xff]);
            }
            if let Some(p) = path {
                body.extend_from_slice(&int(p));
            }
            exts.push(ext(&[0x55, 0x1d, 0x13], true, &tlv(0x30, &body)));
        }
        if let Some(ku) = self.key_usage {
            exts.push(ext(&[0x55, 0x1d, 0x0f], true, &key_usage(ku)));
        }
        if let Some(eku) = &self.eku {
            let ids: Vec<u8> = eku.iter().flat_map(|o| oid(o)).collect();
            exts.push(ext(&[0x55, 0x1d, 0x25], false, &tlv(0x30, &ids)));
        }
        if self.san_dns.is_some() || self.san_ip.is_some() {
            let mut names = Vec::new();
            for d in self.san_dns.iter().flatten() {
                names.extend_from_slice(&tlv(0x82, d.as_bytes()));
            }
            if let Some(ip) = self.san_ip {
                names.extend_from_slice(&tlv(0x87, &ip));
            }
            exts.push(ext(&[0x55, 0x1d, 0x11], false, &tlv(0x30, &names)));
        }
        if let Some((permitted, excluded)) = &self.name_constraints {
            let sub = |names: &[&str]| -> Vec<u8> {
                names
                    .iter()
                    .flat_map(|n| seq(&[&tlv(0x82, n.as_bytes())]))
                    .collect()
            };
            let mut body = Vec::new();
            if !permitted.is_empty() {
                body.extend_from_slice(&tlv(0xa0, &sub(permitted)));
            }
            if !excluded.is_empty() {
                body.extend_from_slice(&tlv(0xa1, &sub(excluded)));
            }
            exts.push(ext(&[0x55, 0x1d, 0x1e], true, &tlv(0x30, &body)));
        }
        if self.unknown_critical {
            exts.push(ext(
                &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x01],
                true,
                &[0x05, 0x00],
            ));
        }
        let validity = seq(&[
            &tlv(0x18, self.not_before.as_bytes()),
            &tlv(0x18, self.not_after.as_bytes()),
        ]);
        let mut tbs_parts: Vec<Vec<u8>> = Vec::new();
        if self.version3 {
            tbs_parts.push(tlv(0xa0, &int(2)));
        }
        tbs_parts.push(int(0x1234));
        tbs_parts.push(alg.clone());
        tbs_parts.push(name(&self.issuer));
        tbs_parts.push(validity);
        tbs_parts.push(name(&self.subject));
        tbs_parts.push(spki(key));
        if self.version3 && !exts.is_empty() {
            tbs_parts.push(tlv(0xa3, &tlv(0x30, &exts.concat())));
        }
        let tbs = tlv(0x30, &tbs_parts.concat());
        let sig: p256::ecdsa::Signature = issuer_key.sign(&tbs);
        let mut bits = std::vec![0u8];
        bits.extend_from_slice(sig.to_der().as_bytes());
        seq(&[&tbs, &alg, &tlv(0x03, &bits)])
    }
}

pub(crate) fn key(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

/// Seconds since the epoch for a civil UTC date (proleptic Gregorian).
pub(crate) fn unix(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468) * 86_400
}
