//! WebPKI server authentication (RFC 5280 path validation, RFC 6125 /
//! RFC 9525 name matching), restricted to the approved profile: every
//! certificate signature is ecdsa-with-SHA256 by a P-256 key.
//!
//! Checks, all fail-closed:
//!
//! - path: leaf → presented intermediates → a configured trust anchor,
//!   matched by exact issuer/subject DER, each signature verified;
//!   at most [`MAX_PATH`] certificates below the anchor;
//! - every certificate below the anchor: X.509 v3, inside its validity
//!   period at the caller's [`TrustedTime`], no unknown critical extension;
//! - issuers: basicConstraints cA, pathLenConstraint, keyUsage keyCertSign
//!   (when present), extendedKeyUsage serverAuth (when present);
//! - leaf: not a CA, keyUsage digitalSignature (when present),
//!   extendedKeyUsage serverAuth (when present), P-256 key, a subjectAltName
//!   dNSName matching the server name (the subject CN is never used);
//! - nameConstraints of the anchor and every issuer: dNSName permitted and
//!   excluded subtrees. Any other constrained name form is not supported
//!   and rejects the path.
//!
//! Not checked: revocation (no CRL/OCSP), certificate policies, CT.

use p256::ecdsa::signature::Verifier;
use littlecore_der::Reader as DerReader;
use littlecore_der::types::oid;
use littlecore_der::x509::{Certificate, Extension, GeneralName};

use crate::Error;
use crate::msg::{self, MAX_CERTS, Presented};

/// Longest accepted path below the trust anchor (leaf included).
pub const MAX_PATH: usize = 5;

const NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];
const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const KU_DIGITAL_SIGNATURE: u16 = 1 << 0;
const KU_KEY_CERT_SIGN: u16 = 1 << 5;

/// Current time asserted by the caller to come from a trusted source (for
/// example an RTC set from an authenticated time service). There is no way
/// to skip the validity check: without a trusted time, use the pinned
/// profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustedTime(i64);

impl TrustedTime {
    /// Seconds since 1970-01-01T00:00:00Z.
    pub const fn from_unix_seconds(seconds: i64) -> Self {
        Self(seconds)
    }
}

/// A trust anchor: subject name, P-256 key and optional name constraints,
/// taken from a self-signed or cross certificate. The anchor's own
/// validity period and signature are not examined (RFC 5280 §6.1.1 d).
#[derive(Clone, Copy, Debug)]
pub struct TrustAnchor<'a> {
    subject: &'a [u8],
    key: [u8; msg::P256_POINT_LEN],
    name_constraints: Option<Extension<'a>>,
}

impl<'a> TrustAnchor<'a> {
    /// Build an anchor from a DER certificate with a P-256 key.
    pub fn from_cert(der: &'a [u8]) -> Result<Self, Error> {
        let cert = Certificate::parse(der).map_err(|_| Error::Config)?;
        let key = *cert.spki.ec_p256_uncompressed().ok_or(Error::Config)?;
        let name_constraints = cert.extensions.and_then(|e| e.get(NAME_CONSTRAINTS));
        if let Some(nc) = name_constraints {
            name_constraints_valid(&nc).map_err(|_| Error::Config)?;
        }
        Ok(Self {
            subject: cert.subject.raw,
            key,
            name_constraints,
        })
    }
}

/// WebPKI configuration.
#[derive(Clone, Copy, Debug)]
pub struct WebPki<'a> {
    /// Accepted trust anchors (must not be empty).
    pub anchors: &'a [TrustAnchor<'a>],
    /// The current time from a trusted source.
    pub time: TrustedTime,
}

/// Verify a certificate chain (leaf first, then intermediates in any
/// order) for `server_name` outside a handshake, exactly as the client
/// does for a Certificate message; returns the leaf's P-256 key.
pub fn verify_chain(
    cfg: &WebPki<'_>,
    server_name: &str,
    certs: &[&[u8]],
) -> Result<[u8; msg::P256_POINT_LEN], Error> {
    let mut presented = Presented {
        certs: [&[]; MAX_CERTS],
        len: certs.len(),
    };
    let dst = presented
        .certs
        .get_mut(..certs.len())
        .ok_or(Error::UnsupportedCertificate)?;
    dst.copy_from_slice(certs);
    verify(cfg, server_name, &presented)
}

/// Verify the presented chain for `server_name`; returns the leaf key.
pub(crate) fn verify(
    cfg: &WebPki<'_>,
    server_name: &str,
    presented: &Presented<'_>,
) -> Result<[u8; msg::P256_POINT_LEN], Error> {
    let (leaf_der, rest) = presented.all().split_first().ok_or(Error::Decode)?;
    let now = cfg.time.0;
    let (leaf_key, mut child) = check_leaf(leaf_der, server_name, now)?;

    // Path building: no backtracking; at each step the first issuer whose
    // name matches and whose signature verifies is taken. Only what later
    // steps need is kept per certificate (stack: LN3-TLS §7).
    let mut sans: [Option<Extension<'_>>; MAX_PATH] = [None; MAX_PATH];
    let mut used = [false; MAX_CERTS];
    for depth in 0..MAX_PATH {
        if let Some(slot) = sans.get_mut(depth) {
            *slot = child.san;
        }
        let below = sans.get(..=depth).unwrap_or(&[]);
        for anchor in cfg.anchors {
            if anchor.subject == child.issuer && signed_by(&child, &anchor.key).is_ok() {
                if let Some(nc) = &anchor.name_constraints {
                    apply_name_constraints(nc, below)?;
                }
                return Ok(leaf_key);
            }
        }
        let i = find_issuer(rest, &used, &child).ok_or(Error::UnknownCa)?;
        if let Some(u) = used.get_mut(i) {
            *u = true;
        }
        let der = rest.get(i).ok_or(Error::UnknownCa)?;
        let issuer = Certificate::parse(der).map_err(|_| Error::BadCertificate)?;
        child = check_issuer(&issuer, now, depth)?;
        if let Some(nc) = issuer.extensions.and_then(|e| e.get(NAME_CONSTRAINTS)) {
            apply_name_constraints(&nc, below)?;
        }
    }
    Err(Error::UnknownCa)
}

/// What path building needs from a certificate that must be signed by the
/// next one up.
#[derive(Clone, Copy)]
struct Child<'a> {
    issuer: &'a [u8],
    tbs: &'a [u8],
    algorithm_ok: bool,
    signature: &'a [u8],
    san: Option<Extension<'a>>,
}

impl<'a> Child<'a> {
    fn of(cert: &Certificate<'a>) -> Result<Self, Error> {
        let alg = cert.signature_algorithm;
        Ok(Self {
            issuer: cert.issuer.raw,
            tbs: cert.tbs_raw,
            algorithm_ok: alg.algorithm.is(oid::ECDSA_WITH_SHA256) && alg.parameters.is_none(),
            signature: cert.signature.octets().map_err(|_| Error::BadCertificate)?,
            san: cert.extensions.and_then(|e| e.get(oid::SUBJECT_ALT_NAME)),
        })
    }
}

/// Leaf checks; returns its key and its path-building view.
#[inline(never)]
fn check_leaf<'a>(
    der: &'a [u8],
    server_name: &str,
    now: i64,
) -> Result<([u8; msg::P256_POINT_LEN], Child<'a>), Error> {
    let leaf = Certificate::parse(der).map_err(|_| Error::BadCertificate)?;
    check_common(&leaf, now)?;
    let key = *leaf
        .spki
        .ec_p256_uncompressed()
        .ok_or(Error::UnsupportedCertificate)?;
    let mut ku = None;
    if let Some(exts) = leaf.extensions {
        if let Some(bc) = exts.get(oid::BASIC_CONSTRAINTS)
            && bc.basic_constraints().map_err(|_| Error::BadCertificate)?.0
        {
            return Err(Error::BadCertificate);
        }
        ku = exts
            .get(oid::KEY_USAGE)
            .map(|e| e.key_usage().map_err(|_| Error::BadCertificate))
            .transpose()?;
    }
    if ku.is_some_and(|k| k & KU_DIGITAL_SIGNATURE == 0) {
        return Err(Error::BadCertificate);
    }
    check_eku(&leaf)?;
    check_name(&leaf, server_name)?;
    Ok((key, Child::of(&leaf)?))
}

/// The first unused presented certificate named as `child`'s issuer whose
/// key verifies `child`'s signature.
#[inline(never)]
///
/// Returns the index only: the candidate is parsed in [`issuer_key`]'s
/// frame, so no parsed certificate is live under the signature check
/// (LN6: -stack on the WebPKI handshake path); the caller parses the
/// chosen one again.
fn find_issuer(rest: &[&[u8]], used: &[bool; MAX_CERTS], child: &Child<'_>) -> Option<usize> {
    for (i, der) in rest.iter().enumerate() {
        if used.get(i).copied().unwrap_or(true) {
            continue;
        }
        let Some(key) = issuer_key(der, child) else {
            continue;
        };
        if signed_by(child, &key).is_ok() {
            return Some(i);
        }
    }
    None
}

/// The P-256 key of `der` if it parses and its subject is `child`'s issuer.
#[inline(never)]
fn issuer_key(der: &[u8], child: &Child<'_>) -> Option<[u8; msg::P256_POINT_LEN]> {
    let cand = Certificate::parse(der).ok()?;
    if cand.subject.raw != child.issuer {
        return None;
    }
    cand.spki.ec_p256_uncompressed().copied()
}

/// Version, validity and critical extensions.
fn check_common(cert: &Certificate<'_>, now: i64) -> Result<(), Error> {
    if cert.version != 2 {
        return Err(Error::UnsupportedCertificate);
    }
    if now < cert.not_before.unix_seconds() || now > cert.not_after.unix_seconds() {
        return Err(Error::CertificateExpired);
    }
    if let Some(exts) = cert.extensions {
        for e in exts.iter() {
            let known = [
                oid::BASIC_CONSTRAINTS,
                oid::KEY_USAGE,
                oid::EXT_KEY_USAGE,
                oid::SUBJECT_ALT_NAME,
                NAME_CONSTRAINTS,
            ]
            .iter()
            .any(|k| e.oid.is(k));
            if e.critical && !known {
                return Err(Error::UnsupportedCertificate);
            }
        }
    }
    Ok(())
}

/// An issuer `depth` steps above the leaf (the leaf's issuer has depth 0):
/// CA, path length, key usage, EKU. Returns its path-building view.
#[inline(never)]
fn check_issuer<'a>(cert: &Certificate<'a>, now: i64, depth: usize) -> Result<Child<'a>, Error> {
    check_common(cert, now)?;
    let exts = cert.extensions.ok_or(Error::BadCertificate)?;
    let bc = exts
        .get(oid::BASIC_CONSTRAINTS)
        .ok_or(Error::BadCertificate)?;
    let (ca, path_len) = bc.basic_constraints().map_err(|_| Error::BadCertificate)?;
    if !ca {
        return Err(Error::BadCertificate);
    }
    // pathLenConstraint counts the non-self-issued intermediates below it.
    if let Some(max) = path_len
        && u64::try_from(depth).map_or(true, |d| d > max)
    {
        return Err(Error::BadCertificate);
    }
    if let Some(ku) = exts.get(oid::KEY_USAGE) {
        let ku = ku.key_usage().map_err(|_| Error::BadCertificate)?;
        if ku & KU_KEY_CERT_SIGN == 0 {
            return Err(Error::BadCertificate);
        }
    }
    check_eku(cert)?;
    Child::of(cert)
}

/// extendedKeyUsage, when present, must include id-kp-serverAuth
/// (applied to issuers too, as most WebPKI verifiers do).
fn check_eku(cert: &Certificate<'_>) -> Result<(), Error> {
    let Some(eku) = cert.extensions.and_then(|e| e.get(oid::EXT_KEY_USAGE)) else {
        return Ok(());
    };
    let mut r = DerReader::new(eku.value);
    let mut seq = r.sequence().map_err(|_| Error::BadCertificate)?;
    r.finish().map_err(|_| Error::BadCertificate)?;
    let mut found = false;
    let mut any = false;
    while !seq.is_empty() {
        any = true;
        if seq
            .oid()
            .map_err(|_| Error::BadCertificate)?
            .is(SERVER_AUTH)
        {
            found = true;
        }
    }
    if !any {
        return Err(Error::BadCertificate);
    }
    if found {
        Ok(())
    } else {
        Err(Error::BadCertificate)
    }
}

/// `child` is signed by the P-256 `key` with ecdsa-with-SHA256.
#[inline(never)]
fn signed_by(child: &Child<'_>, key: &[u8; msg::P256_POINT_LEN]) -> Result<(), Error> {
    if !child.algorithm_ok {
        return Err(Error::UnsupportedCertificate);
    }
    let sig = p256::ecdsa::Signature::from_slice(&msg::ecdsa_signature(child.signature)?)
        .map_err(|_| Error::BadCertificate)?;
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(key).map_err(|_| Error::BadCertificate)?;
    vk.verify(child.tbs, &sig)
        .map_err(|_| Error::BadCertificate)
}

/// RFC 9525 §6.3: a subjectAltName dNSName must match; no CN fallback.
fn check_name(leaf: &Certificate<'_>, server_name: &str) -> Result<(), Error> {
    let san = leaf
        .extensions
        .and_then(|e| e.get(oid::SUBJECT_ALT_NAME))
        .ok_or(Error::NameMismatch)?;
    let names = san.subject_alt_name().map_err(|_| Error::BadCertificate)?;
    for n in names {
        if let GeneralName::Dns(pattern) = n
            && dns_matches(pattern, server_name)
        {
            return Ok(());
        }
    }
    Err(Error::NameMismatch)
}

fn trim_dot(s: &str) -> &str {
    s.strip_suffix('.').unwrap_or(s)
}

fn label_ok(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 63
        && l.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Presented identifier `pattern` against reference `name` (case-insensitive
/// ASCII). A wildcard is only the whole leftmost label `*`, needs at least
/// two labels after it, and matches exactly one label.
pub(crate) fn dns_matches(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (trim_dot(pattern), trim_dot(name));
    if !name.split('.').all(label_ok) {
        return false;
    }
    match pattern.strip_prefix("*.") {
        Some(base) => {
            if base.split('.').count() < 2 || !base.split('.').all(label_ok) {
                return false;
            }
            match name.split_once('.') {
                Some((first, rest)) => !first.is_empty() && rest.eq_ignore_ascii_case(base),
                None => false,
            }
        }
        None => pattern.split('.').all(label_ok) && pattern.eq_ignore_ascii_case(name),
    }
}

/// `name` is `domain` or inside it (label-aligned). A constraint written
/// with a leading dot matches only proper subdomains.
fn dns_within(name: &str, constraint: &str) -> bool {
    let name = trim_dot(name);
    if let Some(sub) = constraint.strip_prefix('.') {
        return name.len() > sub.len() && suffix_label(name, sub);
    }
    let constraint = trim_dot(constraint);
    constraint.is_empty() || name.eq_ignore_ascii_case(constraint) || suffix_label(name, constraint)
}

fn suffix_label(name: &str, domain: &str) -> bool {
    let (n, d) = (name.as_bytes(), domain.as_bytes());
    let Some(cut) = n.len().checked_sub(d.len()) else {
        return false;
    };
    let (head, tail) = n.split_at(cut);
    tail.eq_ignore_ascii_case(d) && head.last() == Some(&b'.')
}

/// Iterate the GeneralSubtrees of one `[0]`/`[1]` field, returning the
/// dNSName bases; any other form or a minimum/maximum is unsupported.
fn subtrees<'a>(
    field: Option<littlecore_der::Tlv<'a>>,
    mut f: impl FnMut(&'a str) -> Result<(), Error>,
) -> Result<(), Error> {
    let Some(field) = field else { return Ok(()) };
    let mut r = field.contents();
    if r.is_empty() {
        return Err(Error::BadCertificate);
    }
    while !r.is_empty() {
        let mut sub = r.sequence().map_err(|_| Error::BadCertificate)?;
        let base = sub.read().map_err(|_| Error::BadCertificate)?;
        if !sub.is_empty() {
            // minimum/maximum (RFC 5280: MUST NOT be used).
            return Err(Error::UnsupportedCertificate);
        }
        if base.tag != 0x82 || !base.value.is_ascii() {
            return Err(Error::UnsupportedCertificate);
        }
        f(core::str::from_utf8(base.value).map_err(|_| Error::BadCertificate)?)?;
    }
    Ok(())
}

fn constraint_fields<'a>(
    nc: &Extension<'a>,
) -> Result<(Option<littlecore_der::Tlv<'a>>, Option<littlecore_der::Tlv<'a>>), Error> {
    let mut r = DerReader::new(nc.value);
    let mut seq = r.sequence().map_err(|_| Error::BadCertificate)?;
    r.finish().map_err(|_| Error::BadCertificate)?;
    let permitted = seq.read_optional(0xa0).map_err(|_| Error::BadCertificate)?;
    let excluded = seq.read_optional(0xa1).map_err(|_| Error::BadCertificate)?;
    seq.finish().map_err(|_| Error::BadCertificate)?;
    if permitted.is_none() && excluded.is_none() {
        return Err(Error::BadCertificate);
    }
    Ok((permitted, excluded))
}

fn name_constraints_valid(nc: &Extension<'_>) -> Result<(), Error> {
    let (p, e) = constraint_fields(nc)?;
    subtrees(p, |_| Ok(()))?;
    subtrees(e, |_| Ok(()))
}

/// Apply one CA's nameConstraints to the certificates below it: every
/// dNSName in a subjectAltName must be inside some permitted subtree (when
/// any is given) and outside every excluded one. A wildcard name is
/// excluded when its domain and an excluded subtree overlap.
#[inline(never)]
fn apply_name_constraints(
    nc: &Extension<'_>,
    below: &[Option<Extension<'_>>],
) -> Result<(), Error> {
    let (permitted, excluded) = constraint_fields(nc)?;
    for san in below.iter().flatten() {
        for n in san.subject_alt_name().map_err(|_| Error::BadCertificate)? {
            match n {
                GeneralName::Dns(name) => {
                    let base = name.strip_prefix("*.").unwrap_or(name);
                    if permitted.is_some() {
                        let mut ok = false;
                        subtrees(permitted, |c| {
                            ok |= dns_within(base, c);
                            Ok(())
                        })?;
                        if !ok {
                            return Err(Error::BadCertificate);
                        }
                    }
                    subtrees(excluded, |c| {
                        let hit = dns_within(base, c)
                            || (name.starts_with("*.")
                                && dns_within(c.trim_start_matches('.'), base));
                        if hit {
                            Err(Error::BadCertificate)
                        } else {
                            Ok(())
                        }
                    })?;
                }
                // Other SAN forms cannot be checked against dNSName-only
                // constraints: fail closed.
                _ => return Err(Error::UnsupportedCertificate),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
