extern crate std;

use std::string::String;
use std::vec::Vec;

use super::*;
use crate::testcert::{CLIENT_AUTH, ECDSA_SHA384, SERVER_AUTH, Spec, key, unix};

const HOST: &str = "device.example.com";

fn now() -> TrustedTime {
    TrustedTime::from_unix_seconds(unix(2026, 6, 1))
}

struct Pki {
    root: Vec<u8>,
    chain: Vec<Vec<u8>>,
}

/// root(1) → inter(2) → leaf(3), with per-certificate edits.
fn pki(
    root: impl FnOnce(&mut Spec),
    inter: impl FnOnce(&mut Spec),
    leaf: impl FnOnce(&mut Spec),
) -> Pki {
    let (rk, ik, lk) = (key(1), key(2), key(3));
    let mut r = Spec::ca("root", "root");
    root(&mut r);
    let mut i = Spec::ca("inter", "root");
    inter(&mut i);
    let mut l = Spec::leaf("inter", HOST);
    leaf(&mut l);
    Pki {
        root: r.build(&rk, &rk),
        chain: std::vec![l.build(&lk, &ik), i.build(&ik, &rk)],
    }
}

fn run(p: &Pki, host: &str) -> Result<[u8; 65], Error> {
    run_with(
        &[&p.root],
        &p.chain.iter().map(Vec::as_slice).collect::<Vec<_>>(),
        host,
        now(),
    )
}

fn run_with(
    roots: &[&[u8]],
    chain: &[&[u8]],
    host: &str,
    time: TrustedTime,
) -> Result<[u8; 65], Error> {
    let anchors: Vec<TrustAnchor<'_>> = roots
        .iter()
        .map(|r| TrustAnchor::from_cert(r).unwrap())
        .collect();
    let mut presented = Presented {
        certs: [&[]; MAX_CERTS],
        len: chain.len(),
    };
    presented.certs[..chain.len()].copy_from_slice(chain);
    verify(
        &WebPki {
            anchors: &anchors,
            time,
        },
        host,
        &presented,
    )
}

fn ok() -> Pki {
    pki(|_| {}, |_| {}, |_| {})
}

#[test]
fn valid_chain_returns_leaf_key() {
    let key3 = key(3).verifying_key().to_sec1_point(false);
    assert_eq!(run(&ok(), HOST).unwrap().as_slice(), key3.as_bytes());
    // Case-insensitive; one trailing dot tolerated.
    assert!(run(&ok(), "DEVICE.Example.COM.").is_ok());
}

#[test]
fn leaf_signed_directly_by_anchor() {
    let (rk, lk) = (key(1), key(3));
    let root = Spec::ca("root", "root").build(&rk, &rk);
    let leaf = Spec::leaf("root", HOST).build(&lk, &rk);
    assert!(run_with(&[&root], &[&leaf], HOST, now()).is_ok());
}

#[test]
fn intermediates_may_be_unordered_and_extra() {
    let p = ok();
    let stray = Spec::ca("stray", "nobody").build(&key(9), &key(8));
    let chain = [&p.chain[0][..], &stray, &p.chain[1]];
    assert!(run_with(&[&p.root], &chain, HOST, now()).is_ok());
}

#[test]
fn unknown_anchor_and_missing_intermediate() {
    let p = ok();
    let other = Spec::ca("root", "root").build(&key(7), &key(7));
    // Same name, different key: the signature does not verify.
    assert_eq!(
        run_with(&[&other], &[&p.chain[0], &p.chain[1]], HOST, now()),
        Err(Error::UnknownCa)
    );
    assert_eq!(
        run_with(&[&p.root], &[&p.chain[0]], HOST, now()),
        Err(Error::UnknownCa)
    );
}

#[test]
fn tampered_signature_breaks_the_path() {
    let mut p = ok();
    let n = p.chain[0].len();
    p.chain[0][n - 3] ^= 1;
    assert_eq!(run(&p, HOST), Err(Error::UnknownCa));
    let mut p = ok();
    // A byte inside the leaf's TBS (the serial).
    let at = p.chain[0]
        .windows(2)
        .position(|w| w == [0x12, 0x34])
        .unwrap();
    p.chain[0][at] ^= 1;
    assert_eq!(run(&p, HOST), Err(Error::UnknownCa));
}

#[test]
fn validity_period_at_trusted_time() {
    let p = ok();
    let chain: Vec<&[u8]> = p.chain.iter().map(Vec::as_slice).collect();
    assert_eq!(
        run_with(
            &[&p.root],
            &chain,
            HOST,
            TrustedTime::from_unix_seconds(unix(2024, 12, 31))
        ),
        Err(Error::CertificateExpired)
    );
    assert_eq!(
        run_with(
            &[&p.root],
            &chain,
            HOST,
            TrustedTime::from_unix_seconds(unix(2030, 1, 1) + 1)
        ),
        Err(Error::CertificateExpired)
    );
    assert!(
        run_with(
            &[&p.root],
            &chain,
            HOST,
            TrustedTime::from_unix_seconds(unix(2030, 1, 1))
        )
        .is_ok()
    );
    assert_eq!(
        run(
            &pki(|_| {}, |i| i.not_after = "20260101000000Z", |_| {}),
            HOST
        ),
        Err(Error::CertificateExpired)
    );
    // The anchor's own validity is not examined.
    assert!(
        run(
            &pki(|r| r.not_after = "20200101000000Z", |_| {}, |_| {}),
            HOST
        )
        .is_ok()
    );
}

#[test]
fn host_name_matching() {
    assert_eq!(run(&ok(), "other.example.com"), Err(Error::NameMismatch));
    let wild = |d: &str| {
        let d = String::from(d);
        pki(|_| {}, |_| {}, move |l| l.san_dns = Some(std::vec![d]))
    };
    assert!(run(&wild("*.example.com"), HOST).is_ok());
    assert_eq!(
        run(&wild("*.example.com"), "a.device.example.com"),
        Err(Error::NameMismatch)
    );
    assert_eq!(
        run(&wild("*.example.com"), "example.com"),
        Err(Error::NameMismatch)
    );
    assert_eq!(run(&wild("*.com"), "example.com"), Err(Error::NameMismatch));
    assert_eq!(
        run(&wild("dev*.example.com"), HOST),
        Err(Error::NameMismatch)
    );
    assert_eq!(run(&wild("device.*.com"), HOST), Err(Error::NameMismatch));
    // No subjectAltName: the CN is never used.
    assert_eq!(
        run(
            &pki(
                |_| {},
                |_| {},
                |l| {
                    l.san_dns = None;
                    l.subject = HOST.into()
                }
            ),
            HOST
        ),
        Err(Error::NameMismatch)
    );
    // An IP SAN does not match a DNS name.
    assert_eq!(
        run(
            &pki(
                |_| {},
                |_| {},
                |l| {
                    l.san_dns = None;
                    l.san_ip = Some([192, 0, 2, 1])
                }
            ),
            HOST
        ),
        Err(Error::NameMismatch)
    );
}

#[test]
fn dns_matching_rules() {
    assert!(dns_matches("a.b.c", "A.B.C"));
    assert!(!dns_matches("a.b.c", "a.b.c.d"));
    assert!(!dns_matches("a..c", "a..c"));
    assert!(!dns_matches("*.b.c", ".b.c"));
    assert!(!dns_matches("*.*.c", "a.b.c"));
    assert!(!dns_matches("a.b.c", "a b.b.c"));
    assert!(dns_within("x.example.com", "example.com"));
    assert!(dns_within("example.com", "example.com"));
    assert!(!dns_within("badexample.com", "example.com"));
    assert!(!dns_within("example.com", ".example.com"));
    assert!(dns_within("a.example.com", ".example.com"));
}

#[test]
fn issuer_constraints() {
    let bad = Err(Error::BadCertificate);
    assert_eq!(run(&pki(|_| {}, |i| i.ca = None, |_| {}), HOST), bad);
    assert_eq!(
        run(&pki(|_| {}, |i| i.ca = Some((false, None)), |_| {}), HOST),
        bad
    );
    assert_eq!(
        run(&pki(|_| {}, |i| i.key_usage = Some(1), |_| {}), HOST),
        bad
    );
    assert_eq!(
        run(
            &pki(|_| {}, |i| i.eku = Some(std::vec![CLIENT_AUTH]), |_| {}),
            HOST
        ),
        bad
    );
    assert!(
        run(
            &pki(
                |_| {},
                |i| i.eku = Some(std::vec![CLIENT_AUTH, SERVER_AUTH]),
                |_| {}
            ),
            HOST
        )
        .is_ok()
    );
    assert!(run(&pki(|_| {}, |i| i.key_usage = None, |_| {}), HOST).is_ok());
    assert!(run(&pki(|_| {}, |i| i.ca = Some((true, Some(0))), |_| {}), HOST).is_ok());
}

#[test]
fn path_length_constraint() {
    // root → a (pathLen 0) → b → leaf: a has one intermediate below it.
    let (rk, ak, bk, lk) = (key(1), key(2), key(4), key(3));
    let root = Spec::ca("root", "root").build(&rk, &rk);
    let b = Spec::ca("b", "a").build(&bk, &ak);
    let leaf = Spec::leaf("b", HOST).build(&lk, &bk);
    let a0 = Spec {
        ca: Some((true, Some(0))),
        ..Spec::ca("a", "root")
    }
    .build(&ak, &rk);
    let a1 = Spec {
        ca: Some((true, Some(1))),
        ..Spec::ca("a", "root")
    }
    .build(&ak, &rk);
    assert_eq!(
        run_with(&[&root], &[&leaf, &b, &a0], HOST, now()),
        Err(Error::BadCertificate)
    );
    assert!(run_with(&[&root], &[&leaf, &b, &a1], HOST, now()).is_ok());
}

#[test]
fn path_longer_than_limit() {
    let root_key = key(1);
    let root = Spec::ca("c0", "c0").build(&root_key, &root_key);
    let mut certs = Vec::new();
    let mut issuer = (String::from("c0"), key(1));
    for n in 1..=MAX_PATH as u8 {
        let k = key(10 + n);
        let name = std::format!("c{n}");
        certs.push(Spec::ca(&name, &issuer.0).build(&k, &issuer.1));
        issuer = (name, k);
    }
    let leaf = Spec::leaf(&issuer.0, HOST).build(&key(3), &issuer.1);
    let mut chain: Vec<&[u8]> = std::vec![&leaf];
    chain.extend(certs.iter().rev().map(Vec::as_slice));
    assert_eq!(
        run_with(&[&root], &chain, HOST, now()),
        Err(Error::UnknownCa)
    );
    // One fewer intermediate fits.
    let leaf = Spec::leaf(&std::format!("c{}", MAX_PATH - 1), HOST)
        .build(&key(3), &key(10 + MAX_PATH as u8 - 1));
    let mut chain: Vec<&[u8]> = std::vec![&leaf];
    chain.extend(certs[..MAX_PATH - 1].iter().rev().map(Vec::as_slice));
    assert!(run_with(&[&root], &chain, HOST, now()).is_ok());
}

#[test]
fn leaf_constraints() {
    let bad = Err(Error::BadCertificate);
    assert_eq!(
        run(&pki(|_| {}, |_| {}, |l| l.ca = Some((true, None))), HOST),
        bad
    );
    assert_eq!(
        run(&pki(|_| {}, |_| {}, |l| l.key_usage = Some(1 << 5)), HOST),
        bad
    );
    assert_eq!(
        run(
            &pki(|_| {}, |_| {}, |l| l.eku = Some(std::vec![CLIENT_AUTH])),
            HOST
        ),
        bad
    );
    assert!(
        run(
            &pki(
                |_| {},
                |_| {},
                |l| {
                    l.eku = None;
                    l.key_usage = None;
                    l.ca = Some((false, None))
                }
            ),
            HOST
        )
        .is_ok()
    );
    assert_eq!(
        run(&pki(|_| {}, |_| {}, |l| l.unknown_critical = true), HOST),
        Err(Error::UnsupportedCertificate)
    );
    assert_eq!(
        run(&pki(|_| {}, |i| i.unknown_critical = true, |_| {}), HOST),
        Err(Error::UnsupportedCertificate)
    );
    assert_eq!(
        run(&pki(|_| {}, |_| {}, |l| l.version3 = false), HOST),
        Err(Error::UnsupportedCertificate)
    );
    // A non-ECDSA-SHA256 signature cannot be checked: no path.
    assert_eq!(
        run(&pki(|_| {}, |_| {}, |l| l.sig_alg = ECDSA_SHA384), HOST),
        Err(Error::UnknownCa)
    );
}

#[test]
fn name_constraints() {
    let nc = |p: Vec<&'static str>, e: Vec<&'static str>| {
        move |s: &mut Spec| s.name_constraints = Some((p.clone(), e.clone()))
    };
    assert!(
        run(
            &pki(|_| {}, nc(std::vec!["example.com"], std::vec![]), |_| {}),
            HOST
        )
        .is_ok()
    );
    assert_eq!(
        run(
            &pki(|_| {}, nc(std::vec!["example.org"], std::vec![]), |_| {}),
            HOST
        ),
        Err(Error::BadCertificate)
    );
    assert_eq!(
        run(
            &pki(
                |_| {},
                nc(std::vec![], std::vec!["device.example.com"]),
                |_| {}
            ),
            HOST
        ),
        Err(Error::BadCertificate)
    );
    assert!(
        run(
            &pki(
                |_| {},
                nc(std::vec![], std::vec!["other.example.com"]),
                |_| {}
            ),
            HOST
        )
        .is_ok()
    );
    // Anchor constraints apply to the whole path.
    assert_eq!(
        run(
            &pki(nc(std::vec!["example.org"], std::vec![]), |_| {}, |_| {}),
            HOST
        ),
        Err(Error::BadCertificate)
    );
    // Wildcard leaf overlapping an excluded subtree.
    let wild = |s: &mut Spec| s.san_dns = Some(std::vec!["*.example.com".into()]);
    assert_eq!(
        run(
            &pki(
                |_| {},
                nc(std::vec![], std::vec!["secret.example.com"]),
                wild
            ),
            HOST
        ),
        Err(Error::BadCertificate)
    );
    // An IP SAN under dNSName-only constraints: fail closed.
    let ip = |s: &mut Spec| s.san_ip = Some([10, 0, 0, 1]);
    assert_eq!(
        run(
            &pki(|_| {}, nc(std::vec!["example.com"], std::vec![]), ip),
            HOST
        ),
        Err(Error::UnsupportedCertificate)
    );
}

#[test]
fn anchor_from_cert() {
    assert_eq!(TrustAnchor::from_cert(b"junk").err(), Some(Error::Config));
    let ok = ok();
    assert!(TrustAnchor::from_cert(&ok.root).is_ok());
}
