use super::*;

fn point() -> [u8; P256_POINT_LEN] {
    let mut p = [0x11; P256_POINT_LEN];
    p[0] = 4;
    p
}

/// ServerHello body with the given pieces.
fn sh(random: [u8; 32], session: &[u8], suite: u16, exts: &[(u16, &[u8])]) -> std::vec::Vec<u8> {
    let mut v = std::vec![3, 3];
    v.extend_from_slice(&random);
    v.push(session.len() as u8);
    v.extend_from_slice(session);
    v.extend_from_slice(&suite.to_be_bytes());
    v.push(0);
    let mut e = std::vec::Vec::new();
    for (t, d) in exts {
        e.extend_from_slice(&t.to_be_bytes());
        e.extend_from_slice(&(d.len() as u16).to_be_bytes());
        e.extend_from_slice(d);
    }
    v.extend_from_slice(&(e.len() as u16).to_be_bytes());
    v.extend_from_slice(&e);
    v
}

fn key_share() -> std::vec::Vec<u8> {
    let mut v = std::vec![0x00, 0x17, 0, 65];
    v.extend_from_slice(&point());
    v
}

const VERSIONS: &[u8] = &[0x03, 0x04];

extern crate std;

#[test]
fn server_hello_accepts_the_offered_parameters() {
    let ks = key_share();
    let body = sh([1; 32], &[], 0x1301, &[(43, VERSIONS), (51, &ks)]);
    assert_eq!(server_hello(&body), Ok(&point()));
}

#[test]
fn server_hello_rejects_everything_not_offered() {
    let ks = key_share();
    // HelloRetryRequest.
    assert_eq!(
        server_hello(&sh(
            HRR_RANDOM,
            &[],
            0x1301,
            &[(43, VERSIONS), (51, &[0, 0x17])]
        )),
        Err(Error::HandshakeFailure)
    );
    // TLS 1.2 (no supported_versions).
    assert_eq!(
        server_hello(&sh([1; 32], &[], 0x1301, &[(51, &ks)])),
        Err(Error::ProtocolVersion)
    );
    // Other suite, session id not echoed, unoffered/duplicate extension.
    assert_eq!(
        server_hello(&sh([1; 32], &[], 0x1302, &[(43, VERSIONS), (51, &ks)])),
        Err(Error::IllegalParameter)
    );
    assert_eq!(
        server_hello(&sh([1; 32], &[7], 0x1301, &[(43, VERSIONS), (51, &ks)])),
        Err(Error::IllegalParameter)
    );
    assert_eq!(
        server_hello(&sh(
            [1; 32],
            &[],
            0x1301,
            &[(43, VERSIONS), (51, &ks), (41, &[0, 0])]
        )),
        Err(Error::UnsupportedExtension)
    );
    assert_eq!(
        server_hello(&sh(
            [1; 32],
            &[],
            0x1301,
            &[(43, VERSIONS), (43, VERSIONS), (51, &ks)]
        )),
        Err(Error::IllegalParameter)
    );
    // Other group; truncated share; missing share.
    let mut x25519 = std::vec![0x00, 0x1d, 0, 32];
    x25519.extend_from_slice(&[9; 32]);
    assert_eq!(
        server_hello(&sh([1; 32], &[], 0x1301, &[(43, VERSIONS), (51, &x25519)])),
        Err(Error::IllegalParameter)
    );
    assert_eq!(
        server_hello(&sh(
            [1; 32],
            &[],
            0x1301,
            &[(43, VERSIONS), (51, &ks[..60])]
        )),
        Err(Error::Decode)
    );
    assert_eq!(
        server_hello(&sh([1; 32], &[], 0x1301, &[(43, VERSIONS)])),
        Err(Error::MissingExtension)
    );
    // Trailing bytes after the extensions.
    let mut body = sh([1; 32], &[], 0x1301, &[(43, VERSIONS), (51, &ks)]);
    body.push(0);
    assert_eq!(server_hello(&body), Err(Error::Decode));
}

#[test]
fn encrypted_extensions_rules() {
    let ee = |exts: &[(u16, &[u8])]| {
        let mut e = std::vec::Vec::new();
        for (t, d) in exts {
            e.extend_from_slice(&t.to_be_bytes());
            e.extend_from_slice(&(d.len() as u16).to_be_bytes());
            e.extend_from_slice(d);
        }
        let mut v = (e.len() as u16).to_be_bytes().to_vec();
        v.extend_from_slice(&e);
        v
    };
    assert_eq!(encrypted_extensions(&ee(&[]), false), Ok(None));
    assert_eq!(
        encrypted_extensions(&ee(&[(0, &[]), (10, &[0, 4, 0, 0x1d, 0, 0x17])]), false),
        Ok(None)
    );
    assert_eq!(
        encrypted_extensions(&ee(&[(28, &[0x02, 0x01])]), true),
        Ok(Some(513))
    );
    // record_size_limit only when offered, and never below 64.
    assert_eq!(
        encrypted_extensions(&ee(&[(28, &[0x02, 0x01])]), false),
        Err(Error::UnsupportedExtension)
    );
    assert_eq!(
        encrypted_extensions(&ee(&[(28, &[0, 63])]), true),
        Err(Error::IllegalParameter)
    );
    // ALPN and max_fragment_length were not offered.
    assert_eq!(
        encrypted_extensions(&ee(&[(16, &[0, 3, 2, b'h', b'2'])]), false),
        Err(Error::UnsupportedExtension)
    );
    assert_eq!(
        encrypted_extensions(&ee(&[(1, &[2])]), false),
        Err(Error::UnsupportedExtension)
    );
    assert_eq!(
        encrypted_extensions(&ee(&[(0, &[]), (0, &[])]), false),
        Err(Error::IllegalParameter)
    );
}

#[test]
fn certificate_takes_the_leaf_and_checks_structure() {
    // context 0, list [cert "AB" no ext, cert "C" no ext]
    let body = [0, 0, 0, 11, 0, 0, 2, b'A', b'B', 0, 0, 0, 0, 1, b'C', 0, 0];
    let mut fixed = body.to_vec();
    fixed[3] = 13;
    assert_eq!(leaf_of(&fixed), Ok(&b"AB"[..]));
    // Non-empty context, empty list, empty cert, entry extensions.
    assert_eq!(leaf_of(&[1, 9, 0, 0, 0]), Err(Error::IllegalParameter));
    assert_eq!(leaf_of(&[0, 0, 0, 0]), Err(Error::Decode));
    assert_eq!(leaf_of(&[0, 0, 0, 5, 0, 0, 0, 0, 0]), Err(Error::Decode));
    assert_eq!(
        leaf_of(&[0, 0, 0, 9, 0, 0, 1, b'A', 0, 0]),
        Err(Error::Decode)
    ); // list overruns
    assert_eq!(
        leaf_of(&[0, 0, 0, 9, 0, 0, 1, b'A', 0, 3, 0, 5, 0]),
        Err(Error::UnsupportedExtension)
    );
}

#[test]
fn certificate_verify_requires_the_offered_scheme() {
    assert_eq!(
        certificate_verify(&[4, 3, 0, 2, 0x30, 0]),
        Ok(&[0x30, 0][..])
    );
    assert_eq!(
        certificate_verify(&[8, 4, 0, 2, 0x30, 0]),
        Err(Error::IllegalParameter)
    );
    assert_eq!(
        certificate_verify(&[4, 3, 0, 3, 0x30, 0]),
        Err(Error::Decode)
    );
}

#[test]
fn post_handshake_messages() {
    assert_eq!(key_update(&[0]), Ok(false));
    assert_eq!(key_update(&[1]), Ok(true));
    assert_eq!(key_update(&[2]), Err(Error::IllegalParameter));
    assert_eq!(key_update(&[0, 0]), Err(Error::Decode));
    let ticket = [0, 0, 1, 0, 1, 2, 3, 4, 0, 0, 1, 7, 0, 0];
    assert_eq!(new_session_ticket(&ticket), Ok(()));
    assert_eq!(
        new_session_ticket(&[0, 0, 1, 0, 1, 2, 3, 4, 0, 0, 0, 0, 0]),
        Err(Error::Decode)
    );
}

#[test]
fn client_hello_layout() {
    let mut buf = [0u8; 512];
    let mut w = Writer::new(&mut buf);
    let random = [0xaa; 32];
    let share = point();
    client_hello(
        &mut w,
        &Hello {
            random: &random,
            key_share: &share,
            server_name: Some("a.example"),
            record_size_limit: Some(1024),
        },
    )
    .unwrap();
    let m = w.written();
    assert_eq!(m[0], CLIENT_HELLO);
    assert_eq!(
        usize::from(m[1]) << 16 | usize::from(m[2]) << 8 | usize::from(m[3]),
        m.len() - 4
    );
    let mut r = Reader::new(&m[4..]);
    assert_eq!(r.u16(), Ok(0x0303));
    assert_eq!(r.array::<32>(), Ok(&random));
    assert!(r.vec8().unwrap().is_empty());
    assert_eq!(r.vec16().unwrap().rest(), &[0x13, 0x01]);
    assert_eq!(r.vec8().unwrap().rest(), &[0]);
    let mut exts = r.vec16().unwrap();
    r.finish().unwrap();
    let mut types = std::vec::Vec::new();
    while !exts.is_empty() {
        types.push(exts.u16().unwrap());
        exts.vec16().unwrap();
    }
    assert_eq!(types, [0, 43, 10, 13, 51, 28]);
    let content = verify_content(&[0x55; 32]);
    assert_eq!(&content[..64], &[0x20; 64]);
    assert_eq!(&content[64..97], b"TLS 1.3, server CertificateVerify");
    assert_eq!(content[97], 0);
    assert_eq!(&content[98..], &[0x55; 32]);
}

#[test]
fn streamed_content_digest_equals_the_digest_of_the_content() {
    use sha2::{Digest, Sha256};
    for seed in 0..=255u8 {
        let mut h = [0u8; 32];
        for (i, b) in h.iter_mut().enumerate() {
            *b = seed.wrapping_mul(31).wrapping_add(i as u8);
        }
        let want: [u8; 32] = Sha256::digest(verify_content(&h)).into();
        assert_eq!(verify_content_digest(&h), want);
    }
}

#[test]
fn ecdsa_signature_der_is_strict() {
    // SEQUENCE { INTEGER 1, INTEGER 0x00ff (positive, needs the sign octet) }
    let sig = ecdsa_signature(&[0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0xff]).unwrap();
    assert_eq!(sig[31], 1);
    assert_eq!(sig[63], 0xff);
    assert_eq!(&sig[..31], &[0; 31]);
    // Negative integer, non-minimal integer, 33-byte magnitude, trailing data.
    assert_eq!(
        ecdsa_signature(&[0x30, 0x06, 0x02, 0x01, 0x81, 0x02, 0x01, 0x01]),
        Err(Error::Decode)
    );
    assert_eq!(
        ecdsa_signature(&[0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01]),
        Err(Error::Decode)
    );
    let mut long = std::vec![0x30, 0x26, 0x02, 0x21];
    long.extend_from_slice(&[0x7f; 33]);
    long.extend_from_slice(&[0x02, 0x01, 0x01]);
    assert_eq!(ecdsa_signature(&long), Err(Error::Decode));
    assert_eq!(
        ecdsa_signature(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00]),
        Err(Error::Decode)
    );
}

fn leaf_of(body: &[u8]) -> Result<&[u8], Error> {
    certificate(body).and_then(|p| p.leaf())
}

#[test]
fn certificate_list_is_bounded() {
    let mut body = std::vec![0u8, 0, 0, 0];
    for _ in 0..MAX_CERTS + 1 {
        body.extend_from_slice(&[0, 0, 1, b'C', 0, 0]);
    }
    let n = body.len() - 4;
    body[1..4].copy_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
    assert_eq!(
        certificate(&body).err(),
        Some(Error::UnsupportedCertificate)
    );
    let n = body.len() - 4 - 6;
    body.truncate(body.len() - 6);
    body[1..4].copy_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
    assert_eq!(certificate(&body).map(|p| p.all().len()), Ok(MAX_CERTS));
}
