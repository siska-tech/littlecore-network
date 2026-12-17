#![cfg_attr(
    not(all(feature = "pin", feature = "record-limit")),
    allow(dead_code, unused_imports)
)]
//! Scripted-server tests: a TLS 1.3 server built from this crate's key
//! schedule and record layer plus RustCrypto signing, with switchable
//! faults. The independent oracles (OpenSSL, rustls) are in
//! the independent interop suites; these tests reach the failure paths those servers never
//! take (bad signatures, bad Finished, misordered or misplaced messages).

extern crate std;

use std::vec::Vec;

use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::Signer;

use super::*;
use crate::MAX_RECORD;
use crate::codec::Reader;
use crate::keys::Secret;

const LEAF: &[u8] = include_bytes!("../../tests/data/p256-leaf.der");

struct Identity {
    cert: Vec<u8>,
    /// Intermediates sent after the leaf.
    extra: Vec<Vec<u8>>,
    key: SigningKey,
    pin: [u8; 32],
}

/// littlecore_der's P-256 test leaf with its key replaced by a test key (the
/// pinned profile authenticates the key; the CA signature is not checked).
fn identity() -> Identity {
    let key = SigningKey::from_slice(&[0x42; 32]).unwrap();
    let point = key.verifying_key().to_sec1_point(false);
    let old = *littlecore_der::x509::Certificate::parse(LEAF)
        .unwrap()
        .spki
        .ec_p256_uncompressed()
        .unwrap();
    let mut cert = LEAF.to_vec();
    let at = cert.windows(65).position(|w| w == old).unwrap();
    cert[at..at + 65].copy_from_slice(point.as_bytes());
    let pin = Sha256::digest(littlecore_der::x509::Certificate::parse(&cert).unwrap().spki.raw).into();
    Identity {
        cert,
        extra: Vec::new(),
        key,
        pin,
    }
}

#[derive(Clone, Copy, Default)]
struct Faults {
    hrr: bool,
    sh_trailing_plaintext: bool,
    ccs: bool,
    extra_ee_extension: bool,
    certificate_request: bool,
    skip_certificate: bool,
    bad_signature: bool,
    bad_finished: bool,
    ticket_in_finished_record: bool,
    app_data_before_finished: bool,
    /// Split every encrypted handshake record in two (reassembly).
    fragment: bool,
    /// LN5 state model: the encrypted flight is exactly these message
    /// types (first `.1` of them), each built honestly over the transcript
    /// as sent, in one record (two with `fragment`).
    script: Option<([u8; 6], usize)>,
}

fn msg_with(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut v = std::vec![msg_type, 0, (body.len() >> 8) as u8, body.len() as u8];
    v.extend_from_slice(body);
    v
}

fn plaintext_record(content_type: u8, body: &[u8]) -> Vec<u8> {
    let mut v = std::vec![
        content_type,
        3,
        3,
        (body.len() >> 8) as u8,
        body.len() as u8
    ];
    v.extend_from_slice(body);
    v
}

fn sealed(p: &mut Protector, content_type: u8, body: &[u8]) -> Vec<u8> {
    let mut buf = std::vec![0u8; body.len() + OVERHEAD];
    buf[HEADER_LEN..HEADER_LEN + body.len()].copy_from_slice(body);
    let n = p.seal(&mut buf, body.len(), content_type).unwrap();
    buf.truncate(n);
    buf
}

fn hash(t: &Sha256) -> [u8; 32] {
    t.clone().finalize().into()
}

/// Server side after the handshake.
struct Server {
    read: Protector,
    write: Protector,
    client_ap: Secret,
    server_ap: Secret,
}

struct Run {
    rx: Vec<u8>,
    tx: Vec<u8>,
    hs: Vec<u8>,
}

impl Run {
    fn new() -> Self {
        Self {
            rx: std::vec![0; MAX_CIPHERTEXT + HEADER_LEN],
            tx: std::vec![0; 2048],
            hs: std::vec![0; 4096],
        }
    }
}

/// Drive one handshake. Returns the client result and, on success, the
/// server state (having verified the client's Finished).
#[cfg(feature = "pin")]
fn pinned(pin: [u8; 32]) -> (Option<&'static str>, Trust<'static>) {
    (
        Some("device.local"),
        Trust::Pinned(std::boxed::Box::leak(std::boxed::Box::new([pin]))),
    )
}

fn handshake<'b>(
    run: &'b mut Run,
    id: &Identity,
    trust: (Option<&'static str>, Trust<'static>),
    f: Faults,
) -> (Client<'b>, Result<Option<Server>, Error>) {
    let cfg = Config {
        server_name: trust.0,
        trust: trust.1,
        #[cfg(feature = "record-limit")]
        record_size_limit: None,
    };
    let mut c = Client::new(
        cfg,
        Buffers {
            rx: &mut run.rx,
            tx: &mut run.tx,
            handshake: &mut run.hs,
        },
    )
    .unwrap();
    c.start_with_test_rng(&mut littlecore_rng::test::DeterministicRng::from_seed(9))
        .unwrap();

    // ClientHello.
    let ch_record = c.pending_tx().to_vec();
    c.consume_tx(ch_record.len());
    let ch = &ch_record[HEADER_LEN..];
    let mut t = Sha256::new();
    t.update(ch);
    let mut r = Reader::new(&ch[4..]);
    r.bytes(2 + 32).unwrap();
    r.vec8().unwrap();
    r.vec16().unwrap();
    r.vec8().unwrap();
    let mut exts = r.vec16().unwrap();
    let mut client_share = None;
    while !exts.is_empty() {
        let ty = exts.u16().unwrap();
        let mut d = exts.vec16().unwrap();
        if ty == 51 {
            let mut list = d.vec16().unwrap();
            assert_eq!(list.u16().unwrap(), msg::SECP256R1);
            client_share = Some(list.vec16().unwrap().rest().to_vec());
        }
    }
    let client_pub = PublicKey::from_sec1_bytes(&client_share.unwrap()).unwrap();

    // ServerHello.
    let server_secret = SecretKey::from_slice(&[0x24; 32]).unwrap();
    let server_point = server_secret.public_key().to_sec1_point(false);
    let mut sh = std::vec![3, 3];
    sh.extend_from_slice(&if f.hrr { msg::HRR_RANDOM } else { [0x5a; 32] });
    sh.extend_from_slice(&[0, 0x13, 0x01, 0]);
    let mut e = std::vec![0, 43, 0, 2, 3, 4, 0, 51, 0, 69, 0, 0x17, 0, 65];
    e.extend_from_slice(server_point.as_bytes());
    sh.extend_from_slice(&(e.len() as u16).to_be_bytes());
    sh.extend_from_slice(&e);
    let sh = msg_with(msg::SERVER_HELLO, &sh);
    t.update(&sh);
    let mut first = sh.clone();
    if f.sh_trailing_plaintext {
        first.extend_from_slice(&msg_with(msg::ENCRYPTED_EXTENSIONS, &[0, 0]));
    }
    let mut wire = plaintext_record(record::HANDSHAKE, &first);
    if f.ccs {
        wire.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
    }

    let shared =
        p256::ecdh::diffie_hellman(server_secret.to_nonzero_scalar(), client_pub.as_affine());
    let hs = keys::handshake_secret(shared.raw_secret_bytes().as_slice()).unwrap();
    let c_hs = keys::derive_secret(&hs, b"c hs traffic", &hash(&t)).unwrap();
    let s_hs = keys::derive_secret(&hs, b"s hs traffic", &hash(&t)).unwrap();
    let mut write = Protector::new(&keys::traffic_keys(&s_hs).unwrap());
    let mut read = Protector::new(&keys::traffic_keys(&c_hs).unwrap());

    // Encrypted flight.
    let mut flight = Vec::new();
    fn push(t: &mut Sha256, flight: &mut Vec<u8>, m: Vec<u8>) {
        t.update(&m);
        flight.extend_from_slice(&m);
    }
    let scripted = f.script.map(|(s, n)| s[..n].to_vec());
    if let Some(script) = &scripted {
        for (i, &m) in script.iter().enumerate() {
            let before = &script[..i];
            let body = match m {
                msg::ENCRYPTED_EXTENSIONS => std::vec![0, 0],
                msg::CERTIFICATE_REQUEST => std::vec![0, 0, 8, 0, 13, 0, 4, 0, 2, 4, 3],
                msg::CERTIFICATE => {
                    let c = &id.cert;
                    let mut list = std::vec![0, (c.len() >> 8) as u8, c.len() as u8];
                    list.extend_from_slice(c);
                    list.extend_from_slice(&[0, 0]);
                    let mut body = std::vec![0, (list.len() >> 16) as u8, (list.len() >> 8) as u8, list.len() as u8];
                    body.extend_from_slice(&list);
                    body
                }
                msg::CERTIFICATE_VERIFY => {
                    // A real signature only where the client could check
                    // one; anywhere else it must fail before verifying.
                    let at_cv = before == [msg::ENCRYPTED_EXTENSIONS, msg::CERTIFICATE]
                        || before == [msg::ENCRYPTED_EXTENSIONS, msg::CERTIFICATE_REQUEST, msg::CERTIFICATE];
                    let der = if at_cv {
                        let sig: p256::ecdsa::Signature = id.key.sign(&msg::verify_content(&hash(&t)));
                        sig.to_der().as_bytes().to_vec()
                    } else {
                        std::vec![0x30, 6, 2, 1, 1, 2, 1, 1]
                    };
                    let mut cv = std::vec![4, 3, 0, der.len() as u8];
                    cv.extend_from_slice(&der);
                    cv
                }
                msg::FINISHED => keys::finished_verify_data(&s_hs, &hash(&t)).unwrap().to_vec(),
                msg::NEW_SESSION_TICKET => std::vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0],
                msg::KEY_UPDATE => std::vec![0],
                _ => std::vec![],
            };
            push(&mut t, &mut flight, msg_with(m, &body));
        }
    } else {
    let ee = if f.extra_ee_extension {
        std::vec![0, 9, 0, 16, 0, 5, 0, 3, 2, b'h', b'2']
    } else {
        std::vec![0, 0]
    };
    if f.sh_trailing_plaintext {
        // EE already went out in plaintext after the ServerHello: a client
        // that let it straddle the key change would complete the handshake.
        t.update(msg_with(msg::ENCRYPTED_EXTENSIONS, &[0, 0]));
    } else {
        push(
            &mut t,
            &mut flight,
            msg_with(msg::ENCRYPTED_EXTENSIONS, &ee),
        );
    }
    if f.certificate_request {
        push(
            &mut t,
            &mut flight,
            msg_with(
                msg::CERTIFICATE_REQUEST,
                &[0, 0, 8, 0, 13, 0, 4, 0, 2, 4, 3],
            ),
        );
    }
    if !f.skip_certificate {
        let mut list = Vec::new();
        for c in core::iter::once(&id.cert).chain(&id.extra) {
            list.extend_from_slice(&[0, (c.len() >> 8) as u8, c.len() as u8]);
            list.extend_from_slice(c);
            list.extend_from_slice(&[0, 0]);
        }
        let mut body = std::vec![
            0,
            (list.len() >> 16) as u8,
            (list.len() >> 8) as u8,
            list.len() as u8
        ];
        body.extend_from_slice(&list);
        push(&mut t, &mut flight, msg_with(msg::CERTIFICATE, &body));
    }
    let mut content = msg::verify_content(&hash(&t));
    if f.bad_signature {
        content[0] ^= 1;
    }
    let sig: p256::ecdsa::Signature = id.key.sign(&content);
    let der = sig.to_der();
    let mut cv = std::vec![4, 3, 0, der.as_bytes().len() as u8];
    cv.extend_from_slice(der.as_bytes());
    push(&mut t, &mut flight, msg_with(msg::CERTIFICATE_VERIFY, &cv));
    if f.app_data_before_finished {
        wire.extend_from_slice(&sealed(&mut write, record::HANDSHAKE, &flight));
        wire.extend_from_slice(&sealed(&mut write, record::APPLICATION_DATA, b"early"));
        flight.clear();
    }
    let mut fin = keys::finished_verify_data(&s_hs, &hash(&t)).unwrap();
    if f.bad_finished {
        fin[0] ^= 1;
    }
    push(&mut t, &mut flight, msg_with(msg::FINISHED, &fin));
    if f.ticket_in_finished_record {
        flight.extend_from_slice(&msg_with(
            msg::NEW_SESSION_TICKET,
            &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0],
        ));
    }
    }
    if f.fragment {
        let (a, b) = flight.split_at(flight.len() / 2);
        wire.extend_from_slice(&sealed(&mut write, record::HANDSHAKE, a));
        wire.extend_from_slice(&sealed(&mut write, record::HANDSHAKE, b));
    } else {
        wire.extend_from_slice(&sealed(&mut write, record::HANDSHAKE, &flight));
    }

    // Deliver in 100-byte pieces (records split across receive calls).
    let mut result = Ok(());
    for piece in wire.chunks(100) {
        assert_eq!(c.receive(piece), piece.len());
        result = c.process();
        if result.is_err() {
            break;
        }
    }
    if scripted.is_some() && (result.is_err() || c.state() != State::Established) {
        return (c, result.map(|()| None));
    }
    if let Err(e) = result {
        return (c, Err(e));
    }
    assert_eq!(c.state(), State::Established);

    // Server: application secrets, then the client's flight.
    let master = keys::master_secret(&hs).unwrap();
    let c_ap = keys::derive_secret(&master, b"c ap traffic", &hash(&t)).unwrap();
    let s_ap = keys::derive_secret(&master, b"s ap traffic", &hash(&t)).unwrap();
    let mut out = c.pending_tx().to_vec();
    c.consume_tx(out.len());
    assert_eq!(out[0], record::APPLICATION_DATA);
    let (ty, n) = read.open(&mut out).unwrap();
    assert_eq!(ty, record::HANDSHAKE);
    let mut body = &out[HEADER_LEN..HEADER_LEN + n];
    if f.certificate_request
        || scripted
            .as_ref()
            .is_some_and(|s| s.contains(&msg::CERTIFICATE_REQUEST))
    {
        let empty = msg_with(msg::CERTIFICATE, &[0, 0, 0, 0]);
        assert_eq!(&body[..empty.len()], &empty[..]);
        t.update(&empty);
        body = &body[empty.len()..];
    }
    assert_eq!(&body[..4], &[msg::FINISHED, 0, 0, 32]);
    keys::finished_check(&c_hs, &hash(&t), &body[4..]).unwrap();
    let server = Server {
        read: Protector::new(&keys::traffic_keys(&c_ap).unwrap()),
        write: Protector::new(&keys::traffic_keys(&s_ap).unwrap()),
        client_ap: c_ap,
        server_ap: s_ap,
    };
    (c, Ok(Some(server)))
}

#[cfg(feature = "pin")]
fn expect_failure(f: Faults, want: Error, alert: u8) {
    let id = identity();
    let mut run = Run::new();
    let (c, r) = handshake(&mut run, &id, pinned(id.pin), f);
    assert_eq!(r.err(), Some(want));
    assert_eq!(c.state(), State::Failed);
    // The alert is the last record queued: plaintext before the handshake
    // keys, protected (length 2 + 1 + 16) after them.
    let tx = c.pending_tx();
    if tx.first() == Some(&record::ALERT) {
        assert_eq!(tx, &[21, 3, 3, 0, 2, 2, alert]);
    } else {
        assert_eq!(&tx[tx.len() - 24..tx.len() - 19], &[23, 3, 3, 0, 19]);
    }
}

#[cfg(feature = "pin")]
#[test]
fn full_handshake_and_application_data() {
    let id = identity();
    for f in [
        Faults::default(),
        Faults {
            ccs: true,
            ..Faults::default()
        },
        Faults {
            fragment: true,
            ..Faults::default()
        },
        Faults {
            certificate_request: true,
            ..Faults::default()
        },
    ] {
        let mut run = Run::new();
        let (mut c, r) = handshake(&mut run, &id, pinned(id.pin), f);
        let mut s = r.unwrap().unwrap();
        // Server → client.
        let rec = sealed(&mut s.write, record::APPLICATION_DATA, b"hello client");
        assert_eq!(c.receive(&rec), rec.len());
        let mut buf = [0u8; 64];
        assert_eq!(c.read(&mut buf), Ok(12));
        assert_eq!(&buf[..12], b"hello client");
        assert_eq!(c.read(&mut buf), Ok(0));
        // Client → server.
        assert_eq!(c.write(b"hello server"), Ok(12));
        let mut out = c.pending_tx().to_vec();
        c.consume_tx(out.len());
        assert_eq!(s.read.open(&mut out), Ok((record::APPLICATION_DATA, 12)));
        assert_eq!(&out[HEADER_LEN..HEADER_LEN + 12], b"hello server");
    }
}

#[cfg(feature = "pin")]
#[test]
fn key_update_requested_is_answered_under_the_old_key() {
    let id = identity();
    let mut run = Run::new();
    let (mut c, r) = handshake(&mut run, &id, pinned(id.pin), Faults::default());
    let mut s = r.unwrap().unwrap();
    let rec = sealed(
        &mut s.write,
        record::HANDSHAKE,
        &[msg::KEY_UPDATE, 0, 0, 1, 1],
    );
    let next_s = keys::update_secret(&s.server_ap).unwrap();
    s.write = Protector::new(&keys::traffic_keys(&next_s).unwrap());
    c.receive(&rec);
    c.process().unwrap();
    // The answer arrives under the client's old key, then data under the new.
    let mut out = c.pending_tx().to_vec();
    c.consume_tx(out.len());
    assert_eq!(s.read.open(&mut out), Ok((record::HANDSHAKE, 5)));
    assert_eq!(
        &out[HEADER_LEN..HEADER_LEN + 5],
        &[msg::KEY_UPDATE, 0, 0, 1, 0]
    );
    let next_c = keys::update_secret(&s.client_ap).unwrap();
    s.read = Protector::new(&keys::traffic_keys(&next_c).unwrap());
    c.write(b"x").unwrap();
    let mut out = c.pending_tx().to_vec();
    assert_eq!(s.read.open(&mut out), Ok((record::APPLICATION_DATA, 1)));
    let rec = sealed(&mut s.write, record::APPLICATION_DATA, b"y");
    c.receive(&rec);
    let mut buf = [0u8; 4];
    assert_eq!(c.read(&mut buf), Ok(1));
}

#[cfg(feature = "pin")]
#[test]
fn close_notify_ends_reading_after_data() {
    let id = identity();
    let mut run = Run::new();
    let (mut c, r) = handshake(&mut run, &id, pinned(id.pin), Faults::default());
    let mut s = r.unwrap().unwrap();
    let mut wire = sealed(&mut s.write, record::APPLICATION_DATA, b"bye");
    wire.extend_from_slice(&sealed(&mut s.write, record::ALERT, &[1, 0]));
    c.receive(&wire);
    let mut buf = [0u8; 8];
    assert_eq!(c.read(&mut buf), Ok(3));
    assert_eq!(c.read(&mut buf), Err(Error::Closed));
    // Data after close_notify is a protocol violation.
    let rec = sealed(&mut s.write, record::APPLICATION_DATA, b"late");
    c.receive(&rec);
    assert_eq!(c.read(&mut buf), Err(Error::UnexpectedMessage));
}

#[cfg(feature = "pin")]
#[test]
fn unsolicited_post_handshake_certificate_request_is_rejected() {
    let id = identity();
    let mut run = Run::new();
    let (mut c, r) = handshake(&mut run, &id, pinned(id.pin), Faults::default());
    let mut s = r.unwrap().unwrap();
    let rec = sealed(
        &mut s.write,
        record::HANDSHAKE,
        &msg_with(msg::CERTIFICATE_REQUEST, &[1, 7, 0, 0]),
    );
    c.receive(&rec);
    assert_eq!(c.process(), Err(Error::UnexpectedMessage));
}

#[cfg(feature = "pin")]
#[test]
fn bad_certificate_verify_signature() {
    expect_failure(
        Faults {
            bad_signature: true,
            ..Faults::default()
        },
        Error::DecryptError,
        51,
    );
}

#[cfg(feature = "pin")]
#[test]
fn bad_server_finished() {
    expect_failure(
        Faults {
            bad_finished: true,
            ..Faults::default()
        },
        Error::DecryptError,
        51,
    );
}

#[cfg(feature = "pin")]
#[test]
fn certificate_verify_without_certificate() {
    expect_failure(
        Faults {
            skip_certificate: true,
            ..Faults::default()
        },
        Error::UnexpectedMessage,
        10,
    );
}

#[cfg(feature = "pin")]
#[test]
fn unoffered_encrypted_extension() {
    expect_failure(
        Faults {
            extra_ee_extension: true,
            ..Faults::default()
        },
        Error::UnsupportedExtension,
        110,
    );
}

#[cfg(feature = "pin")]
#[test]
fn hello_retry_request_fails_with_plaintext_alert() {
    expect_failure(
        Faults {
            hrr: true,
            ..Faults::default()
        },
        Error::HandshakeFailure,
        40,
    );
}

#[cfg(feature = "pin")]
#[test]
fn handshake_data_must_not_span_key_changes() {
    expect_failure(
        Faults {
            sh_trailing_plaintext: true,
            ..Faults::default()
        },
        Error::UnexpectedMessage,
        10,
    );
    expect_failure(
        Faults {
            ticket_in_finished_record: true,
            ..Faults::default()
        },
        Error::UnexpectedMessage,
        10,
    );
}

#[cfg(feature = "pin")]
#[test]
fn application_data_before_finished() {
    expect_failure(
        Faults {
            app_data_before_finished: true,
            ..Faults::default()
        },
        Error::UnexpectedMessage,
        10,
    );
}

#[cfg(feature = "pin")]
#[test]
fn pin_mismatch() {
    let id = identity();
    let mut run = Run::new();
    let (c, r) = handshake(&mut run, &id, pinned([0; 32]), Faults::default());
    assert_eq!(r.err(), Some(Error::PinMismatch));
    assert_eq!(c.state(), State::Failed);
}

#[cfg(all(feature = "pin", feature = "record-limit"))]
#[test]
fn config_and_api_misuse() {
    let mut run = Run::new();
    let pins = [[0u8; 32]];
    let bad = |name: Option<&str>, pins: &[[u8; 32]], rsl: Option<u16>, tx: usize| {
        let mut rx = std::vec![0u8; rsl.map_or(MAX_RECORD, |l| usize::from(l) + 21)];
        let mut txb = std::vec![0u8; tx];
        let mut hs = [0u8; 8];
        Client::new(
            Config {
                server_name: name,
                trust: Trust::Pinned(pins),
                record_size_limit: rsl,
            },
            Buffers {
                rx: &mut rx,
                tx: &mut txb,
                handshake: &mut hs,
            },
        )
        .err()
    };
    assert_eq!(
        bad(Some("192.0.2.1"), &pins, None, MIN_TX),
        Some(Error::Config)
    );
    assert_eq!(bad(Some("::1"), &pins, None, MIN_TX), Some(Error::Config));
    assert_eq!(bad(Some(""), &pins, None, MIN_TX), Some(Error::Config));
    assert_eq!(bad(None, &[], None, MIN_TX), Some(Error::Config));
    assert_eq!(bad(None, &pins, Some(63), MIN_TX), Some(Error::Config));
    assert_eq!(bad(None, &pins, Some(16_386), MIN_TX), Some(Error::Config));
    assert_eq!(bad(None, &pins, None, MIN_TX - 1), Some(Error::Config));
    assert_eq!(bad(Some("device.local"), &pins, Some(64), MIN_TX), None);
    // The receive buffer must hold the largest record allowed by the offer.
    let small = |rx: usize, rsl: Option<u16>| {
        let mut rxb = std::vec![0u8; rx];
        let (mut txb, mut hs) = (std::vec![0u8; MIN_TX], [0u8; 8]);
        Client::new(
            Config {
                server_name: None,
                trust: Trust::Pinned(&pins),
                record_size_limit: rsl,
            },
            Buffers {
                rx: &mut rxb,
                tx: &mut txb,
                handshake: &mut hs,
            },
        )
        .err()
    };
    assert_eq!(small(MAX_RECORD - 1, None), Some(Error::Config));
    assert_eq!(small(1045, Some(1025)), Some(Error::Config));
    assert_eq!(small(1046, Some(1025)), None);
    let cfg = Config {
        server_name: None,
        trust: Trust::Pinned(&pins),
        #[cfg(feature = "record-limit")]
        record_size_limit: None,
    };
    let mut c = Client::new(
        cfg,
        Buffers {
            rx: &mut run.rx,
            tx: &mut run.tx,
            handshake: &mut run.hs,
        },
    )
    .unwrap();
    assert_eq!(c.write(b"x"), Err(Error::InvalidState));
    assert_eq!(c.close(), Err(Error::InvalidState));
    let mut rng = littlecore_rng::test::DeterministicRng::from_seed(1);
    c.start_with_test_rng(&mut rng).unwrap();
    assert_eq!(c.start_with_test_rng(&mut rng), Err(Error::InvalidState));
}

#[cfg(feature = "webpki")]
mod webpki {
    use super::*;
    use crate::testcert::{Spec, key, unix};
    use crate::{TrustAnchor, TrustedTime, WebPki};

    const HOST: &str = "device.example.com";

    fn chain_identity() -> (Identity, Vec<u8>) {
        let (rk, ik) = (key(1), key(2));
        let root = Spec::ca("root", "root").build(&rk, &rk);
        let inter = Spec::ca("inter", "root").build(&ik, &rk);
        let leaf_key = key(3);
        let leaf = Spec::leaf("inter", HOST).build(&leaf_key, &ik);
        (
            Identity {
                cert: leaf,
                extra: std::vec![inter],
                key: leaf_key,
                pin: [0; 32],
            },
            root,
        )
    }

    fn trust(root: &[u8], host: &'static str) -> (Option<&'static str>, Trust<'static>) {
        let root: &'static [u8] = std::boxed::Box::leak(root.to_vec().into_boxed_slice());
        let anchors =
            std::boxed::Box::leak(std::boxed::Box::new(
                [TrustAnchor::from_cert(root).unwrap()],
            ));
        (
            Some(host),
            Trust::WebPki(WebPki {
                anchors,
                time: TrustedTime::from_unix_seconds(unix(2026, 6, 1)),
            }),
        )
    }

    #[test]
    fn handshake_with_webpki_chain() {
        let (id, root) = chain_identity();
        let mut run = Run::new();
        let (mut c, r) = handshake(&mut run, &id, trust(&root, HOST), Faults::default());
        let mut s = r.unwrap().unwrap();
        let rec = sealed(&mut s.write, record::APPLICATION_DATA, b"ok");
        c.receive(&rec);
        let mut buf = [0u8; 4];
        assert_eq!(c.read(&mut buf), Ok(2));
    }

    #[test]
    fn webpki_failure_has_no_pin_fallback() {
        let (id, root) = chain_identity();
        let mut run = Run::new();
        let (c, r) = handshake(
            &mut run,
            &id,
            trust(&root, "other.example.com"),
            Faults::default(),
        );
        assert_eq!(r.err(), Some(Error::NameMismatch));
        assert_eq!(c.state(), State::Failed);
        assert_eq!(c.live_secrets(), 0);
        assert!(c.rx.iter().all(|&b| b == 0));
        // The encrypted alert is queued (bad_certificate).
        assert!(!c.pending_tx().is_empty());
        let mut run = Run::new();
        let (_, r) = handshake(&mut run, &id, trust(&id.cert, HOST), Faults::default());
        assert_eq!(r.err(), Some(Error::UnknownCa));
    }

    #[test]
    fn webpki_requires_server_name_and_anchor() {
        let (_, root) = chain_identity();
        let (_, t) = trust(&root, HOST);
        let mut run = Run::new();
        let cfg = Config {
            server_name: None,
            trust: t,
            #[cfg(feature = "record-limit")]
            record_size_limit: None,
        };
        assert_eq!(
            Client::new(
                cfg,
                Buffers {
                    rx: &mut run.rx,
                    tx: &mut run.tx,
                    handshake: &mut run.hs
                }
            )
            .err(),
            Some(Error::Config)
        );
        let empty = Trust::WebPki(WebPki {
            anchors: &[],
            time: TrustedTime::from_unix_seconds(0),
        });
        let cfg = Config {
            server_name: Some(HOST),
            trust: empty,
            #[cfg(feature = "record-limit")]
            record_size_limit: None,
        };
        assert_eq!(
            Client::new(
                cfg,
                Buffers {
                    rx: &mut run.rx,
                    tx: &mut run.tx,
                    handshake: &mut run.hs
                }
            )
            .err(),
            Some(Error::Config)
        );
    }
}

#[test]
fn shift_zeroes_vacated_bytes() {
    let mut b = *b"abcdefgh";
    assert_eq!(shift(&mut b, 3, 6), 3);
    assert_eq!(&b, b"def\0\0\0gh");
}

#[cfg(feature = "pin")]
#[test]
fn failure_wipes_secrets_and_plaintext() {
    let id = identity();
    let mut run = Run::new();
    let (c, r) = handshake(
        &mut run,
        &id,
        pinned(id.pin),
        Faults {
            bad_finished: true,
            ..Faults::default()
        },
    );
    assert_eq!(r.err(), Some(Error::DecryptError));
    assert_eq!(c.live_secrets(), 0);
    assert!(c.rx.iter().all(|&b| b == 0));
    assert!(c.hs.iter().all(|&b| b == 0));
}

#[cfg(feature = "pin")]
#[test]
fn drop_wipes_caller_buffers() {
    let id = identity();
    let mut run = Run::new();
    {
        let (mut c, r) = handshake(&mut run, &id, pinned(id.pin), Faults::default());
        let mut s = r.unwrap().unwrap();
        assert!(c.live_secrets() > 0);
        let rec = sealed(&mut s.write, record::APPLICATION_DATA, b"secret payload");
        c.receive(&rec);
        let mut buf = [0u8; 4];
        assert_eq!(c.read(&mut buf), Ok(4));
        // The rest of the record is still buffered.
        assert!(c.rx.windows(4).any(|w| w == b"payl"));
    }
    assert!(run.rx.iter().all(|&b| b == 0));
    assert!(run.hs.iter().all(|&b| b == 0));
}

struct FailingRng;
impl littlecore_rng::Randomness for FailingRng {
    fn try_fill(&mut self, _: &mut [u8]) -> Result<(), littlecore_rng::RngError> {
        Err(littlecore_rng::RngError::HealthTestFailed)
    }
}

#[cfg(feature = "pin")]
#[test]
fn rng_failure_aborts_before_any_output() {
    let mut run = Run::new();
    let pins = [[0u8; 32]];
    let cfg = Config {
        server_name: Some("device.local"),
        trust: Trust::Pinned(&pins),
        #[cfg(feature = "record-limit")]
        record_size_limit: None,
    };
    let mut c = Client::new(
        cfg,
        Buffers {
            rx: &mut run.rx,
            tx: &mut run.tx,
            handshake: &mut run.hs,
        },
    )
    .unwrap();
    assert_eq!(
        c.start_with(&mut FailingRng),
        Err(Error::Rng(littlecore_rng::RngError::HealthTestFailed))
    );
    assert_eq!(c.state(), State::Failed);
    // No ClientHello; the internal_error alert is all there is to send.
    assert_eq!(c.pending_tx(), &[21, 3, 3, 0, 2, 2, 80]);
    assert_eq!(c.live_secrets(), 0);
}

#[cfg(feature = "pin")]
#[test]
fn handshake_buffer_too_small_for_certificate() {
    let id = identity();
    let mut run = Run::new();
    run.hs = std::vec![0; 256];
    let (c, r) = handshake(&mut run, &id, pinned(id.pin), Faults::default());
    assert_eq!(r.err(), Some(Error::BufferTooSmall));
    assert_eq!(c.state(), State::Failed);
}

#[cfg(feature = "pin")]
#[test]
fn small_transmit_buffer_accepts_partial_writes() {
    let id = identity();
    let mut run = Run::new();
    run.tx = std::vec![0; MIN_TX];
    let (mut c, r) = handshake(&mut run, &id, pinned(id.pin), Faults::default());
    let mut s = r.unwrap().unwrap();
    let data = [7u8; 2000];
    let n = c.write(&data).unwrap();
    assert!(n > 0 && n < data.len());
    assert_eq!(c.write(&data[n..]), Ok(0));
    let mut out = c.pending_tx().to_vec();
    c.consume_tx(out.len());
    assert_eq!(
        s.read.open(&mut out).map(|(t, _)| t),
        Ok(record::APPLICATION_DATA)
    );
    assert!(c.write(&data[n..]).unwrap() > 0);
}

/// After the handshake, transport EOF without close_notify is a truncation
/// attack, not end of data (RFC 8446 §6.1); with close_notify it is a clean
/// end.
#[cfg(all(feature = "stream", feature = "pin"))]
mod stream_eof {
    use super::*;
    use crate::stream::{StreamError, TlsStream};
    use littlecore_net::io::{IoError, NbStream};

    struct Eof(Vec<u8>);
    impl NbStream for Eof {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
            if self.0.is_empty() {
                return Err(IoError::Finished);
            }
            let n = buf.len().min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0.drain(..n);
            Ok(n)
        }
        fn write(&mut self, data: &[u8]) -> Result<usize, IoError> {
            Ok(data.len())
        }
        fn close(&mut self) {}
    }

    #[test]
    fn eof_without_close_notify_after_handshake_is_truncation() {
        let id = identity();
        let mut run = Run::new();
        let (c, r) = handshake(&mut run, &id, pinned(id.pin), Faults::default());
        let mut srv = r.unwrap().unwrap();
        let data = sealed(&mut srv.write, record::APPLICATION_DATA, b"partial");
        let mut s = TlsStream::new(c, Eof(data), 1_000);
        let mut buf = [0u8; 16];
        assert_eq!(s.read(&mut buf), Ok(7));
        assert_eq!(s.read(&mut buf), Err(IoError::Reset));
        assert_eq!(s.error(), Some(StreamError::Truncated));
    }

    #[test]
    fn eof_after_close_notify_is_clean() {
        let id = identity();
        let mut run = Run::new();
        let (c, r) = handshake(&mut run, &id, pinned(id.pin), Faults::default());
        let mut srv = r.unwrap().unwrap();
        let mut data = sealed(&mut srv.write, record::APPLICATION_DATA, b"all");
        data.extend(sealed(&mut srv.write, record::ALERT, &[1, 0]));
        let mut s = TlsStream::new(c, Eof(data), 1_000);
        let mut buf = [0u8; 16];
        assert_eq!(s.read(&mut buf), Ok(3));
        assert_eq!(s.read(&mut buf), Err(IoError::Finished));
        assert_eq!(s.error(), None);
    }
}

// ---- LN5: returning the handshake buffer -----------------------------------

fn nst(nonce: &[u8], ticket: &[u8], ext: &[u8]) -> Vec<u8> {
    let mut b = std::vec![0, 0, 0x0e, 0x10, 1, 2, 3, 4, nonce.len() as u8];
    b.extend_from_slice(nonce);
    b.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
    b.extend_from_slice(ticket);
    b.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    b.extend_from_slice(ext);
    msg_with(msg::NEW_SESSION_TICKET, &b)
}

#[cfg(feature = "pin")]
#[test]
fn release_handshake_returns_zeroed_buffer_and_keeps_the_rules() {
    let id = identity();
    let mut run = Run::new();
    let (mut c, r) = handshake(&mut run, &id, pinned(id.pin), Faults::default());
    let mut s = r.unwrap().unwrap();
    // A ticket handled through the buffer before the release.
    let rec = sealed(&mut s.write, record::HANDSHAKE, &nst(&[1], &[2; 100], &[]));
    c.receive(&rec);
    c.process().unwrap();
    assert!(!c.handshake_released());
    let buf = c.release_handshake().unwrap();
    assert_eq!(buf.len(), 4096);
    assert!(buf.iter().all(|&b| b == 0));
    buf.fill(0xa5); // the caller owns it now
    assert!(c.handshake_released());
    assert_eq!(c.release_handshake().err(), Some(Error::InvalidState));
    assert_eq!(c.state(), State::Established);

    // A large ticket (bigger than any reassembly buffer the client still
    // has) split across three records, then a requested KeyUpdate.
    let ticket = nst(&[9; 32], &[7; 3000], &[0, 42, 0, 4, 0, 0, 0x40, 0]);
    let third = ticket.len() / 3;
    for part in [&ticket[..third], &ticket[third..2 * third], &ticket[2 * third..]] {
        let rec = sealed(&mut s.write, record::HANDSHAKE, part);
        c.receive(&rec);
        c.process().unwrap();
    }
    let rec = sealed(&mut s.write, record::HANDSHAKE, &[msg::KEY_UPDATE, 0, 0, 1, 1]);
    let next_s = keys::update_secret(&s.server_ap).unwrap();
    s.write = Protector::new(&keys::traffic_keys(&next_s).unwrap());
    c.receive(&rec);
    c.process().unwrap();
    let mut out = c.pending_tx().to_vec();
    c.consume_tx(out.len());
    assert_eq!(s.read.open(&mut out), Ok((record::HANDSHAKE, 5)));
    let rec = sealed(&mut s.write, record::APPLICATION_DATA, b"after");
    c.receive(&rec);
    let mut got = [0u8; 8];
    assert_eq!(c.read(&mut got), Ok(5));
    assert_eq!(&got[..5], b"after");
    // The caller's use of the returned buffer is untouched.
    assert!(buf.iter().all(|&b| b == 0xa5));
}

#[cfg(feature = "pin")]
#[test]
fn release_handshake_before_established_is_not_fatal() {
    let id = identity();
    let mut run = Run::new();
    let cfg = Config {
        server_name: Some("device.local"),
        trust: pinned(id.pin).1,
        #[cfg(feature = "record-limit")]
        record_size_limit: None,
    };
    let mut c = Client::new(
        cfg,
        Buffers {
            rx: &mut run.rx,
            tx: &mut run.tx,
            handshake: &mut run.hs,
        },
    )
    .unwrap();
    assert_eq!(c.release_handshake().err(), Some(Error::InvalidState));
    assert_eq!(c.state(), State::Start);
    c.start_with_test_rng(&mut littlecore_rng::test::DeterministicRng::from_seed(9))
        .unwrap();
    assert_eq!(c.release_handshake().err(), Some(Error::InvalidState));
    assert_eq!(c.state(), State::WaitServerHello);
}

#[cfg(feature = "pin")]
#[test]
fn partial_ticket_is_carried_over_on_release() {
    for corrupt in [false, true] {
        let id = identity();
        let mut run = Run::new();
        let (mut c, r) = handshake(&mut run, &id, pinned(id.pin), Faults::default());
        let mut s = r.unwrap().unwrap();
        let mut ticket = nst(&[1, 2], &[3; 40], &[]);
        if corrupt {
            // Extensions length one past the end of the message.
            let n = ticket.len();
            ticket[n - 1] = 1;
        }
        let rec = sealed(&mut s.write, record::HANDSHAKE, &ticket[..20]);
        c.receive(&rec);
        c.process().unwrap();
        assert_eq!(c.hs_len, 20);
        // The partial ticket was in the buffer: it comes back wiped (bytes
        // already handled are wiped when the buffer shifts, so this is the
        // case the wipe on release exists for).
        let freed = c.release_handshake().unwrap();
        assert!(freed.iter().all(|&b| b == 0), "released buffer not wiped");
        let rec = sealed(&mut s.write, record::HANDSHAKE, &ticket[20..]);
        c.receive(&rec);
        if corrupt {
            assert_eq!(c.process(), Err(Error::Decode));
            assert_eq!(c.state(), State::Failed);
        } else {
            c.process().unwrap();
            // Application data inside a pending handshake message is refused
            // in both modes; here the ticket is complete, so data flows.
            let rec = sealed(&mut s.write, record::APPLICATION_DATA, b"ok");
            c.receive(&rec);
            let mut got = [0u8; 4];
            assert_eq!(c.read(&mut got), Ok(2));
        }
    }
}

#[cfg(feature = "pin")]
#[test]
fn application_data_inside_a_pending_post_handshake_message_is_refused() {
    let id = identity();
    let mut run = Run::new();
    let (mut c, r) = handshake(&mut run, &id, pinned(id.pin), Faults::default());
    let mut s = r.unwrap().unwrap();
    c.release_handshake().unwrap();
    let ticket = nst(&[], &[5; 10], &[]);
    let mut wire = sealed(&mut s.write, record::HANDSHAKE, &ticket[..6]);
    wire.extend_from_slice(&sealed(&mut s.write, record::APPLICATION_DATA, b"x"));
    c.receive(&wire);
    let mut got = [0u8; 4];
    assert_eq!(c.read(&mut got), Err(Error::UnexpectedMessage));
}

/// Differential: the same post-handshake records to a client that keeps
/// its handshake buffer and to one that released it. Valid and mutated
/// NewSessionTickets and KeyUpdates, split at random record boundaries.
/// Outcomes must agree; the streaming client may only fail *earlier*
/// (while the buffered one still waits for the rest of a message that
/// would fail on completion).
#[cfg(feature = "pin")]
#[test]
fn released_and_buffered_post_handshake_agree() {
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u32 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) as u32
        }
        fn below(&mut self, n: u32) -> u32 {
            self.next() % n.max(1)
        }
    }
    let id = identity();
    let mut rng = Lcg(0x1d5);
    let (mut early, mut same, mut keyupdates) = (0, 0, 0);
    // 250 cases by default; LCN_POST_CASES=N for a longer run (evidence).
    let cases: u32 = std::env::var("LCN_POST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(250);
    for case in 0..cases {
        // Messages.
        let mut stream = Vec::new();
        for _ in 0..1 + rng.below(3) {
            let m = match rng.below(6) {
                0 => std::vec![msg::KEY_UPDATE, 0, 0, 1, rng.below(3) as u8],
                1 => msg_with(rng.below(30) as u8, &[0; 3]),
                _ => {
                    let nonce = std::vec![1u8; rng.below(12) as usize];
                    let ticket = std::vec![2u8; rng.below(60) as usize];
                    let ext = std::vec![3u8; rng.below(9) as usize];
                    nst(&nonce, &ticket, &ext)
                }
            };
            stream.extend_from_slice(&m);
        }
        // Mutations: flip a byte, or truncate.
        if rng.below(2) == 0 && !stream.is_empty() {
            let at = rng.below(stream.len() as u32) as usize;
            stream[at] ^= 1 << rng.below(8);
        }
        if rng.below(5) == 0 {
            let keep = rng.below(stream.len() as u32 + 1) as usize;
            stream.truncate(keep);
        }
        // Record boundaries.
        let mut cuts = Vec::new();
        let mut at = 0;
        while at < stream.len() {
            let n = 1 + rng.below(24) as usize;
            cuts.push(at..(at + n).min(stream.len()));
            at += n;
        }

        let mut outcome = Vec::new();
        for release in [false, true] {
            let mut run = Run::new();
            let (mut c, r) = handshake(&mut run, &id, pinned(id.pin), Faults::default());
            let mut s = r.unwrap().unwrap();
            if release {
                c.release_handshake().unwrap();
            }
            let mut res = Ok(());
            for cut in &cuts {
                let rec = sealed(&mut s.write, record::HANDSHAKE, &stream[cut.clone()]);
                c.receive(&rec);
                res = c.process();
                if res.is_err() {
                    break;
                }
            }
            let tx = c.pending_tx().to_vec();
            outcome.push((res, c.state(), tx, c.hs_len != 0 || !c.post.is_idle()));
        }
        let (b, st) = (&outcome[0], &outcome[1]);
        if b.0 == st.0 {
            assert_eq!(b.1, st.1, "case {case}");
            assert_eq!(b.2, st.2, "case {case}: queued output differs");
            same += 1;
            if !b.2.is_empty() && b.0.is_ok() {
                keyupdates += 1;
            }
        } else {
            // Allowed differences: streaming failed while the buffered
            // client still waits on an incomplete message, or the buffered
            // client ran out of reassembly space (a capacity limit the
            // streaming client does not have) where streaming found the
            // protocol error.
            let waiting = b.0.is_ok() && b.3;
            let capacity = b.0 == Err(Error::BufferTooSmall);
            let st_ok = st.0.is_err() || (capacity && st.3);
            assert!((waiting || capacity) && st_ok, "case {case}: {:?} vs {:?}", b.0, st.0);
            assert_ne!(st.0, Err(Error::BufferTooSmall), "case {case}");
            early += 1;
        }
    }
    std::eprintln!("post-handshake differential: cases {cases}, identical {same}, with KeyUpdate output {keyupdates}, streaming failed earlier {early}");
    assert!(same * 10 > cases * 6 && keyupdates > 0, "coverage: same {same}, keyupdates {keyupdates}, early {early}");
}

/// LN5: CertificateVerify is checked from `process`, after the record that
/// carried it; a bad signature must still stop everything behind it in the
/// same record (here the server Finished): nothing but the alert is queued
/// and no secret survives.
#[cfg(feature = "pin")]
#[test]
fn deferred_certificate_verify_stops_the_rest_of_the_flight() {
    for fragment in [false, true] {
        let id = identity();
        let mut run = Run::new();
        let f = Faults { bad_signature: true, fragment, ..Faults::default() };
        let (c, r) = handshake(&mut run, &id, pinned(id.pin), f);
        assert_eq!(r.err(), Some(Error::DecryptError));
        assert_eq!(c.state(), State::Failed);
        assert_eq!(c.pending_tx().len(), 24, "only the protected alert, no client Finished");
        assert_eq!(c.live_secrets(), 0);
    }
}

/// LN5 (P7): the client's handshake state machine against a model. Every
/// encrypted flight of up to four messages from {EE, CR, Certificate,
/// CertificateVerify, Finished, NewSessionTicket, KeyUpdate}, plus every
/// five- and six-message flight that starts on a valid path, in one record
/// and split across two. Model: the flight completes the handshake iff it is
/// EE [CR] Certificate CertificateVerify Finished and nothing follows
/// Finished in its record; a strict prefix of that waits; anything else
/// fails (as does an empty Handshake record), with only the alert queued (no Finished of ours), no secrets left
/// and the client in `Failed`.
#[cfg(feature = "pin")]
#[test]
fn handshake_state_machine_matches_the_model() {
    use msg::{CERTIFICATE as CT, CERTIFICATE_REQUEST as CR, CERTIFICATE_VERIFY as CV, ENCRYPTED_EXTENSIONS as EE, FINISHED as FIN, KEY_UPDATE as KU, NEW_SESSION_TICKET as NST};
    const ALPHABET: [u8; 7] = [EE, CR, CT, CV, FIN, NST, KU];
    let valid: [&[u8]; 2] = [&[EE, CT, CV, FIN], &[EE, CR, CT, CV, FIN]];
    let mut flights: Vec<Vec<u8>> = std::vec![Vec::new()];
    let mut frontier: Vec<Vec<u8>> = std::vec![Vec::new()];
    for len in 1..=6 {
        let mut next = Vec::new();
        for s in &frontier {
            for &m in &ALPHABET {
                let mut v = s.clone();
                v.push(m);
                let on_path = v.starts_with(&[EE, CT, CV]) || v.starts_with(&[EE, CR, CT]);
                if len <= 4 || on_path {
                    next.push(v);
                }
            }
        }
        flights.extend(next.iter().cloned());
        frontier = next;
    }
    let id = identity();
    let (mut established, mut waiting, mut failed) = (0, 0, 0);
    for flight in &flights {
        let want = if valid.contains(&flight.as_slice()) {
            0
        } else if !flight.is_empty() && valid.iter().any(|v| v.starts_with(flight)) {
            // (An empty Handshake record is itself an error, RFC 8446 §5.1.)
            1
        } else {
            2
        };
        for fragment in [false, true] {
            if fragment && flight.len() < 2 {
                continue;
            }
            let mut s = [0u8; 6];
            s[..flight.len()].copy_from_slice(flight);
            let f = Faults { script: Some((s, flight.len())), fragment, ..Faults::default() };
            let mut run = Run::new();
            let (c, r) = handshake(&mut run, &id, pinned(id.pin), f);
            let got = match (&r, c.state()) {
                (Ok(Some(_)), State::Established) => 0,
                (Ok(None), st) if st != State::Failed && st != State::Established => 1,
                (Err(_), State::Failed) => 2,
                _ => 9,
            };
            assert_eq!(got, want, "flight {flight:?} fragment {fragment}: {:?} {:?}", r.as_ref().err(), c.state());
            match got {
                0 => established += 1,
                1 => waiting += 1,
                _ => {
                    failed += 1;
                    let tx = c.pending_tx();
                    // Only the protected alert (2 + 1 + 16 + header).
                    assert_eq!(tx.len(), 24, "flight {flight:?}: queued {}", tx.len());
                    assert_eq!(c.live_secrets(), 0, "flight {flight:?}");
                }
            }
        }
    }
    std::println!("model: {} flights, established {established}, waiting {waiting}, failed {failed}", flights.len());
    assert_eq!(established, 4);
}

/// The streaming post-handshake checker refuses an empty ticket even when
/// the message ends right after it, and fails a field that runs past the
/// end of its message as soon as its length is read (not when the rest of
/// the message arrives, which may be never).
#[test]
fn streaming_post_handshake_checker_fails_early() {
    // lifetime, age_add, empty nonce, empty ticket, message ends.
    let empty = msg_with(msg::NEW_SESSION_TICKET, &[0, 0, 0x0e, 0x10, 1, 2, 3, 4, 0, 0, 0]);
    let mut p = PostHandshake::new();
    assert_eq!(p.feed(&empty), Err(Error::Decode));
    // The buffered path agrees.
    assert_eq!(msg::new_session_ticket(&empty[4..]), Err(Error::Decode));

    // A 1,000-byte ticket declared inside a 20-byte message: only the
    // first 13 bytes of the body arrive.
    let mut body = std::vec![0, 0, 0x0e, 0x10, 1, 2, 3, 4, 0, 0x03, 0xe8];
    body.resize(20, 7);
    let long = msg_with(msg::NEW_SESSION_TICKET, &body);
    let mut p = PostHandshake::new();
    assert_eq!(p.feed(&long[..4 + 11]), Err(Error::Decode));
}
