//! Key-schedule vectors from rustls 0.21.12, `src/tls13/key_schedule.rs`,
//! `test_vectors` ("generated with OpenSSL"; Apache-2.0 OR ISC OR MIT; file
//! SHA-256 484eeb0dcccbb38bd35afdd4bf362ec620984764c5e628c064ad1dcd69bee078).
//! The vectors are for a SHA-256 suite with no PSK and 16-byte keys, which is
//! exactly TLS_AES_128_GCM_SHA256's schedule. Extracted mechanically.

use super::*;

fn h(s: &str) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (i, o) in out.iter_mut().enumerate().take(s.len() / 2) {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn h32(s: &str) -> [u8; 32] {
    h(s)[..32].try_into().unwrap()
}

const HS_START_HASH: &str = "ec147a06dea3c8846c02b2238e41bddc9d89f9aea17b5efd4d7482af75881c0a";
const HS_FULL_HASH: &str = "751a3d4a14dfabeb68e92ca5918e2408b9bcb0748982ec9c3230ac30bbeb23e2";
const ECDHE_SECRET: &str = "e7b8fef8903b520cb9a18971b69dd45dca53ce2f12bf3bef9315e31271df4b40";
const CLIENT_HTS: &str = "617b35076b9d0e08cf731d94a86614784109ef255551921dd46e040135cf46ab";
const CLIENT_HTS_KEY: &str = "62d0dd00f69619d3b8193ab4a09585a7";
const CLIENT_HTS_IV: &str = "fff75df5ad35d5cb3c53f3a9";
const SERVER_HTS: &str = "fcf7dfe64fa2c04f6235387f434e01422336d9c039de6847a0b9ddcf29a88759";
const SERVER_HTS_KEY: &str = "0467f316a805b8c497ee67047bbcbc54";
const SERVER_HTS_IV: &str = "de83a73e9d814b04c48b7809";
const CLIENT_ATS: &str = "c14a6d7976d8102b5a0c9951493fee87dcaff82c24cab214e8be71a8206dbda5";
const CLIENT_ATS_KEY: &str = "cc9f5f980b5f10306cbad7be98d7572e";
const CLIENT_ATS_IV: &str = "b80929e8d02c70f61162ed6b";
const SERVER_ATS: &str = "2c907738d3f83702d1e4598f4848531d9f9365491b9f7f52c822290d4c232192";
const SERVER_ATS_KEY: &str = "0cb29562d8d88f48b02cbfbed7e62bb3";
const SERVER_ATS_IV: &str = "0db28f988586a1b7e4d5c69c";

fn check(secret: &Secret, want: &str, key: &str, iv: &str) {
    assert_eq!(secret.0, h32(want));
    let k = traffic_keys(secret).unwrap();
    assert_eq!(k.key[..], h(key)[..16]);
    assert_eq!(k.iv[..], h(iv)[..12]);
}

#[test]
fn rustls_openssl_vectors() {
    let hs = handshake_secret(&h32(ECDHE_SECRET)).unwrap();
    let start = h32(HS_START_HASH);
    check(
        &derive_secret(&hs, b"c hs traffic", &start).unwrap(),
        CLIENT_HTS,
        CLIENT_HTS_KEY,
        CLIENT_HTS_IV,
    );
    check(
        &derive_secret(&hs, b"s hs traffic", &start).unwrap(),
        SERVER_HTS,
        SERVER_HTS_KEY,
        SERVER_HTS_IV,
    );
    let master = master_secret(&hs).unwrap();
    let full = h32(HS_FULL_HASH);
    check(
        &derive_secret(&master, b"c ap traffic", &full).unwrap(),
        CLIENT_ATS,
        CLIENT_ATS_KEY,
        CLIENT_ATS_IV,
    );
    check(
        &derive_secret(&master, b"s ap traffic", &full).unwrap(),
        SERVER_ATS,
        SERVER_ATS_KEY,
        SERVER_ATS_IV,
    );
}

#[test]
fn label_encoding_is_part_of_the_output() {
    // A wrong label prefix or length byte changes every derived value.
    let hs = handshake_secret(&h32(ECDHE_SECRET)).unwrap();
    let start = h32(HS_START_HASH);
    let s = derive_secret(&hs, b"c hs traffi", &start).unwrap();
    assert_ne!(s.0, h32(CLIENT_HTS));
}

#[test]
fn finished_check_is_strict() {
    let base = Secret([7; 32]);
    let hash = [9; 32];
    let good = finished_verify_data(&base, &hash).unwrap();
    assert_eq!(finished_check(&base, &hash, &good), Ok(()));
    let mut bad = good;
    bad[31] ^= 1;
    assert_eq!(finished_check(&base, &hash, &bad), Err(Error::DecryptError));
    assert_eq!(
        finished_check(&base, &hash, &good[..31]),
        Err(Error::DecryptError)
    );
}
