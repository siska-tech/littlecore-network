//! TLS 1.3 key schedule for SHA-256 suites (RFC 8446 §7.1). Only the
//! composition is written here; HKDF and HMAC are RustCrypto (R8).

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::Error;
use crate::codec::Writer;

/// SHA-256 output length.
pub(crate) const HASH_LEN: usize = 32;
/// AES-128-GCM key length.
pub(crate) const KEY_LEN: usize = 16;
/// AES-GCM nonce (and TLS per-record IV) length.
pub(crate) const IV_LEN: usize = 12;

/// A 32-byte secret, zeroized on drop.
#[derive(Clone)]
pub(crate) struct Secret(pub(crate) [u8; HASH_LEN]);

impl Secret {
    fn wipe(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// Write key and IV of one direction, zeroized on drop.
pub(crate) struct TrafficKeys {
    pub(crate) key: [u8; KEY_LEN],
    pub(crate) iv: [u8; IV_LEN],
}

impl TrafficKeys {
    fn wipe(&mut self) {
        self.key.zeroize();
        self.iv.zeroize();
    }
}

impl Drop for TrafficKeys {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(test)]
#[test]
fn secrets_wipe_to_zero() {
    let mut s = Secret([0x5a; HASH_LEN]);
    s.wipe();
    assert_eq!(s.0, [0; HASH_LEN]);
    let mut k = traffic_keys(&Secret([1; HASH_LEN])).unwrap();
    assert_ne!(k.key, [0; KEY_LEN]);
    k.wipe();
    assert_eq!((k.key, k.iv), ([0; KEY_LEN], [0; IV_LEN]));
}

/// `HKDF-Expand-Label(secret, label, context, out.len())` (§7.1).
pub(crate) fn expand_label(
    secret: &Secret,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    // 2 + 1 + "tls13 " + label (<= 12 here) + 1 + context (<= 32).
    let mut info = [0u8; 2 + 1 + 6 + 16 + 1 + HASH_LEN];
    let len = u16::try_from(out.len()).map_err(|_| Error::Internal)?;
    let label_len = u8::try_from(label.len().checked_add(6).ok_or(Error::Internal)?)
        .map_err(|_| Error::Internal)?;
    let context_len = u8::try_from(context.len()).map_err(|_| Error::Internal)?;
    let mut w = Writer::new(&mut info);
    w.u16(len)?;
    w.u8(label_len)?;
    w.bytes(b"tls13 ")?;
    w.bytes(label)?;
    w.u8(context_len)?;
    w.bytes(context)?;
    let hk = Hkdf::<Sha256>::from_prk(&secret.0).map_err(|_| Error::Internal)?;
    hk.expand(w.written(), out).map_err(|_| Error::Internal)
}

/// `Derive-Secret(secret, label, transcript_hash)`.
pub(crate) fn derive_secret(
    secret: &Secret,
    label: &[u8],
    hash: &[u8; HASH_LEN],
) -> Result<Secret, Error> {
    let mut out = Secret([0; HASH_LEN]);
    expand_label(secret, label, hash, &mut out.0)?;
    Ok(out)
}

/// `HKDF-Extract(salt, ikm)`.
pub(crate) fn extract(salt: &Secret, ikm: &[u8]) -> Secret {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(&salt.0), ikm);
    let mut out = Secret([0; HASH_LEN]);
    for (o, p) in out.0.iter_mut().zip(prk.iter()) {
        *o = *p;
    }
    out
}

fn empty_hash() -> [u8; HASH_LEN] {
    Sha256::digest(b"").into()
}

/// Handshake secret from the (EC)DHE shared secret, without PSK:
/// Extract(Derive-Secret(Extract(0, 0), "derived", ""), ecdhe).
pub(crate) fn handshake_secret(ecdhe: &[u8]) -> Result<Secret, Error> {
    let zero = Secret([0; HASH_LEN]);
    let early = extract(&zero, &zero.0);
    let derived = derive_secret(&early, b"derived", &empty_hash())?;
    Ok(extract(&derived, ecdhe))
}

/// Master secret: Extract(Derive-Secret(handshake, "derived", ""), 0).
pub(crate) fn master_secret(handshake: &Secret) -> Result<Secret, Error> {
    let derived = derive_secret(handshake, b"derived", &empty_hash())?;
    Ok(extract(&derived, &[0; HASH_LEN]))
}

/// Record key and IV for a traffic secret (§7.3).
pub(crate) fn traffic_keys(secret: &Secret) -> Result<TrafficKeys, Error> {
    let mut k = TrafficKeys {
        key: [0; KEY_LEN],
        iv: [0; IV_LEN],
    };
    expand_label(secret, b"key", &[], &mut k.key)?;
    expand_label(secret, b"iv", &[], &mut k.iv)?;
    Ok(k)
}

/// Next-generation application traffic secret (§7.2, KeyUpdate).
pub(crate) fn update_secret(secret: &Secret) -> Result<Secret, Error> {
    let mut out = Secret([0; HASH_LEN]);
    expand_label(secret, b"traffic upd", &[], &mut out.0)?;
    Ok(out)
}

/// Finished verify_data: HMAC(finished_key, transcript_hash) (§4.4.4).
fn finished_mac(base: &Secret, hash: &[u8; HASH_LEN]) -> Result<Hmac<Sha256>, Error> {
    let mut key = Secret([0; HASH_LEN]);
    expand_label(base, b"finished", &[], &mut key.0)?;
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key.0).map_err(|_| Error::Internal)?;
    mac.update(hash);
    Ok(mac)
}

pub(crate) fn finished_verify_data(
    base: &Secret,
    hash: &[u8; HASH_LEN],
) -> Result<[u8; HASH_LEN], Error> {
    Ok(finished_mac(base, hash)?.finalize().into_bytes().into())
}

/// Constant-time check of a peer's Finished.
pub(crate) fn finished_check(
    base: &Secret,
    hash: &[u8; HASH_LEN],
    received: &[u8],
) -> Result<(), Error> {
    finished_mac(base, hash)?
        .verify_slice(received)
        .map_err(|_| Error::DecryptError)
}

#[cfg(test)]
mod tests;
