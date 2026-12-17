//! Server-side building blocks for verification harnesses (fuzz targets,
//! scripted peers): the key schedule and record protection this crate
//! uses, exposed with plain arrays. Feature `test-rng` only; never part of
//! a product build.

use crate::Error;
use crate::keys::{self, Secret};
use crate::record::Protector;

pub use crate::msg::{ecdsa_signature, verify_content};
pub use crate::record::{ALERT, APPLICATION_DATA, CHANGE_CIPHER_SPEC, HANDSHAKE};

/// `(handshake_secret, client_hs, server_hs)` for an ECDHE secret and the
/// transcript hash through ServerHello.
/// (handshake secret, client handshake traffic secret, server handshake
/// traffic secret).
pub type HandshakeSecrets = ([u8; 32], [u8; 32], [u8; 32]);

pub fn handshake_secrets(ecdhe: &[u8], hello_hash: &[u8; 32]) -> Result<HandshakeSecrets, Error> {
    let hs = keys::handshake_secret(ecdhe)?;
    let c = keys::derive_secret(&hs, b"c hs traffic", hello_hash)?;
    let s = keys::derive_secret(&hs, b"s hs traffic", hello_hash)?;
    Ok((hs.0, c.0, s.0))
}

/// `(client_ap, server_ap)` from the handshake secret and the transcript
/// hash through the server Finished.
pub fn application_secrets(
    handshake_secret: &[u8; 32],
    hash: &[u8; 32],
) -> Result<([u8; 32], [u8; 32]), Error> {
    let master = keys::master_secret(&Secret(*handshake_secret))?;
    let c = keys::derive_secret(&master, b"c ap traffic", hash)?;
    let s = keys::derive_secret(&master, b"s ap traffic", hash)?;
    Ok((c.0, s.0))
}

/// Finished verify_data for a traffic secret.
pub fn finished(base: &[u8; 32], hash: &[u8; 32]) -> Result<[u8; 32], Error> {
    keys::finished_verify_data(&Secret(*base), hash)
}

/// The next traffic secret after a KeyUpdate.
pub fn update(secret: &[u8; 32]) -> Result<[u8; 32], Error> {
    Ok(keys::update_secret(&Secret(*secret))?.0)
}

/// Record protection under one traffic secret.
pub struct Sealer(Protector);

impl Sealer {
    /// Keys derived from a traffic secret.
    pub fn new(secret: &[u8; 32]) -> Result<Self, Error> {
        Ok(Self(Protector::new(&keys::traffic_keys(&Secret(*secret))?)))
    }

    /// Protect `content_len` bytes at `record[5..]`; returns the record length.
    pub fn seal(
        &mut self,
        record: &mut [u8],
        content_len: usize,
        content_type: u8,
    ) -> Result<usize, Error> {
        self.0.seal(record, content_len, content_type)
    }

    /// Remove protection in place; returns `(content_type, len)`.
    pub fn open(&mut self, record: &mut [u8]) -> Result<(u8, usize), Error> {
        self.0.open(record)
    }
}
