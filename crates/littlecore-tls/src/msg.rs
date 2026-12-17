//! Handshake message encoding and parsing for the client profile
//! (RFC 8446 §4). Parsers enforce what this client offered: anything else is
//! an error, never ignored.

use crate::Error;
use crate::codec::{Reader, Writer};

pub(crate) const CLIENT_HELLO: u8 = 1;
pub(crate) const SERVER_HELLO: u8 = 2;
pub(crate) const NEW_SESSION_TICKET: u8 = 4;
pub(crate) const ENCRYPTED_EXTENSIONS: u8 = 8;
pub(crate) const CERTIFICATE: u8 = 11;
pub(crate) const CERTIFICATE_REQUEST: u8 = 13;
pub(crate) const CERTIFICATE_VERIFY: u8 = 15;
pub(crate) const FINISHED: u8 = 20;
pub(crate) const KEY_UPDATE: u8 = 24;

const EXT_SERVER_NAME: u16 = 0;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_RECORD_SIZE_LIMIT: u16 = 28;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_KEY_SHARE: u16 = 51;

const TLS13: u16 = 0x0304;
const LEGACY_VERSION: u16 = 0x0303;
/// The only cipher suite: TLS_AES_128_GCM_SHA256.
pub(crate) const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
/// The only group: secp256r1.
pub(crate) const SECP256R1: u16 = 0x0017;
/// The only signature scheme: ecdsa_secp256r1_sha256.
pub(crate) const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
/// Uncompressed P-256 point length.
pub(crate) const P256_POINT_LEN: usize = 65;

/// §4.1.3: ServerHello.random of a HelloRetryRequest.
pub(crate) const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Write a handshake message header and body; `body` fills the writer.
pub(crate) fn handshake<F>(w: &mut Writer<'_>, msg_type: u8, body: F) -> Result<(), Error>
where
    F: FnOnce(&mut Writer<'_>) -> Result<(), Error>,
{
    w.u8(msg_type)?;
    let at = w.len_field(3)?;
    body(w)?;
    w.patch_len(at, 3)
}

fn extension<F>(w: &mut Writer<'_>, ext: u16, body: F) -> Result<(), Error>
where
    F: FnOnce(&mut Writer<'_>) -> Result<(), Error>,
{
    w.u16(ext)?;
    let at = w.len_field(2)?;
    body(w)?;
    w.patch_len(at, 2)
}

/// Parameters of the ClientHello.
pub(crate) struct Hello<'a> {
    pub(crate) random: &'a [u8; 32],
    pub(crate) key_share: &'a [u8; P256_POINT_LEN],
    pub(crate) server_name: Option<&'a str>,
    pub(crate) record_size_limit: Option<u16>,
}

/// ClientHello (§4.1.2): one suite, one group, one signature scheme, no
/// PSK, empty legacy_session_id (no middlebox compatibility mode).
pub(crate) fn client_hello(w: &mut Writer<'_>, h: &Hello<'_>) -> Result<(), Error> {
    handshake(w, CLIENT_HELLO, |w| {
        w.u16(LEGACY_VERSION)?;
        w.bytes(h.random)?;
        w.u8(0)?; // legacy_session_id
        w.u16(2)?;
        w.u16(TLS_AES_128_GCM_SHA256)?;
        w.u8(1)?;
        w.u8(0)?; // legacy_compression_methods: null
        let at = w.len_field(2)?;
        if let Some(name) = h.server_name {
            extension(w, EXT_SERVER_NAME, |w| {
                let list = w.len_field(2)?;
                w.u8(0)?; // host_name
                let n = w.len_field(2)?;
                w.bytes(name.as_bytes())?;
                w.patch_len(n, 2)?;
                w.patch_len(list, 2)
            })?;
        }
        extension(w, EXT_SUPPORTED_VERSIONS, |w| {
            w.u8(2)?;
            w.u16(TLS13)
        })?;
        extension(w, EXT_SUPPORTED_GROUPS, |w| {
            w.u16(2)?;
            w.u16(SECP256R1)
        })?;
        extension(w, EXT_SIGNATURE_ALGORITHMS, |w| {
            w.u16(2)?;
            w.u16(ECDSA_SECP256R1_SHA256)
        })?;
        extension(w, EXT_KEY_SHARE, |w| {
            let list = w.len_field(2)?;
            w.u16(SECP256R1)?;
            let k = w.len_field(2)?;
            w.bytes(h.key_share)?;
            w.patch_len(k, 2)?;
            w.patch_len(list, 2)
        })?;
        if let Some(limit) = h.record_size_limit {
            extension(w, EXT_RECORD_SIZE_LIMIT, |w| w.u16(limit))?;
        }
        w.patch_len(at, 2)
    })
}

/// Tracks extension types seen in one message (§4.2: no duplicates).
#[derive(Default)]
struct Seen(u64);

impl Seen {
    fn add(&mut self, ext: u16) -> Result<(), Error> {
        // Only offered extensions are accepted, all below 64.
        let bit = 1u64
            .checked_shl(u32::from(ext))
            .ok_or(Error::UnsupportedExtension)?;
        if self.0 & bit != 0 {
            return Err(Error::IllegalParameter);
        }
        self.0 |= bit;
        Ok(())
    }
}

/// ServerHello (§4.1.3): returns the server's key share.
pub(crate) fn server_hello(body: &[u8]) -> Result<&[u8; P256_POINT_LEN], Error> {
    let mut r = Reader::new(body);
    if r.u16()? != LEGACY_VERSION {
        return Err(Error::ProtocolVersion);
    }
    if r.array::<32>()? == &HRR_RANDOM {
        // This client offers one group only; a retry cannot succeed.
        return Err(Error::HandshakeFailure);
    }
    if !r.vec8()?.is_empty() {
        return Err(Error::IllegalParameter); // must echo our empty session id
    }
    if r.u16()? != TLS_AES_128_GCM_SHA256 {
        return Err(Error::IllegalParameter);
    }
    if r.u8()? != 0 {
        return Err(Error::IllegalParameter);
    }
    let mut exts = r.vec16()?;
    r.finish()?;
    let mut seen = Seen::default();
    let mut version = false;
    let mut share = None;
    while !exts.is_empty() {
        let ext = exts.u16()?;
        let mut data = exts.vec16()?;
        seen.add(ext)?;
        match ext {
            EXT_SUPPORTED_VERSIONS => {
                if data.u16()? != TLS13 {
                    return Err(Error::IllegalParameter);
                }
                version = true;
            }
            EXT_KEY_SHARE => {
                if data.u16()? != SECP256R1 {
                    return Err(Error::IllegalParameter);
                }
                let mut key = data.vec16()?;
                share = Some(key.array::<P256_POINT_LEN>()?);
                key.finish()?;
            }
            _ => return Err(Error::UnsupportedExtension),
        }
        data.finish()?;
    }
    if !version {
        // A TLS 1.2 (or older) ServerHello: this client offers 1.3 only.
        return Err(Error::ProtocolVersion);
    }
    share.ok_or(Error::MissingExtension)
}

/// EncryptedExtensions (§4.3.1): returns the server's record_size_limit.
pub(crate) fn encrypted_extensions(body: &[u8], offered_limit: bool) -> Result<Option<u16>, Error> {
    let mut r = Reader::new(body);
    let mut exts = r.vec16()?;
    r.finish()?;
    let mut seen = Seen::default();
    let mut limit = None;
    while !exts.is_empty() {
        let ext = exts.u16()?;
        let mut data = exts.vec16()?;
        seen.add(ext)?;
        match ext {
            // §4.2.7 permits the server's groups; RFC 6066 §3 an empty SNI ack.
            EXT_SUPPORTED_GROUPS => {
                let mut groups = data.vec16()?;
                while !groups.is_empty() {
                    groups.u16()?;
                }
            }
            EXT_SERVER_NAME => {}
            EXT_RECORD_SIZE_LIMIT if offered_limit => {
                let v = data.u16()?;
                // RFC 8449 §4: below 64 is illegal; above 2^14 + 1 is capped.
                if v < 64 {
                    return Err(Error::IllegalParameter);
                }
                limit = Some(v);
            }
            _ => return Err(Error::UnsupportedExtension),
        }
        data.finish()?;
    }
    Ok(limit)
}

/// CertificateRequest (§4.3.2) during the handshake: the context must be
/// empty. The extensions are not used: this client answers with an empty
/// Certificate.
pub(crate) fn certificate_request(body: &[u8]) -> Result<(), Error> {
    let mut r = Reader::new(body);
    if !r.vec8()?.is_empty() {
        return Err(Error::IllegalParameter);
    }
    let mut exts = r.vec16()?;
    r.finish()?;
    let mut seen = Seen::default();
    while !exts.is_empty() {
        let ext = exts.u16()?;
        exts.vec16()?;
        // Unknown extensions in CertificateRequest are ignored (§4.2), but
        // duplicates are still illegal; types above 63 are tracked loosely.
        if ext < 64 {
            seen.add(ext)?;
        }
    }
    Ok(())
}

/// Certificate (§4.4.2): the certificate list, leaf first. The entries are
/// not parsed here; entry extensions are rejected (none are offered).
pub(crate) fn certificate(body: &[u8]) -> Result<Presented<'_>, Error> {
    let mut r = Reader::new(body);
    if !r.vec8()?.is_empty() {
        return Err(Error::IllegalParameter);
    }
    let mut list = r.vec24()?;
    r.finish()?;
    let mut out = Presented {
        certs: [&[]; MAX_CERTS],
        len: 0,
    };
    while !list.is_empty() {
        let cert = list.vec24()?;
        if cert.is_empty() {
            return Err(Error::Decode);
        }
        // Entry extensions (status_request, SCT) are not offered: §4.4.2
        // requires they correspond to ClientHello extensions.
        if !list.vec16()?.is_empty() {
            return Err(Error::UnsupportedExtension);
        }
        let slot = out
            .certs
            .get_mut(out.len)
            .ok_or(Error::UnsupportedCertificate)?;
        *slot = cert.rest();
        out.len = out.len.checked_add(1).ok_or(Error::Internal)?;
    }
    // §4.4.2.4: an empty certificate list from the server is fatal.
    if out.len == 0 {
        return Err(Error::Decode);
    }
    Ok(out)
}

/// The certificates of one Certificate message, leaf first.
pub(crate) struct Presented<'a> {
    pub(crate) certs: [&'a [u8]; MAX_CERTS],
    pub(crate) len: usize,
}

impl<'a> Presented<'a> {
    #[cfg(any(test, feature = "pin"))]
    pub(crate) fn leaf(&self) -> Result<&'a [u8], Error> {
        self.certs
            .first()
            .copied()
            .filter(|_| self.len > 0)
            .ok_or(Error::Decode)
    }

    #[cfg(any(test, feature = "webpki"))]
    pub(crate) fn all(&self) -> &[&'a [u8]] {
        self.certs.get(..self.len).unwrap_or(&[])
    }
}

/// Most certificates accepted in one Certificate message (leaf included).
pub const MAX_CERTS: usize = 8;

/// CertificateVerify (§4.4.3): returns the DER signature.
pub(crate) fn certificate_verify(body: &[u8]) -> Result<&[u8], Error> {
    let mut r = Reader::new(body);
    if r.u16()? != ECDSA_SECP256R1_SHA256 {
        return Err(Error::IllegalParameter);
    }
    let sig = r.vec16()?;
    r.finish()?;
    Ok(sig.rest())
}

/// ECDSA-Sig-Value (RFC 3279 §2.2.3) as fixed-width r || s, decoded with
/// TinyDER (strict DER: minimal lengths and integers). Zero and
/// out-of-range scalars are rejected by `p256` afterwards.
pub fn ecdsa_signature(der: &[u8]) -> Result<[u8; 64], Error> {
    let mut top = littlecore_der::Reader::new(der);
    let mut seq = top.sequence().map_err(|_| Error::Decode)?;
    top.finish().map_err(|_| Error::Decode)?;
    let mut out = [0u8; 64];
    for half in out.as_chunks_mut::<32>().0 {
        let int = seq.integer().map_err(|_| Error::Decode)?;
        let bytes = int.unsigned_bytes().ok_or(Error::Decode)?;
        let pad = 32usize.checked_sub(bytes.len()).ok_or(Error::Decode)?;
        for (o, b) in half.iter_mut().skip(pad).zip(bytes) {
            *o = *b;
        }
    }
    seq.finish().map_err(|_| Error::Decode)?;
    Ok(out)
}

/// NewSessionTicket (§4.6.1): parsed for well-formedness and discarded
/// (no resumption).
pub(crate) fn new_session_ticket(body: &[u8]) -> Result<(), Error> {
    let mut r = Reader::new(body);
    r.bytes(4 + 4)?; // lifetime, age_add
    r.vec8()?; // nonce
    if r.vec16()?.is_empty() {
        return Err(Error::Decode);
    }
    r.vec16()?; // extensions
    r.finish()
}

/// KeyUpdate (§4.6.3): returns `update_requested`.
pub(crate) fn key_update(body: &[u8]) -> Result<bool, Error> {
    let mut r = Reader::new(body);
    let v = r.u8()?;
    r.finish()?;
    match v {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::IllegalParameter),
    }
}

/// The signed content of a server CertificateVerify (§4.4.3).
#[cfg(any(test, feature = "test-rng"))]
pub fn verify_content(hash: &[u8; 32]) -> [u8; 64 + 33 + 1 + 32] {
    let mut out = [0x20u8; 64 + 33 + 1 + 32];
    let ctx = b"TLS 1.3, server CertificateVerify";
    for (o, c) in out
        .iter_mut()
        .skip(64)
        .zip(ctx.iter().chain(&[0u8]).chain(hash.iter()))
    {
        *o = *c;
    }
    out
}

/// SHA-256 of the CertificateVerify signed content, fed in pieces (LN5): the verifier takes
/// this digest (`verify_prehash`), so neither the 130-byte content nor a
/// hash state sits in the frames under the ECDSA verification.
pub fn verify_content_digest(hash: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update([0x20u8; 64]);
    h.update(b"TLS 1.3, server CertificateVerify\0");
    h.update(hash);
    h.finalize().into()
}

#[cfg(test)]
mod tests;
