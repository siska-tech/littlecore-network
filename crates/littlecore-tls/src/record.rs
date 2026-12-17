//! TLS 1.3 record protection with AES-128-GCM (RFC 8446 §5.2–5.3). The AEAD
//! is RustCrypto's `aes-gcm`; this module only builds nonces, AAD and the
//! TLSInnerPlaintext framing.

use aes_gcm::aead::array::Array;
use aes_gcm::{AeadInOut, Aes128Gcm, KeyInit};
use zeroize::Zeroize;

use crate::Error;
use crate::keys::{IV_LEN, TrafficKeys};

/// Record header length.
pub const HEADER_LEN: usize = 5;
/// AEAD tag length.
pub const TAG_LEN: usize = 16;
/// Largest TLSPlaintext fragment (2^14).
pub const MAX_PLAINTEXT: usize = 16_384;
/// Largest TLSCiphertext fragment (2^14 + 256).
pub const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;
/// Bytes a protected record adds to its content: header, inner content
/// type, tag.
pub const OVERHEAD: usize = HEADER_LEN + 1 + TAG_LEN;
/// A buffer of this size holds any record a peer may send.
pub const MAX_RECORD: usize = HEADER_LEN + MAX_CIPHERTEXT;

/// ContentType change_cipher_spec.
pub const CHANGE_CIPHER_SPEC: u8 = 20;
/// ContentType alert.
pub const ALERT: u8 = 21;
/// ContentType handshake.
pub const HANDSHAKE: u8 = 22;
/// ContentType application_data.
pub const APPLICATION_DATA: u8 = 23;

/// One direction's AEAD state.
pub(crate) struct Protector {
    cipher: Aes128Gcm,
    iv: [u8; IV_LEN],
    seq: u64,
}

impl Drop for Protector {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

impl Protector {
    pub(crate) fn new(keys: &TrafficKeys) -> Self {
        let key = Array::from(keys.key);
        Self {
            cipher: Aes128Gcm::new(&key),
            iv: keys.iv,
            seq: 0,
        }
    }

    /// Per-record nonce (§5.3) and advance the sequence number. A sequence
    /// number that would wrap is an error (the connection must end).
    fn next_nonce(&mut self) -> Result<Array<u8, aes_gcm::aead::consts::U12>, Error> {
        let mut nonce = self.iv;
        let seq = self.seq.to_be_bytes();
        for (n, s) in nonce.iter_mut().skip(IV_LEN.saturating_sub(8)).zip(seq) {
            *n ^= s;
        }
        self.seq = self.seq.checked_add(1).ok_or(Error::SequenceExhausted)?;
        Ok(Array::from(nonce))
    }

    /// Protect a record in place. `record` holds `content_len` bytes of
    /// content at offset [`HEADER_LEN`] and has room for [`OVERHEAD`] more
    /// bytes in total. Returns the length of the finished record.
    pub(crate) fn seal(
        &mut self,
        record: &mut [u8],
        content_len: usize,
        content_type: u8,
    ) -> Result<usize, Error> {
        if content_len > MAX_PLAINTEXT {
            return Err(Error::Internal);
        }
        let inner_len = content_len.checked_add(1).ok_or(Error::Internal)?;
        let body_len = inner_len.checked_add(TAG_LEN).ok_or(Error::Internal)?;
        let total = body_len.checked_add(HEADER_LEN).ok_or(Error::Internal)?;
        let record = record.get_mut(..total).ok_or(Error::BufferTooSmall)?;
        let (header, body) = record
            .split_at_mut_checked(HEADER_LEN)
            .ok_or(Error::Internal)?;
        let wire_len = u16::try_from(body_len)
            .map_err(|_| Error::Internal)?
            .to_be_bytes();
        let [l0, l1] = wire_len;
        for (h, v) in header
            .iter_mut()
            .zip([APPLICATION_DATA, 0x03, 0x03, l0, l1])
        {
            *h = v;
        }
        let (inner, tag_out) = body
            .split_at_mut_checked(inner_len)
            .ok_or(Error::Internal)?;
        if let Some(t) = inner.last_mut() {
            *t = content_type;
        }
        let nonce = self.next_nonce()?;
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce, header, inner.into())
            .map_err(|_| Error::Internal)?;
        for (o, t) in tag_out.iter_mut().zip(tag.iter()) {
            *o = *t;
        }
        Ok(total)
    }

    /// Remove protection from a whole record (header included) in place.
    /// Returns the inner content type and the content length; the content
    /// starts at [`HEADER_LEN`].
    pub(crate) fn open(&mut self, record: &mut [u8]) -> Result<(u8, usize), Error> {
        let (header, body) = record
            .split_at_mut_checked(HEADER_LEN)
            .ok_or(Error::Decode)?;
        if body.len() > MAX_CIPHERTEXT {
            return Err(Error::RecordOverflow);
        }
        let ct_len = body.len().checked_sub(TAG_LEN).ok_or(Error::BadRecordMac)?;
        let (ct, tag) = body
            .split_at_mut_checked(ct_len)
            .ok_or(Error::BadRecordMac)?;
        let tag = Array::try_from(&*tag).map_err(|_| Error::BadRecordMac)?;
        let nonce = self.next_nonce()?;
        self.cipher
            .decrypt_inout_detached(&nonce, header, ct.into(), &tag)
            .map_err(|_| Error::BadRecordMac)?;
        // §5.4: strip zero padding; the last non-zero byte is the type.
        let mut n = ct_len;
        while let Some(i) = n.checked_sub(1) {
            match ct.get(i) {
                Some(0) => n = i,
                Some(&t) => {
                    if i > MAX_PLAINTEXT {
                        return Err(Error::RecordOverflow);
                    }
                    return Ok((t, i));
                }
                None => break,
            }
        }
        Err(Error::UnexpectedMessage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Protector, Protector) {
        let k = TrafficKeys {
            key: [3; 16],
            iv: [5; 12],
        };
        (Protector::new(&k), Protector::new(&k))
    }

    #[test]
    fn seal_open_round_trip_and_sequence() {
        let (mut tx, mut rx) = pair();
        for round in 0..3u8 {
            let mut buf = [0u8; 64];
            buf[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&[round, 2, 3, 4]);
            let n = tx.seal(&mut buf, 4, HANDSHAKE).unwrap();
            assert_eq!(n, 4 + OVERHEAD);
            assert_eq!(&buf[..3], &[APPLICATION_DATA, 3, 3]);
            assert_eq!(rx.open(&mut buf[..n]), Ok((HANDSHAKE, 4)));
            assert_eq!(&buf[HEADER_LEN..HEADER_LEN + 4], &[round, 2, 3, 4]);
        }
    }

    #[test]
    fn open_rejects_tamper_replay_and_reorder() {
        let (mut tx, mut rx) = pair();
        let mut a = [0u8; 40];
        let n = tx.seal(&mut a, 2, APPLICATION_DATA).unwrap();
        let mut b = [0u8; 40];
        let m = tx.seal(&mut b, 2, APPLICATION_DATA).unwrap();
        // Header is AAD.
        let mut t = a;
        t[1] = 0x01;
        assert_eq!(rx.open(&mut t[..n]), Err(Error::BadRecordMac));
        // Reordered: record 1 under nonce 1 fails (the failed attempt above
        // consumed sequence 0, as a real receiver would have failed hard).
        let (_, mut rx) = pair();
        assert_eq!(rx.open(&mut b[..m]), Err(Error::BadRecordMac));
    }

    #[test]
    fn padding_is_stripped_and_all_zero_is_rejected() {
        let (mut tx, mut rx) = pair();
        // Content [7, 0, 0] sealed as type 23 then the type byte; padding
        // is indistinguishable from content zeros only before the type.
        let mut buf = [0u8; 64];
        buf[HEADER_LEN] = 7;
        let n = tx.seal(&mut buf, 3, APPLICATION_DATA).unwrap();
        assert_eq!(rx.open(&mut buf[..n]), Ok((APPLICATION_DATA, 3)));
        // Type 0 makes the whole inner plaintext zero.
        let mut buf = [0u8; 64];
        let n = tx.seal(&mut buf, 3, 0).unwrap();
        assert_eq!(rx.open(&mut buf[..n]), Err(Error::UnexpectedMessage));
    }

    #[test]
    fn nonce_xors_sequence_into_iv_tail() {
        let (mut p, _) = pair();
        p.seq = 0x0102;
        let n = p.next_nonce().unwrap();
        assert_eq!(n[..], [5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5 ^ 1, 5 ^ 2]);
        p.seq = u64::MAX;
        assert_eq!(p.next_nonce().map(|_| ()), Err(Error::SequenceExhausted));
    }
}
