//! The TLS 1.3 client state machine (RFC 8446 §2, §4, Appendix A.1).

use littlecore_rng::{QualifiedRng, Randomness};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::client::post::{Fed, PostHandshake};
use crate::codec::{Reader, Writer};
use crate::keys::{self, HASH_LEN, Secret};
use crate::msg;
use crate::record::{self, HEADER_LEN, MAX_CIPHERTEXT, MAX_PLAINTEXT, OVERHEAD, Protector};
#[cfg(feature = "webpki")]
use crate::webpki::{self, WebPki};

/// How the server is authenticated. Exactly one method is configured per
/// connection and there is no fallback between them: a failed check fails
/// the handshake.
#[derive(Clone, Copy, Debug)]
pub enum Trust<'a> {
    /// Accepted SHA-256 hashes of the server leaf certificate's DER
    /// SubjectPublicKeyInfo. Must not be empty. Chains, names and validity
    /// are not examined (the pin authenticates the key). Feature `pin`.
    #[cfg(feature = "pin")]
    Pinned(&'a [[u8; 32]]),
    /// RFC 5280 path validation to a trust anchor and RFC 9525 host-name
    /// matching against `server_name` (required). Feature `webpki`.
    #[cfg(feature = "webpki")]
    WebPki(WebPki<'a>),
}

/// Connection parameters.
#[derive(Clone, Copy, Debug)]
pub struct Config<'a> {
    /// DNS host name sent as SNI (RFC 6066) and, with WebPKI, matched
    /// against the certificate. `None` sends no SNI (pinned trust only).
    /// IP literals are rejected (RFC 6066 §3).
    pub server_name: Option<&'a str>,
    /// Server authentication.
    pub trust: Trust<'a>,
    /// Offer RFC 8449 record_size_limit with this value (64..=16385): the
    /// largest TLSInnerPlaintext this client accepts; the receive buffer
    /// must hold `limit + 21` bytes. `None` offers nothing and needs a
    /// receive buffer of [`crate::MAX_RECORD`]. Feature `record-limit`.
    #[cfg(feature = "record-limit")]
    pub record_size_limit: Option<u16>,
}

/// Caller-owned buffers. The client never allocates.
#[derive(Debug)]
pub struct Buffers<'b> {
    /// Received ciphertext. Must hold the largest record the server may send:
    /// [`crate::MAX_RECORD`], or `record_size_limit` + 21 when the server
    /// honours the limit.
    pub rx: &'b mut [u8],
    /// Records waiting to be sent. At least [`MIN_TX`] bytes.
    pub tx: &'b mut [u8],
    /// Handshake message reassembly. Must hold the largest handshake
    /// message (usually the server's Certificate).
    pub handshake: &'b mut [u8],
}

/// Smallest `tx` buffer: a ClientHello with a 253-byte server name.
pub const MIN_TX: usize = 512;

/// Connection state (RFC 8446 Appendix A.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Created; [`Client::start`] not yet called.
    Start,
    /// ClientHello sent.
    WaitServerHello,
    /// Handshake keys installed.
    WaitEncryptedExtensions,
    /// Waiting for CertificateRequest or Certificate.
    WaitCertificate,
    /// Leaf accepted; waiting for its signature.
    WaitCertificateVerify,
    /// Waiting for the server Finished.
    WaitFinished,
    /// Application data may flow.
    Established,
    /// A fatal error occurred; only pending output (the alert) may be sent.
    Failed,
}

/// A TLS 1.3 client over caller-owned buffers.
pub struct Client<'b> {
    server_name: Option<&'b str>,
    trust: Trust<'b>,
    record_size_limit: Option<u16>,
    state: State,
    rx: &'b mut [u8],
    rx_len: usize,
    /// Decrypted application data at `rx[app_start..app_end]`, inside a
    /// record of `app_record` bytes at the start of `rx`.
    app_start: usize,
    app_end: usize,
    app_record: usize,
    hs: &'b mut [u8],
    hs_len: usize,
    tx: &'b mut [u8],
    tx_len: usize,
    transcript: Sha256,
    ecdh: Option<SecretKey>,
    handshake_secret: Option<Secret>,
    client_hs: Option<Secret>,
    server_hs: Option<Secret>,
    client_ap: Option<Secret>,
    server_ap: Option<Secret>,
    read: Option<Protector>,
    write: Option<Protector>,
    server_key: Option<[u8; msg::P256_POINT_LEN]>,
    cert_requested: bool,
    /// Largest plaintext this client may put in one record (server's
    /// record_size_limit minus the content type).
    send_limit: usize,
    peer_closed: bool,
    close_sent: bool,
    /// The handshake buffer was returned to the caller
    /// ([`Client::release_handshake`]); post-handshake messages go through
    /// `post` instead of being reassembled.
    hs_released: bool,
    /// A complete CertificateVerify waits at the start of `hs`; it is
    /// checked from [`Client::process`] (LN5: the ECDSA verification then
    /// runs outside the record and message handlers, which lowers the
    /// handshake stack peak. Deferring Certificate too was measured and
    /// raised the WebPKI peak, so it is not done).
    cv_ready: bool,
    post: PostHandshake,
}

/// The caller's receive and handshake buffers hold decrypted data; they are
/// zeroed when the client is dropped. (Secrets zeroize themselves.)
impl Drop for Client<'_> {
    fn drop(&mut self) {
        self.rx.zeroize();
        self.hs.zeroize();
    }
}

impl core::fmt::Debug for Client<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Client")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// Move `buf[from..end]` to the start of `buf` and zero the bytes it
/// vacated (consumed plaintext must not linger); returns the new length.
fn shift(buf: &mut [u8], from: usize, end: usize) -> usize {
    match buf.get_mut(..end) {
        Some(live) if from <= live.len() => {
            live.copy_within(from.., 0);
            let kept = end.saturating_sub(from);
            if let Some(tail) = live.get_mut(kept..) {
                tail.zeroize();
            }
            kept
        }
        _ => 0,
    }
}

/// Transcript-Hash of the messages so far (§4.4.1).
fn hash_of(t: &Sha256) -> [u8; HASH_LEN] {
    t.clone().finalize().into()
}

fn is_ip_literal(name: &str) -> bool {
    name.bytes().all(|b| b.is_ascii_digit() || b == b'.') || name.contains(':')
}

impl<'b> Client<'b> {
    /// Check the configuration and buffers.
    pub fn new(config: Config<'b>, buffers: Buffers<'b>) -> Result<Self, Error> {
        if buffers.tx.len() < MIN_TX {
            return Err(Error::Config);
        }
        match config.trust {
            #[cfg(feature = "pin")]
            Trust::Pinned(pins) => {
                if pins.is_empty() {
                    return Err(Error::Config);
                }
            }
            #[cfg(feature = "webpki")]
            Trust::WebPki(w) => {
                if w.anchors.is_empty() || config.server_name.is_none() {
                    return Err(Error::Config);
                }
            }
        }
        #[cfg(feature = "record-limit")]
        let record_size_limit = config.record_size_limit;
        #[cfg(not(feature = "record-limit"))]
        let record_size_limit: Option<u16> = None;
        // The receive buffer must hold the largest record the server may
        // send under the offered limit.
        let need = record_size_limit.map_or(record::MAX_RECORD, |l| {
            usize::from(l).saturating_add(HEADER_LEN + record::TAG_LEN)
        });
        if buffers.rx.len() < need {
            return Err(Error::Config);
        }
        if let Some(name) = config.server_name
            && (name.is_empty() || name.len() > 253 || !name.is_ascii() || is_ip_literal(name))
        {
            return Err(Error::Config);
        }
        if let Some(limit) = record_size_limit
            && !(64..=16_385).contains(&limit)
        {
            return Err(Error::Config);
        }
        Ok(Self {
            server_name: config.server_name,
            trust: config.trust,
            record_size_limit,
            state: State::Start,
            rx: buffers.rx,
            rx_len: 0,
            app_start: 0,
            app_end: 0,
            app_record: 0,
            hs: buffers.handshake,
            hs_len: 0,
            tx: buffers.tx,
            tx_len: 0,
            transcript: Sha256::new(),
            ecdh: None,
            handshake_secret: None,
            client_hs: None,
            server_hs: None,
            client_ap: None,
            server_ap: None,
            read: None,
            write: None,
            server_key: None,
            cert_requested: false,
            send_limit: MAX_PLAINTEXT,
            peer_closed: false,
            close_sent: false,
            hs_released: false,
            cv_ready: false,
            post: PostHandshake::new(),
        })
    }

    /// Current state.
    pub const fn state(&self) -> State {
        self.state
    }

    /// The handshake completed and the connection has not failed.
    pub fn is_established(&self) -> bool {
        self.state == State::Established
    }

    /// Return the handshake buffer to the caller once the handshake is
    /// complete (LN5). The buffer comes back zeroed, for the caller to use
    /// for anything (for example application protocol buffers) for the
    /// rest of `'b`.
    ///
    /// Afterwards the client checks post-handshake messages
    /// (NewSessionTicket, KeyUpdate) as they arrive, in a few bytes of
    /// state, with the same rules as before; nothing else changes. A
    /// partially received post-handshake message is carried over.
    ///
    /// Errors: [`Error::InvalidState`] before [`State::Established`] or
    /// when already released. A failure of the carried-over bytes is fatal
    /// as in [`Client::process`].
    pub fn release_handshake(&mut self) -> Result<&'b mut [u8], Error> {
        if self.state != State::Established || self.hs_released {
            return Err(Error::InvalidState);
        }
        let pending = self.hs.get(..self.hs_len).unwrap_or(&[]);
        let r = match self.post.feed(pending) {
            Ok(Fed::Continue) => Ok(()),
            // Complete messages were handled by `drain_handshake`.
            Ok(Fed::KeyUpdate(_)) => Err(Error::Internal),
            Err(e) => Err(e),
        };
        self.check(r)?;
        let hs = core::mem::take(&mut self.hs);
        hs.zeroize();
        self.hs_len = 0;
        self.hs_released = true;
        Ok(hs)
    }

    /// The handshake buffer was returned by [`Client::release_handshake`].
    pub const fn handshake_released(&self) -> bool {
        self.hs_released
    }

    /// Queue the ClientHello. The client random and the ephemeral P-256 key
    /// are drawn from qualified randomness; no other step needs randomness.
    pub fn start<R: QualifiedRng>(&mut self, rng: &mut R) -> Result<(), Error> {
        self.start_with(rng)
    }

    /// [`Client::start`] with the deterministic test generator. Test builds
    /// only (feature `test-rng`).
    #[cfg(any(test, feature = "test-rng"))]
    pub fn start_with_test_rng(
        &mut self,
        rng: &mut impl Randomness,
    ) -> Result<(), Error> {
        self.start_with(rng)
    }

    fn start_with<R: Randomness + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        if self.state != State::Start {
            return Err(Error::InvalidState);
        }
        let r = self.send_client_hello(rng);
        self.check(r)
    }

    fn send_client_hello<R: Randomness + ?Sized>(&mut self, rng: &mut R) -> Result<(), Error> {
        let mut random = [0u8; 32];
        rng.try_fill(&mut random)?;
        // Rejection sampling: a uniform 256-bit string is a valid scalar
        // (non-zero, below n) except with probability < 2^-32.
        let mut seed = Zeroizing::new([0u8; 32]);
        let mut secret = None;
        for _ in 0..4 {
            rng.try_fill(seed.as_mut())?;
            if let Ok(sk) = SecretKey::from_bytes(&(*seed).into()) {
                secret = Some(sk);
                break;
            }
        }
        let secret = secret.ok_or(Error::Internal)?;
        let point = secret.public_key().to_sec1_point(false);
        let share: &[u8; msg::P256_POINT_LEN] =
            point.as_bytes().try_into().map_err(|_| Error::Internal)?;
        let hello = msg::Hello {
            random: &random,
            key_share: share,
            server_name: self.server_name,
            record_size_limit: self.record_size_limit,
        };
        let start = self.tx_len;
        let body = start.checked_add(HEADER_LEN).ok_or(Error::Internal)?;
        let out = self.tx.get_mut(body..).ok_or(Error::BufferTooSmall)?;
        let mut w = Writer::new(out);
        msg::client_hello(&mut w, &hello)?;
        let n = w.len();
        self.transcript.update(w.written());
        let len = u16::try_from(n).map_err(|_| Error::Internal)?.to_be_bytes();
        let header = self.tx.get_mut(start..body).ok_or(Error::Internal)?;
        let [l0, l1] = len;
        for (h, v) in header
            .iter_mut()
            .zip([record::HANDSHAKE, 0x03, 0x01, l0, l1])
        {
            *h = v;
        }
        self.tx_len = body.checked_add(n).ok_or(Error::Internal)?;
        self.ecdh = Some(secret);
        self.state = State::WaitServerHello;
        Ok(())
    }

    /// Bytes waiting to be sent to the server.
    pub fn pending_tx(&self) -> &[u8] {
        self.tx.get(..self.tx_len).unwrap_or(&[])
    }

    /// Mark `n` bytes of [`Client::pending_tx`] as sent.
    pub fn consume_tx(&mut self, n: usize) {
        let n = n.min(self.tx_len);
        self.tx_len = shift(self.tx, n, self.tx_len);
    }

    /// Free space for received bytes; follow with [`Client::commit_rx`].
    pub fn rx_space(&mut self) -> &mut [u8] {
        self.rx.get_mut(self.rx_len..).unwrap_or(&mut [])
    }

    /// Record that `n` bytes were written into [`Client::rx_space`].
    pub fn commit_rx(&mut self, n: usize) {
        let free = self.rx.len().saturating_sub(self.rx_len);
        self.rx_len = self.rx_len.saturating_add(n.min(free));
    }

    /// Copy received bytes in; returns how many fitted.
    pub fn receive(&mut self, data: &[u8]) -> usize {
        let space = self.rx_space();
        let n = space.len().min(data.len());
        for (d, s) in space.iter_mut().zip(data) {
            *d = *s;
        }
        self.commit_rx(n);
        n
    }

    /// Process every complete record received so far, up to the first
    /// application data record (which stays until it is read). Handshake
    /// output is queued in [`Client::pending_tx`]. Errors are fatal: the
    /// matching alert is queued and the client enters [`State::Failed`].
    pub fn process(&mut self) -> Result<(), Error> {
        if self.state == State::Failed {
            return Err(Error::InvalidState);
        }
        while self.app_record == 0 {
            if self.cv_ready {
                let r = self.verify_pending();
                self.check(r)?;
                // Messages behind it (Finished), from this shallow frame too.
                let r = self.drain_handshake();
                self.check(r)?;
                continue;
            }
            let r = self.process_one();
            match self.check(r)? {
                true => {}
                false => break,
            }
        }
        Ok(())
    }

    /// Read decrypted application data. `Ok(0)` means none is available
    /// now; [`Error::Closed`] means the server sent `close_notify` and all
    /// data was read.
    pub fn read(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        if self.state == State::Failed {
            return Err(Error::InvalidState);
        }
        self.process()?;
        if self.app_record == 0 {
            return if self.peer_closed {
                Err(Error::Closed)
            } else {
                Ok(0)
            };
        }
        let data = self.rx.get(self.app_start..self.app_end).unwrap_or(&[]);
        let n = data.len().min(out.len());
        for (o, d) in out.iter_mut().zip(data) {
            *o = *d;
        }
        self.app_start = self.app_start.saturating_add(n);
        if self.app_start >= self.app_end {
            self.rx_len = shift(self.rx, self.app_record, self.rx_len);
            self.app_record = 0;
            self.process()?;
        }
        Ok(n)
    }

    /// Encrypt application data into the transmit buffer; returns how much
    /// was accepted (`Ok(0)`: no buffer space now).
    pub fn write(&mut self, data: &[u8]) -> Result<usize, Error> {
        if self.state != State::Established || self.close_sent {
            return Err(Error::InvalidState);
        }
        let mut done = 0;
        while let Some(rest) = data.get(done..)
            && !rest.is_empty()
        {
            let free = self.tx.len().saturating_sub(self.tx_len);
            let n = rest
                .len()
                .min(self.send_limit)
                .min(free.saturating_sub(OVERHEAD));
            if n == 0 {
                break;
            }
            let r = self.seal_record(record::APPLICATION_DATA, rest.get(..n).unwrap_or(&[]));
            self.check(r)?;
            done = done.saturating_add(n);
        }
        Ok(done)
    }

    /// Queue `close_notify`. Reading may continue until the server closes.
    pub fn close(&mut self) -> Result<(), Error> {
        if self.state != State::Established {
            return Err(Error::InvalidState);
        }
        if !self.close_sent {
            self.close_sent = true;
            let r = self.seal_record(record::ALERT, &[1, 0]);
            self.check(r)?;
        }
        Ok(())
    }

    /// On error: queue the alert (best effort), wipe secrets, fail.
    fn check<T>(&mut self, r: Result<T, Error>) -> Result<T, Error> {
        if let Err(e) = r
            && self.state != State::Failed
        {
            if let Some(desc) = e.alert() {
                let _ = self.send_alert(desc);
            }
            self.state = State::Failed;
            self.ecdh = None;
            self.handshake_secret = None;
            self.client_hs = None;
            self.server_hs = None;
            self.client_ap = None;
            self.server_ap = None;
            self.read = None;
            self.write = None;
            self.server_key = None;
            // Received plaintext (handshake and application data).
            self.rx.zeroize();
            self.rx_len = 0;
            self.app_record = 0;
            self.hs.zeroize();
            self.hs_len = 0;
        }
        r
    }

    /// Number of secrets currently held (tests).
    #[cfg(test)]
    pub(crate) fn live_secrets(&self) -> usize {
        [
            self.handshake_secret.is_some(),
            self.client_hs.is_some(),
            self.server_hs.is_some(),
            self.client_ap.is_some(),
            self.server_ap.is_some(),
            self.read.is_some(),
            self.write.is_some(),
            self.ecdh.is_some(),
        ]
        .iter()
        .filter(|&&b| b)
        .count()
    }

    fn send_alert(&mut self, desc: u8) -> Result<(), Error> {
        if self.write.is_some() {
            return self.seal_record(record::ALERT, &[2, desc]);
        }
        let start = self.tx_len;
        let end = start.checked_add(HEADER_LEN + 2).ok_or(Error::Internal)?;
        let out = self.tx.get_mut(start..end).ok_or(Error::BufferTooSmall)?;
        for (o, v) in out.iter_mut().zip([record::ALERT, 3, 3, 0, 2, 2, desc]) {
            *o = v;
        }
        self.tx_len = end;
        Ok(())
    }

    /// Append one protected record carrying `content`.
    fn seal_record(&mut self, content_type: u8, content: &[u8]) -> Result<(), Error> {
        let start = self.tx_len;
        let body = start.checked_add(HEADER_LEN).ok_or(Error::Internal)?;
        let end = body.checked_add(content.len()).ok_or(Error::Internal)?;
        let dst = self.tx.get_mut(body..end).ok_or(Error::BufferTooSmall)?;
        for (d, s) in dst.iter_mut().zip(content) {
            *d = *s;
        }
        self.seal_in_place(content_type, content.len())
    }

    /// Protect `len` content bytes already written after a header gap at
    /// `tx[tx_len + HEADER_LEN..]`.
    fn seal_in_place(&mut self, content_type: u8, len: usize) -> Result<(), Error> {
        let start = self.tx_len;
        let write = self.write.as_mut().ok_or(Error::Internal)?;
        let out = self.tx.get_mut(start..).ok_or(Error::BufferTooSmall)?;
        let n = write.seal(out, len, content_type)?;
        self.tx_len = start.checked_add(n).ok_or(Error::Internal)?;
        Ok(())
    }

    /// Handle the first complete record. `Ok(false)`: none is complete.
    fn process_one(&mut self) -> Result<bool, Error> {
        let mut r = Reader::new(self.rx.get(..self.rx_len).unwrap_or(&[]));
        let (Ok(outer), Ok(_version), Ok(len)) = (r.u8(), r.u16(), r.u16()) else {
            return Ok(false);
        };
        let len = usize::from(len);
        if len > MAX_CIPHERTEXT {
            return Err(Error::RecordOverflow);
        }
        let total = HEADER_LEN.checked_add(len).ok_or(Error::Internal)?;
        if total > self.rx.len() {
            // The record cannot fit this client's buffer.
            return Err(Error::RecordOverflow);
        }
        if total > self.rx_len {
            return Ok(false);
        }
        let keep = self.handle_record(outer, total)?;
        if keep {
            self.app_record = total;
        } else {
            self.rx_len = shift(self.rx, total, self.rx_len);
        }
        Ok(true)
    }

    /// Returns true when the record holds application data to be read.
    fn handle_record(&mut self, outer: u8, total: usize) -> Result<bool, Error> {
        let handshaking = !matches!(
            self.state,
            State::Established | State::Failed | State::Start
        );
        let record = self.rx.get_mut(..total).ok_or(Error::Internal)?;
        let (content_type, start, len) = match outer {
            // §5: a compatibility CCS is dropped until the server Finished.
            record::CHANGE_CIPHER_SPEC => {
                return if handshaking && record.get(HEADER_LEN..) == Some(&[1][..]) {
                    Ok(false)
                } else {
                    Err(Error::UnexpectedMessage)
                };
            }
            record::HANDSHAKE | record::ALERT if self.read.is_none() => {
                if total.saturating_sub(HEADER_LEN) > MAX_PLAINTEXT {
                    return Err(Error::RecordOverflow);
                }
                (outer, HEADER_LEN, total.saturating_sub(HEADER_LEN))
            }
            record::APPLICATION_DATA => {
                let read = self.read.as_mut().ok_or(Error::UnexpectedMessage)?;
                let (t, n) = read.open(record)?;
                (t, HEADER_LEN, n)
            }
            _ => return Err(Error::UnexpectedMessage),
        };
        let end = start.checked_add(len).ok_or(Error::Internal)?;
        match content_type {
            record::HANDSHAKE => {
                if len == 0 {
                    return Err(Error::UnexpectedMessage);
                }
                if self.hs_released {
                    let src = self.rx.get(start..end).ok_or(Error::Internal)?;
                    if let Fed::KeyUpdate(requested) = self.post.feed(src)? {
                        self.apply_key_update(requested)?;
                    }
                    return Ok(false);
                }
                let src = self.rx.get(start..end).ok_or(Error::Internal)?;
                let hs_end = self.hs_len.checked_add(len).ok_or(Error::Internal)?;
                let dst = self
                    .hs
                    .get_mut(self.hs_len..hs_end)
                    .ok_or(Error::BufferTooSmall)?;
                for (d, s) in dst.iter_mut().zip(src) {
                    *d = *s;
                }
                self.hs_len = hs_end;
                self.drain_handshake()?;
                Ok(false)
            }
            record::ALERT => {
                let alert = self.rx.get(start..end).ok_or(Error::Internal)?;
                match *alert {
                    [_, 0] => {
                        self.peer_closed = true;
                        Ok(false)
                    }
                    // user_canceled is followed by close_notify (§6.1).
                    [_, 90] => Ok(false),
                    [_, desc] => Err(Error::PeerAlert(desc)),
                    _ => Err(Error::Decode),
                }
            }
            record::APPLICATION_DATA => {
                if self.state != State::Established || self.hs_len != 0 || !self.post.is_idle() {
                    return Err(Error::UnexpectedMessage);
                }
                if self.peer_closed {
                    return Err(Error::UnexpectedMessage);
                }
                if len == 0 {
                    return Ok(false);
                }
                self.app_start = start;
                self.app_end = end;
                Ok(true)
            }
            _ => Err(Error::UnexpectedMessage),
        }
    }

    /// Handle every complete handshake message in the reassembly buffer.
    fn drain_handshake(&mut self) -> Result<(), Error> {
        loop {
            let mut r = Reader::new(self.hs.get(..self.hs_len).unwrap_or(&[]));
            let (Ok(msg_type), Ok(len)) = (r.u8(), r.u24()) else {
                return Ok(());
            };
            let total = len.checked_add(4).ok_or(Error::Internal)?;
            if total > self.hs.len() {
                return Err(Error::BufferTooSmall);
            }
            if total > self.hs_len {
                return Ok(());
            }
            // CertificateVerify stays in `hs` until `process` checks it;
            // nothing behind it is handled before.
            if self.state == State::WaitCertificateVerify && msg_type == msg::CERTIFICATE_VERIFY {
                self.cv_ready = true;
                return Ok(());
            }
            // Borrow the message out of `self.hs` while handling it.
            let hs = core::mem::take(&mut self.hs);
            let result = match hs.get(..total) {
                Some(raw) => self.handle_message(msg_type, raw),
                None => Err(Error::Internal),
            };
            self.hs = hs;
            result?;
            self.hs_len = shift(self.hs, total, self.hs_len);
        }
    }

    fn handle_message(&mut self, msg_type: u8, raw: &[u8]) -> Result<(), Error> {
        let body = raw.get(4..).ok_or(Error::Internal)?;
        match (self.state, msg_type) {
            (State::WaitServerHello, msg::SERVER_HELLO) => self.on_server_hello(raw, body),
            (State::WaitEncryptedExtensions, msg::ENCRYPTED_EXTENSIONS) => {
                let limit = msg::encrypted_extensions(body, self.record_size_limit.is_some())?;
                if let Some(limit) = limit {
                    let limit = usize::from(limit).saturating_sub(1).min(MAX_PLAINTEXT);
                    self.send_limit = limit;
                }
                self.transcript.update(raw);
                self.state = State::WaitCertificate;
                Ok(())
            }
            (State::WaitCertificate, msg::CERTIFICATE_REQUEST) if !self.cert_requested => {
                msg::certificate_request(body)?;
                self.cert_requested = true;
                self.transcript.update(raw);
                Ok(())
            }
            (State::WaitCertificate, msg::CERTIFICATE) => {
                let presented = msg::certificate(body)?;
                self.server_key = Some(self.authenticate(&presented)?);
                self.transcript.update(raw);
                self.state = State::WaitCertificateVerify;
                Ok(())
            }
            (State::WaitFinished, msg::FINISHED) => self.on_server_finished(raw, body),
            (State::Established, msg::NEW_SESSION_TICKET) => msg::new_session_ticket(body),
            (State::Established, msg::KEY_UPDATE) => self.on_key_update(body),
            _ => Err(Error::UnexpectedMessage),
        }
    }

    /// Check the CertificateVerify held at the start of `hs` and remove it.
    #[inline(never)]
    fn verify_pending(&mut self) -> Result<(), Error> {
        self.cv_ready = false;
        let mut r = Reader::new(self.hs.get(..self.hs_len).unwrap_or(&[]));
        let (Ok(msg_type), Ok(len)) = (r.u8(), r.u24()) else {
            return Err(Error::Internal);
        };
        let total = len.checked_add(4).ok_or(Error::Internal)?;
        let hs = core::mem::take(&mut self.hs);
        let result = match (hs.get(..total), hs.get(4..total)) {
            (Some(raw), Some(body)) => match (self.state, msg_type) {
                (State::WaitCertificateVerify, msg::CERTIFICATE_VERIFY) => self.on_certificate_verify(raw, body),
                _ => Err(Error::Internal),
            },
            _ => Err(Error::Internal),
        };
        self.hs = hs;
        result?;
        self.hs_len = shift(self.hs, total, self.hs_len);
        Ok(())
    }

    /// Digest the CertificateVerify signs. Out of line, so the transcript
    /// hash copy is not in the frame that calls the ECDSA verification.
    #[inline(never)]
    fn cv_digest(&self) -> [u8; 32] {
        msg::verify_content_digest(&hash_of(&self.transcript))
    }

    fn on_certificate_verify(&mut self, raw: &[u8], body: &[u8]) -> Result<(), Error> {
        let sig = msg::certificate_verify(body)?;
        // ECDSA over SHA-256 of the content, as `verify` computes it.
        let digest = self.cv_digest();
        // The key is read in place (no copy in this frame) and dropped below;
        // on failure `check` drops it.
        let key = self.server_key.as_ref().ok_or(Error::Internal)?;
        let vk =
            p256::ecdsa::VerifyingKey::from_sec1_bytes(key).map_err(|_| Error::BadCertificate)?;
        let sig = p256::ecdsa::Signature::from_slice(&msg::ecdsa_signature(sig)?)
            .map_err(|_| Error::DecryptError)?;
        vk.verify_prehash(&digest, &sig)
            .map_err(|_| Error::DecryptError)?;
        self.server_key = None;
        self.transcript.update(raw);
        self.state = State::WaitFinished;
        Ok(())
    }

    /// Authenticate the presented certificates with the configured method;
    /// returns the leaf's P-256 key for CertificateVerify.
    #[inline(never)]
    fn authenticate(
        &self,
        presented: &msg::Presented<'_>,
    ) -> Result<[u8; msg::P256_POINT_LEN], Error> {
        match self.trust {
            // Pinned: the leaf SPKI hash must match a pin, and the key must
            // be P-256. Chain, names and validity are not examined.
            #[cfg(feature = "pin")]
            Trust::Pinned(pins) => {
                let cert = littlecore_der::x509::Certificate::parse(presented.leaf()?)
                    .map_err(|_| Error::BadCertificate)?;
                let pin: [u8; 32] = Sha256::digest(cert.spki.raw).into();
                if !pins.contains(&pin) {
                    return Err(Error::PinMismatch);
                }
                cert.spki
                    .ec_p256_uncompressed()
                    .copied()
                    .ok_or(Error::UnsupportedCertificate)
            }
            #[cfg(feature = "webpki")]
            Trust::WebPki(w) => {
                webpki::verify(&w, self.server_name.ok_or(Error::Internal)?, presented)
            }
        }
    }

    #[inline(never)]
    fn on_server_hello(&mut self, raw: &[u8], body: &[u8]) -> Result<(), Error> {
        let share = msg::server_hello(body)?;
        let peer = PublicKey::from_sec1_bytes(share).map_err(|_| Error::IllegalParameter)?;
        let secret = self.ecdh.take().ok_or(Error::Internal)?;
        let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
        self.transcript.update(raw);
        let hash = hash_of(&self.transcript);
        let hs = keys::handshake_secret(shared.raw_secret_bytes().as_slice())?;
        let client = keys::derive_secret(&hs, b"c hs traffic", &hash)?;
        let server = keys::derive_secret(&hs, b"s hs traffic", &hash)?;
        // §5.1: handshake messages must not span a key change.
        if self.hs_len != raw.len() {
            return Err(Error::UnexpectedMessage);
        }
        self.read = Some(Protector::new(&keys::traffic_keys(&server)?));
        self.write = Some(Protector::new(&keys::traffic_keys(&client)?));
        self.handshake_secret = Some(hs);
        self.client_hs = Some(client);
        self.server_hs = Some(server);
        self.state = State::WaitEncryptedExtensions;
        Ok(())
    }

    #[inline(never)]
    fn on_server_finished(&mut self, raw: &[u8], body: &[u8]) -> Result<(), Error> {
        if self.hs_len != raw.len() {
            return Err(Error::UnexpectedMessage);
        }
        let server_hs = self.server_hs.take().ok_or(Error::Internal)?;
        keys::finished_check(&server_hs, &hash_of(&self.transcript), body)?;
        self.transcript.update(raw);
        let hash = hash_of(&self.transcript);
        let hs = self.handshake_secret.take().ok_or(Error::Internal)?;
        let master = keys::master_secret(&hs)?;
        let client_ap = keys::derive_secret(&master, b"c ap traffic", &hash)?;
        let server_ap = keys::derive_secret(&master, b"s ap traffic", &hash)?;

        // Client flight under the handshake keys: [Certificate] Finished.
        let client_hs = self.client_hs.take().ok_or(Error::Internal)?;
        let start = self.tx_len.checked_add(HEADER_LEN).ok_or(Error::Internal)?;
        let out = self.tx.get_mut(start..).ok_or(Error::BufferTooSmall)?;
        let mut w = Writer::new(out);
        if self.cert_requested {
            // §4.4.2: no suitable certificate → empty list.
            msg::handshake(&mut w, msg::CERTIFICATE, |w| {
                w.u8(0)?;
                w.bytes(&[0, 0, 0])
            })?;
            self.transcript.update(w.written());
        }
        let cert_len = w.len();
        let verify = keys::finished_verify_data(&client_hs, &hash_of(&self.transcript))?;
        msg::handshake(&mut w, msg::FINISHED, |w| w.bytes(&verify))?;
        let total = w.len();
        let finished = w.written().get(cert_len..).ok_or(Error::Internal)?;
        self.transcript.update(finished);
        self.seal_in_place(record::HANDSHAKE, total)?;

        self.read = Some(Protector::new(&keys::traffic_keys(&server_ap)?));
        self.write = Some(Protector::new(&keys::traffic_keys(&client_ap)?));
        self.client_ap = Some(client_ap);
        self.server_ap = Some(server_ap);
        self.state = State::Established;
        Ok(())
    }

    #[inline(never)]
    fn on_key_update(&mut self, body: &[u8]) -> Result<(), Error> {
        let requested = msg::key_update(body)?;
        // The KeyUpdate is the last message under the old key (§4.6.3).
        let hs_total = body.len().saturating_add(4);
        if self.hs_len != hs_total {
            return Err(Error::UnexpectedMessage);
        }
        self.apply_key_update(requested)
    }

    /// Install the next server key and, if asked, answer with our own
    /// KeyUpdate (§4.6.3).
    fn apply_key_update(&mut self, requested: bool) -> Result<(), Error> {
        let next = keys::update_secret(self.server_ap.as_ref().ok_or(Error::Internal)?)?;
        self.read = Some(Protector::new(&keys::traffic_keys(&next)?));
        self.server_ap = Some(next);
        if requested && !self.close_sent {
            self.seal_record(record::HANDSHAKE, &[msg::KEY_UPDATE, 0, 0, 1, 0])?;
            let next = keys::update_secret(self.client_ap.as_ref().ok_or(Error::Internal)?)?;
            self.write = Some(Protector::new(&keys::traffic_keys(&next)?));
            self.client_ap = Some(next);
        }
        Ok(())
    }
}

mod post;

#[cfg(test)]
mod tests;
