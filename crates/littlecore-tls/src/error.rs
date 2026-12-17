//! Errors and their TLS alerts (RFC 8446 §6).

use littlecore_rng::RngError;

/// A TLS failure. Every error during or after the handshake is fatal: the
/// client sends the matching alert (if any) and refuses further use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed message (`decode_error`).
    Decode,
    /// Message or record not allowed in this state (`unexpected_message`).
    UnexpectedMessage,
    /// A field has a value this client did not offer (`illegal_parameter`).
    IllegalParameter,
    /// The server sent an extension this client did not offer
    /// (`unsupported_extension`).
    UnsupportedExtension,
    /// A required extension is missing (`missing_extension`).
    MissingExtension,
    /// The server did not negotiate TLS 1.3 (`protocol_version`).
    ProtocolVersion,
    /// No acceptable parameters, including a HelloRetryRequest: this client
    /// offers exactly one group (`handshake_failure`).
    HandshakeFailure,
    /// Record authentication failed (`bad_record_mac`).
    BadRecordMac,
    /// A record exceeds the protocol limit or this client's buffer
    /// (`record_overflow`).
    RecordOverflow,
    /// Signature or Finished verification failed (`decrypt_error`).
    DecryptError,
    /// The certificate could not be parsed (`bad_certificate`).
    BadCertificate,
    /// The leaf key is not a P-256 key (`unsupported_certificate`).
    UnsupportedCertificate,
    /// The leaf SubjectPublicKeyInfo matches no configured pin
    /// (`bad_certificate`).
    PinMismatch,
    /// WebPKI: no subjectAltName dNSName matches the server name
    /// (`bad_certificate`).
    NameMismatch,
    /// WebPKI: a certificate is outside its validity period at the trusted
    /// time (`certificate_expired`).
    CertificateExpired,
    /// WebPKI: the chain does not reach a configured trust anchor
    /// (`unknown_ca`).
    UnknownCa,
    /// The record sequence number would wrap (no alert; the connection ends).
    SequenceExhausted,
    /// The peer sent a fatal alert (its description code).
    PeerAlert(u8),
    /// The peer closed the connection (`close_notify`); no more data.
    Closed,
    /// Randomness was unavailable (`internal_error`).
    Rng(RngError),
    /// A caller-owned buffer is too small for the next operation.
    BufferTooSmall,
    /// The call is not valid in the current state (API misuse, or use after
    /// a fatal error).
    InvalidState,
    /// The configuration is invalid (for example an IP literal as SNI).
    Config,
    /// An internal invariant failed (`internal_error`).
    Internal,
}

impl From<RngError> for Error {
    fn from(e: RngError) -> Self {
        Error::Rng(e)
    }
}

impl Error {
    /// The alert description this client sends for the error, if any.
    pub const fn alert(self) -> Option<u8> {
        Some(match self {
            Error::Decode => 50,
            Error::UnexpectedMessage => 10,
            Error::IllegalParameter => 47,
            Error::UnsupportedExtension => 110,
            Error::MissingExtension => 109,
            Error::ProtocolVersion => 70,
            Error::HandshakeFailure => 40,
            Error::BadRecordMac => 20,
            Error::RecordOverflow => 22,
            Error::DecryptError => 51,
            Error::BadCertificate | Error::PinMismatch | Error::NameMismatch => 42,
            Error::CertificateExpired => 45,
            Error::UnknownCa => 48,
            Error::UnsupportedCertificate => 43,
            Error::Rng(_) | Error::Internal | Error::BufferTooSmall => 80,
            Error::SequenceExhausted
            | Error::PeerAlert(_)
            | Error::Closed
            | Error::InvalidState
            | Error::Config => {
                return None;
            }
        })
    }
}
