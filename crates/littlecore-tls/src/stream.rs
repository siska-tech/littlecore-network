//! TinyTLS over a non-blocking byte stream (`littlecore_net::io::NbStream`, for
//! example a TinyTCP socket), itself an `NbStream` of application data.
//!
//! The adapter moves ciphertext between the transport and the client and
//! adds what the sans-I/O client leaves to its caller:
//!
//! - a handshake deadline ([`TlsStream::poll`] takes the time);
//! - transport errors and end of stream: EOF before the handshake ends, or
//!   EOF after it without `close_notify`, is an error ([`StreamError::Truncated`]),
//!   never a clean end of data;
//! - orderly close: `close_notify` is flushed before the transport is
//!   half-closed.
//!
//! Every failure is sticky. The `NbStream` view maps failures to
//! `IoError::Reset` (TLS failure, truncation) or `IoError::TimedOut`; the
//! cause stays available from [`TlsStream::error`].

use littlecore_rng::QualifiedRng;
use littlecore_net::Instant;
use littlecore_net::io::{IoError, NbStream};

use crate::{Client, Error, State};

/// Why the stream failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamError {
    /// The TLS client failed (its alert, if any, was queued to the peer).
    Tls(Error),
    /// The transport failed.
    Io(IoError),
    /// The handshake did not finish before the deadline.
    HandshakeTimeout,
    /// The transport ended without a TLS `close_notify` (during or after
    /// the handshake): data may have been cut off.
    Truncated,
}

/// A TLS session over a transport stream.
pub struct TlsStream<'b, S: NbStream> {
    tls: Client<'b>,
    io: S,
    handshake_timeout_ms: u32,
    deadline: Option<Instant>,
    error: Option<StreamError>,
    transport_eof: bool,
    close_requested: bool,
    transport_closed: bool,
}

impl<S: NbStream> core::fmt::Debug for TlsStream<'_, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TlsStream")
            .field("state", &self.tls.state())
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl<'b, S: NbStream> TlsStream<'b, S> {
    /// Wrap a client that has not started and a connected transport.
    pub fn new(tls: Client<'b>, io: S, handshake_timeout_ms: u32) -> Self {
        Self {
            tls,
            io,
            handshake_timeout_ms,
            deadline: None,
            error: None,
            transport_eof: false,
            close_requested: false,
            transport_closed: false,
        }
    }

    /// Start the handshake at `now`; it must complete within the timeout.
    pub fn start<R: QualifiedRng>(&mut self, now: Instant, rng: &mut R) -> Result<(), StreamError> {
        let r = self.tls.start(rng);
        self.started(now, r)
    }

    /// [`TlsStream::start`] with the deterministic test generator (feature
    /// `test-rng` only).
    #[cfg(any(test, feature = "test-rng"))]
    pub fn start_with_test_rng(
        &mut self,
        now: Instant,
        rng: &mut impl littlecore_rng::Randomness,
    ) -> Result<(), StreamError> {
        let r = self.tls.start_with_test_rng(rng);
        self.started(now, r)
    }

    fn started(&mut self, now: Instant, r: Result<(), Error>) -> Result<(), StreamError> {
        r.map_err(|e| self.fail(StreamError::Tls(e)))?;
        self.deadline = Some(now.add_ms(self.handshake_timeout_ms));
        self.flush();
        self.result()
    }

    /// Move bytes both ways, process received records and enforce the
    /// handshake deadline. Call whenever the transport may have progressed.
    pub fn poll(&mut self, now: Instant) -> Result<(), StreamError> {
        self.pump();
        if self.error.is_none()
            && !self.tls.is_established()
            && self.deadline.is_some_and(|d| now.reached(d))
        {
            self.fail(StreamError::HandshakeTimeout);
        }
        self.result()
    }

    /// The handshake completed and the stream has not failed.
    pub fn is_established(&self) -> bool {
        self.error.is_none() && self.tls.is_established()
    }

    /// The failure, if any.
    pub const fn error(&self) -> Option<StreamError> {
        self.error
    }

    /// The TLS client.
    pub const fn client(&self) -> &Client<'b> {
        &self.tls
    }

    /// Return the handshake buffer once the stream is established
    /// ([`Client::release_handshake`], LN5). The buffer comes back zeroed.
    /// Calling it too early is not fatal; a failure of carried-over
    /// post-handshake bytes fails the stream.
    pub fn release_handshake(&mut self) -> Result<&'b mut [u8], StreamError> {
        self.result()?;
        if !self.tls.is_established() || self.tls.handshake_released() {
            return Err(StreamError::Tls(Error::InvalidState));
        }
        match self.tls.release_handshake() {
            Ok(buf) => Ok(buf),
            Err(e) => Err(self.fail(StreamError::Tls(e))),
        }
    }

    /// The transport.
    pub fn transport(&mut self) -> &mut S {
        &mut self.io
    }

    /// Ciphertext still waiting for transport buffer space.
    pub fn pending_output(&self) -> usize {
        self.tls.pending_tx().len()
    }

    fn result(&self) -> Result<(), StreamError> {
        match self.error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn fail(&mut self, e: StreamError) -> StreamError {
        if self.error.is_none() {
            self.error = Some(e);
            // Deliver the queued alert if the transport takes it now.
            self.flush();
            if !self.transport_closed {
                self.transport_closed = true;
                self.io.close();
            }
        }
        self.error.unwrap_or(e)
    }

    /// Write queued ciphertext to the transport.
    ///
    /// A hard write error ends the connection here, without going back
    /// through [`Self::fail`]: that would retry the write on a broken
    /// transport, and the call cycle `fail -> flush -> fail` (bounded, but
    /// a cycle) would leave the static stack bound open (LN6).
    fn flush(&mut self) {
        while !self.tls.pending_tx().is_empty() && !self.transport_closed {
            match self.io.write(self.tls.pending_tx()) {
                Ok(n) => self.tls.consume_tx(n),
                Err(IoError::WouldBlock) => break,
                Err(e) => {
                    if self.error.is_none() {
                        self.error = Some(StreamError::Io(e));
                    }
                    self.transport_closed = true;
                    self.io.close();
                    return;
                }
            }
        }
        if self.close_requested && self.tls.pending_tx().is_empty() && !self.transport_closed {
            self.transport_closed = true;
            self.io.close();
        }
    }

    fn pump(&mut self) {
        if self.error.is_some() {
            return;
        }
        self.flush();
        while !self.transport_eof {
            let space = self.tls.rx_space();
            if space.is_empty() {
                break;
            }
            match self.io.read(space) {
                Ok(0) | Err(IoError::WouldBlock) => break,
                Ok(n) => self.tls.commit_rx(n),
                Err(IoError::Finished) => self.transport_eof = true,
                Err(e) => {
                    let _ = self.fail(StreamError::Io(e));
                    return;
                }
            }
        }
        if let Err(e) = self.tls.process() {
            let _ = self.fail(StreamError::Tls(e));
            return;
        }
        self.flush();
        // EOF before the handshake completed cannot be recovered.
        if self.transport_eof
            && self.error.is_none()
            && !matches!(self.tls.state(), State::Established)
        {
            let _ = self.fail(StreamError::Truncated);
        }
    }
}

impl<S: NbStream> NbStream for TlsStream<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
        self.pump();
        if let Some(e) = self.error {
            return Err(io_error(e));
        }
        match self.tls.read(buf) {
            Ok(0) if !buf.is_empty() => {
                if self.transport_eof {
                    // EOF without close_notify after the handshake.
                    Err(io_error(self.fail(StreamError::Truncated)))
                } else {
                    Err(IoError::WouldBlock)
                }
            }
            Ok(n) => {
                self.flush();
                Ok(n)
            }
            Err(Error::Closed) => Err(IoError::Finished),
            Err(e) => Err(io_error(self.fail(StreamError::Tls(e)))),
        }
    }

    fn write(&mut self, data: &[u8]) -> Result<usize, IoError> {
        self.pump();
        if let Some(e) = self.error {
            return Err(io_error(e));
        }
        if !self.tls.is_established() {
            return Err(IoError::WouldBlock);
        }
        if self.close_requested {
            return Err(IoError::InvalidState);
        }
        match self.tls.write(data) {
            Ok(0) if !data.is_empty() => {
                self.flush();
                Err(IoError::WouldBlock)
            }
            Ok(n) => {
                self.flush();
                Ok(n)
            }
            Err(e) => Err(io_error(self.fail(StreamError::Tls(e)))),
        }
    }

    /// Queue `close_notify`; the transport is half-closed once it is sent.
    fn close(&mut self) {
        if self.close_requested || self.error.is_some() {
            return;
        }
        self.close_requested = true;
        if self.tls.is_established()
            && let Err(e) = self.tls.close()
        {
            let _ = self.fail(StreamError::Tls(e));
            return;
        }
        self.flush();
    }
}

fn io_error(e: StreamError) -> IoError {
    match e {
        StreamError::Io(e) => e,
        StreamError::HandshakeTimeout => IoError::TimedOut,
        StreamError::Tls(_) | StreamError::Truncated => IoError::Reset,
    }
}

// The adapter tests use a pinned client.
#[cfg(all(test, feature = "pin"))]
mod tests;
