//! One request/response exchange over a non-blocking stream.

use littlecore_net::Instant;
use littlecore_net::io::{IoError, NbStream};

use crate::HttpError;
use crate::response::{Event, Head, Limits, ResponseDecoder};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Sending,
    Receiving,
    Done,
    Failed(HttpError),
}

/// Drives one exchange: [`Exchange::send`] the request bytes, then
/// [`Exchange::recv`] until [`Event::End`].
///
/// The stream may be plaintext (TinyTCP) or a TLS stream (TinyTLS); both
/// implement [`NbStream`]. The stream must report [`IoError::Finished`]
/// only for an orderly end (TinyTLS does so only after `close_notify`; a
/// TLS transport end without it is an error), because a close-delimited
/// body is complete exactly when the stream finishes. An end in any other
/// state is [`HttpError::Truncated`], never a short success.
///
/// Received bytes are read into the caller's `rx` buffer and body slices
/// are returned borrowed from it: the only plaintext copy on the receive
/// path is the stream's own copy into `rx`.
#[derive(Debug)]
pub struct Exchange<'h> {
    dec: ResponseDecoder<'h>,
    phase: Phase,
    sent: usize,
    start: usize,
    end: usize,
    deadline: Option<Instant>,
}

impl<'h> Exchange<'h> {
    /// New exchange; the response head is kept in `head_buf` (its length
    /// bounds the head).
    pub fn new(head_buf: &'h mut [u8], limits: Limits) -> Self {
        Self { dec: ResponseDecoder::new(head_buf, limits, false), phase: Phase::Sending, sent: 0, start: 0, end: 0, deadline: None }
    }

    /// Fail with [`HttpError::TimedOut`] once `now` reaches `deadline`.
    pub fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }

    /// Reuse for another request on a kept-alive connection. Refused unless
    /// the previous response completed with keep-alive and no unread bytes.
    pub fn reuse(&mut self) -> Result<(), HttpError> {
        let ok = self.phase == Phase::Done && self.dec.head().is_some_and(|h| h.keep_alive) && self.start == self.end;
        if !ok {
            return Err(HttpError::InvalidState);
        }
        self.dec.reset(false);
        self.phase = Phase::Sending;
        self.sent = 0;
        self.start = 0;
        self.end = 0;
        Ok(())
    }

    /// LN6: zero every byte of `rx` that holds no unread response data
    /// (body slices already returned, and stale bytes after the unread
    /// ones). The exchange keeps going: call it after consuming each body
    /// slice so that delivered plaintext does not stay in `rx`.
    pub fn scrub(&self, rx: &mut [u8]) {
        let end = self.end.min(rx.len());
        let start = self.start.min(end);
        if let Some(done) = rx.get_mut(..start) {
            done.fill(0);
        }
        if let Some(stale) = rx.get_mut(end..) {
            stale.fill(0);
        }
    }

    /// LN6: erase all received plaintext: `rx` and the response head
    /// buffer. Use it when a response completes or fails, or before the
    /// connection is dropped. Returns true if the exchange could be reused
    /// (completed, keep-alive, nothing unread); it is then ready for the
    /// next request as after [`Exchange::reuse`]. Otherwise it is ended:
    /// further calls fail with the earlier error, or
    /// [`HttpError::InvalidState`].
    pub fn wipe(&mut self, rx: &mut [u8]) -> bool {
        rx.fill(0);
        let reusable = self.phase == Phase::Done && self.dec.head().is_some_and(|h| h.keep_alive) && self.start == self.end;
        self.dec.reset(false);
        self.sent = 0;
        self.start = 0;
        self.end = 0;
        self.phase = match self.phase {
            _ if reusable => Phase::Sending,
            Phase::Failed(e) => Phase::Failed(e),
            _ => Phase::Failed(HttpError::InvalidState),
        };
        reusable
    }

    /// The final response head (after [`Event::Head`]).
    pub fn head(&self) -> Option<Head<'_>> {
        self.dec.head()
    }

    fn fail(&mut self, e: HttpError) -> HttpError {
        if let Phase::Failed(prev) = self.phase {
            return prev;
        }
        self.phase = Phase::Failed(e);
        e
    }

    fn check_time(&mut self, now: Instant) -> Result<(), HttpError> {
        match self.phase {
            Phase::Failed(e) => return Err(e),
            _ if self.deadline.is_some_and(|d| now.reached(d)) && self.phase != Phase::Done => return Err(self.fail(HttpError::TimedOut)),
            _ => {}
        }
        Ok(())
    }

    /// Write `data[self.sent..]`. Call with the same bytes (the request
    /// head followed by any body, possibly in pieces the caller tracks)
    /// until it returns `Ok(true)`. `last` marks the final piece; then the
    /// exchange moves to receiving.
    pub fn send<S: NbStream>(&mut self, now: Instant, stream: &mut S, data: &[u8], last: bool) -> Result<bool, HttpError> {
        self.check_time(now)?;
        if self.phase != Phase::Sending {
            return Err(self.fail(HttpError::InvalidState));
        }
        while let Some(rest) = data.get(self.sent..).filter(|r| !r.is_empty()) {
            match stream.write(rest) {
                Ok(0) | Err(IoError::WouldBlock) => return Ok(false),
                Ok(n) => self.sent = self.sent.saturating_add(n.min(rest.len())),
                Err(e) => return Err(self.fail(HttpError::Io(e))),
            }
        }
        self.sent = 0;
        if last {
            self.phase = Phase::Receiving;
        }
        Ok(true)
    }

    /// Receive and decode. [`Event::NeedMore`] means the stream would
    /// block: call again later. Body slices borrow `rx`, which must be the
    /// same buffer on every call (unconsumed bytes stay in it).
    pub fn recv<'r, S: NbStream>(&mut self, now: Instant, stream: &mut S, rx: &'r mut [u8]) -> Result<Event<'r>, HttpError> {
        self.check_time(now)?;
        match self.phase {
            Phase::Receiving => {}
            Phase::Done => return Ok(Event::End),
            _ => return Err(self.fail(HttpError::InvalidState)),
        }
        if self.end > rx.len() {
            return Err(self.fail(HttpError::InvalidState));
        }
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            // The message may be complete without more input (a body whose
            // length is reached, or no body): never wait on the stream then,
            // since a kept-alive server sends nothing more.
            match self.dec.decode(&[]) {
                Ok((_, Event::End)) => {
                    self.phase = Phase::Done;
                    return Ok(Event::End);
                }
                Ok(_) => {}
                Err(e) => return Err(self.fail(e)),
            }
            match stream.read(rx) {
                Ok(0) | Err(IoError::WouldBlock) => return Ok(Event::NeedMore),
                Ok(n) => self.end = n.min(rx.len()),
                Err(IoError::Finished) => {
                    return match self.dec.finish() {
                        Ok(()) => {
                            self.phase = Phase::Done;
                            Ok(Event::End)
                        }
                        Err(e) => Err(self.fail(e)),
                    };
                }
                Err(e) => return Err(self.fail(HttpError::Io(e))),
            }
        }
        let rx: &'r [u8] = rx;
        let window = rx.get(self.start..self.end).unwrap_or(&[]);
        match self.dec.decode(window) {
            Ok((used, ev)) => {
                self.start = self.start.saturating_add(used).min(self.end);
                if ev == Event::End {
                    self.phase = Phase::Done;
                    if self.start != self.end {
                        // Bytes after the message: never a second response
                        // (no pipelining), so the connection is not reusable.
                        return Err(self.fail(HttpError::TrailingData));
                    }
                }
                Ok(ev)
            }
            Err(e) => Err(self.fail(e)),
        }
    }
}
