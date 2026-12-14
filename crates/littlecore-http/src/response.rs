//! Incremental, bounded HTTP/1.1 response decoder (RFC 9112).

use crate::HttpError;

/// Decoder limits. The response head (status line and fields) is bounded by
/// the length of the caller's head buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Largest accepted body (decoded bytes).
    pub max_body: u64,
    /// Longest chunk extension (bytes after the size, before CRLF).
    pub max_chunk_ext: u16,
    /// Largest trailer section (bytes; trailer lines are checked for control
    /// characters and dropped).
    pub max_trailer: u16,
    /// Interim (1xx) responses accepted before the final one.
    pub max_interim: u8,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_body: 1 << 20, max_chunk_ext: 64, max_trailer: 512, max_interim: 4 }
    }
}

/// How the body is delimited (RFC 9112 §6.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Framing {
    /// No body (1xx, 204, 304, or a response to HEAD).
    None,
    /// `Content-Length`.
    Length(u64),
    /// `Transfer-Encoding: chunked`.
    Chunked,
    /// Neither: the body ends when the connection closes.
    UntilClose,
}

/// Decoder output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event<'i> {
    /// All input was consumed; supply more (or call
    /// [`ResponseDecoder::finish`] at end of stream).
    NeedMore,
    /// The final response head is complete: see [`ResponseDecoder::head`].
    Head,
    /// Body bytes, borrowed from the input (no copy).
    Body(&'i [u8]),
    /// The message is complete.
    End,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Chunk {
    Size { value: u64, digits: u8 },
    Ext { len: u16 },
    SizeLf,
    Data(u64),
    DataCr,
    DataLf,
    TrailerStart,
    TrailerLine,
    TrailerLf { empty: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Head,
    Length(u64),
    Chunked(Chunk),
    UntilClose,
    Done,
    Failed(HttpError),
}

/// A parsed response head, borrowed from the decoder's head buffer.
#[derive(Clone, Copy, Debug)]
pub struct Head<'h> {
    raw: &'h [u8],
    /// Status code (200..=599 for a final response).
    pub status: u16,
    /// HTTP minor version (0 or 1).
    pub minor: u8,
    /// Body framing.
    pub framing: Framing,
    /// The connection may carry another request after this response.
    pub keep_alive: bool,
}

impl<'h> Head<'h> {
    /// Reason phrase.
    pub fn reason(&self) -> &'h [u8] {
        let line = lines(self.raw).next().unwrap_or(&[]);
        line.get(13..).unwrap_or(&[])
    }

    /// Field lines as `(name, value)`, values trimmed of optional
    /// whitespace.
    pub fn headers(&self) -> impl Iterator<Item = (&'h [u8], &'h [u8])> + 'h {
        lines(self.raw).skip(1).filter_map(split_field)
    }

    /// First value of field `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&'h [u8]> {
        self.headers().find(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes())).map(|(_, v)| v)
    }

    /// Decoded body length when known in advance.
    pub fn content_length(&self) -> Option<u64> {
        match self.framing {
            Framing::Length(n) => Some(n),
            Framing::None => Some(0),
            _ => None,
        }
    }
}

/// Lines of a head without the final empty line (CRLF separated).
fn lines(raw: &[u8]) -> impl Iterator<Item = &[u8]> {
    raw.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l)).filter(|l| !l.is_empty())
}

/// RFC 9110 tchar as a 256-bit table (LN5: one lookup per byte instead of a
/// search of the 15 symbols).
// Evaluated at compile time: an out-of-range index or overflow fails the
// build, it cannot panic at run time.
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
const TCHAR: [u32; 8] = {
    let mut t = [0u32; 8];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        let symbol = matches!(c, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~');
        if c.is_ascii_alphanumeric() || symbol {
            t[b / 32] |= 1 << (b % 32);
        }
        b += 1;
    }
    t
};

pub(crate) fn is_tchar(b: u8) -> bool {
    TCHAR.get(usize::from(b >> 5)).is_some_and(|w| (w >> (b & 31)) & 1 == 1)
}

fn trim_ows(mut v: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = v {
        v = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = v {
        v = rest;
    }
    v
}

fn split_field(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|&b| b == b':')?;
    let (name, rest) = line.split_at(colon);
    Some((name, trim_ows(rest.get(1..)?)))
}

/// Comma-separated list elements, trimmed, empty elements skipped.
fn list(v: &[u8]) -> impl Iterator<Item = &[u8]> {
    v.split(|&b| b == b',').map(trim_ows).filter(|e| !e.is_empty())
}

fn parse_decimal(v: &[u8]) -> Option<u64> {
    if v.is_empty() || v.len() > 19 {
        return None;
    }
    v.iter().try_fold(0u64, |acc, &b| {
        let d = b.checked_sub(b'0').filter(|d| *d < 10)?;
        acc.checked_mul(10)?.checked_add(u64::from(d))
    })
}

/// Incremental response decoder over a caller-owned head buffer.
///
/// Feed bytes with [`ResponseDecoder::decode`] in any split; body bytes are
/// returned as slices of the input. Strict on framing (RFC 9112 §6.3):
/// `Transfer-Encoding` other than exactly `chunked`, `Transfer-Encoding`
/// together with `Content-Length`, differing `Content-Length` values,
/// obsolete line folding, whitespace before a colon, bare CR or LF, and
/// non-HTTP/1.x versions are errors. Errors are latched.
#[derive(Debug)]
pub struct ResponseDecoder<'h> {
    buf: &'h mut [u8],
    len: usize,
    limits: Limits,
    head_request: bool,
    state: State,
    status: u16,
    minor: u8,
    framing: Framing,
    keep_alive: bool,
    body: u64,
    side: u16,
    interim: u8,
    pending: u64,
}

impl<'h> ResponseDecoder<'h> {
    /// Decoder for the response to a request of the given kind (`head_request`:
    /// the request was HEAD, so no body follows).
    pub fn new(head_buf: &'h mut [u8], limits: Limits, head_request: bool) -> Self {
        Self { buf: head_buf, len: 0, limits, head_request, state: State::Head, status: 0, minor: 0, framing: Framing::None, keep_alive: false, body: 0, side: 0, interim: 0, pending: 0 }
    }

    /// Reset for the next response on the same connection.
    pub fn reset(&mut self, head_request: bool) {
        self.buf.fill(0);
        *self = Self { buf: core::mem::take(&mut self.buf), ..Self::new(&mut [], self.limits, head_request) };
    }

    /// The final response head, once [`Event::Head`] was returned.
    pub fn head(&self) -> Option<Head<'_>> {
        if matches!(self.state, State::Head | State::Failed(_)) {
            return None;
        }
        Some(Head { raw: self.buf.get(..self.len)?, status: self.status, minor: self.minor, framing: self.framing, keep_alive: self.keep_alive })
    }

    /// True once the message is complete.
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// Body bytes delivered so far (for chunked bodies: announced by the
    /// chunk sizes read so far).
    pub fn body_len(&self) -> u64 {
        self.body
    }

    fn fail(&mut self, e: HttpError) -> HttpError {
        self.state = State::Failed(e);
        e
    }

    /// Feed input. Returns the bytes consumed and the next event; on
    /// [`Event::NeedMore`] everything was consumed, otherwise advance the
    /// input by the count and call again.
    pub fn decode<'i>(&mut self, input: &'i [u8]) -> Result<(usize, Event<'i>), HttpError> {
        match self.step(input) {
            Ok(r) => Ok(r),
            Err(e) => Err(self.fail(e)),
        }
    }

    fn step<'i>(&mut self, input: &'i [u8]) -> Result<(usize, Event<'i>), HttpError> {
        let mut i = 0usize;
        loop {
            match self.state {
                State::Failed(e) => return Err(e),
                State::Done => return Ok((i, Event::End)),
                State::Head => {
                    let rest = input.get(i..).unwrap_or(&[]);
                    if rest.is_empty() {
                        return Ok((i, Event::NeedMore));
                    }
                    let (n, end) = self.push_head_run(rest)?;
                    i = i.saturating_add(n);
                    if end && self.finish_head()? {
                        return Ok((i, Event::Head));
                    }
                }
                State::Length(rem) => {
                    let rest = input.get(i..).unwrap_or(&[]);
                    if rem == 0 {
                        self.state = State::Done;
                        return Ok((i, Event::End));
                    }
                    if rest.is_empty() {
                        return Ok((i, Event::NeedMore));
                    }
                    let n = usize::try_from(rem).unwrap_or(usize::MAX).min(rest.len());
                    let take = rest.get(..n).unwrap_or(&[]);
                    self.state = State::Length(rem.saturating_sub(n as u64));
                    self.count(n)?;
                    return Ok((i.saturating_add(n), Event::Body(take)));
                }
                State::UntilClose => {
                    let rest = input.get(i..).unwrap_or(&[]);
                    if rest.is_empty() {
                        return Ok((i, Event::NeedMore));
                    }
                    self.count(rest.len())?;
                    return Ok((input.len(), Event::Body(rest)));
                }
                State::Chunked(Chunk::Data(rem)) => {
                    let rest = input.get(i..).unwrap_or(&[]);
                    if rest.is_empty() {
                        return Ok((i, Event::NeedMore));
                    }
                    let n = usize::try_from(rem).unwrap_or(usize::MAX).min(rest.len());
                    let take = rest.get(..n).unwrap_or(&[]);
                    let left = rem.saturating_sub(n as u64);
                    self.state = State::Chunked(if left == 0 { Chunk::DataCr } else { Chunk::Data(left) });
                    return Ok((i.saturating_add(n), Event::Body(take)));
                }
                State::Chunked(c) => {
                    let Some(&b) = input.get(i) else { return Ok((i, Event::NeedMore)) };
                    i = i.saturating_add(1);
                    self.chunk_byte(c, b)?;
                }
            }
        }
    }

    fn count(&mut self, n: usize) -> Result<(), HttpError> {
        self.body = self.body.saturating_add(n as u64);
        if self.body > self.limits.max_body { Err(HttpError::BodyTooLarge) } else { Ok(()) }
    }

    /// Append head bytes from `rest` up to the end of the head (CRLF CRLF)
    /// or of `rest`. Returns the bytes taken and whether the head ended.
    ///
    /// LN5: one pass with the last four bytes in a register, then one copy,
    /// instead of a decoder step per byte. Same checks in the same order per
    /// byte: bare CR or LF (`BadHead`), then room (`HeadTooLarge`).
    fn push_head_run(&mut self, rest: &[u8]) -> Result<(usize, bool), HttpError> {
        // The last (up to) three bytes already buffered, oldest first.
        let held = self.buf.get(self.len.saturating_sub(3)..self.len).unwrap_or(&[]);
        let mut w = held.iter().fold(0u32, |w, &b| (w << 8) | u32::from(b));
        let mut have_prev = self.len > 0;
        let room = self.buf.len().saturating_sub(self.len);
        let mut n = 0usize;
        let mut end = false;
        for &b in rest {
            let prev_cr = have_prev && w & 0xff == u32::from(b'\r');
            if prev_cr != (b == b'\n') {
                return Err(HttpError::BadHead);
            }
            if n >= room {
                return Err(HttpError::HeadTooLarge);
            }
            n = n.saturating_add(1);
            have_prev = true;
            w = (w << 8) | u32::from(b);
            if w == u32::from_be_bytes(*b"\r\n\r\n") {
                end = true;
                break;
            }
        }
        let start = self.len;
        let stop = start.saturating_add(n);
        let (Some(dst), Some(src)) = (self.buf.get_mut(start..stop), rest.get(..n)) else {
            return Err(HttpError::HeadTooLarge);
        };
        // Element-wise: `copy_from_slice` keeps a length-mismatch panic the
        // compiler cannot rule out (strict link).
        for (d, s) in dst.iter_mut().zip(src) {
            *d = *s;
        }
        self.len = stop;
        Ok((n, end))
    }

    /// Parse a complete head. Returns false for an interim response that
    /// was discarded.
    fn finish_head(&mut self) -> Result<bool, HttpError> {
        let raw = self.buf.get(..self.len).unwrap_or(&[]);
        let mut it = lines(raw);
        let status_line = it.next().ok_or(HttpError::BadStatusLine)?;
        let (minor, status) = parse_status_line(status_line)?;
        let mut content_length: Option<u64> = None;
        let mut te = false;
        let mut chunked_last = false;
        let mut close = false;
        let mut keep = false;
        for line in it {
            if matches!(line.first(), Some(b' ' | b'\t')) {
                return Err(HttpError::ObsoleteFold);
            }
            let (name, value) = split_field(line).ok_or(HttpError::BadHeader)?;
            if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
                return Err(HttpError::BadHeader);
            }
            if !value.iter().all(|&b| b == b'\t' || b == b' ' || (0x21..=0x7e).contains(&b) || b >= 0x80) {
                return Err(HttpError::BadHeader);
            }
            if name.eq_ignore_ascii_case(b"content-length") {
                for v in value.split(|&b| b == b',').map(trim_ows) {
                    let n = parse_decimal(v).ok_or(HttpError::BadFraming)?;
                    if content_length.is_some_and(|c| c != n) {
                        return Err(HttpError::BadFraming);
                    }
                    content_length = Some(n);
                }
            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                for coding in list(value) {
                    if te && chunked_last {
                        // Anything after chunked: chunked is not last.
                        return Err(HttpError::UnsupportedCoding);
                    }
                    te = true;
                    chunked_last = coding.eq_ignore_ascii_case(b"chunked");
                    if !chunked_last {
                        return Err(HttpError::UnsupportedCoding);
                    }
                }
            } else if name.eq_ignore_ascii_case(b"connection") {
                for t in list(value) {
                    close |= t.eq_ignore_ascii_case(b"close");
                    keep |= t.eq_ignore_ascii_case(b"keep-alive");
                }
            }
        }
        if (100..200).contains(&status) {
            if status == 101 {
                return Err(HttpError::Unsupported);
            }
            self.interim = self.interim.saturating_add(1);
            if self.interim > self.limits.max_interim {
                return Err(HttpError::Unsupported);
            }
            self.buf.fill(0);
            self.len = 0;
            return Ok(false);
        }
        if te && (content_length.is_some() || minor == 0) {
            return Err(HttpError::BadFraming);
        }
        let framing = if self.head_request || status == 204 || status == 304 {
            Framing::None
        } else if te {
            Framing::Chunked
        } else if let Some(n) = content_length {
            Framing::Length(n)
        } else {
            Framing::UntilClose
        };
        if let Framing::Length(n) = framing
            && n > self.limits.max_body
        {
            return Err(HttpError::BodyTooLarge);
        }
        self.status = status;
        self.minor = minor;
        self.framing = framing;
        self.keep_alive = framing != Framing::UntilClose && !close && (minor == 1 || keep);
        self.state = match framing {
            Framing::None => State::Done,
            Framing::Length(n) => State::Length(n),
            Framing::Chunked => State::Chunked(Chunk::Size { value: 0, digits: 0 }),
            Framing::UntilClose => State::UntilClose,
        };
        // The head stays readable; it is complete even when the body is
        // empty (Done is reported by the next decode call).
        if self.state == State::Done {
            self.state = State::Length(0);
        }
        Ok(true)
    }

    fn chunk_byte(&mut self, c: Chunk, b: u8) -> Result<(), HttpError> {
        let next = match c {
            Chunk::Size { value, digits } => match b {
                b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' => {
                    let d = (b as char).to_digit(16).unwrap_or(0);
                    if digits >= 16 {
                        return Err(HttpError::BadChunk);
                    }
                    let v = value.checked_mul(16).and_then(|v| v.checked_add(u64::from(d))).ok_or(HttpError::BadChunk)?;
                    Chunk::Size { value: v, digits: digits.saturating_add(1) }
                }
                _ if digits == 0 => return Err(HttpError::BadChunk),
                b'\r' => {
                    self.pending_size(value)?;
                    Chunk::SizeLf
                }
                b';' | b' ' | b'\t' => {
                    self.pending_size(value)?;
                    Chunk::Ext { len: 1 }
                }
                _ => return Err(HttpError::BadChunk),
            },
            Chunk::Ext { len } => match b {
                b'\r' => Chunk::SizeLf,
                b'\n' => return Err(HttpError::BadChunk),
                _ if b < 0x20 && b != b'\t' || b == 0x7f => return Err(HttpError::BadChunk),
                _ => {
                    if len >= self.limits.max_chunk_ext {
                        return Err(HttpError::BadChunk);
                    }
                    Chunk::Ext { len: len.saturating_add(1) }
                }
            },
            Chunk::SizeLf => {
                if b != b'\n' {
                    return Err(HttpError::BadChunk);
                }
                match self.take_size() {
                    0 => Chunk::TrailerStart,
                    n => Chunk::Data(n),
                }
            }
            Chunk::Data(_) => return Err(HttpError::BadChunk),
            Chunk::DataCr => {
                if b != b'\r' {
                    return Err(HttpError::BadChunk);
                }
                Chunk::DataLf
            }
            Chunk::DataLf => {
                if b != b'\n' {
                    return Err(HttpError::BadChunk);
                }
                Chunk::Size { value: 0, digits: 0 }
            }
            Chunk::TrailerStart | Chunk::TrailerLine => {
                self.side = self.side.saturating_add(1);
                if self.side > self.limits.max_trailer {
                    return Err(HttpError::BadTrailer);
                }
                match b {
                    b'\r' => Chunk::TrailerLf { empty: c == Chunk::TrailerStart },
                    b'\n' => return Err(HttpError::BadTrailer),
                    b' ' | b'\t' if c == Chunk::TrailerStart => return Err(HttpError::ObsoleteFold),
                    _ if b < 0x20 && b != b'\t' || b == 0x7f => return Err(HttpError::BadTrailer),
                    _ => Chunk::TrailerLine,
                }
            }
            Chunk::TrailerLf { empty } => {
                if b != b'\n' {
                    return Err(HttpError::BadTrailer);
                }
                if empty {
                    self.state = State::Done;
                    return Ok(());
                }
                Chunk::TrailerStart
            }
        };
        self.state = State::Chunked(next);
        Ok(())
    }

    /// Remember the chunk size until its CRLF and check the body limit.
    fn pending_size(&mut self, value: u64) -> Result<(), HttpError> {
        let total = self.body.checked_add(value).ok_or(HttpError::BodyTooLarge)?;
        if total > self.limits.max_body {
            return Err(HttpError::BodyTooLarge);
        }
        self.body = total;
        self.pending = value;
        Ok(())
    }

    fn take_size(&mut self) -> u64 {
        core::mem::take(&mut self.pending)
    }

    /// End of stream. Completes a close-delimited body; anything else that
    /// is not complete is [`HttpError::Truncated`].
    pub fn finish(&mut self) -> Result<(), HttpError> {
        match self.state {
            State::Done => Ok(()),
            State::UntilClose => {
                self.state = State::Done;
                Ok(())
            }
            State::Length(0) => {
                self.state = State::Done;
                Ok(())
            }
            State::Failed(e) => Err(e),
            _ => Err(self.fail(HttpError::Truncated)),
        }
    }
}

fn parse_status_line(line: &[u8]) -> Result<(u8, u16), HttpError> {
    let minor = match line.get(..8) {
        Some(b"HTTP/1.1") => 1,
        Some(b"HTTP/1.0") => 0,
        Some(v) if v.starts_with(b"HTTP/") => return Err(HttpError::BadVersion),
        _ => return Err(HttpError::BadStatusLine),
    };
    if line.get(8) != Some(&b' ') {
        return Err(HttpError::BadStatusLine);
    }
    let code = line.get(9..12).ok_or(HttpError::BadStatusLine)?;
    let status = parse_decimal(code).filter(|_| code.iter().all(u8::is_ascii_digit)).ok_or(HttpError::BadStatusLine)?;
    if !(100..=599).contains(&status) {
        return Err(HttpError::BadStatusLine);
    }
    match line.get(12) {
        None | Some(b' ') => {}
        _ => return Err(HttpError::BadStatusLine),
    }
    let reason = line.get(13..).unwrap_or(&[]);
    if !reason.iter().all(|&b| b == b'\t' || b == b' ' || (0x21..=0x7e).contains(&b) || b >= 0x80) {
        return Err(HttpError::BadStatusLine);
    }
    Ok((minor, u16::try_from(status).unwrap_or(0)))
}
