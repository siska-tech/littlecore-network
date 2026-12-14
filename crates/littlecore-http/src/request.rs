//! Request head writer (RFC 9110, RFC 9112 §3).

use littlecore_uri::UriRef;
use littlecore_uri::policy::{Origin, OriginHost, Rules, Scheme};

use crate::HttpError;

/// Request method.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    /// GET (no body).
    Get,
    /// POST with a `Content-Length` body.
    Post,
}

/// A caller-supplied header field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header<'a> {
    /// Field name (token).
    pub name: &'a str,
    /// Field value (visible ASCII, space, tab, or obs-text bytes).
    pub value: &'a str,
}

/// Fields this crate writes itself; callers may not supply them.
const MANAGED: [&str; 9] = ["host", "content-length", "transfer-encoding", "connection", "te", "trailer", "upgrade", "keep-alive", "expect"];

/// A request to one origin.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Method.
    pub method: Method,
    /// Destination, checked by the TinyURI policy.
    pub origin: Origin<'a>,
    /// Path (`""` is sent as `/`).
    pub path: &'a str,
    /// Query without `?`.
    pub query: Option<&'a str>,
    /// Additional fields.
    pub headers: &'a [Header<'a>],
    /// Body length (POST; must be 0 for GET).
    pub content_length: u64,
    /// Ask to keep the connection open (otherwise `Connection: close`).
    pub keep_alive: bool,
}

impl<'a> Request<'a> {
    fn from_uri(method: Method, uri: &UriRef<'a>, rules: &Rules, content_length: u64) -> Result<Self, HttpError> {
        let origin = Origin::from_uri(uri, rules).map_err(HttpError::Policy)?;
        if !matches!(origin.scheme, Scheme::Http | Scheme::Https) {
            return Err(HttpError::UnsupportedScheme);
        }
        let path = uri.path();
        if !(path.is_empty() || path.starts_with('/')) {
            return Err(HttpError::InvalidRequest);
        }
        Ok(Self { method, origin, path, query: uri.query(), headers: &[], content_length, keep_alive: true })
    }

    /// `GET` for an absolute `http`/`https` URI accepted by `rules`. The
    /// fragment is not sent.
    pub fn get(uri: &UriRef<'a>, rules: &Rules) -> Result<Self, HttpError> {
        Self::from_uri(Method::Get, uri, rules, 0)
    }

    /// `POST` with a body of `content_length` bytes.
    pub fn post(uri: &UriRef<'a>, rules: &Rules, content_length: u64) -> Result<Self, HttpError> {
        Self::from_uri(Method::Post, uri, rules, content_length)
    }

    /// Add caller fields.
    pub fn with_headers(mut self, headers: &'a [Header<'a>]) -> Self {
        self.headers = headers;
        self
    }

    /// Write the request head into `out`; returns its length.
    pub fn write_head(&self, out: &mut [u8]) -> Result<usize, HttpError> {
        if self.method == Method::Get && self.content_length != 0 {
            return Err(HttpError::InvalidRequest);
        }
        for h in self.headers {
            check_header(h)?;
        }
        let mut w = Out { buf: out, len: 0 };
        w.put(match self.method {
            Method::Get => b"GET ",
            Method::Post => b"POST ",
        })?;
        w.put(if self.path.is_empty() { b"/" } else { self.path.as_bytes() })?;
        if let Some(q) = self.query {
            w.put(b"?")?;
            w.put(q.as_bytes())?;
        }
        w.put(b" HTTP/1.1\r\nHost: ")?;
        match self.origin.host {
            OriginHost::Name(n) => w.put(n.as_bytes())?,
            OriginHost::V4(a) => {
                for (i, o) in a.iter().enumerate() {
                    if i > 0 {
                        w.put(b".")?;
                    }
                    w.decimal(u64::from(*o))?;
                }
            }
            OriginHost::V6(a) => {
                let mut t = [0u8; 39];
                let n = littlecore_uri::host::write_ipv6_canonical(&a, &mut t);
                w.put(b"[")?;
                w.put(t.get(..n).unwrap_or(&[]))?;
                w.put(b"]")?;
            }
        }
        if self.origin.port != self.origin.scheme.default_port() {
            w.put(b":")?;
            w.decimal(u64::from(self.origin.port))?;
        }
        w.put(b"\r\n")?;
        for h in self.headers {
            w.put(h.name.as_bytes())?;
            w.put(b": ")?;
            w.put(h.value.as_bytes())?;
            w.put(b"\r\n")?;
        }
        if self.method == Method::Post {
            w.put(b"Content-Length: ")?;
            w.decimal(self.content_length)?;
            w.put(b"\r\n")?;
        }
        if !self.keep_alive {
            w.put(b"Connection: close\r\n")?;
        }
        w.put(b"\r\n")?;
        Ok(w.len)
    }
}

fn check_header(h: &Header<'_>) -> Result<(), HttpError> {
    let name = h.name.as_bytes();
    if name.is_empty() || !name.iter().all(|&b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)) {
        return Err(HttpError::InvalidRequest);
    }
    if MANAGED.iter().any(|m| m.as_bytes().eq_ignore_ascii_case(name)) {
        return Err(HttpError::InvalidRequest);
    }
    let v = h.value.as_bytes();
    let ok_char = |b: &u8| *b == b'\t' || *b == b' ' || (0x21..=0x7e).contains(b) || *b >= 0x80;
    let edge_ws = matches!(v.first(), Some(b' ' | b'\t')) || matches!(v.last(), Some(b' ' | b'\t'));
    if edge_ws || !v.iter().all(ok_char) {
        return Err(HttpError::InvalidRequest);
    }
    Ok(())
}

struct Out<'b> {
    buf: &'b mut [u8],
    len: usize,
}

impl Out<'_> {
    fn put(&mut self, s: &[u8]) -> Result<(), HttpError> {
        let end = self.len.checked_add(s.len()).ok_or(HttpError::BufferFull)?;
        self.buf.get_mut(self.len..end).ok_or(HttpError::BufferFull)?.copy_from_slice(s);
        self.len = end;
        Ok(())
    }

    fn decimal(&mut self, mut v: u64) -> Result<(), HttpError> {
        let mut t = [0u8; 20];
        let mut i = t.len();
        loop {
            i = i.saturating_sub(1);
            if let Some(d) = t.get_mut(i) {
                *d = b'0'.saturating_add((v % 10) as u8);
            }
            v /= 10;
            if v == 0 || i == 0 {
                break;
            }
        }
        self.put(t.get(i..).unwrap_or(&[]))
    }
}
