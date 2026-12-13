//! RFC 3986 URI-reference syntax.

use crate::host::{Host, hex_val, is_ipvfuture, is_sub_delim, is_unreserved, parse_ipv4, parse_ipv6};

/// Longest accepted URI (offsets are stored as `u16`).
pub const MAX_URI_LEN: usize = u16::MAX as usize;

/// Syntax error category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseErrorKind {
    /// Longer than [`MAX_URI_LEN`].
    TooLong,
    /// A byte that may not appear in a URI (non-ASCII, control, space,
    /// `"<>\^`{|}` and similar).
    InvalidChar,
    /// `%` not followed by two hex digits.
    InvalidPercent,
    /// Text before the first `:` is not a valid scheme (a relative
    /// reference's first segment may not contain `:`).
    InvalidScheme,
    /// A character not allowed in user-info.
    InvalidUserinfo,
    /// Malformed host (reg-name characters, IP literal).
    InvalidHost,
    /// Port contains a non-digit.
    InvalidPort,
    /// Port above 65535.
    PortOutOfRange,
    /// A character not allowed in the path, or a path beginning with `//`
    /// where no authority is present.
    InvalidPath,
    /// A character not allowed in the query.
    InvalidQuery,
    /// A character not allowed in the fragment.
    InvalidFragment,
    /// URI required but the reference is relative.
    NotAbsolute,
}

/// Syntax error with byte offset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParseError {
    /// What went wrong.
    pub kind: ParseErrorKind,
    /// Offset of the offending byte (or component start).
    pub offset: u16,
}

const NONE: u16 = u16::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum HostKind {
    RegName,
    Ipv4,
    Ipv6,
    IpFuture,
}

/// A validated URI-reference borrowing the caller's string. Component
/// boundaries are `u16` offsets: the whole value is 28 bytes on 32-bit
/// targets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UriRef<'a> {
    s: &'a str,
    /// Length of the scheme (`NONE` if absent).
    scheme_end: u16,
    /// Start of authority contents (after `//`) or `NONE`.
    auth_start: u16,
    /// End of user-info (position of `@`) or `NONE`.
    userinfo_end: u16,
    host_start: u16,
    host_end: u16,
    /// Start of port digits (after `:`) or `NONE`.
    port_start: u16,
    path_start: u16,
    path_end: u16,
    /// Position of `?` or `NONE`.
    query_mark: u16,
    /// Position of `#` or `NONE`.
    frag_mark: u16,
    host_kind: HostKind,
}

fn err(kind: ParseErrorKind, offset: usize) -> ParseError {
    ParseError { kind, offset: u16::try_from(offset).unwrap_or(u16::MAX) }
}

const fn is_pchar(b: u8) -> bool {
    is_unreserved(b) || is_sub_delim(b) || matches!(b, b':' | b'@' | b'%')
}

/// Every byte that may appear anywhere in a URI.
const fn is_uri_char(b: u8) -> bool {
    is_unreserved(b) || is_sub_delim(b) || matches!(b, b':' | b'/' | b'?' | b'#' | b'[' | b']' | b'@' | b'%')
}

/// Validate a component's characters and percent-encodings. `base` is its
/// offset in the URI.
fn check(bytes: &[u8], base: usize, ok: impl Fn(u8) -> bool, kind: ParseErrorKind) -> Result<(), ParseError> {
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let h1 = bytes.get(i + 1).and_then(|&h| hex_val(h));
            let h2 = bytes.get(i + 2).and_then(|&h| hex_val(h));
            if h1.is_none() || h2.is_none() {
                return Err(err(ParseErrorKind::InvalidPercent, base + i));
            }
            i += 3;
            continue;
        }
        if !ok(b) {
            return Err(err(kind, base + i));
        }
        i += 1;
    }
    Ok(())
}

fn find(bytes: &[u8], from: usize, set: &[u8]) -> usize {
    bytes.get(from..).and_then(|t| t.iter().position(|b| set.contains(b))).map_or(bytes.len(), |p| from + p)
}

fn off(v: usize) -> u16 {
    u16::try_from(v).unwrap_or(NONE)
}

impl<'a> UriRef<'a> {
    /// Parse a URI-reference (RFC 3986 §4.1): an absolute URI or a relative
    /// reference.
    pub fn parse(s: &'a str) -> Result<Self, ParseError> {
        let b = s.as_bytes();
        if b.len() >= MAX_URI_LEN {
            return Err(err(ParseErrorKind::TooLong, MAX_URI_LEN));
        }
        if let Some(i) = b.iter().position(|&c| !is_uri_char(c)) {
            return Err(err(ParseErrorKind::InvalidChar, i));
        }
        // Scheme: text before the first ':' if no '/', '?', '#' precedes it.
        let first = find(b, 0, b":/?#");
        let mut scheme_end = NONE;
        let mut pos = 0usize;
        if b.get(first) == Some(&b':') {
            let scheme = b.get(..first).unwrap_or(&[]);
            let valid = scheme.first().is_some_and(u8::is_ascii_alphabetic)
                && scheme.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'));
            if !valid {
                return Err(err(ParseErrorKind::InvalidScheme, 0));
            }
            scheme_end = off(first);
            pos = first + 1;
        }
        let mut uri = UriRef {
            s,
            scheme_end,
            auth_start: NONE,
            userinfo_end: NONE,
            host_start: NONE,
            host_end: NONE,
            port_start: NONE,
            path_start: 0,
            path_end: 0,
            query_mark: NONE,
            frag_mark: NONE,
            host_kind: HostKind::RegName,
        };
        if b.get(pos..pos + 2) == Some(b"//") {
            let start = pos + 2;
            let end = find(b, start, b"/?#");
            uri.parse_authority(b, start, end)?;
            pos = end;
        }
        let path_end = find(b, pos, b"?#");
        let path = b.get(pos..path_end).unwrap_or(&[]);
        check(path, pos, |c| is_pchar(c) || c == b'/', ParseErrorKind::InvalidPath)?;
        if uri.auth_start == NONE && path.starts_with(b"//") {
            return Err(err(ParseErrorKind::InvalidPath, pos));
        }
        uri.path_start = off(pos);
        uri.path_end = off(path_end);
        pos = path_end;
        if b.get(pos) == Some(&b'?') {
            let end = find(b, pos + 1, b"#");
            check(b.get(pos + 1..end).unwrap_or(&[]), pos + 1, |c| is_pchar(c) || c == b'/' || c == b'?', ParseErrorKind::InvalidQuery)?;
            uri.query_mark = off(pos);
            pos = end;
        }
        if b.get(pos) == Some(&b'#') {
            check(b.get(pos + 1..).unwrap_or(&[]), pos + 1, |c| is_pchar(c) || c == b'/' || c == b'?', ParseErrorKind::InvalidFragment)?;
            uri.frag_mark = off(pos);
        }
        Ok(uri)
    }

    /// Parse and require an absolute URI (scheme present).
    pub fn parse_absolute(s: &'a str) -> Result<Self, ParseError> {
        let u = Self::parse(s)?;
        if u.scheme().is_none() {
            return Err(err(ParseErrorKind::NotAbsolute, 0));
        }
        Ok(u)
    }

    fn parse_authority(&mut self, b: &[u8], start: usize, end: usize) -> Result<(), ParseError> {
        self.auth_start = off(start);
        let auth = b.get(start..end).unwrap_or(&[]);
        // User-info cannot contain '@', so the first '@' ends it; a second
        // '@' then fails as an invalid reg-name character.
        let mut host_start = start;
        if let Some(at) = auth.iter().position(|&c| c == b'@') {
            let ui = auth.get(..at).unwrap_or(&[]);
            check(ui, start, |c| is_unreserved(c) || is_sub_delim(c) || c == b':', ParseErrorKind::InvalidUserinfo)?;
            self.userinfo_end = off(start + at);
            host_start = start + at + 1;
        }
        let hp = b.get(host_start..end).unwrap_or(&[]);
        let host_end;
        if hp.first() == Some(&b'[') {
            let close = hp.iter().position(|&c| c == b']').ok_or(err(ParseErrorKind::InvalidHost, host_start))?;
            let lit = hp.get(1..close).unwrap_or(&[]);
            self.host_kind = if parse_ipv6(lit).is_some() {
                HostKind::Ipv6
            } else if is_ipvfuture(lit) {
                HostKind::IpFuture
            } else {
                return Err(err(ParseErrorKind::InvalidHost, host_start));
            };
            host_end = host_start + close + 1;
            match hp.get(close + 1) {
                None | Some(b':') => {}
                Some(_) => return Err(err(ParseErrorKind::InvalidHost, host_end)),
            }
        } else {
            host_end = host_start + hp.iter().position(|&c| c == b':').unwrap_or(hp.len());
            let host = b.get(host_start..host_end).unwrap_or(&[]);
            check(host, host_start, |c| is_unreserved(c) || is_sub_delim(c), ParseErrorKind::InvalidHost)?;
            self.host_kind = if parse_ipv4(host).is_some() { HostKind::Ipv4 } else { HostKind::RegName };
        }
        self.host_start = off(host_start);
        self.host_end = off(host_end);
        if b.get(host_end) == Some(&b':') && host_end < end {
            let ps = host_end + 1;
            let digits = b.get(ps..end).unwrap_or(&[]);
            if let Some(i) = digits.iter().position(|c| !c.is_ascii_digit()) {
                return Err(err(ParseErrorKind::InvalidPort, ps + i));
            }
            let mut v = 0u32;
            for &d in digits {
                v = v.saturating_mul(10).saturating_add(u32::from(d - b'0'));
            }
            if v > 65535 {
                return Err(err(ParseErrorKind::PortOutOfRange, ps));
            }
            self.port_start = off(ps);
        }
        Ok(())
    }

    fn slice(&self, a: u16, b: u16) -> &'a str {
        self.s.get(usize::from(a)..usize::from(b)).unwrap_or("")
    }

    fn auth_end(&self) -> u16 {
        self.path_start
    }

    /// The whole reference.
    pub const fn as_str(&self) -> &'a str {
        self.s
    }

    /// Scheme as written (case-insensitive by definition).
    pub fn scheme(&self) -> Option<&'a str> {
        (self.scheme_end != NONE).then(|| self.slice(0, self.scheme_end))
    }

    /// Authority (without `//`), if present.
    pub fn authority(&self) -> Option<&'a str> {
        (self.auth_start != NONE).then(|| self.slice(self.auth_start, self.auth_end()))
    }

    /// User-info (without `@`), if present.
    pub fn userinfo(&self) -> Option<&'a str> {
        (self.userinfo_end != NONE).then(|| self.slice(self.auth_start, self.userinfo_end))
    }

    /// Host text as written (IP literals include brackets).
    pub fn host_str(&self) -> Option<&'a str> {
        (self.host_start != NONE).then(|| self.slice(self.host_start, self.host_end))
    }

    /// Classified host.
    pub fn host(&self) -> Option<Host<'a>> {
        let h = self.host_str()?;
        Some(match self.host_kind {
            HostKind::RegName => Host::RegName(h),
            HostKind::Ipv4 => Host::Ipv4(parse_ipv4(h.as_bytes())?),
            HostKind::Ipv6 => Host::Ipv6(parse_ipv6(h.get(1..h.len().saturating_sub(1))?.as_bytes())?),
            HostKind::IpFuture => Host::IpFuture(h.get(1..h.len().saturating_sub(1))?),
        })
    }

    /// Port digits as written (`Some("")` for an empty port after `:`).
    pub fn port_str(&self) -> Option<&'a str> {
        (self.port_start != NONE).then(|| self.slice(self.port_start, self.auth_end()))
    }

    /// Port value; `None` if absent or empty.
    pub fn port(&self) -> Option<u16> {
        let p = self.port_str()?;
        if p.is_empty() {
            return None;
        }
        p.bytes().try_fold(0u16, |v, d| v.checked_mul(10)?.checked_add(u16::from(d - b'0')))
    }

    /// Path (possibly empty).
    pub fn path(&self) -> &'a str {
        self.slice(self.path_start, self.path_end)
    }

    /// Query (without `?`), if present.
    pub fn query(&self) -> Option<&'a str> {
        (self.query_mark != NONE).then(|| {
            let end = if self.frag_mark != NONE { self.frag_mark } else { off(self.s.len()) };
            self.slice(self.query_mark.saturating_add(1), end)
        })
    }

    /// Fragment (without `#`), if present.
    pub fn fragment(&self) -> Option<&'a str> {
        (self.frag_mark != NONE).then(|| self.slice(self.frag_mark.saturating_add(1), off(self.s.len())))
    }

    /// True if a scheme is present (RFC 3986 "URI").
    pub fn has_scheme(&self) -> bool {
        self.scheme_end != NONE
    }

    /// True for an RFC 3986 `absolute-URI` (scheme, no fragment).
    pub fn is_absolute_uri(&self) -> bool {
        self.has_scheme() && self.frag_mark == NONE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn components() {
        let u = UriRef::parse("https://user:pw@Example.COM:8443/a/b%20c?q=1&r=/?#frag/?").unwrap();
        assert_eq!(u.scheme(), Some("https"));
        assert_eq!(u.authority(), Some("user:pw@Example.COM:8443"));
        assert_eq!(u.userinfo(), Some("user:pw"));
        assert_eq!(u.host(), Some(Host::RegName("Example.COM")));
        assert_eq!((u.port_str(), u.port()), (Some("8443"), Some(8443)));
        assert_eq!(u.path(), "/a/b%20c");
        assert_eq!(u.query(), Some("q=1&r=/?"));
        assert_eq!(u.fragment(), Some("frag/?"));
        assert!(!u.is_absolute_uri());

        let u = UriRef::parse("http://[2001:db8::7]:80").unwrap();
        assert_eq!(u.host_str(), Some("[2001:db8::7]"));
        assert!(matches!(u.host(), Some(Host::Ipv6(_))));
        assert_eq!(u.path(), "");
        let u = UriRef::parse("//192.0.2.1:/x").unwrap();
        assert_eq!((u.host(), u.port_str(), u.port()), (Some(Host::Ipv4([192, 0, 2, 1])), Some(""), None));
        let u = UriRef::parse("mailto:a@example.com").unwrap();
        assert_eq!((u.authority(), u.path()), (None, "a@example.com"));
        let u = UriRef::parse("").unwrap();
        assert_eq!((u.scheme(), u.path(), u.query()), (None, "", None));
        let u = UriRef::parse("?#").unwrap();
        assert_eq!((u.query(), u.fragment()), (Some(""), Some("")));
        let u = UriRef::parse("file:///etc/hosts").unwrap();
        assert_eq!((u.host_str(), u.path()), (Some(""), "/etc/hosts"));
        let u = UriRef::parse("http://1.2.3/").unwrap();
        assert_eq!(u.host(), Some(Host::RegName("1.2.3")));
        assert_eq!(core::mem::size_of::<UriRef<'_>>(), core::mem::size_of::<&str>() + 2 * 10 + 4);
    }

    #[test]
    fn rejections() {
        use ParseErrorKind::*;
        for (s, kind) in [
            ("http://a b", InvalidChar),
            ("http://\u{e9}", InvalidChar),
            ("http://a/%2", InvalidPercent),
            ("http://a/%zz", InvalidPercent),
            ("1http://a", InvalidScheme),
            (":x", InvalidScheme),
            ("http://a@b@c", InvalidHost),
            ("http://u[@h", InvalidUserinfo),
            ("http://[::1", InvalidHost),
            ("http://[::1]x", InvalidHost),
            ("http://[fe80::1%25eth0]", InvalidHost),
            ("http://[1.2.3.4]", InvalidHost),
            ("http://h:8o", InvalidPort),
            ("a://b:1:2", InvalidPort),
            ("http://h:65536", PortOutOfRange),
            ("http://h:99999999999999999999", PortOutOfRange),
            ("http://h/a[b", InvalidPath),
            ("http://h?a[", InvalidQuery),
            ("http://h#a#b", InvalidFragment),
        ] {
            assert_eq!(UriRef::parse(s).map(|_| ()).unwrap_err().kind, kind, "{s}");
        }
        // ":" and "@" are pchars: this is scheme "a" with path "b:c@d".
        assert_eq!(UriRef::parse("a:b:c@d").unwrap().path(), "b:c@d");
        // "//" always starts an authority, so a path can only begin with
        // "//" after an (empty) authority.
        assert_eq!(UriRef::parse("x:////").unwrap().path(), "//");
        assert_eq!(UriRef::parse("http://[v1.x]").unwrap().host(), Some(Host::IpFuture("v1.x")));
        assert_eq!(UriRef::parse_absolute("/x").unwrap_err().kind, NotAbsolute);
    }
}
