//! Normalization (RFC 3986 §6.2.2 syntax-based, §6.2.3 scheme-based) and
//! `remove_dot_segments` (§5.2.4).

use crate::host::{Host, write_ipv6_canonical};
use crate::parse::{ParseError, UriRef};
use crate::percent::{PercentError, normalize_into};
use littlecore_wire::Writer;

/// Normalization failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NormalizeError {
    /// Output buffer too small.
    BufferFull,
    /// The normalized text failed to re-parse (cannot happen for valid
    /// input; reported rather than assumed).
    Reparse(ParseError),
}

impl From<PercentError> for NormalizeError {
    fn from(_: PercentError) -> Self {
        NormalizeError::BufferFull
    }
}

fn full<T>(_: T) -> NormalizeError {
    NormalizeError::BufferFull
}

fn at(buf: &[u8], r: usize, end: usize, synth: bool, k: usize) -> Option<u8> {
    if synth {
        if k == 0 { Some(b'/') } else { buf.get(r + k - 1).filter(|_| r + k - 1 < end).copied() }
    } else {
        buf.get(r + k).filter(|_| r + k < end).copied()
    }
}

/// Apply `remove_dot_segments` in place to `buf[start..end]`; returns the new
/// end. Exact transcription of the RFC 3986 §5.2.4 loop. The output never
/// overtakes the input, so no second buffer is needed.
pub fn remove_dot_segments(buf: &mut [u8], start: usize, end: usize) -> usize {
    let end = end.min(buf.len());
    let mut r = start;
    let mut w = start;
    // Logical input = ("/" if synth) + buf[r..end].
    let mut synth = false;
    loop {
        let len = end.saturating_sub(r) + usize::from(synth);
        if len == 0 {
            break;
        }
        let c = |k: usize| at(buf, r, end, synth, k);
        let consume = |n: usize, r: &mut usize, synth: &mut bool| {
            let mut n = n;
            if *synth && n > 0 {
                *synth = false;
                n -= 1;
            }
            *r += n;
        };
        let (c0, c1, c2, c3) = (c(0), c(1), c(2), c(3));
        // A
        if c0 == Some(b'.') && c1 == Some(b'.') && c2 == Some(b'/') {
            consume(3, &mut r, &mut synth);
        } else if c0 == Some(b'.') && c1 == Some(b'/') {
            consume(2, &mut r, &mut synth);
        // B
        } else if c0 == Some(b'/') && c1 == Some(b'.') && (c2 == Some(b'/') || len == 2) {
            consume(if len == 2 { 2 } else { 3 }, &mut r, &mut synth);
            synth = true;
        // C
        } else if c0 == Some(b'/') && c1 == Some(b'.') && c2 == Some(b'.') && (c3 == Some(b'/') || len == 3) {
            consume(if len == 3 { 3 } else { 4 }, &mut r, &mut synth);
            synth = true;
            let out = buf.get(start..w).unwrap_or(&[]);
            w = out.iter().rposition(|&b| b == b'/').map_or(start, |p| start + p);
        // D
        } else if (len == 1 && c0 == Some(b'.')) || (len == 2 && c0 == Some(b'.') && c1 == Some(b'.')) {
            consume(len, &mut r, &mut synth);
        // E
        } else {
            if c0 == Some(b'/') {
                consume(1, &mut r, &mut synth);
                if let Some(s) = buf.get_mut(w) {
                    *s = b'/';
                }
                w += 1;
            }
            while r < end {
                let Some(&b) = buf.get(r) else { break };
                if b == b'/' {
                    break;
                }
                if let Some(s) = buf.get_mut(w) {
                    *s = b;
                }
                w += 1;
                r += 1;
            }
        }
    }
    w
}

fn default_port(scheme: &str) -> Option<u16> {
    const TABLE: &[(&str, u16)] = &[("http", 80), ("https", 443), ("ws", 80), ("wss", 443), ("mqtt", 1883), ("mqtts", 8883)];
    TABLE.iter().find(|(s, _)| s.eq_ignore_ascii_case(scheme)).map(|&(_, p)| p)
}

/// Write the normalized form of `u` into `out` and return it parsed.
///
/// Syntax-based (§6.2.2): lowercase scheme and host, uppercase escape hex,
/// decode escaped unreserved characters, canonical (RFC 5952) IPv6 text, and
/// `remove_dot_segments` for absolute paths of references with a scheme or an
/// authority (rootless paths are left alone, see [`crate::resolve`]).
/// With `scheme_based` (§6.2.3) and a known scheme (http, https, ws, wss,
/// mqtt, mqtts) also drop an empty or default port and use `/` for an empty
/// path.
pub fn normalize<'o>(u: &UriRef<'_>, out: &'o mut [u8], scheme_based: bool) -> Result<UriRef<'o>, NormalizeError> {
    let mut w = Writer::new(out);
    let scheme_port = u.scheme().filter(|_| scheme_based).and_then(default_port);
    if let Some(s) = u.scheme() {
        for b in s.bytes() {
            w.u8(b.to_ascii_lowercase()).map_err(full)?;
        }
        w.u8(b':').map_err(full)?;
    }
    if u.authority().is_some() {
        w.put(b"//").map_err(full)?;
        if let Some(ui) = u.userinfo() {
            normalize_into(ui.as_bytes(), &mut w, false)?;
            w.u8(b'@').map_err(full)?;
        }
        match u.host() {
            Some(Host::Ipv6(a)) => {
                let mut t = [0u8; 39];
                let n = write_ipv6_canonical(&a, &mut t);
                w.u8(b'[').map_err(full)?;
                w.put(t.get(..n).unwrap_or(&[])).map_err(full)?;
                w.u8(b']').map_err(full)?;
            }
            _ => normalize_into(u.host_str().unwrap_or("").as_bytes(), &mut w, true)?,
        }
        if let Some(p) = u.port_str() {
            let drop = scheme_port.is_some() && (p.is_empty() || u.port() == scheme_port);
            if !drop {
                w.u8(b':').map_err(full)?;
                w.put(p.as_bytes()).map_err(full)?;
            }
        }
    }
    let path_start = w.len();
    normalize_into(u.path().as_bytes(), &mut w, false)?;
    // Only hierarchical (absolute) paths: removing dot segments from a
    // rootless path (`mailto:a/../b`) would turn it into a different path
    // type. Relative references keep their dot segments for resolution.
    if (u.has_scheme() || u.authority().is_some()) && w.written().get(path_start) == Some(&b'/') {
        let end = w.len();
        let new_end = remove_dot_segments_writer(&mut w, path_start, end);
        w.truncate(new_end);
    }
    if u.authority().is_none() {
        guard_double_slash(&mut w, path_start).map_err(full)?;
    }
    if scheme_port.is_some() && u.authority().is_some() && w.len() == path_start {
        w.u8(b'/').map_err(full)?;
    }
    if let Some(q) = u.query() {
        w.u8(b'?').map_err(full)?;
        normalize_into(q.as_bytes(), &mut w, false)?;
    }
    if let Some(f) = u.fragment() {
        w.u8(b'#').map_err(full)?;
        normalize_into(f.as_bytes(), &mut w, false)?;
    }
    finish(w)
}

/// Run [`remove_dot_segments`] over a region of a writer's written bytes.
pub(crate) fn remove_dot_segments_writer(w: &mut Writer<'_>, start: usize, end: usize) -> usize {
    remove_dot_segments(w.written_mut(), start, end)
}

/// If the path written from `path_start` begins with `//` (no authority),
/// prefix it with `/.` so it cannot be re-read as an authority (RFC 3986
/// §5.2.4 output can produce this; same rule as WHATWG and fluent-uri).
pub(crate) fn guard_double_slash(w: &mut Writer<'_>, path_start: usize) -> Result<(), littlecore_wire::WireError> {
    if !w.written().get(path_start..).is_some_and(|p| p.starts_with(b"//")) {
        return Ok(());
    }
    let end = w.len();
    w.reserve(2)?;
    let b = w.written_mut();
    let mut i = end;
    while i > path_start {
        i -= 1;
        if let Some(v) = b.get(i).copied()
            && let Some(d) = b.get_mut(i + 2)
        {
            *d = v;
        }
    }
    if let Some(d) = b.get_mut(path_start..path_start + 2) {
        littlecore_wire::copy(d, b"/.");
    }
    Ok(())
}

pub(crate) fn finish(w: Writer<'_>) -> Result<UriRef<'_>, NormalizeError> {
    let s = core::str::from_utf8(w.into_written()).map_err(|_| NormalizeError::BufferFull)?;
    UriRef::parse(s).map_err(NormalizeError::Reparse)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rds(s: &str) -> std::string::String {
        let mut b = s.as_bytes().to_vec();
        let len = b.len();
        let n = remove_dot_segments(&mut b, 0, len);
        std::string::String::from_utf8(b[..n].to_vec()).unwrap()
    }

    extern crate std;

    #[test]
    fn rfc3986_remove_dot_segments_examples() {
        assert_eq!(rds("/a/b/c/./../../g"), "/a/g");
        assert_eq!(rds("mid/content=5/../6"), "mid/6");
        for (i, o) in [
            ("/./a", "/a"), ("/../a", "/a"), ("/a/..", "/"), ("/a/.", "/a/"), ("a/../..", "/"), ("..", ""), (".", ""),
            ("./a/./b/../c", "a/c"), ("/a//../b", "/a/b"), ("a/./", "a/"), ("/..", "/"), ("../../a", "a"), ("", ""),
            ("/", "/"), ("//", "//"), ("/.//", "//"),
            // RFC loop: E moves "a", C pops it leaving "//b" (see resolve's "/." guard).
            ("a/..//b", "//b"),
        ] {
            assert_eq!(rds(i), o, "{i}");
        }
    }

    fn norm(s: &str, scheme_based: bool) -> std::string::String {
        let u = UriRef::parse(s).unwrap();
        let mut out = [0u8; 256];
        normalize(&u, &mut out, scheme_based).unwrap().as_str().into()
    }

    #[test]
    fn syntax_and_scheme_based() {
        assert_eq!(norm("HTTP://User@Example.COM:/%7euser/%2fa/./b/../c%3f?Q=%7e#F%7e", false), "http://User@example.com:/~user/%2Fa/c%3F?Q=~#F~");
        assert_eq!(norm("HTTP://User@Example.COM:/%7euser/%2fa/./b/../c%3f?Q=%7e#F%7e", true), "http://User@example.com/~user/%2Fa/c%3F?Q=~#F~");
        assert_eq!(norm("https://h:443", true), "https://h/");
        assert_eq!(norm("https://h:0443/x", true), "https://h/x");
        assert_eq!(norm("https://h:8443", true), "https://h:8443/");
        assert_eq!(norm("foo://h:443", true), "foo://h:443");
        assert_eq!(norm("http://[2001:DB8:0:0:0:0:0:1]/", false), "http://[2001:db8::1]/");
        assert_eq!(norm("http://%41%2e/", false), "http://a./");
        assert_eq!(norm("../a/./b", false), "../a/./b");
        assert_eq!(norm("x:%2E%2E/a", false), "x:../a");
        assert_eq!(norm("x:/%2E%2E/a", false), "x:/a");
        assert_eq!(norm("mailto:a/../b", false), "mailto:a/../b");
        assert_eq!(norm("x:/.//a", false), "x:/.//a");
        assert_eq!(norm("x:/a/..//b", false), "x:/.//b");
    }
}
