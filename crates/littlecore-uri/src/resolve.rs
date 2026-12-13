//! Reference resolution (RFC 3986 §5.2, strict parser).

use crate::normalize::{NormalizeError, finish, guard_double_slash, remove_dot_segments_writer};
use crate::parse::{ParseError, UriRef};
use littlecore_wire::Writer;

/// Resolution failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolveError {
    /// The base has no scheme.
    BaseNotAbsolute,
    /// A relative reference (other than empty or fragment-only) against a
    /// base with no authority and a rootless path (`mailto:a`, `urn:x`):
    /// RFC 3986 would merge into an ambiguous path; rejected instead.
    OpaqueBase,
    /// Output buffer too small.
    BufferFull,
    /// The composed result failed to re-parse.
    Reparse(ParseError),
}

impl From<NormalizeError> for ResolveError {
    fn from(e: NormalizeError) -> Self {
        match e {
            NormalizeError::BufferFull => ResolveError::BufferFull,
            NormalizeError::Reparse(p) => ResolveError::Reparse(p),
        }
    }
}

fn full<T>(_: T) -> ResolveError {
    ResolveError::BufferFull
}

/// Resolve `reference` against `base` into `out` (§5.2.2 with §5.2.3 merge
/// and §5.3 recomposition). Strict: a reference with a scheme is always
/// taken as absolute, even if the scheme equals the base's.
///
/// A result whose path would begin with `//` without an authority (only
/// reachable through dot-segment removal, e.g. `..//x` against `a:/b`) is
/// written with a `/.` prefix so it cannot be re-read as an authority.
pub fn resolve<'o>(base: &UriRef<'_>, reference: &UriRef<'_>, out: &'o mut [u8]) -> Result<UriRef<'o>, ResolveError> {
    let Some(base_scheme) = base.scheme() else {
        return Err(ResolveError::BaseNotAbsolute);
    };
    let r = reference;
    let opaque = base.authority().is_none() && !base.path().is_empty() && !base.path().starts_with('/');
    let relative_part = r.scheme().is_none() && !(r.authority().is_none() && r.path().is_empty() && r.query().is_none());
    if opaque && relative_part {
        return Err(ResolveError::OpaqueBase);
    }
    let mut w = Writer::new(out);
    let (scheme, authority, query) = if let Some(s) = r.scheme() {
        (s, r.authority(), r.query())
    } else if r.authority().is_some() {
        (base_scheme, r.authority(), r.query())
    } else if r.path().is_empty() {
        (base_scheme, base.authority(), r.query().or(base.query()))
    } else {
        (base_scheme, base.authority(), r.query())
    };
    w.put(scheme.as_bytes()).map_err(full)?;
    w.u8(b':').map_err(full)?;
    if let Some(a) = authority {
        w.put(b"//").map_err(full)?;
        w.put(a.as_bytes()).map_err(full)?;
    }
    let path_start = w.len();
    let dots = if r.scheme().is_some() || r.authority().is_some() || r.path().starts_with('/') {
        w.put(r.path().as_bytes()).map_err(full)?;
        true
    } else if r.path().is_empty() {
        w.put(base.path().as_bytes()).map_err(full)?;
        false
    } else {
        // Merge (§5.2.3).
        if base.authority().is_some() && base.path().is_empty() {
            w.u8(b'/').map_err(full)?;
        } else {
            let bp = base.path();
            let keep = bp.as_bytes().iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
            w.put(bp.as_bytes().get(..keep).unwrap_or(&[])).map_err(full)?;
        }
        w.put(r.path().as_bytes()).map_err(full)?;
        true
    };
    // Dot segments are removed only from hierarchical paths, so a rootless
    // path with a scheme (`x:a/../b`) keeps its type (fluent-uri behaves
    // the same; RFC 3986 5.2.2 would produce `x:/b`).
    if dots && w.written().get(path_start) == Some(&b'/') {
        let end = w.len();
        let new_end = remove_dot_segments_writer(&mut w, path_start, end);
        w.truncate(new_end);
    }
    if authority.is_none() {
        guard_double_slash(&mut w, path_start).map_err(full)?;
    }
    if let Some(q) = query {
        w.u8(b'?').map_err(full)?;
        w.put(q.as_bytes()).map_err(full)?;
    }
    if let Some(f) = r.fragment() {
        w.u8(b'#').map_err(full)?;
        w.put(f.as_bytes()).map_err(full)?;
    }
    Ok(finish(w)?)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::string::String;

    fn res(base: &str, r: &str) -> String {
        let b = UriRef::parse(base).unwrap();
        let r = UriRef::parse(r).unwrap();
        let mut out = [0u8; 256];
        resolve(&b, &r, &mut out).unwrap().as_str().into()
    }

    /// RFC 3986 §5.4.1 and §5.4.2, base "http://a/b/c/d;p?q".
    #[test]
    fn rfc3986_section_5_4_examples() {
        let base = "http://a/b/c/d;p?q";
        for (r, t) in [
            ("g:h", "g:h"), ("g", "http://a/b/c/g"), ("./g", "http://a/b/c/g"), ("g/", "http://a/b/c/g/"),
            ("/g", "http://a/g"), ("//g", "http://g"), ("?y", "http://a/b/c/d;p?y"), ("g?y", "http://a/b/c/g?y"),
            ("#s", "http://a/b/c/d;p?q#s"), ("g#s", "http://a/b/c/g#s"), ("g?y#s", "http://a/b/c/g?y#s"),
            (";x", "http://a/b/c/;x"), ("g;x", "http://a/b/c/g;x"), ("g;x?y#s", "http://a/b/c/g;x?y#s"),
            ("", "http://a/b/c/d;p?q"), (".", "http://a/b/c/"), ("./", "http://a/b/c/"), ("..", "http://a/b/"),
            ("../", "http://a/b/"), ("../g", "http://a/b/g"), ("../..", "http://a/"), ("../../", "http://a/"),
            ("../../g", "http://a/g"),
            // Abnormal examples.
            ("../../../g", "http://a/g"), ("../../../../g", "http://a/g"), ("/./g", "http://a/g"),
            ("/../g", "http://a/g"), ("g.", "http://a/b/c/g."), (".g", "http://a/b/c/.g"), ("g..", "http://a/b/c/g.."),
            ("..g", "http://a/b/c/..g"), ("./../g", "http://a/b/g"), ("./g/.", "http://a/b/c/g/"),
            ("g/./h", "http://a/b/c/g/h"), ("g/../h", "http://a/b/c/h"), ("g;x=1/./y", "http://a/b/c/g;x=1/y"),
            ("g;x=1/../y", "http://a/b/c/y"), ("g?y/./x", "http://a/b/c/g?y/./x"), ("g?y/../x", "http://a/b/c/g?y/../x"),
            ("g#s/./x", "http://a/b/c/g#s/./x"), ("g#s/../x", "http://a/b/c/g#s/../x"), ("http:g", "http:g"),
        ] {
            assert_eq!(res(base, r), t, "{r}");
        }
    }

    #[test]
    fn edge_cases() {
        assert_eq!(res("http://a", "b"), "http://a/b");
        assert_eq!(res("a:/b", "..//x"), "a:/.//x");
        assert_eq!(res("a:b", "#f"), "a:b#f");
        assert_eq!(res("a:b", ""), "a:b");
        assert_eq!(res("x:/p", "y:a/../b"), "y:a/../b");
        let opaque = UriRef::parse("mailto:a@b").unwrap();
        for r in ["c", "?q", "../x"] {
            let mut o = [0u8; 32];
            assert_eq!(resolve(&opaque, &UriRef::parse(r).unwrap(), &mut o).unwrap_err(), ResolveError::OpaqueBase, "{r}");
        }
        let rel = UriRef::parse("/x").unwrap();
        let mut out = [0u8; 8];
        assert_eq!(resolve(&rel, &rel, &mut out).unwrap_err(), ResolveError::BaseNotAbsolute);
        let base = UriRef::parse("http://a/b").unwrap();
        let mut tiny = [0u8; 6];
        assert_eq!(resolve(&base, &rel, &mut tiny).unwrap_err(), ResolveError::BufferFull);
    }
}
