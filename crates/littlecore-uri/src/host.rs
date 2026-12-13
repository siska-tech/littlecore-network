//! Host classification (RFC 3986 §3.2.2) and IP literal parsing.

/// A parsed host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Host<'a> {
    /// reg-name exactly as written (may be empty, may contain
    /// percent-encoding; see [`crate::policy`] before trusting it).
    RegName(&'a str),
    /// Strict dotted-decimal IPv4address.
    Ipv4([u8; 4]),
    /// IPv6address inside `[...]`.
    Ipv6([u8; 16]),
    /// IPvFuture inside `[...]`, text without brackets.
    IpFuture(&'a str),
}

pub(crate) const fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

pub(crate) const fn is_sub_delim(b: u8) -> bool {
    matches!(b, b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=')
}

pub(crate) const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strict `IPv4address`: four `dec-octet`s without leading zeros.
pub fn parse_ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.split(|&b| b == b'.');
    for slot in out.iter_mut() {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 || !p.iter().all(u8::is_ascii_digit) || (p.len() > 1 && p.first() == Some(&b'0')) {
            return None;
        }
        let v = p.iter().fold(0u16, |v, &d| v * 10 + u16::from(d - b'0'));
        *slot = u8::try_from(v).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

/// Parse up to `max` `h16` groups separated by `:` into `out`, allowing a
/// trailing IPv4 (counted as two groups) when `allow_v4`. Returns the number
/// of groups written.
fn h16_groups(s: &[u8], out: &mut [u16], allow_v4: bool) -> Option<usize> {
    if s.is_empty() {
        return Some(0);
    }
    let mut n = 0usize;
    let mut rest = s;
    loop {
        let end = rest.iter().position(|&b| b == b':').unwrap_or(rest.len());
        let (group, after) = rest.split_at_checked(end)?;
        let last = after.is_empty();
        if last && allow_v4 && group.contains(&b'.') {
            let v4 = parse_ipv4(group)?;
            *out.get_mut(n)? = u16::from_be_bytes([v4[0], v4[1]]);
            *out.get_mut(n + 1)? = u16::from_be_bytes([v4[2], v4[3]]);
            return Some(n + 2);
        }
        if group.is_empty() || group.len() > 4 {
            return None;
        }
        let mut v = 0u16;
        for &b in group {
            v = (v << 4) | u16::from(hex_val(b)?);
        }
        *out.get_mut(n)? = v;
        n += 1;
        if last {
            return Some(n);
        }
        rest = after.get(1..)?;
        if rest.is_empty() {
            return None; // trailing single ':'
        }
    }
}

/// RFC 3986 `IPv6address` (no zone identifier).
pub fn parse_ipv6(s: &[u8]) -> Option<[u8; 16]> {
    let mut groups = [0u16; 8];
    let dc = s.windows(2).position(|w| w == b"::");
    match dc {
        None => {
            if h16_groups(s, &mut groups, true)? != 8 {
                return None;
            }
        }
        Some(i) => {
            let left = s.get(..i)?;
            let right = s.get(i + 2..)?;
            if right.windows(2).any(|w| w == b"::") || right.first() == Some(&b':') || left.last() == Some(&b':') {
                return None;
            }
            let mut l = [0u16; 8];
            let mut r = [0u16; 8];
            let nl = h16_groups(left, &mut l, false)?;
            let nr = h16_groups(right, &mut r, true)?;
            if nl + nr > 7 {
                return None;
            }
            littlecore_wire::copy(groups.get_mut(..nl)?, l.get(..nl)?);
            littlecore_wire::copy(groups.get_mut(8usize.checked_sub(nr)?..)?, r.get(..nr)?);
        }
    }
    let mut out = [0u8; 16];
    for (i, g) in groups.iter().enumerate() {
        let [a, b] = g.to_be_bytes();
        *out.get_mut(2 * i)? = a;
        *out.get_mut(2 * i + 1)? = b;
    }
    Some(out)
}

/// RFC 3986 `IPvFuture`: `"v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )`.
pub fn is_ipvfuture(s: &[u8]) -> bool {
    let Some((&v, rest)) = s.split_first() else {
        return false;
    };
    if v != b'v' && v != b'V' {
        return false;
    }
    let Some(dot) = rest.iter().position(|&b| b == b'.') else {
        return false;
    };
    let Some((ver, tail)) = rest.split_at_checked(dot) else {
        return false;
    };
    let tail = tail.get(1..).unwrap_or(&[]);
    !ver.is_empty()
        && ver.iter().all(|&b| hex_val(b).is_some())
        && !tail.is_empty()
        && tail.iter().all(|&b| is_unreserved(b) || is_sub_delim(b) || b == b':')
}

/// Write `addr` in RFC 5952 canonical text form (lowercase, longest run of
/// two or more zero groups compressed, first such run on ties). Returns the
/// byte count (at most 39). IPv4-mapped addresses (`::ffff:0:0/96`) use
/// the mixed notation RFC 5952 §5 recommends (`::ffff:192.0.2.1`).
pub fn write_ipv6_canonical(addr: &[u8; 16], out: &mut [u8; 39]) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if addr[..10].iter().all(|&b| b == 0) && addr[10] == 0xff && addr[11] == 0xff {
        return write_mapped(&[addr[12], addr[13], addr[14], addr[15]], out);
    }
    let mut g = [0u16; 8];
    for (i, slot) in g.iter_mut().enumerate() {
        *slot = u16::from_be_bytes([addr[2 * i], addr[2 * i + 1]]);
    }
    let (mut best_start, mut best_len) = (8usize, 0usize);
    let mut i = 0;
    while i < 8 {
        if g[i] == 0 {
            let start = i;
            while i < 8 && g[i] == 0 {
                i += 1;
            }
            if i - start > best_len && i - start >= 2 {
                best_start = start;
                best_len = i - start;
            }
        } else {
            i += 1;
        }
    }
    let mut n = 0usize;
    let mut put = |b: u8, n: &mut usize| {
        if let Some(s) = out.get_mut(*n) {
            *s = b;
        }
        *n += 1;
    };
    let mut i = 0;
    while i < 8 {
        if i == best_start {
            put(b':', &mut n);
            if i == 0 {
                put(b':', &mut n);
            }
            i += best_len;
            continue;
        }
        let v = g[i];
        let mut started = false;
        for shift in [12u16, 8, 4, 0] {
            let d = ((v >> shift) & 0xf) as usize;
            if d != 0 || started || shift == 0 {
                put(HEX[d], &mut n);
                started = true;
            }
        }
        i += 1;
        if i < 8 {
            put(b':', &mut n);
        }
    }
    n
}

fn write_mapped(v4: &[u8; 4], out: &mut [u8; 39]) -> usize {
    let mut n = 0usize;
    let mut put = |b: u8| {
        if let Some(s) = out.get_mut(n) {
            *s = b;
        }
        n += 1;
    };
    for &b in b"::ffff:" {
        put(b);
    }
    for (i, &octet) in v4.iter().enumerate() {
        if i > 0 {
            put(b'.');
        }
        if octet >= 100 {
            put(b'0' + octet / 100);
        }
        if octet >= 10 {
            put(b'0' + (octet / 10) % 10);
        }
        put(b'0' + octet % 10);
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v6(s: &str) -> Option<[u8; 16]> {
        parse_ipv6(s.as_bytes())
    }

    fn canon(s: &str) -> [u8; 39] {
        let mut out = [b' '; 39];
        write_ipv6_canonical(&v6(s).unwrap(), &mut out);
        out
    }

    #[test]
    fn ipv4_is_strict() {
        assert_eq!(parse_ipv4(b"192.0.2.255"), Some([192, 0, 2, 255]));
        assert_eq!(parse_ipv4(b"0.0.0.0"), Some([0; 4]));
        for bad in ["1.2.3", "1.2.3.4.5", "01.2.3.4", "256.1.1.1", "1..2.3", "0x7f.0.0.1", "1.2.3.4.", "", "1.2.3.-4"] {
            assert_eq!(parse_ipv4(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn ipv6_grammar() {
        let loopback = {
            let mut a = [0u8; 16];
            a[15] = 1;
            a
        };
        assert_eq!(v6("::1"), Some(loopback));
        assert_eq!(v6("0:0:0:0:0:0:0:1"), Some(loopback));
        assert_eq!(v6("::"), Some([0; 16]));
        assert!(v6("1:2:3:4:5:6:7::").is_some());
        assert!(v6("::2:3:4:5:6:7:8").is_some());
        assert!(v6("::ffff:192.0.2.1").is_some());
        assert!(v6("1:2:3:4:5:6:192.0.2.1").is_some());
        assert!(v6("2001:DB8::A").is_some());
        for bad in [
            "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", ":1::2", "1::2:", "1:::2", "1::2::3", "12345::", "::g",
            "1:2:3:4:5:6:7:8::", "::1.2.3", "1.2.3.4::", "::192.0.2.1:1", "fe80::1%25eth0", ":", "",
        ] {
            assert_eq!(v6(bad), None, "{bad}");
        }
    }

    #[test]
    fn rfc5952_canonical_text() {
        assert_eq!(&canon("2001:DB8:0:0:0:0:2:1")[..15], b"2001:db8::2:1  ");
        assert_eq!(&canon("2001:db8:0:1:1:1:1:1")[..20], b"2001:db8:0:1:1:1:1:1");
        assert_eq!(&canon("2001:0:0:1:0:0:0:1")[..14], b"2001:0:0:1::1 ");
        assert_eq!(&canon("::")[..3], b":: ");
        assert_eq!(&canon("1::")[..4], b"1:: ");
        assert_eq!(&canon("::ffff:c000:201")[..18], b"::ffff:192.0.2.1  ");
        assert_eq!(&canon("::ffff:0.0.0.0")[..15], b"::ffff:0.0.0.0 ");
        assert_eq!(&canon("::ffff:255.255.255.255")[..22], b"::ffff:255.255.255.255");
        // Only the mapped prefix uses mixed notation.
        assert_eq!(&canon("::fffe:c000:201")[..16], b"::fffe:c000:201 ");
        assert_eq!(&canon("::c000:201")[..11], b"::c000:201 ");
    }

    #[test]
    fn ipvfuture() {
        assert!(is_ipvfuture(b"v1.x:y"));
        assert!(is_ipvfuture(b"vAB.!"));
        for bad in ["v.x", "v1.", "x1.a", "v1x", "v1.a/b"] {
            assert!(!is_ipvfuture(bad.as_bytes()), "{bad}");
        }
    }
}
