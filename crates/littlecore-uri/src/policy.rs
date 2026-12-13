//! Destination policy, separate from syntax.
//!
//! RFC 3986 accepts many references that different consumers interpret
//! differently (WHATWG URL, `inet_aton`, HTTP clients). Before a URI selects
//! a network destination or a credential/pin set, [`Origin::from_uri`]
//! requires a single unambiguous reading:
//!
//! * user-info is rejected (credential leakage and `trusted@evil` confusion);
//! * reg-names must be LDH hostnames (RFC 1123), so percent-encoding,
//!   `_`, empty labels and over-long names are rejected rather than decoded;
//! * a reg-name whose last label is numeric (`1.2.3`, `0x7f.1`,
//!   `2130706433`) is rejected: RFC 3986 calls it a name, WHATWG and
//!   `inet_aton` call it an IPv4 address;
//! * empty, zero and leading-zero ports are rejected;
//! * IPvFuture is rejected; IP literals can be disallowed, and non-public
//!   addresses (including IPv4 embedded in IPv6) can be denied.
//!
//! [`Rules::CANONICAL`] additionally requires the exact canonical text that
//! KotoOS manifests used (lowercase, no explicit default port, no trailing
//! dot).

use crate::host::Host;
use crate::parse::UriRef;

/// Schemes the policy knows default ports for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scheme {
    /// `http` (80)
    Http,
    /// `https` (443)
    Https,
    /// `ws` (80)
    Ws,
    /// `wss` (443)
    Wss,
    /// `mqtt` (1883)
    Mqtt,
    /// `mqtts` (8883)
    Mqtts,
}

impl Scheme {
    const ALL: [Scheme; 6] = [Scheme::Http, Scheme::Https, Scheme::Ws, Scheme::Wss, Scheme::Mqtt, Scheme::Mqtts];

    /// Lowercase name.
    pub const fn name(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
            Scheme::Ws => "ws",
            Scheme::Wss => "wss",
            Scheme::Mqtt => "mqtt",
            Scheme::Mqtts => "mqtts",
        }
    }

    /// Default port.
    pub const fn default_port(self) -> u16 {
        match self {
            Scheme::Http | Scheme::Ws => 80,
            Scheme::Https | Scheme::Wss => 443,
            Scheme::Mqtt => 1883,
            Scheme::Mqtts => 8883,
        }
    }

    /// True for TLS-protected schemes.
    pub const fn is_secure(self) -> bool {
        matches!(self, Scheme::Https | Scheme::Wss | Scheme::Mqtts)
    }

    const fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

/// Policy rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    /// Relative reference.
    MissingScheme,
    /// Scheme not in [`Rules::schemes`].
    UnsupportedScheme,
    /// Not in canonical form (uppercase, explicit default port, trailing
    /// dot, non-RFC 5952 IPv6) under [`Rules::canonical_only`].
    NonCanonical,
    /// No authority or empty host.
    MissingHost,
    /// User-info present.
    UserInfo,
    /// Percent-encoding in a host name.
    PercentEncodedHost,
    /// Numeric-looking reg-name (ambiguous with IPv4).
    AmbiguousNumericHost,
    /// Not an LDH hostname.
    InvalidHostname,
    /// IPvFuture literal.
    UnsupportedHost,
    /// IP literal while [`Rules::allow_ip_literals`] is false.
    IpLiteral,
    /// Address class denied by [`Rules::deny_non_public_ip`].
    NonPublicAddress(IpClass),
    /// `host:` with no digits.
    EmptyPort,
    /// Port with leading zeros.
    NonCanonicalPort,
    /// Port 0.
    ZeroPort,
    /// Origin text carried a path, query or fragment.
    NotAnOrigin,
    /// Request target carried a fragment.
    Fragment,
}

/// Policy configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rules {
    /// Bitmask of allowed [`Scheme`]s (see [`Rules::with_schemes`]).
    pub schemes: u8,
    /// Require canonical text.
    pub canonical_only: bool,
    /// Accept IPv4/IPv6 literals.
    pub allow_ip_literals: bool,
    /// Deny literals that are not globally routable.
    pub deny_non_public_ip: bool,
}

impl Rules {
    /// Release profile for network requests: http(s), ws(s), mqtt(s); IP
    /// literals allowed only if public.
    pub const RELEASE: Rules = Rules { schemes: 0x3f, canonical_only: false, allow_ip_literals: true, deny_non_public_ip: true };
    /// KotoOS manifest profile: https/http only, canonical text, no IP
    /// literals.
    pub const CANONICAL: Rules = Rules {
        schemes: Scheme::Http.bit() | Scheme::Https.bit(),
        canonical_only: true,
        allow_ip_literals: false,
        deny_non_public_ip: true,
    };

    /// Same rules with a different scheme set.
    pub const fn with_schemes(mut self, schemes: &[Scheme]) -> Self {
        let mut m = 0u8;
        let mut i = 0;
        while i < schemes.len() {
            m |= schemes[i].bit();
            i += 1;
        }
        self.schemes = m;
        self
    }
}

/// Host of an [`Origin`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginHost<'a> {
    /// Validated LDH hostname as written (compare case-insensitively).
    Name(&'a str),
    /// IPv4 literal.
    V4([u8; 4]),
    /// IPv6 literal.
    V6([u8; 16]),
}

/// An unambiguous (scheme, host, port) destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Origin<'a> {
    /// Scheme.
    pub scheme: Scheme,
    /// Host.
    pub host: OriginHost<'a>,
    /// Effective port (default applied).
    pub port: u16,
}

impl<'a> Origin<'a> {
    /// Derive the origin of `uri` under `rules`.
    pub fn from_uri(uri: &UriRef<'a>, rules: &Rules) -> Result<Self, PolicyError> {
        let scheme_text = uri.scheme().ok_or(PolicyError::MissingScheme)?;
        let scheme = Scheme::ALL
            .iter()
            .copied()
            .find(|s| s.name().eq_ignore_ascii_case(scheme_text))
            .filter(|s| rules.schemes & s.bit() != 0)
            .ok_or(PolicyError::UnsupportedScheme)?;
        if rules.canonical_only && scheme_text != scheme.name() {
            return Err(PolicyError::NonCanonical);
        }
        if uri.userinfo().is_some() {
            return Err(PolicyError::UserInfo);
        }
        let host = match uri.host().ok_or(PolicyError::MissingHost)? {
            Host::RegName(name) => OriginHost::Name(check_hostname(name, rules)?),
            Host::Ipv4(a) => {
                ip_allowed(rules, classify_ipv4(a))?;
                OriginHost::V4(a)
            }
            Host::Ipv6(a) => {
                ip_allowed(rules, classify_ipv6(a))?;
                if rules.canonical_only {
                    let mut t = [0u8; 39];
                    let n = crate::host::write_ipv6_canonical(&a, &mut t);
                    let written = uri.host_str().unwrap_or("");
                    if written.get(1..written.len().saturating_sub(1)).map(str::as_bytes) != t.get(..n) {
                        return Err(PolicyError::NonCanonical);
                    }
                }
                OriginHost::V6(a)
            }
            Host::IpFuture(_) => return Err(PolicyError::UnsupportedHost),
        };
        let port = match uri.port_str() {
            None => scheme.default_port(),
            Some("") => return Err(PolicyError::EmptyPort),
            Some(p) if p.len() > 1 && p.starts_with('0') => return Err(PolicyError::NonCanonicalPort),
            Some(_) => {
                let p = uri.port().ok_or(PolicyError::NonCanonicalPort)?;
                if p == 0 {
                    return Err(PolicyError::ZeroPort);
                }
                if rules.canonical_only && p == scheme.default_port() {
                    return Err(PolicyError::NonCanonical);
                }
                p
            }
        };
        Ok(Self { scheme, host, port })
    }

    /// Parse text that must be exactly an origin (`scheme://host[:port]`,
    /// optionally with a bare `/` path under non-canonical rules).
    pub fn parse(text: &'a str, rules: &Rules) -> Result<Self, PolicyError> {
        let uri = UriRef::parse(text).map_err(|_| PolicyError::NotAnOrigin)?;
        let path_ok = uri.path().is_empty() || (!rules.canonical_only && uri.path() == "/");
        if uri.authority().is_none() || !path_ok || uri.query().is_some() || uri.fragment().is_some() {
            return Err(PolicyError::NotAnOrigin);
        }
        Self::from_uri(&uri, rules)
    }

    /// Same scheme, port and host (names compared ASCII case-insensitively).
    pub fn same_origin(&self, other: &Origin<'_>) -> bool {
        self.scheme == other.scheme
            && self.port == other.port
            && match (self.host, other.host) {
                (OriginHost::Name(a), OriginHost::Name(b)) => {
                    a.trim_end_matches('.').eq_ignore_ascii_case(b.trim_end_matches('.'))
                }
                (OriginHost::V4(a), OriginHost::V4(b)) => a == b,
                (OriginHost::V6(a), OriginHost::V6(b)) => a == b,
                _ => false,
            }
    }

    /// True if any allowlist entry is the same origin.
    pub fn allowed_by(&self, allowlist: &[Origin<'_>]) -> bool {
        allowlist.iter().any(|o| self.same_origin(o))
    }
}

fn check_hostname<'a>(name: &'a str, rules: &Rules) -> Result<&'a str, PolicyError> {
    if name.is_empty() {
        return Err(PolicyError::MissingHost);
    }
    if name.contains('%') {
        return Err(PolicyError::PercentEncodedHost);
    }
    let trimmed = match name.strip_suffix('.') {
        Some(t) if rules.canonical_only => {
            let _ = t;
            return Err(PolicyError::NonCanonical);
        }
        Some(t) => t,
        None => name,
    };
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(PolicyError::InvalidHostname);
    }
    // Byte-slice splitting: `str::split(char)` carries char-boundary
    // slicing panics that the link-time no-panic proof rejects.
    let tb = trimmed.as_bytes();
    for b in tb.split(|&c| c == b'.') {
        if b.is_empty()
            || b.len() > 63
            || b.first() == Some(&b'-')
            || b.last() == Some(&b'-')
            || !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        {
            return Err(PolicyError::InvalidHostname);
        }
    }
    let last = tb.rsplit(|&c| c == b'.').next().unwrap_or(&[]);
    let numeric = last.iter().all(u8::is_ascii_digit)
        || (matches!(last, [b'0', b'x' | b'X', ..]) && last.get(2..).unwrap_or(&[]).iter().all(u8::is_ascii_hexdigit));
    if numeric {
        return Err(PolicyError::AmbiguousNumericHost);
    }
    if rules.canonical_only && tb.iter().any(u8::is_ascii_uppercase) {
        return Err(PolicyError::NonCanonical);
    }
    Ok(name)
}

fn ip_allowed(rules: &Rules, class: IpClass) -> Result<(), PolicyError> {
    if !rules.allow_ip_literals {
        return Err(PolicyError::IpLiteral);
    }
    if rules.deny_non_public_ip && class != IpClass::Public {
        return Err(PolicyError::NonPublicAddress(class));
    }
    Ok(())
}

/// Address class (RFC 6890 special-purpose registries, simplified).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpClass {
    /// Globally routable.
    Public,
    /// `0.0.0.0/8`, `::/128`.
    Unspecified,
    /// `127.0.0.0/8`, `::1`.
    Loopback,
    /// RFC 1918, `fc00::/7`.
    Private,
    /// `100.64.0.0/10` (CGNAT).
    Shared,
    /// `169.254.0.0/16`, `fe80::/10`.
    LinkLocal,
    /// `224.0.0.0/4`, `ff00::/8`.
    Multicast,
    /// Documentation ranges and `2001:db8::/32`.
    Documentation,
    /// `198.18.0.0/15`.
    Benchmarking,
    /// Other special-purpose space (`192.0.0.0/24`, `240.0.0.0/4`, Teredo,
    /// discard prefix).
    Reserved,
}

/// Classify an IPv4 address.
pub const fn classify_ipv4(a: [u8; 4]) -> IpClass {
    match a {
        [0, ..] => IpClass::Unspecified,
        [10, ..] | [192, 168, ..] => IpClass::Private,
        [172, b, ..] if b & 0xf0 == 16 => IpClass::Private,
        [100, b, ..] if b & 0xc0 == 64 => IpClass::Shared,
        [127, ..] => IpClass::Loopback,
        [169, 254, ..] => IpClass::LinkLocal,
        [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _] => IpClass::Documentation,
        [198, 18 | 19, ..] => IpClass::Benchmarking,
        [192, 0, 0, _] => IpClass::Reserved,
        [a, ..] if a >= 240 => IpClass::Reserved,
        [a, ..] if a >= 224 => IpClass::Multicast,
        _ => IpClass::Public,
    }
}

/// Classify an IPv6 address. IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible
/// (`::/96`), NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) addresses are
/// classified by their embedded IPv4 address.
pub const fn classify_ipv6(a: [u8; 16]) -> IpClass {
    let v4 = [a[12], a[13], a[14], a[15]];
    let zeros10 = a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0 && a[4] == 0 && a[5] == 0 && a[6] == 0 && a[7] == 0 && a[8] == 0 && a[9] == 0;
    if zeros10 && a[10] == 0 && a[11] == 0 {
        return match v4 {
            [0, 0, 0, 0] => IpClass::Unspecified,
            [0, 0, 0, 1] => IpClass::Loopback,
            _ => classify_ipv4(v4),
        };
    }
    if zeros10 && a[10] == 0xff && a[11] == 0xff {
        return classify_ipv4(v4);
    }
    if a[0] == 0x00 && a[1] == 0x64 && a[2] == 0xff && a[3] == 0x9b && a[4] == 0 && a[5] == 0 && a[6] == 0 && a[7] == 0 && a[8] == 0 && a[9] == 0 && a[10] == 0 && a[11] == 0 {
        return classify_ipv4(v4);
    }
    if a[0] == 0x20 && a[1] == 0x02 {
        return classify_ipv4([a[2], a[3], a[4], a[5]]);
    }
    match a {
        [0xff, ..] => IpClass::Multicast,
        [0xfe, b, ..] if b & 0xc0 == 0x80 => IpClass::LinkLocal,
        [f, ..] if f & 0xfe == 0xfc => IpClass::Private,
        [0x20, 0x01, 0x0d, 0xb8, ..] => IpClass::Documentation,
        [0x20, 0x01, 0x00, 0x00, ..] => IpClass::Reserved,
        [0x01, 0x00, 0, 0, 0, 0, 0, 0, ..] => IpClass::Reserved,
        _ => IpClass::Public,
    }
}

/// The HTTP `origin-form` request target of a URI: path (`/` if empty) and
/// query. A fragment is rejected so client-side state can never be confused
/// with the request (KotoOS rule).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestTarget<'a> {
    path: &'a str,
    query: Option<&'a str>,
}

impl<'a> RequestTarget<'a> {
    /// Extract from a URI.
    pub fn from_uri(uri: &UriRef<'a>) -> Result<Self, PolicyError> {
        if uri.fragment().is_some() {
            return Err(PolicyError::Fragment);
        }
        Ok(Self { path: uri.path(), query: uri.query() })
    }

    /// Path, `/` when empty.
    pub fn path(&self) -> &'a str {
        if self.path.is_empty() { "/" } else { self.path }
    }

    /// Query without `?`.
    pub const fn query(&self) -> Option<&'a str> {
        self.query
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin<'a>(s: &'a str, rules: &Rules) -> Result<Origin<'a>, PolicyError> {
        Origin::from_uri(&UriRef::parse(s).unwrap(), rules)
    }

    #[test]
    fn kotoos_canonical_origin_cases() {
        // Ported from KotoOS fetch.rs `origins_are_canonical_and_bounded`.
        let o = Origin::parse("https://api.example.com:8443", &Rules::CANONICAL).unwrap();
        assert_eq!((o.host, o.port, o.scheme), (OriginHost::Name("api.example.com"), 8443, Scheme::Https));
        assert_eq!(Origin::parse("HTTPS://api.example.com", &Rules::CANONICAL), Err(PolicyError::NonCanonical));
        assert_eq!(Origin::parse("https://*.example.com", &Rules::CANONICAL), Err(PolicyError::InvalidHostname));
        assert_eq!(Origin::parse("https://user@example.com", &Rules::CANONICAL), Err(PolicyError::UserInfo));
        assert_eq!(Origin::parse("https://api.example.com:443", &Rules::CANONICAL), Err(PolicyError::NonCanonical));
        assert_eq!(Origin::parse("https://api.example.com/", &Rules::CANONICAL), Err(PolicyError::NotAnOrigin));
        assert_eq!(Origin::parse("https://Api.example.com", &Rules::CANONICAL), Err(PolicyError::NonCanonical));
        assert_eq!(Origin::parse("https://api.example.com.", &Rules::CANONICAL), Err(PolicyError::NonCanonical));
        assert_eq!(Origin::parse("https://192.0.2.1", &Rules::CANONICAL), Err(PolicyError::IpLiteral));
        assert_eq!(Origin::parse("ftp://a.example", &Rules::CANONICAL), Err(PolicyError::UnsupportedScheme));
    }

    #[test]
    fn ambiguity_defenses() {
        let r = Rules::RELEASE;
        for (s, e) in [
            ("http://trusted.example@evil.example/", PolicyError::UserInfo),
            ("http://ev%69l.example/", PolicyError::PercentEncodedHost),
            ("http://1.2.3/", PolicyError::AmbiguousNumericHost),
            ("http://0x7f.1/", PolicyError::AmbiguousNumericHost),
            ("http://2130706433/", PolicyError::AmbiguousNumericHost),
            ("http://127.0.0.01/", PolicyError::AmbiguousNumericHost),
            ("http://a.b.0X7F/", PolicyError::AmbiguousNumericHost),
            ("http://a_b.example/", PolicyError::InvalidHostname),
            ("http://a..b/", PolicyError::InvalidHostname),
            ("http://-a.example/", PolicyError::InvalidHostname),
            ("http://a.example:/", PolicyError::EmptyPort),
            ("http://a.example:080/", PolicyError::NonCanonicalPort),
            ("http://a.example:0/", PolicyError::ZeroPort),
            ("http:///x", PolicyError::MissingHost),
            ("http://[v1.x]/", PolicyError::UnsupportedHost),
            ("http://127.0.0.1/", PolicyError::NonPublicAddress(IpClass::Loopback)),
            ("http://[::ffff:127.0.0.1]/", PolicyError::NonPublicAddress(IpClass::Loopback)),
            ("http://[::ffff:7f00:1]/", PolicyError::NonPublicAddress(IpClass::Loopback)),
            ("http://[64:ff9b::a00:1]/", PolicyError::NonPublicAddress(IpClass::Private)),
            ("http://[2002:c0a8:101::1]/", PolicyError::NonPublicAddress(IpClass::Private)),
            ("http://[fe80::1]/", PolicyError::NonPublicAddress(IpClass::LinkLocal)),
            ("http://169.254.169.254/", PolicyError::NonPublicAddress(IpClass::LinkLocal)),
            ("/relative", PolicyError::MissingScheme),
        ] {
            assert_eq!(origin(s, &r).map(|_| ()), Err(e), "{s}");
        }
        assert!(origin("http://a.example.:8080/", &r).is_ok());
        assert!(origin("http://xn--bcher-kva.example/", &r).is_ok());
        assert!(origin("http://[2606:4700::1111]/", &r).is_ok());
        assert!(origin("mqtts://broker.example", &r).is_ok_and(|o| o.port == 8883 && o.scheme.is_secure()));
        assert!(origin("http://8.8.8.8/", &r).is_ok());
    }

    #[test]
    fn same_origin_comparison() {
        let r = Rules::RELEASE;
        let a = origin("HTTPS://Example.COM/x", &r).unwrap();
        let b = origin("https://example.com.:443/y?z", &r).unwrap();
        let c = origin("http://example.com/", &r).unwrap();
        assert!(a.same_origin(&b));
        assert!(!a.same_origin(&c));
        assert!(a.allowed_by(&[c, b]));
    }

    #[test]
    fn kotoos_ip_filter_is_a_subset() {
        // Every IPv4 address KotoOS `release_ipv4_allowed` blocks is
        // classified non-public here (sampled over all /16 prefixes).
        let kotoos_allowed = |[a, b, _, _]: [u8; 4]| {
            !(a == 0 || a == 10 || a == 127 || (a == 100 && (b & 0xc0) == 0x40) || (a == 169 && b == 254)
                || (a == 172 && (b & 0xf0) == 16) || (a == 192 && b == 168) || (a == 198 && (b == 18 || b == 19)) || a >= 224)
        };
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                for c in [0u8, 2, 100, 113] {
                    let ip = [a, b, c, 1];
                    if !kotoos_allowed(ip) {
                        assert_ne!(classify_ipv4(ip), IpClass::Public, "{ip:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn request_target() {
        let u = UriRef::parse("https://api.example.com?units=metric").unwrap();
        let t = RequestTarget::from_uri(&u).unwrap();
        assert_eq!((t.path(), t.query()), ("/", Some("units=metric")));
        let u = UriRef::parse("https://api.example.com/data#local").unwrap();
        assert_eq!(RequestTarget::from_uri(&u), Err(PolicyError::Fragment));
    }
}
