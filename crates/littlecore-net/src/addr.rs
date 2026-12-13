//! Addresses.

/// IPv4 address in network byte order.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct Ipv4Addr(pub [u8; 4]);

impl Ipv4Addr {
    /// `0.0.0.0`.
    pub const UNSPECIFIED: Self = Self([0; 4]);
    /// `255.255.255.255`.
    pub const BROADCAST: Self = Self([255; 4]);

    /// From four octets.
    pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self([a, b, c, d])
    }
    /// The four octets.
    pub const fn octets(self) -> [u8; 4] {
        self.0
    }
    /// As a host-order integer.
    pub const fn to_u32(self) -> u32 {
        u32::from_be_bytes(self.0)
    }
    /// From a host-order integer.
    pub const fn from_u32(v: u32) -> Self {
        Self(v.to_be_bytes())
    }
    /// `0.0.0.0`.
    pub const fn is_unspecified(self) -> bool {
        self.to_u32() == 0
    }
    /// `255.255.255.255`.
    pub const fn is_broadcast(self) -> bool {
        self.to_u32() == u32::MAX
    }
    /// `224.0.0.0/4`.
    pub const fn is_multicast(self) -> bool {
        self.to_u32() >> 28 == 0xe
    }
    /// `127.0.0.0/8`.
    pub const fn is_loopback(self) -> bool {
        self.to_u32() >> 24 == 127
    }
    /// Usable as a unicast source/destination on the wire: not unspecified,
    /// `0/8`, loopback, multicast, class E or broadcast.
    pub const fn is_unicast(self) -> bool {
        let v = self.to_u32();
        let top = v >> 24;
        top != 0 && top != 127 && top < 224
    }
}

impl core::fmt::Display for Ipv4Addr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let [a, b, c, d] = self.0;
        write!(f, "{a}.{b}.{c}.{d}")
    }
}

/// IEEE 802 MAC address.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    /// `ff:ff:ff:ff:ff:ff`.
    pub const BROADCAST: Self = Self([0xff; 6]);
    /// All ones.
    pub const fn is_broadcast(self) -> bool {
        matches!(self.0, [0xff, 0xff, 0xff, 0xff, 0xff, 0xff])
    }
    /// Group bit set (includes broadcast).
    pub const fn is_multicast(self) -> bool {
        self.0[0] & 1 == 1
    }
    /// Individual, non-zero address.
    pub const fn is_unicast(self) -> bool {
        !self.is_multicast() && !matches!(self.0, [0, 0, 0, 0, 0, 0])
    }
}

/// IPv4 address and port.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct Endpoint {
    /// Address.
    pub addr: Ipv4Addr,
    /// Port.
    pub port: u16,
}

impl Endpoint {
    /// Endpoint from parts.
    pub const fn new(addr: Ipv4Addr, port: u16) -> Self {
        Self { addr, port }
    }
}

/// Address with prefix length (the interface's on-link subnet).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Cidr {
    /// Interface address.
    pub addr: Ipv4Addr,
    /// Prefix length, `1..=32`.
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    /// Validated prefix (`prefix_len` in `1..=32`, unicast address).
    pub const fn new(addr: Ipv4Addr, prefix_len: u8) -> Option<Self> {
        if prefix_len == 0 || prefix_len > 32 || !addr.is_unicast() {
            return None;
        }
        Some(Self { addr, prefix_len })
    }

    /// From a dotted netmask; `None` unless the mask is contiguous.
    pub const fn from_netmask(addr: Ipv4Addr, mask: Ipv4Addr) -> Option<Self> {
        let m = mask.to_u32();
        let inv = !m;
        // Contiguous iff the inverted mask is 2^k - 1.
        if inv & inv.wrapping_add(1) != 0 {
            return None;
        }
        Self::new(addr, m.leading_ones() as u8)
    }

    /// Netmask as an integer.
    pub const fn mask(self) -> u32 {
        match u32::MAX.checked_shl(32u32.saturating_sub(self.prefix_len as u32)) {
            Some(m) => m,
            None => 0,
        }
    }

    /// True if `ip` is on this subnet.
    pub const fn contains(self, ip: Ipv4Addr) -> bool {
        (ip.to_u32() ^ self.addr.to_u32()) & self.mask() == 0
    }

    /// Directed broadcast address (`None` for /31 and /32, which have none).
    pub const fn broadcast(self) -> Option<Ipv4Addr> {
        if self.prefix_len >= 31 {
            return None;
        }
        Some(Ipv4Addr::from_u32(self.addr.to_u32() | !self.mask()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_math() {
        let c = Ipv4Cidr::from_netmask(
            Ipv4Addr::new(192, 168, 1, 20),
            Ipv4Addr::new(255, 255, 255, 0),
        )
        .unwrap();
        assert_eq!(c.prefix_len, 24);
        assert!(c.contains(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!c.contains(Ipv4Addr::new(192, 168, 2, 1)));
        assert_eq!(c.broadcast(), Some(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(
            Ipv4Cidr::from_netmask(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(255, 0, 255, 0))
                .is_none()
        );
        assert!(
            Ipv4Cidr::from_netmask(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(0, 0, 0, 0)).is_none()
        );
        assert_eq!(
            Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 1), 32)
                .unwrap()
                .mask(),
            u32::MAX
        );
        assert_eq!(
            Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 1), 1).unwrap().mask(),
            0x8000_0000
        );
        assert!(!Ipv4Addr::new(127, 0, 0, 1).is_unicast());
        assert!(!Ipv4Addr::new(240, 0, 0, 1).is_unicast());
        assert!(Mac([2, 0, 0, 0, 0, 1]).is_unicast());
        assert!(!Mac([1, 0, 0x5e, 0, 0, 1]).is_unicast());
    }
}
