//! RFC 1071 Internet checksum.

use crate::Ipv4Addr;

/// One's-complement sum accumulator. Each [`Checksum::add`] call must start
/// at an even offset of the checksummed data (an odd tail is padded with a
/// zero byte, so only the last call may have odd length).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Checksum(u32);

impl Checksum {
    /// Empty sum.
    pub const fn new() -> Self {
        Self(0)
    }

    /// Add a 16-bit word.
    pub fn add_u16(&mut self, w: u16) {
        self.0 = fold(self.0.wrapping_add(u32::from(w)));
    }

    /// Add bytes as big-endian 16-bit words.
    pub fn add(&mut self, data: &[u8]) {
        let mut sum = self.0;
        let (words, tail) = data.as_chunks::<2>();
        for &[a, b] in words {
            sum = sum.wrapping_add(u32::from(u16::from_be_bytes([a, b])));
            // Keep the accumulator far from overflow.
            if sum > 0xffff_0000 {
                sum = fold(sum);
            }
        }
        if let &[a] = tail {
            sum = sum.wrapping_add(u32::from(a) << 8);
        }
        self.0 = fold(sum);
    }

    /// Add the IPv4 pseudo header (RFC 768 / RFC 9293 §3.1).
    pub fn pseudo(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, len: u16) -> Self {
        let mut c = Self::new();
        c.add(&src.0);
        c.add(&dst.0);
        c.add_u16(u16::from(protocol));
        c.add_u16(len);
        c
    }

    /// Final checksum (one's complement of the folded sum).
    pub fn finish(self) -> u16 {
        !(fold(self.0) as u16)
    }
}

fn fold(mut s: u32) -> u32 {
    s = (s & 0xffff).wrapping_add(s >> 16);
    (s & 0xffff).wrapping_add(s >> 16)
}

/// Checksum of a single buffer.
pub fn checksum(data: &[u8]) -> u16 {
    let mut c = Checksum::new();
    c.add(data);
    c.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_example() {
        // RFC 1071 §3 example: 00 01 f2 03 f4 f5 f6 f7 → sum 0xddf2.
        assert_eq!(
            checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
            !0xddf2
        );
        // Odd length pads with zero.
        assert_eq!(checksum(&[0xab]), !0xab00);
        // A buffer containing its own checksum sums to zero.
        let mut b = [
            0x45, 0, 0, 0x1c, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        let c = checksum(&b);
        b[10..12].copy_from_slice(&c.to_be_bytes());
        assert_eq!(checksum(&b), 0);
        // Large inputs fold correctly.
        let big = [0xffu8; 65536];
        assert_eq!(checksum(&big), 0);
    }
}
