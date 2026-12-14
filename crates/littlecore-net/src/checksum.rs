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
    ///
    /// LN5: summed as 32-bit words into a 64-bit accumulator and folded once
    /// (RFC 1071 §2, parallel summation: the one's-complement sum of 32-bit
    /// words folds to the same 16-bit sum). No branch per word; the
    /// accumulator cannot wrap below 2^32 words (16 GiB).
    pub fn add(&mut self, data: &[u8]) {
        let mut acc = u64::from(self.0);
        let (quads, rest) = data.as_chunks::<4>();
        for q in quads {
            acc = acc.wrapping_add(u64::from(u32::from_be_bytes(*q)));
        }
        let (words, tail) = rest.as_chunks::<2>();
        for &[a, b] in words {
            acc = acc.wrapping_add(u64::from(u16::from_be_bytes([a, b])));
        }
        if let &[a] = tail {
            acc = acc.wrapping_add(u64::from(a) << 8);
        }
        // 64 → 33 → 32 bits, then the 32 → 16 fold.
        let s = (acc & 0xffff_ffff).wrapping_add(acc >> 32);
        let s = (s & 0xffff_ffff).wrapping_add(s >> 32);
        self.0 = fold(s as u32);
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

    /// The LN2 word-at-a-time sum, kept as the reference.
    pub(super) fn reference(init: u32, data: &[u8]) -> u32 {
        let mut sum = init;
        let (words, tail) = data.as_chunks::<2>();
        for &[a, b] in words {
            sum = sum.wrapping_add(u32::from(u16::from_be_bytes([a, b])));
            if sum > 0xffff_0000 {
                sum = fold(sum);
            }
        }
        if let &[a] = tail {
            sum = sum.wrapping_add(u32::from(a) << 8);
        }
        fold(sum)
    }

    #[test]
    fn parallel_sum_equals_the_word_sum() {
        // Every length 0..=1600, chained calls and all-ones data (the fold
        // edge: one's-complement zero 0xffff), against the reference.
        let mut x = 0x1234_5678u32;
        let mut data = [0u8; 1600];
        for (i, b) in data.iter_mut().enumerate() {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *b = (x >> 24) as u8 ^ i as u8;
        }
        for fill in [None, Some(0xffu8), Some(0)] {
            let mut d = data;
            if let Some(f) = fill {
                d.fill(f);
            }
            for len in 0..=d.len() {
                for init in [0u32, 0xffff, 0x1_fffe, 0x8000] {
                    let mut c = Checksum(init);
                    c.add(&d[..len]);
                    assert_eq!(fold(c.0), fold(reference(init, &d[..len])), "len {len} init {init:#x}");
                    assert_eq!(c.finish(), !(fold(reference(init, &d[..len])) as u16));
                }
                // Two calls split at an even offset.
                let cut = len & !1;
                let half = (cut / 2) & !1;
                let mut c = Checksum::new();
                c.add(&d[..half]);
                c.add(&d[half..len]);
                assert_eq!(c.finish(), checksum(&d[..len]));
            }
        }
    }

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

#[cfg(test)]
mod speed {
    extern crate std;
    use super::*;

    /// `cargo test --release -p littlecore_net checksum_speed -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn checksum_speed() {
        let data = [0x5au8; 1460];
        for round in 0..3 {
            let t = std::time::Instant::now();
            let mut acc = 0u32;
            for _ in 0..200_000 {
                acc ^= u32::from(checksum(core::hint::black_box(&data)));
            }
            let new = t.elapsed();
            let t = std::time::Instant::now();
            for _ in 0..200_000 {
                acc ^= tests::reference(0, core::hint::black_box(&data));
            }
            let old = t.elapsed();
            std::println!("round {round}: 1460 B x 200000: parallel {:?} ({:.3} ns/B), word {:?} ({:.3} ns/B) {acc}", new, new.as_nanos() as f64 / 292e6, old, old.as_nanos() as f64 / 292e6);
        }
    }
}
