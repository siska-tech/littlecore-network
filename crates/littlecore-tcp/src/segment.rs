//! TCP header codec (RFC 9293 §3.1). Only the MSS option is interpreted;
//! other options are length-checked and skipped.

use crate::seq::SeqNum;
use littlecore_net::checksum::Checksum;
use littlecore_net::ipv4::PROTO_TCP;
use littlecore_net::{Ipv4Addr, NetError};

/// FIN.
pub const FIN: u8 = 0x01;
/// SYN.
pub const SYN: u8 = 0x02;
/// RST.
pub const RST: u8 = 0x04;
/// PSH.
pub const PSH: u8 = 0x08;
/// ACK.
pub const ACK: u8 = 0x10;
/// URG (urgent data is treated as ordinary inline data, RFC 6093).
pub const URG: u8 = 0x20;

/// Minimum header length.
pub const HEADER_LEN: usize = 20;
/// Default send MSS when the peer sends no MSS option (RFC 9293 §3.7.1).
pub const DEFAULT_MSS: u16 = 536;

/// Decoded header fields.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TcpRepr {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Sequence number.
    pub seq: SeqNum,
    /// Acknowledgment number (meaningful only with [`ACK`]).
    pub ack: SeqNum,
    /// Control bits (FIN, SYN, RST, PSH, ACK, URG).
    pub flags: u8,
    /// Window (no window scaling).
    pub window: u16,
    /// MSS option.
    pub mss: Option<u16>,
}

impl TcpRepr {
    /// True if all bits in `f` are set.
    #[inline]
    pub const fn has(&self, f: u8) -> bool {
        self.flags & f == f
    }
    /// Sequence space occupied by a segment with `payload_len` bytes.
    pub fn seg_len(&self, payload_len: usize) -> u32 {
        let p = u32::try_from(payload_len).unwrap_or(u32::MAX);
        p.saturating_add(u32::from(self.has(SYN)))
            .saturating_add(u32::from(self.has(FIN)))
    }
    /// Header length this repr emits.
    pub const fn header_len(&self) -> usize {
        if self.mss.is_some() {
            HEADER_LEN + 4
        } else {
            HEADER_LEN
        }
    }
}

/// Parse a segment, verifying the checksum with the IPv4 pseudo header.
pub fn parse(src: Ipv4Addr, dst: Ipv4Addr, data: &[u8]) -> Result<(TcpRepr, &[u8]), NetError> {
    let len = u16::try_from(data.len()).map_err(|_| NetError::Malformed)?;
    let h = data.get(..HEADER_LEN).ok_or(NetError::Truncated)?;
    let mut r = littlecore_wire::Reader::new(h);
    let src_port = r.be_u16()?;
    let dst_port = r.be_u16()?;
    let seq = SeqNum(r.be_u32()?);
    let ack = SeqNum(r.be_u32()?);
    let off = r.u8()?;
    let flags = r.u8()? & 0x3f;
    let window = r.be_u16()?;
    let hlen = usize::from(off >> 4).saturating_mul(4);
    if hlen < HEADER_LEN {
        return Err(NetError::Malformed);
    }
    if hlen > data.len() {
        return Err(NetError::Truncated);
    }
    let mut c = Checksum::pseudo(src, dst, PROTO_TCP, len);
    c.add(data);
    if c.finish() != 0 {
        return Err(NetError::Checksum);
    }
    if src_port == 0 || dst_port == 0 {
        return Err(NetError::Malformed);
    }
    if flags & SYN != 0 && flags & (FIN | RST) != 0 {
        return Err(NetError::Malformed);
    }
    let mut mss = None;
    let mut opts = data.get(HEADER_LEN..hlen).unwrap_or(&[]);
    while let Some((&kind, rest)) = opts.split_first() {
        match kind {
            0 => break,
            1 => opts = rest,
            _ => {
                let (&olen, _) = rest.split_first().ok_or(NetError::Malformed)?;
                let olen = usize::from(olen);
                let body = opts.get(2..olen).ok_or(NetError::Malformed)?;
                if kind == 2 {
                    match body {
                        &[a, b] => mss = Some(u16::from_be_bytes([a, b])),
                        _ => return Err(NetError::Malformed),
                    }
                }
                opts = opts.get(olen..).unwrap_or(&[]);
            }
        }
    }
    // MSS is meaningful only on SYN segments; a zero MSS is ignored.
    let mss = if flags & SYN != 0 {
        mss.filter(|&m| m != 0)
    } else {
        None
    };
    let payload = data.get(hlen..).unwrap_or(&[]);
    Ok((
        TcpRepr {
            src_port,
            dst_port,
            seq,
            ack,
            flags,
            window,
            mss,
        },
        payload,
    ))
}

/// Write the header of `seg = header ‖ payload` (payload already at
/// `seg[repr.header_len()..][..payload_len]`) and the checksum. Returns the
/// segment length.
pub fn emit(
    repr: &TcpRepr,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    seg: &mut [u8],
    payload_len: usize,
) -> Result<usize, NetError> {
    let hlen = repr.header_len();
    let total = hlen.checked_add(payload_len).ok_or(NetError::BufferFull)?;
    let t16 = u16::try_from(total).map_err(|_| NetError::BufferFull)?;
    let s = seg.get_mut(..total).ok_or(NetError::BufferFull)?;
    {
        let h = s.get_mut(..hlen).ok_or(NetError::BufferFull)?;
        let mut w = littlecore_wire::Writer::new(h);
        w.be_u16(repr.src_port)?;
        w.be_u16(repr.dst_port)?;
        w.be_u32(repr.seq.0)?;
        w.be_u32(if repr.has(ACK) { repr.ack.0 } else { 0 })?;
        w.u8(((hlen / 4) as u8) << 4)?;
        w.u8(repr.flags & 0x3f)?;
        w.be_u16(repr.window)?;
        w.be_u16(0)?;
        w.be_u16(0)?;
        if let Some(m) = repr.mss {
            w.put(&[2, 4])?;
            w.be_u16(m)?;
        }
    }
    let mut c = Checksum::pseudo(src, dst, PROTO_TCP, t16);
    c.add(s);
    let v = c.finish();
    if let Some(d) = s.get_mut(16..18) {
        littlecore_wire::copy(d, &v.to_be_bytes());
    }
    Ok(total)
}

/// The reset to send for a segment that matches no connection, or that is
/// unacceptable in SYN-SENT / LISTEN (RFC 9293 §3.10.7.1). `None` for an
/// incoming RST.
pub fn reset_for(seg: &TcpRepr, payload_len: usize) -> Option<TcpRepr> {
    if seg.has(RST) {
        return None;
    }
    let base = TcpRepr {
        src_port: seg.dst_port,
        dst_port: seg.src_port,
        window: 0,
        mss: None,
        ..TcpRepr::default()
    };
    Some(if seg.has(ACK) {
        TcpRepr {
            seq: seg.ack,
            flags: RST,
            ..base
        }
    } else {
        TcpRepr {
            seq: SeqNum(0),
            ack: seg.seq.add(seg.seg_len(payload_len)),
            flags: RST | ACK,
            ..base
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    #[test]
    fn roundtrip_with_mss() {
        let r = TcpRepr {
            src_port: 1000,
            dst_port: 80,
            seq: SeqNum(7),
            ack: SeqNum(9),
            flags: SYN | ACK,
            window: 1024,
            mss: Some(1460),
        };
        let mut b = [0u8; 40];
        b[24..27].copy_from_slice(b"xyz");
        let n = emit(&r, A, B, &mut b, 3).unwrap();
        assert_eq!(n, 27);
        let (p, pl) = parse(A, B, &b[..n]).unwrap();
        assert_eq!(p, r);
        assert_eq!(pl, b"xyz");
        assert_eq!(
            parse(B, Ipv4Addr::new(10, 0, 0, 3), &b[..n]),
            Err(NetError::Checksum)
        );
        assert_eq!(emit(&r, A, B, &mut b[..26], 3), Err(NetError::BufferFull));
    }

    fn with_options(opts: &[u8], flags: u8) -> Result<TcpRepr, NetError> {
        let mut b = [0u8; 64];
        let hlen = 20 + opts.len();
        b[0..2].copy_from_slice(&1u16.to_be_bytes());
        b[2..4].copy_from_slice(&2u16.to_be_bytes());
        b[12] = ((hlen / 4) as u8) << 4;
        b[13] = flags;
        b[20..hlen].copy_from_slice(opts);
        let mut c = Checksum::pseudo(A, B, PROTO_TCP, hlen as u16);
        c.add(&b[..hlen]);
        let v = c.finish();
        b[16..18].copy_from_slice(&v.to_be_bytes());
        parse(A, B, &b[..hlen]).map(|x| x.0)
    }

    #[test]
    fn options_are_bounds_checked() {
        assert_eq!(
            with_options(&[1, 1, 2, 4, 5, 0xb4, 0, 0], SYN).unwrap().mss,
            Some(1460)
        );
        assert_eq!(with_options(&[2, 4, 5, 0xb4], ACK).unwrap().mss, None);
        assert_eq!(
            with_options(&[8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], SYN)
                .unwrap()
                .mss,
            None
        );
        assert_eq!(with_options(&[2, 4, 0, 0], SYN).unwrap().mss, None);
        assert_eq!(with_options(&[8, 0, 0, 0], SYN), Err(NetError::Malformed));
        assert_eq!(with_options(&[8, 1, 0, 0], SYN), Err(NetError::Malformed));
        assert_eq!(with_options(&[8, 9, 0, 0], SYN), Err(NetError::Malformed));
        assert_eq!(with_options(&[2, 3, 0, 0], SYN), Err(NetError::Malformed));
        assert_eq!(with_options(&[0, 9, 9, 9], SYN).unwrap().mss, None);
        assert_eq!(with_options(&[], SYN | FIN), Err(NetError::Malformed));
        assert_eq!(with_options(&[], SYN | RST), Err(NetError::Malformed));
    }

    #[test]
    fn resets() {
        let s = TcpRepr {
            src_port: 5,
            dst_port: 6,
            seq: SeqNum(100),
            ack: SeqNum(200),
            flags: ACK,
            ..TcpRepr::default()
        };
        let r = reset_for(&s, 10).unwrap();
        assert_eq!((r.seq, r.flags, r.src_port), (SeqNum(200), RST, 6));
        let s = TcpRepr { flags: SYN, ..s };
        let r = reset_for(&s, 0).unwrap();
        assert_eq!((r.seq, r.ack, r.flags), (SeqNum(0), SeqNum(101), RST | ACK));
        assert!(reset_for(&TcpRepr { flags: RST, ..s }, 0).is_none());
    }
}
