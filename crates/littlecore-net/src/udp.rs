//! UDP (RFC 768).

use crate::checksum::Checksum;
use crate::ipv4::PROTO_UDP;
use crate::{Ipv4Addr, NetError, get16, put16};

/// Header length.
pub const HEADER_LEN: usize = 8;

/// Parsed datagram.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Datagram<'a> {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Payload trimmed to the UDP length.
    pub payload: &'a [u8],
}

/// Parse and verify. A zero checksum (sender did not compute one, allowed
/// for IPv4) is accepted only if `allow_zero_checksum`.
pub fn parse(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    data: &[u8],
    allow_zero_checksum: bool,
) -> Result<Datagram<'_>, NetError> {
    if data.len() < HEADER_LEN {
        return Err(NetError::Truncated);
    }
    let len = usize::from(get16(data, 4));
    if len < HEADER_LEN {
        return Err(NetError::Malformed);
    }
    let d = data.get(..len).ok_or(NetError::Truncated)?;
    let sum = get16(d, 6);
    if sum == 0 {
        if !allow_zero_checksum {
            return Err(NetError::Checksum);
        }
    } else {
        let mut c = Checksum::pseudo(src, dst, PROTO_UDP, len as u16);
        c.add(d);
        if c.finish() != 0 {
            return Err(NetError::Checksum);
        }
    }
    Ok(Datagram {
        src_port: get16(d, 0),
        dst_port: get16(d, 2),
        payload: d.get(HEADER_LEN..).unwrap_or(&[]),
    })
}

/// Fill the header of `seg = header ‖ payload` (payload already at
/// `seg[8..8 + payload_len]`) and compute the checksum. Returns the UDP
/// length.
pub fn write_header(
    seg: &mut [u8],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload_len: usize,
) -> Result<usize, NetError> {
    let len = payload_len
        .checked_add(HEADER_LEN)
        .ok_or(NetError::BufferFull)?;
    let l16 = u16::try_from(len).map_err(|_| NetError::BufferFull)?;
    let s = seg.get_mut(..len).ok_or(NetError::BufferFull)?;
    put16(s, 0, src_port);
    put16(s, 2, dst_port);
    put16(s, 4, l16);
    put16(s, 6, 0);
    let mut c = Checksum::pseudo(src, dst, PROTO_UDP, l16);
    c.add(s);
    let v = c.finish();
    // RFC 768: a computed zero is transmitted as all ones.
    put16(s, 6, if v == 0 { 0xffff } else { v });
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let (a, b) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let mut s = [0u8; 16];
        s[8..13].copy_from_slice(b"hello");
        assert_eq!(write_header(&mut s, a, b, 1234, 53, 5), Ok(13));
        let d = parse(a, b, &s, false).unwrap();
        assert_eq!(
            (d.src_port, d.dst_port, d.payload),
            (1234, 53, &b"hello"[..])
        );
        // Wrong pseudo header.
        assert_eq!(parse(b, b, &s, false), Err(NetError::Checksum));
        let mut z = s;
        z[6] = 0;
        z[7] = 0;
        assert_eq!(parse(a, b, &z, false), Err(NetError::Checksum));
        assert!(parse(a, b, &z, true).is_ok());
        let mut l = s;
        l[5] = 7;
        assert_eq!(parse(a, b, &l, true), Err(NetError::Malformed));
        l[5] = 40;
        assert_eq!(parse(a, b, &l, true), Err(NetError::Truncated));
    }
}
