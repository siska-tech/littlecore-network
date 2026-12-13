//! IPv4 header (RFC 791), restricted profile: no fragments, options ignored.

use crate::checksum::checksum;
use crate::{Ipv4Addr, NetError, put16};
use littlecore_wire::{Reader, copy};

/// Header length without options.
pub const HEADER_LEN: usize = 20;
/// ICMP.
pub const PROTO_ICMP: u8 = 1;
/// TCP.
pub const PROTO_TCP: u8 = 6;
/// UDP.
pub const PROTO_UDP: u8 = 17;
/// Default TTL of sent packets.
pub const DEFAULT_TTL: u8 = 64;

/// Parsed packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Packet<'a> {
    /// Source.
    pub src: Ipv4Addr,
    /// Destination.
    pub dst: Ipv4Addr,
    /// Protocol number.
    pub protocol: u8,
    /// TTL.
    pub ttl: u8,
    /// Payload trimmed to the total length (link padding removed).
    pub payload: &'a [u8],
}

/// Parse and validate: version 4, IHL ≥ 5, total length within the buffer,
/// header checksum, reserved flag clear, not a fragment.
pub fn parse(data: &[u8]) -> Result<Packet<'_>, NetError> {
    let mut r = Reader::new(data);
    let vihl = r.u8()?;
    if vihl >> 4 != 4 {
        return Err(NetError::Malformed);
    }
    let ihl = usize::from(vihl & 0x0f).saturating_mul(4);
    if ihl < HEADER_LEN {
        return Err(NetError::Malformed);
    }
    let _tos = r.u8()?;
    let total = usize::from(r.be_u16()?);
    let _id = r.be_u16()?;
    let frag = r.be_u16()?;
    let ttl = r.u8()?;
    let protocol = r.u8()?;
    let _sum = r.be_u16()?;
    let src = Ipv4Addr(r.array()?);
    let dst = Ipv4Addr(r.array()?);
    if total < ihl || total > data.len() {
        return Err(if total > data.len() {
            NetError::Truncated
        } else {
            NetError::Malformed
        });
    }
    let header = data.get(..ihl).ok_or(NetError::Truncated)?;
    if checksum(header) != 0 {
        return Err(NetError::Checksum);
    }
    if frag & 0x8000 != 0 {
        return Err(NetError::Malformed);
    }
    if frag & 0x3fff != 0 {
        return Err(NetError::Fragment);
    }
    let payload = data.get(ihl..total).ok_or(NetError::Truncated)?;
    Ok(Packet {
        src,
        dst,
        protocol,
        ttl,
        payload,
    })
}

/// Write a 20-byte header (DF set, ID 0) into `buf[..20]` for a payload of
/// `payload_len` bytes.
pub fn write_header(
    buf: &mut [u8],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    payload_len: usize,
) -> Result<(), NetError> {
    let total = u16::try_from(
        payload_len
            .checked_add(HEADER_LEN)
            .ok_or(NetError::BufferFull)?,
    )
    .map_err(|_| NetError::BufferFull)?;
    let h = buf.get_mut(..HEADER_LEN).ok_or(NetError::BufferFull)?;
    copy(
        h,
        &[0x45, 0, 0, 0, 0, 0, 0x40, 0, DEFAULT_TTL, protocol, 0, 0],
    );
    put16(h, 2, total);
    if let Some(s) = h.get_mut(12..16) {
        copy(s, &src.0);
    }
    if let Some(d) = h.get_mut(16..20) {
        copy(d, &dst.0);
    }
    let c = checksum(h);
    put16(h, 10, c);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(payload: &[u8]) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[20..20 + payload.len()].copy_from_slice(payload);
        write_header(
            &mut b,
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            PROTO_UDP,
            payload.len(),
        )
        .unwrap();
        b
    }

    #[test]
    fn roundtrip_and_profile() {
        let b = packet(b"hello");
        let p = parse(&b).unwrap();
        assert_eq!(p.payload, b"hello");
        assert_eq!(p.protocol, PROTO_UDP);
        assert_eq!(p.ttl, 64);
        let mut c = b;
        c[8] = 1; // TTL change without checksum fix
        assert_eq!(parse(&c), Err(NetError::Checksum));
        // Fragment: MF set.
        let mut f = b;
        f[6] = 0x20;
        f[10] = 0;
        f[11] = 0;
        let s = checksum(&f[..20]);
        f[10..12].copy_from_slice(&s.to_be_bytes());
        assert_eq!(parse(&f), Err(NetError::Fragment));
        // Offset only.
        f[6] = 0;
        f[7] = 1;
        f[10] = 0;
        f[11] = 0;
        let s = checksum(&f[..20]);
        f[10..12].copy_from_slice(&s.to_be_bytes());
        assert_eq!(parse(&f), Err(NetError::Fragment));
        assert_eq!(parse(&b[..24]), Err(NetError::Truncated));
        let mut v = b;
        v[0] = 0x65;
        assert_eq!(parse(&v), Err(NetError::Malformed));
        let mut i = b;
        i[0] = 0x44;
        assert_eq!(parse(&i), Err(NetError::Malformed));
        assert_eq!(
            write_header(
                &mut [0; 19],
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::UNSPECIFIED,
                0,
                0
            ),
            Err(NetError::BufferFull)
        );
        assert_eq!(
            write_header(
                &mut [0; 20],
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::UNSPECIFIED,
                0,
                65516
            ),
            Err(NetError::BufferFull)
        );
    }

    #[test]
    fn options_are_skipped() {
        let mut b = [0u8; 32];
        b[0] = 0x46;
        b[2..4].copy_from_slice(&28u16.to_be_bytes());
        b[6] = 0x40;
        b[8] = 1;
        b[9] = PROTO_ICMP;
        b[20..24].copy_from_slice(&[1, 1, 1, 0]); // NOP NOP NOP EOL
        let s = checksum(&b[..24]);
        b[10..12].copy_from_slice(&s.to_be_bytes());
        assert_eq!(parse(&b).unwrap().payload.len(), 4);
    }
}
