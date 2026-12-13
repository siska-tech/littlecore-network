//! Ethernet II framing.

use crate::{Mac, NetError};
use littlecore_wire::{Reader, copy};

/// Header length.
pub const HEADER_LEN: usize = 14;
/// Minimum frame length without FCS (shorter frames are zero-padded).
pub const MIN_FRAME: usize = 60;
/// EtherType IPv4.
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// EtherType ARP.
pub const ETHERTYPE_ARP: u16 = 0x0806;

/// Parsed frame (payload borrowed; may include link padding).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frame<'a> {
    /// Destination.
    pub dst: Mac,
    /// Source.
    pub src: Mac,
    /// EtherType.
    pub ethertype: u16,
    /// Everything after the header.
    pub payload: &'a [u8],
}

/// Parse an Ethernet II header. 802.1Q tags and 802.3 length fields
/// (EtherType < 0x0600) are [`NetError::Unsupported`].
pub fn parse(frame: &[u8]) -> Result<Frame<'_>, NetError> {
    let mut r = Reader::new(frame);
    let dst = Mac(r.array()?);
    let src = Mac(r.array()?);
    let ethertype = r.be_u16()?;
    if ethertype < 0x0600 || ethertype == 0x8100 || ethertype == 0x88a8 {
        return Err(NetError::Unsupported);
    }
    Ok(Frame {
        dst,
        src,
        ethertype,
        payload: r.rest(),
    })
}

/// Write a header into `buf[..14]`.
pub fn write_header(buf: &mut [u8], dst: Mac, src: Mac, ethertype: u16) -> Result<(), NetError> {
    let h = buf.get_mut(..HEADER_LEN).ok_or(NetError::BufferFull)?;
    let (d, rest) = h.split_at_mut_checked(6).ok_or(NetError::BufferFull)?;
    let (s, t) = rest.split_at_mut_checked(6).ok_or(NetError::BufferFull)?;
    copy(d, &dst.0);
    copy(s, &src.0);
    copy(t, &ethertype.to_be_bytes());
    Ok(())
}

/// Zero-pad a frame of `len` bytes to [`MIN_FRAME`]; returns the new length.
pub fn pad(buf: &mut [u8], len: usize) -> Result<usize, NetError> {
    if len >= MIN_FRAME {
        return Ok(len);
    }
    buf.get_mut(len..MIN_FRAME)
        .ok_or(NetError::BufferFull)?
        .fill(0);
    Ok(MIN_FRAME)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_rejects() {
        let mut b = [0u8; 20];
        write_header(
            &mut b,
            Mac::BROADCAST,
            Mac([2, 0, 0, 0, 0, 1]),
            ETHERTYPE_ARP,
        )
        .unwrap();
        let f = parse(&b).unwrap();
        assert_eq!(f.dst, Mac::BROADCAST);
        assert_eq!(f.ethertype, ETHERTYPE_ARP);
        assert_eq!(f.payload.len(), 6);
        b[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        assert_eq!(parse(&b), Err(NetError::Unsupported));
        assert_eq!(parse(&b[..13]), Err(NetError::Truncated));
        assert_eq!(
            write_header(&mut [0; 13], Mac::BROADCAST, Mac::BROADCAST, 0),
            Err(NetError::BufferFull)
        );
    }
}
