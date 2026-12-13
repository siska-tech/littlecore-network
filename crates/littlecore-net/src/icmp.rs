//! ICMPv4 echo (RFC 792). Other ICMP messages are recognised but not acted
//! upon (documented profile restriction).

use crate::checksum::checksum;
use crate::{NetError, put16};
use littlecore_wire::copy;

/// Echo reply type.
pub const ECHO_REPLY: u8 = 0;
/// Echo request type.
pub const ECHO_REQUEST: u8 = 8;

/// Parsed ICMP message (checksum verified).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Message<'a> {
    /// Type.
    pub kind: u8,
    /// Code.
    pub code: u8,
    /// Bytes after the 4-byte type/code/checksum prefix.
    pub body: &'a [u8],
}

/// Parse and verify the checksum.
pub fn parse(data: &[u8]) -> Result<Message<'_>, NetError> {
    let (&kind, rest) = data.split_first().ok_or(NetError::Truncated)?;
    let (&code, rest) = rest.split_first().ok_or(NetError::Truncated)?;
    let body = rest.get(2..).ok_or(NetError::Truncated)?;
    if checksum(data) != 0 {
        return Err(NetError::Checksum);
    }
    Ok(Message { kind, code, body })
}

/// Write an echo reply carrying `body` (identifier, sequence and data of
/// the request) into `out`; returns its length.
pub fn write_echo_reply(out: &mut [u8], body: &[u8]) -> Result<usize, NetError> {
    let len = body.len().checked_add(4).ok_or(NetError::BufferFull)?;
    let o = out.get_mut(..len).ok_or(NetError::BufferFull)?;
    copy(o, &[ECHO_REPLY, 0, 0, 0]);
    copy(o.get_mut(4..).unwrap_or(&mut []), body);
    let c = checksum(o);
    put16(o, 2, c);
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo() {
        let mut req = [
            ECHO_REQUEST,
            0,
            0,
            0,
            0x12,
            0x34,
            0,
            1,
            b'p',
            b'i',
            b'n',
            b'g',
        ];
        let c = checksum(&req);
        req[2..4].copy_from_slice(&c.to_be_bytes());
        let m = parse(&req).unwrap();
        assert_eq!(m.kind, ECHO_REQUEST);
        let mut out = [0u8; 32];
        let n = write_echo_reply(&mut out, m.body).unwrap();
        assert_eq!(n, req.len());
        let r = parse(&out[..n]).unwrap();
        assert_eq!((r.kind, r.body), (ECHO_REPLY, m.body));
        assert_eq!(
            write_echo_reply(&mut out[..5], m.body),
            Err(NetError::BufferFull)
        );
        req[5] ^= 1;
        assert_eq!(parse(&req), Err(NetError::Checksum));
        assert_eq!(parse(&req[..3]), Err(NetError::Truncated));
    }
}
