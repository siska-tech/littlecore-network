//! BOOTP/DHCP message codec (RFC 2131 §2, RFC 2132).
//!
//! Only the main options field is read; option overload (52) is ignored,
//! so options carried in `sname`/`file` are not seen (documented). Known
//! options are length-checked; a repeated known option is rejected (no
//! RFC 3396 concatenation for them). The END option is required.

use crate::DhcpError;
use littlecore_wire::{Reader, Writer};
use littlecore_net::{Ipv4Addr, Mac};

/// Fixed BOOTP header plus magic cookie.
pub const FIXED_LEN: usize = 240;
/// Minimum BOOTP message size sent (RFC 951 compatibility).
pub const MIN_LEN: usize = 300;
/// Server port.
pub const SERVER_PORT: u16 = 67;
/// Client port.
pub const CLIENT_PORT: u16 = 68;
const COOKIE: [u8; 4] = [99, 130, 83, 99];

/// DHCP message types (option 53).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum MessageType {
    /// DHCPDISCOVER.
    Discover = 1,
    /// DHCPOFFER.
    Offer = 2,
    /// DHCPREQUEST.
    Request = 3,
    /// DHCPDECLINE.
    Decline = 4,
    /// DHCPACK.
    Ack = 5,
    /// DHCPNAK.
    Nak = 6,
    /// DHCPRELEASE.
    Release = 7,
    /// DHCPINFORM.
    Inform = 8,
}

impl MessageType {
    fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Discover,
            2 => Self::Offer,
            3 => Self::Request,
            4 => Self::Decline,
            5 => Self::Ack,
            6 => Self::Nak,
            7 => Self::Release,
            8 => Self::Inform,
            _ => return None,
        })
    }
}

/// Options the client uses, extracted from a reply.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Options<'a> {
    /// Option 53.
    pub message_type: Option<MessageType>,
    /// Option 54.
    pub server_id: Option<Ipv4Addr>,
    /// Option 51 (seconds).
    pub lease_s: Option<u32>,
    /// Option 58.
    pub t1_s: Option<u32>,
    /// Option 59.
    pub t2_s: Option<u32>,
    /// Option 1.
    pub subnet_mask: Option<Ipv4Addr>,
    /// Option 3 (list of addresses, 4 bytes each).
    pub routers: &'a [u8],
    /// Option 6 (list of addresses, 4 bytes each).
    pub dns: &'a [u8],
}

/// Parsed reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Message<'a> {
    /// 1 request, 2 reply.
    pub op: u8,
    /// Transaction ID.
    pub xid: u32,
    /// Flags (bit 15: broadcast).
    pub flags: u16,
    /// Client address.
    pub ciaddr: Ipv4Addr,
    /// "Your" address.
    pub yiaddr: Ipv4Addr,
    /// Next server.
    pub siaddr: Ipv4Addr,
    /// Client hardware address (first 6 bytes).
    pub chaddr: Mac,
    /// Extracted options.
    pub options: Options<'a>,
}

fn addr4(d: &[u8]) -> Result<Ipv4Addr, DhcpError> {
    match d {
        &[a, b, c, e] => Ok(Ipv4Addr::new(a, b, c, e)),
        _ => Err(DhcpError::Malformed),
    }
}

fn u32of(d: &[u8]) -> Result<u32, DhcpError> {
    addr4(d).map(Ipv4Addr::to_u32)
}

fn set_once<T>(slot: &mut Option<T>, v: T) -> Result<(), DhcpError> {
    if slot.is_some() {
        return Err(DhcpError::Malformed);
    }
    *slot = Some(v);
    Ok(())
}

fn list4(existing: &[u8], d: &[u8]) -> Result<(), DhcpError> {
    if !existing.is_empty() || d.is_empty() || !d.len().is_multiple_of(4) {
        return Err(DhcpError::Malformed);
    }
    Ok(())
}

/// Parse a BOOTP message (Ethernet hardware type only).
pub fn parse(data: &[u8]) -> Result<Message<'_>, DhcpError> {
    let mut r = Reader::new(data);
    let op = r.u8()?;
    let htype = r.u8()?;
    let hlen = r.u8()?;
    let _hops = r.u8()?;
    let xid = r.be_u32()?;
    let _secs = r.be_u16()?;
    let flags = r.be_u16()?;
    let ciaddr = Ipv4Addr(r.array()?);
    let yiaddr = Ipv4Addr(r.array()?);
    let siaddr = Ipv4Addr(r.array()?);
    let _giaddr: [u8; 4] = r.array()?;
    let chaddr16: [u8; 16] = r.array()?;
    r.skip(64 + 128)?;
    let cookie: [u8; 4] = r.array()?;
    if htype != 1 || hlen != 6 || !(op == 1 || op == 2) {
        return Err(DhcpError::Unsupported);
    }
    if cookie != COOKIE {
        return Err(DhcpError::Malformed);
    }
    let chaddr = Mac(chaddr16.first_chunk::<6>().copied().unwrap_or([0; 6]));
    let mut o = Options::default();
    let mut rest = r.rest();
    let mut ended = false;
    while let Some((&code, tail)) = rest.split_first() {
        match code {
            0 => {
                rest = tail;
                continue;
            }
            255 => {
                ended = true;
                break;
            }
            _ => {}
        }
        let (&len, tail) = tail.split_first().ok_or(DhcpError::Malformed)?;
        let (d, tail) = tail
            .split_at_checked(usize::from(len))
            .ok_or(DhcpError::Malformed)?;
        rest = tail;
        match code {
            53 => {
                let &[v] = d else {
                    return Err(DhcpError::Malformed);
                };
                set_once(
                    &mut o.message_type,
                    MessageType::from_u8(v).ok_or(DhcpError::Malformed)?,
                )?;
            }
            54 => set_once(&mut o.server_id, addr4(d)?)?,
            51 => set_once(&mut o.lease_s, u32of(d)?)?,
            58 => set_once(&mut o.t1_s, u32of(d)?)?,
            59 => set_once(&mut o.t2_s, u32of(d)?)?,
            1 => set_once(&mut o.subnet_mask, addr4(d)?)?,
            3 => {
                list4(o.routers, d)?;
                o.routers = d;
            }
            6 => {
                list4(o.dns, d)?;
                o.dns = d;
            }
            _ => {}
        }
    }
    if !ended {
        return Err(DhcpError::Malformed);
    }
    Ok(Message {
        op,
        xid,
        flags,
        ciaddr,
        yiaddr,
        siaddr,
        chaddr,
        options: o,
    })
}

/// Fields of a client message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    /// Message type.
    pub kind: MessageType,
    /// Transaction ID.
    pub xid: u32,
    /// Seconds since acquisition started.
    pub secs: u16,
    /// Ask for broadcast replies.
    pub broadcast: bool,
    /// ciaddr (RENEWING/REBINDING).
    pub ciaddr: Ipv4Addr,
    /// Our MAC.
    pub chaddr: Mac,
    /// Option 50.
    pub requested_ip: Option<Ipv4Addr>,
    /// Option 54.
    pub server_id: Option<Ipv4Addr>,
}

/// Write a client message (padded to [`MIN_LEN`]).
pub fn write(out: &mut [u8], m: &Request) -> Result<usize, DhcpError> {
    let mut w = Writer::new(out);
    w.put(&[1, 1, 6, 0])?;
    w.be_u32(m.xid)?;
    w.be_u16(m.secs)?;
    w.be_u16(if m.broadcast { 0x8000 } else { 0 })?;
    w.put(&m.ciaddr.0)?;
    w.put(&[0; 12])?; // yiaddr, siaddr, giaddr
    w.put(&m.chaddr.0)?;
    w.put(&[0; 10 + 64 + 128])?;
    w.put(&COOKIE)?;
    w.put(&[53, 1, m.kind as u8])?;
    // Client identifier (type 1 = Ethernet + MAC), RFC 2132 §9.14.
    w.put(&[61, 7, 1])?;
    w.put(&m.chaddr.0)?;
    if let Some(ip) = m.requested_ip {
        w.put(&[50, 4])?;
        w.put(&ip.0)?;
    }
    if let Some(ip) = m.server_id {
        w.put(&[54, 4])?;
        w.put(&ip.0)?;
    }
    // Parameter request list: mask, router, DNS, lease, T1, T2.
    w.put(&[55, 6, 1, 3, 6, 51, 58, 59])?;
    w.put(&[57, 2, 0x02, 0x40])?; // max message size 576
    w.u8(255)?;
    while w.len() < MIN_LEN {
        w.u8(0)?;
    }
    Ok(w.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn reply(xid: u32, mac: Mac, yiaddr: Ipv4Addr, opts: &[u8]) -> ([u8; 600], usize) {
        let mut b = [0u8; 600];
        b[0] = 2;
        b[1] = 1;
        b[2] = 6;
        b[4..8].copy_from_slice(&xid.to_be_bytes());
        b[16..20].copy_from_slice(&yiaddr.0);
        b[28..34].copy_from_slice(&mac.0);
        b[236..240].copy_from_slice(&COOKIE);
        b[240..240 + opts.len()].copy_from_slice(opts);
        (b, 240 + opts.len())
    }

    #[test]
    fn roundtrip_request_and_reply_options() {
        let mac = Mac([2, 0, 0, 0, 0, 9]);
        let mut out = [0u8; 400];
        let r = Request {
            kind: MessageType::Request,
            xid: 7,
            secs: 3,
            broadcast: true,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: mac,
            requested_ip: Some(Ipv4Addr::new(10, 0, 0, 5)),
            server_id: Some(Ipv4Addr::new(10, 0, 0, 1)),
        };
        let n = write(&mut out, &r).unwrap();
        assert_eq!(n, MIN_LEN);
        let p = parse(&out[..n]).unwrap();
        assert_eq!((p.op, p.xid, p.flags, p.chaddr), (1, 7, 0x8000, mac));
        assert_eq!(p.options.message_type, Some(MessageType::Request));
        assert_eq!(p.options.server_id, Some(Ipv4Addr::new(10, 0, 0, 1)));
        let opts = [
            53, 1, 5, 1, 4, 255, 255, 255, 0, 3, 8, 10, 0, 0, 1, 10, 0, 0, 2, 6, 4, 1, 1, 1, 1, 51,
            4, 0, 0, 14, 16, 0, 255,
        ];
        let (b, n) = reply(9, mac, Ipv4Addr::new(10, 0, 0, 5), &opts);
        let m = parse(&b[..n]).unwrap();
        assert_eq!(m.options.lease_s, Some(3600));
        assert_eq!(m.options.routers.len(), 8);
        assert_eq!(m.options.dns, &[1, 1, 1, 1]);
        assert_eq!(m.options.subnet_mask, Some(Ipv4Addr::new(255, 255, 255, 0)));
    }

    #[test]
    fn option_bounds() {
        let mac = Mac([2, 0, 0, 0, 0, 9]);
        let bad: [&[u8]; 9] = [
            &[53, 1, 5],                  // no END
            &[53, 2, 5, 0, 255],          // wrong length
            &[53, 1, 9, 255],             // unknown type
            &[53, 1, 5, 53, 1, 5, 255],   // duplicate
            &[3, 3, 1, 2, 3, 255],        // router length
            &[6, 0, 255],                 // empty DNS list
            &[51, 4, 0, 0, 255],          // lease runs past END
            &[54, 5, 1, 2, 3, 4, 5, 255], // server id length
            &[12, 200, 1, 255],           // option runs past the message
        ];
        for o in bad {
            let (b, n) = reply(1, mac, Ipv4Addr::UNSPECIFIED, o);
            assert_eq!(
                parse(&b[..n]).map(|_| ()),
                Err(DhcpError::Malformed),
                "{o:?}"
            );
        }
        let (mut b, n) = reply(1, mac, Ipv4Addr::UNSPECIFIED, &[255]);
        assert!(parse(&b[..n]).is_ok());
        b[236] = 0;
        assert_eq!(parse(&b[..n]).map(|_| ()), Err(DhcpError::Malformed));
        b[1] = 6;
        assert_eq!(parse(&b[..n]).map(|_| ()), Err(DhcpError::Unsupported));
        assert_eq!(parse(&b[..200]).map(|_| ()), Err(DhcpError::Truncated));
    }
}
