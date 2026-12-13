//! DNS message codec (RFC 1035 §4) over a borrowed message.
//!
//! Name compression pointers must point strictly backwards (before the
//! byte that holds the pointer), which makes every name walk terminate;
//! additionally at most [`MAX_HOPS`] pointers and [`MAX_NAME`] bytes are
//! followed. Extended label types (0x40/0x80) are rejected.

use crate::DnsError;
use littlecore_wire::{Reader, Writer};

/// Header length.
pub const HEADER_LEN: usize = 12;
/// Maximum encoded name length (RFC 1035 §2.3.4).
pub const MAX_NAME: usize = 255;
/// Maximum compression pointers followed in one name.
pub const MAX_HOPS: usize = 64;
/// Type A.
pub const TYPE_A: u16 = 1;
/// Type CNAME.
pub const TYPE_CNAME: u16 = 5;
/// Class IN.
pub const CLASS_IN: u16 = 1;

/// Decoded header.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Header {
    /// Transaction ID.
    pub id: u16,
    /// Flags word.
    pub flags: u16,
    /// Question count.
    pub qdcount: u16,
    /// Answer count.
    pub ancount: u16,
    /// Authority count.
    pub nscount: u16,
    /// Additional count.
    pub arcount: u16,
}

impl Header {
    /// Parse the 12-byte header.
    pub fn parse(msg: &[u8]) -> Result<Self, DnsError> {
        let mut r = Reader::new(msg);
        Ok(Self {
            id: r.be_u16()?,
            flags: r.be_u16()?,
            qdcount: r.be_u16()?,
            ancount: r.be_u16()?,
            nscount: r.be_u16()?,
            arcount: r.be_u16()?,
        })
    }
    /// Response bit.
    pub const fn qr(&self) -> bool {
        self.flags & 0x8000 != 0
    }
    /// Opcode.
    pub const fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0xf) as u8
    }
    /// Truncation bit.
    pub const fn tc(&self) -> bool {
        self.flags & 0x0200 != 0
    }
    /// Response code.
    pub const fn rcode(&self) -> u8 {
        (self.flags & 0xf) as u8
    }
}

/// Encode a dotted host name into uncompressed wire form, lower-cased.
/// Labels must be 1–63 bytes of letters, digits, `-` or `_`; one trailing
/// dot is allowed; the encoded name is at most 255 bytes.
pub fn encode_name(name: &str, w: &mut Writer<'_>) -> Result<usize, DnsError> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() {
        return Err(DnsError::InvalidName);
    }
    let start = w.len();
    let mut total = 1usize;
    for label in name.split('.') {
        let len = label.len();
        if len == 0 || len > 63 {
            return Err(DnsError::InvalidName);
        }
        total = total.saturating_add(len).saturating_add(1);
        if total > MAX_NAME {
            return Err(DnsError::InvalidName);
        }
        w.u8(len as u8)?;
        for &b in label.as_bytes() {
            if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                w.truncate(start);
                return Err(DnsError::InvalidName);
            }
            w.u8(b.to_ascii_lowercase())?;
        }
    }
    w.u8(0)?;
    Ok(w.len().saturating_sub(start))
}

/// Walk the labels of the name at `pos`, calling `f` for each label.
/// Returns the offset just after the name in the original (non-pointer)
/// position stream.
pub fn walk_name(
    msg: &[u8],
    pos: usize,
    mut f: impl FnMut(&[u8]) -> bool,
) -> Result<usize, DnsError> {
    let mut p = pos;
    let mut end: Option<usize> = None;
    let mut hops = 0usize;
    let mut total = 1usize;
    // Everything reached through a pointer must lie before that pointer, so
    // a name can never overlap the pointer that leads to it.
    let mut limit = msg.len();
    loop {
        if p >= limit {
            return Err(if limit == msg.len() { DnsError::Truncated } else { DnsError::BadPointer });
        }
        let len = *msg.get(p).ok_or(DnsError::Truncated)?;
        match len & 0xc0 {
            0xc0 => {
                let lo = *msg.get(p.saturating_add(1)).ok_or(DnsError::Truncated)?;
                let target = usize::from(u16::from_be_bytes([len & 0x3f, lo]));
                if target >= p {
                    return Err(DnsError::BadPointer);
                }
                hops = hops.saturating_add(1);
                if hops > MAX_HOPS {
                    return Err(DnsError::BadPointer);
                }
                if end.is_none() {
                    end = Some(p.saturating_add(2));
                }
                limit = p;
                p = target;
            }
            0x00 => {
                if len == 0 {
                    return Ok(end.unwrap_or(p.saturating_add(1)));
                }
                let l = usize::from(len);
                total = total.saturating_add(l).saturating_add(1);
                if total > MAX_NAME {
                    return Err(DnsError::NameTooLong);
                }
                let start = p.saturating_add(1);
                let stop = start.saturating_add(l);
                if stop > limit {
                    return Err(if limit == msg.len() { DnsError::Truncated } else { DnsError::BadPointer });
                }
                let label = msg.get(start..stop).ok_or(DnsError::Truncated)?;
                if !f(label) {
                    return Err(DnsError::Mismatch);
                }
                p = start.saturating_add(l);
            }
            _ => return Err(DnsError::Malformed),
        }
    }
}

/// Validate and skip a name.
pub fn skip_name(msg: &[u8], pos: usize) -> Result<usize, DnsError> {
    walk_name(msg, pos, |_| true)
}

/// Compare the name at `pos` with uncompressed `wire` (ASCII
/// case-insensitive). `Ok(false)` on mismatch; `Err` only if the name in
/// `msg` is malformed.
pub fn name_eq_wire(msg: &[u8], pos: usize, wire: &[u8]) -> Result<bool, DnsError> {
    let mut rest = wire;
    match walk_name(msg, pos, |label| {
        let Some((&l, tail)) = rest.split_first() else {
            return false;
        };
        let Some((want, tail)) = tail.split_at_checked(usize::from(l)) else {
            return false;
        };
        rest = tail;
        want.eq_ignore_ascii_case(label)
    }) {
        Ok(_) => Ok(rest == [0]),
        Err(DnsError::Mismatch) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Compare two names inside the same message.
pub fn names_eq(msg: &[u8], a: usize, b: usize) -> Result<bool, DnsError> {
    // Flatten `b` into a bounded stack buffer, then compare.
    let mut buf = [0u8; MAX_NAME];
    let mut w = Writer::new(&mut buf);
    let mut ok = true;
    walk_name(msg, b, |label| {
        ok &= w.u8(label.len() as u8).is_ok() && w.put(label).is_ok();
        true
    })?;
    if !ok || w.u8(0).is_err() {
        return Err(DnsError::NameTooLong);
    }
    name_eq_wire(msg, a, w.written())
}

/// One resource record (owner and RDATA referenced by offset).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record<'a> {
    /// Offset of the owner name.
    pub name_pos: usize,
    /// Type.
    pub rtype: u16,
    /// Class.
    pub class: u16,
    /// TTL (seconds; values with the top bit set are treated as 0,
    /// RFC 2181 §8).
    pub ttl: u32,
    /// Offset of RDATA in the message.
    pub rdata_pos: usize,
    /// RDATA.
    pub rdata: &'a [u8],
}

/// Parse one record at `pos`; returns it and the offset after it.
pub fn parse_record(msg: &[u8], pos: usize) -> Result<(Record<'_>, usize), DnsError> {
    let after = skip_name(msg, pos)?;
    let mut r = Reader::new(msg.get(after..).ok_or(DnsError::Truncated)?);
    let rtype = r.be_u16()?;
    let class = r.be_u16()?;
    let ttl = r.be_u32()?;
    let ttl = if ttl > i32::MAX as u32 { 0 } else { ttl };
    let rdlen = usize::from(r.be_u16()?);
    let rdata_pos = after.saturating_add(10);
    let rdata = msg
        .get(rdata_pos..rdata_pos.saturating_add(rdlen))
        .ok_or(DnsError::Truncated)?;
    Ok((
        Record {
            name_pos: pos,
            rtype,
            class,
            ttl,
            rdata_pos,
            rdata,
        },
        rdata_pos.saturating_add(rdlen),
    ))
}

/// Write a recursive query for `qname_wire` (uncompressed wire name).
pub fn write_query(
    out: &mut [u8],
    id: u16,
    qname_wire: &[u8],
    qtype: u16,
) -> Result<usize, DnsError> {
    let mut w = Writer::new(out);
    w.be_u16(id)?;
    w.be_u16(0x0100)?; // RD
    w.put(&[0, 1, 0, 0, 0, 0, 0, 0])?;
    w.put(qname_wire)?;
    w.be_u16(qtype)?;
    w.be_u16(CLASS_IN)?;
    Ok(w.len())
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn enc(name: &str) -> Result<([u8; 300], usize), DnsError> {
        let mut b = [0u8; 300];
        let mut w = Writer::new(&mut b);
        let n = encode_name(name, &mut w)?;
        Ok((b, n))
    }

    #[test]
    fn name_encoding_rules() {
        let (b, n) = enc("WWW.Example.com.").unwrap();
        assert_eq!(&b[..n], b"\x03www\x07example\x03com\x00");
        assert_eq!(enc("").err(), Some(DnsError::InvalidName));
        assert_eq!(enc(".").err(), Some(DnsError::InvalidName));
        assert_eq!(enc("a..b").err(), Some(DnsError::InvalidName));
        assert_eq!(enc("a b").err(), Some(DnsError::InvalidName));
        let l63 = "a".repeat(63);
        assert!(enc(&l63).is_ok());
        assert_eq!(enc(&"a".repeat(64)).err(), Some(DnsError::InvalidName));
        // 4 × 63-byte labels = 257 encoded bytes > 255.
        let long = [l63.as_str(); 4].join(".");
        assert_eq!(enc(&long).err(), Some(DnsError::InvalidName));
        let ok = [l63.as_str(), l63.as_str(), l63.as_str(), &"a".repeat(61)].join(".");
        assert_eq!(enc(&ok).unwrap().1, 255);
    }

    #[test]
    fn compression_pointers() {
        // name at 12: 3www 7example 3com 0 ; at 29: pointer to 16 (example.com)
        let mut m = [0u8; 40];
        m[12..29].copy_from_slice(b"\x03www\x07example\x03com\x00");
        m[29] = 0xc0;
        m[30] = 16;
        assert_eq!(skip_name(&m, 12), Ok(29));
        assert_eq!(skip_name(&m, 29), Ok(31));
        // Data reached via a pointer must end before the pointer: a label at
        // 13 that runs across the pointer at 29 is rejected (found by the
        // hickory-proto differential).
        let mut o = m;
        o[13] = 20; // 20-byte label 14..34 overlaps the pointer at 29
        o[30] = 13;
        assert_eq!(skip_name(&o, 29), Err(DnsError::BadPointer));
        assert_eq!(name_eq_wire(&m, 29, b"\x07EXAMPLE\x03com\x00"), Ok(true));
        assert_eq!(
            name_eq_wire(&m, 29, b"\x03www\x07example\x03com\x00"),
            Ok(false)
        );
        assert_eq!(names_eq(&m, 29, 16), Ok(true));
        assert_eq!(names_eq(&m, 29, 12), Ok(false));
        // Self pointer and forward pointer are rejected.
        let mut l = [0u8; 16];
        l[12] = 0xc0;
        l[13] = 12;
        assert_eq!(skip_name(&l, 12), Err(DnsError::BadPointer));
        l[13] = 14;
        assert_eq!(skip_name(&l, 12), Err(DnsError::BadPointer));
        // Two-pointer loop is impossible to build backwards-only; a chain is
        // bounded by MAX_HOPS.
        let mut chain = [0u8; 2 + 2 * 80];
        for i in 1..81 {
            let p = 2 * i;
            chain[p] = 0xc0;
            chain[p + 1] = (p - 2) as u8;
        }
        assert_eq!(skip_name(&chain, 160), Err(DnsError::BadPointer));
        let mut ext = [0x40u8, 0];
        assert_eq!(skip_name(&ext, 0), Err(DnsError::Malformed));
        ext[0] = 5;
        assert_eq!(skip_name(&ext, 0), Err(DnsError::Truncated));
    }
}
