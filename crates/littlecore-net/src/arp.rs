//! ARP for Ethernet/IPv4 (RFC 826) and a fixed-capacity neighbor cache.

use crate::{Instant, Ipv4Addr, Mac, NetError};
use littlecore_wire::{Reader, Writer};

/// ARP packet length for Ethernet/IPv4.
pub const PACKET_LEN: usize = 28;
/// Request.
pub const OP_REQUEST: u16 = 1;
/// Reply.
pub const OP_REPLY: u16 = 2;

/// Ethernet/IPv4 ARP packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArpPacket {
    /// [`OP_REQUEST`] or [`OP_REPLY`].
    pub op: u16,
    /// Sender hardware address.
    pub sha: Mac,
    /// Sender protocol address.
    pub spa: Ipv4Addr,
    /// Target hardware address.
    pub tha: Mac,
    /// Target protocol address.
    pub tpa: Ipv4Addr,
}

impl ArpPacket {
    /// Parse; anything but Ethernet/IPv4 request/reply is rejected.
    pub fn parse(data: &[u8]) -> Result<Self, NetError> {
        let mut r = Reader::new(data);
        let htype = r.be_u16()?;
        let ptype = r.be_u16()?;
        let hlen = r.u8()?;
        let plen = r.u8()?;
        let op = r.be_u16()?;
        if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 {
            return Err(NetError::Unsupported);
        }
        if op != OP_REQUEST && op != OP_REPLY {
            return Err(NetError::Malformed);
        }
        Ok(Self {
            op,
            sha: Mac(r.array()?),
            spa: Ipv4Addr(r.array()?),
            tha: Mac(r.array()?),
            tpa: Ipv4Addr(r.array()?),
        })
    }

    /// Write 28 bytes into `buf`.
    pub fn emit(&self, buf: &mut [u8]) -> Result<usize, NetError> {
        let mut w = Writer::new(buf);
        w.put(&[0, 1, 8, 0, 6, 4])?;
        w.be_u16(self.op)?;
        w.put(&self.sha.0)?;
        w.put(&self.spa.0)?;
        w.put(&self.tha.0)?;
        w.put(&self.tpa.0)?;
        Ok(w.len())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Slot {
    #[default]
    Empty,
    /// Request sent at `stamp`; no answer yet.
    Pending,
    /// Learned at `stamp`.
    Valid,
}

#[derive(Clone, Copy, Debug, Default)]
struct Entry {
    ip: Ipv4Addr,
    mac: Mac,
    stamp: Instant,
    slot: Slot,
}

/// Cache timing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArpTiming {
    /// Lifetime of a learned entry.
    pub ttl_ms: u32,
    /// Minimum spacing of requests for one address.
    pub retry_ms: u32,
}

impl Default for ArpTiming {
    fn default() -> Self {
        Self {
            ttl_ms: 60_000,
            retry_ms: 1_000,
        }
    }
}

/// What [`ArpCache::lookup`] found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lookup {
    /// Resolved.
    Found(Mac),
    /// Unknown; a request should be sent now (a pending slot was claimed).
    SendRequest,
    /// Unknown; a request was sent recently (rate limited).
    Waiting,
}

/// Fixed-capacity neighbor cache.
///
/// Learning policy (anti-poisoning): an entry is created only for a sender
/// that targets us or that we asked for (pending slot); other ARP traffic
/// may only refresh an existing entry. The replacement victim is an empty
/// slot, else an expired one, else the oldest.
#[derive(Clone, Debug)]
pub struct ArpCache<const N: usize> {
    entries: [Entry; N],
}

impl<const N: usize> Default for ArpCache<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ArpCache<N> {
    /// Empty cache.
    pub const fn new() -> Self {
        Self {
            entries: [Entry {
                ip: Ipv4Addr::UNSPECIFIED,
                mac: Mac([0; 6]),
                stamp: Instant(0),
                slot: Slot::Empty,
            }; N],
        }
    }

    fn find(&mut self, ip: Ipv4Addr) -> Option<&mut Entry> {
        self.entries
            .iter_mut()
            .find(|e| e.slot != Slot::Empty && e.ip == ip)
    }

    fn victim(&mut self, now: Instant, t: &ArpTiming) -> Option<&mut Entry> {
        let mut best: Option<usize> = None;
        let mut best_age = 0u32;
        for (i, e) in self.entries.iter().enumerate() {
            let age = match e.slot {
                Slot::Empty => u32::MAX,
                Slot::Valid if now.since(e.stamp) >= t.ttl_ms => u32::MAX - 1,
                _ => now.since(e.stamp),
            };
            if best.is_none() || age > best_age {
                best = Some(i);
                best_age = age;
            }
        }
        best.and_then(|i| self.entries.get_mut(i))
    }

    /// Resolve `ip`.
    pub fn lookup(&mut self, now: Instant, ip: Ipv4Addr, t: &ArpTiming) -> Lookup {
        if let Some(e) = self.find(ip) {
            match e.slot {
                Slot::Valid if now.since(e.stamp) < t.ttl_ms => return Lookup::Found(e.mac),
                Slot::Pending if now.since(e.stamp) < t.retry_ms => return Lookup::Waiting,
                _ => {
                    e.slot = Slot::Pending;
                    e.stamp = now;
                    return Lookup::SendRequest;
                }
            }
        }
        match self.victim(now, t) {
            Some(e) => {
                *e = Entry {
                    ip,
                    mac: Mac([0; 6]),
                    stamp: now,
                    slot: Slot::Pending,
                };
                Lookup::SendRequest
            }
            None => Lookup::Waiting,
        }
    }

    /// Learn `ip → mac`. `create` allows a new entry (sender targeted us);
    /// otherwise only existing or pending entries are updated. Returns true
    /// if the cache changed.
    pub fn learn(
        &mut self,
        now: Instant,
        ip: Ipv4Addr,
        mac: Mac,
        create: bool,
        t: &ArpTiming,
    ) -> bool {
        if !ip.is_unicast() || !mac.is_unicast() {
            return false;
        }
        if let Some(e) = self.find(ip) {
            e.mac = mac;
            e.stamp = now;
            e.slot = Slot::Valid;
            return true;
        }
        if !create {
            return false;
        }
        match self.victim(now, t) {
            Some(e) => {
                *e = Entry {
                    ip,
                    mac,
                    stamp: now,
                    slot: Slot::Valid,
                };
                true
            }
            None => false,
        }
    }

    /// Forget everything (address change).
    pub fn clear(&mut self) {
        for e in &mut self.entries {
            e.slot = Slot::Empty;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: ArpTiming = ArpTiming {
        ttl_ms: 1000,
        retry_ms: 100,
    };
    const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const M: Mac = Mac([2, 0, 0, 0, 0, 1]);

    #[test]
    fn codec_roundtrip() {
        let p = ArpPacket {
            op: OP_REQUEST,
            sha: M,
            spa: A,
            tha: Mac([0; 6]),
            tpa: Ipv4Addr::new(10, 0, 0, 2),
        };
        let mut b = [0u8; 28];
        assert_eq!(p.emit(&mut b), Ok(28));
        assert_eq!(ArpPacket::parse(&b), Ok(p));
        b[7] = 3;
        assert_eq!(ArpPacket::parse(&b), Err(NetError::Malformed));
        b[1] = 6;
        assert_eq!(ArpPacket::parse(&b), Err(NetError::Unsupported));
        b[1] = 1;
        b[7] = 1;
        assert_eq!(ArpPacket::parse(&b[..27]), Err(NetError::Truncated));
    }

    #[test]
    fn cache_policy() {
        let mut c: ArpCache<2> = ArpCache::new();
        let now = Instant(0);
        // Unsolicited, not targeted: not learned.
        assert!(!c.learn(now, A, M, false, &T));
        assert_eq!(c.lookup(now, A, &T), Lookup::SendRequest);
        assert_eq!(c.lookup(Instant(50), A, &T), Lookup::Waiting);
        assert_eq!(c.lookup(Instant(150), A, &T), Lookup::SendRequest);
        // Reply to our pending request is learned.
        assert!(c.learn(Instant(160), A, M, false, &T));
        assert_eq!(c.lookup(Instant(170), A, &T), Lookup::Found(M));
        // Expiry.
        assert_eq!(c.lookup(Instant(1200), A, &T), Lookup::SendRequest);
        // Bad addresses never enter.
        assert!(!c.learn(now, Ipv4Addr::BROADCAST, M, true, &T));
        assert!(!c.learn(now, A, Mac::BROADCAST, true, &T));
        // Replacement of oldest when full.
        let b = Ipv4Addr::new(10, 0, 0, 2);
        let d = Ipv4Addr::new(10, 0, 0, 3);
        assert!(c.learn(Instant(1300), b, M, true, &T));
        assert!(c.learn(Instant(1400), d, M, true, &T));
        assert_eq!(c.lookup(Instant(1401), d, &T), Lookup::Found(M));
        assert_eq!(c.lookup(Instant(1401), b, &T), Lookup::Found(M));
        let mut z: ArpCache<0> = ArpCache::new();
        assert_eq!(z.lookup(now, A, &T), Lookup::Waiting);
    }
}
