//! A single Ethernet/IPv4 interface: ingress classification, ARP, ICMP
//! echo, and frame assembly. Synchronous: every call returns immediately.
//!
//! Frame layout used for egress (offsets into the caller's tx buffer):
//! Ethernet header at 0, IPv4 header at [`IP_OFFSET`], transport header at
//! [`L4_OFFSET`], UDP payload at [`UDP_PAYLOAD_OFFSET`]. Protocol code writes
//! its payload in place and then calls [`Interface::finish_ipv4`] or
//! [`Interface::finish_udp`]; no intermediate copy is made.

use crate::arp::{self, ArpCache, ArpPacket, ArpTiming, Lookup};
use crate::{Endpoint, Instant, Ipv4Addr, Ipv4Cidr, Mac, NetError, eth, icmp, ipv4, udp};

/// Offset of the IPv4 header in a frame.
pub const IP_OFFSET: usize = eth::HEADER_LEN;
/// Offset of the transport header in a frame (no IP options are sent).
pub const L4_OFFSET: usize = IP_OFFSET + ipv4::HEADER_LEN;
/// Offset of UDP payload in a frame.
pub const UDP_PAYLOAD_OFFSET: usize = L4_OFFSET + udp::HEADER_LEN;

/// UDP datagram delivered to the transport layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdpIn<'a> {
    /// Remote endpoint.
    pub src: Endpoint,
    /// Local endpoint (address may be broadcast, or anything while
    /// unconfigured).
    pub dst: Endpoint,
    /// Payload.
    pub payload: &'a [u8],
}

/// TCP segment delivered to the transport layer (checksum not yet
/// verified; `littlecore_tcp` verifies it with the pseudo header).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpIn<'a> {
    /// Source address.
    pub src: Ipv4Addr,
    /// Destination address (always the interface address).
    pub dst: Ipv4Addr,
    /// TCP header and payload.
    pub segment: &'a [u8],
}

/// Why a frame was not delivered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DropReason {
    /// A codec rejected it.
    Codec(NetError),
    /// Not addressed to this interface.
    NotForUs,
    /// Martian or non-unicast source.
    BadSource,
    /// Someone else claims our address (ARP).
    Conflict,
    /// Protocol or ICMP type this profile does not handle.
    Unhandled,
    /// The interface has no address yet (only UDP is delivered).
    Unconfigured,
    /// The tx buffer could not hold the reply.
    NoBuffer,
}

/// Result of [`Interface::ingress`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ingress<'a> {
    /// UDP for the transport layer.
    Udp(UdpIn<'a>),
    /// TCP for the transport layer.
    Tcp(TcpIn<'a>),
    /// A reply frame of this length was written to the tx buffer (ARP reply,
    /// ICMP echo reply); send it.
    Reply(usize),
    /// Consumed (for example an ARP reply that was learned).
    Handled,
    /// Dropped.
    Dropped(DropReason),
}

/// Why [`Interface::route`] could not produce a next-hop MAC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteError {
    /// An ARP request of this length was written to the tx buffer; send it
    /// and retry the original transmission later.
    ArpRequest(usize),
    /// Resolution is in progress (request rate limited) or the cache is full.
    ArpPending,
    /// No address, no gateway, or a non-unicast destination.
    NoRoute,
}

/// Interface configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterfaceConfig {
    /// Our MAC address (must be unicast).
    pub mac: Mac,
    /// ARP timing.
    pub arp: ArpTiming,
    /// Accept UDP datagrams without a checksum (permitted in IPv4).
    pub accept_udp_zero_checksum: bool,
}

impl InterfaceConfig {
    /// Defaults for `mac`.
    pub fn new(mac: Mac) -> Self {
        Self {
            mac,
            arp: ArpTiming::default(),
            accept_udp_zero_checksum: true,
        }
    }
}

/// Ethernet/IPv4 interface with an `ARP`-entry neighbor cache.
#[derive(Clone, Debug)]
pub struct Interface<const ARP: usize> {
    cfg: InterfaceConfig,
    cidr: Option<Ipv4Cidr>,
    gateway: Option<Ipv4Addr>,
    arp: ArpCache<ARP>,
}

impl<const ARP: usize> Interface<ARP> {
    /// Unconfigured interface (no address).
    pub const fn new(cfg: InterfaceConfig) -> Self {
        Self {
            cfg,
            cidr: None,
            gateway: None,
            arp: ArpCache::new(),
        }
    }

    /// Our MAC.
    pub const fn mac(&self) -> Mac {
        self.cfg.mac
    }

    /// Current address, if any.
    pub const fn cidr(&self) -> Option<Ipv4Cidr> {
        self.cidr
    }

    /// Current default gateway.
    pub const fn gateway(&self) -> Option<Ipv4Addr> {
        self.gateway
    }

    /// Source address for packets (unspecified while unconfigured).
    pub fn src_addr(&self) -> Ipv4Addr {
        self.cidr.map_or(Ipv4Addr::UNSPECIFIED, |c| c.addr)
    }

    /// Set or clear the address. A gateway outside the subnet is ignored.
    /// The neighbor cache is flushed when anything changes.
    pub fn set_address(&mut self, cidr: Option<Ipv4Cidr>, gateway: Option<Ipv4Addr>) {
        let gateway = match (cidr, gateway) {
            (Some(c), Some(g)) if c.contains(g) && g.is_unicast() && g != c.addr => Some(g),
            _ => None,
        };
        if cidr != self.cidr || gateway != self.gateway {
            self.arp.clear();
        }
        self.cidr = cidr;
        self.gateway = gateway;
    }

    fn is_broadcast_dst(&self, dst: Ipv4Addr) -> bool {
        dst.is_broadcast() || self.cidr.and_then(Ipv4Cidr::broadcast) == Some(dst)
    }

    /// Classify one received frame. ARP requests for our address and ICMP
    /// echo requests are answered by writing a frame into `tx`.
    pub fn ingress<'a>(&mut self, now: Instant, frame: &'a [u8], tx: &mut [u8]) -> Ingress<'a> {
        let f = match eth::parse(frame) {
            Ok(f) => f,
            Err(e) => return Ingress::Dropped(DropReason::Codec(e)),
        };
        if f.dst != self.cfg.mac && !f.dst.is_broadcast() {
            return Ingress::Dropped(DropReason::NotForUs);
        }
        if !f.src.is_unicast() || f.src == self.cfg.mac {
            return Ingress::Dropped(DropReason::BadSource);
        }
        match f.ethertype {
            eth::ETHERTYPE_ARP => self.ingress_arp(now, f.payload, tx),
            eth::ETHERTYPE_IPV4 => self.ingress_ipv4(f.src, f.payload, tx),
            _ => Ingress::Dropped(DropReason::Unhandled),
        }
    }

    fn ingress_arp<'a>(&mut self, now: Instant, data: &[u8], tx: &mut [u8]) -> Ingress<'a> {
        let p = match ArpPacket::parse(data) {
            Ok(p) => p,
            Err(e) => return Ingress::Dropped(DropReason::Codec(e)),
        };
        let Some(me) = self.cidr.map(|c| c.addr) else {
            return Ingress::Dropped(DropReason::Unconfigured);
        };
        if p.spa == me {
            return Ingress::Dropped(DropReason::Conflict);
        }
        let for_us = p.tpa == me;
        // Only senders on our subnet are learned.
        let on_link = self.cidr.is_some_and(|c| c.contains(p.spa));
        if on_link {
            self.arp.learn(now, p.spa, p.sha, for_us, &self.cfg.arp);
        }
        if for_us && p.op == arp::OP_REQUEST {
            let reply = ArpPacket {
                op: arp::OP_REPLY,
                sha: self.cfg.mac,
                spa: me,
                tha: p.sha,
                tpa: p.spa,
            };
            return match self.write_arp(tx, p.sha, &reply) {
                Ok(n) => Ingress::Reply(n),
                Err(_) => Ingress::Dropped(DropReason::NoBuffer),
            };
        }
        Ingress::Handled
    }

    fn write_arp(&self, tx: &mut [u8], dst: Mac, p: &ArpPacket) -> Result<usize, NetError> {
        eth::write_header(tx, dst, self.cfg.mac, eth::ETHERTYPE_ARP)?;
        let n = p.emit(tx.get_mut(eth::HEADER_LEN..).ok_or(NetError::BufferFull)?)?;
        eth::pad(tx, n.saturating_add(eth::HEADER_LEN))
    }

    fn ingress_ipv4<'a>(&mut self, src_mac: Mac, data: &'a [u8], tx: &mut [u8]) -> Ingress<'a> {
        let p = match ipv4::parse(data) {
            Ok(p) => p,
            Err(e) => return Ingress::Dropped(DropReason::Codec(e)),
        };
        let me = self.cidr.map(|c| c.addr);
        let broadcast = self.is_broadcast_dst(p.dst);
        // 0.0.0.0 is a valid source only for bootstrap broadcasts (RFC 1122
        // §3.2.1.3), i.e. UDP to a broadcast address.
        let bootstrap = p.src.is_unspecified() && broadcast && p.protocol == ipv4::PROTO_UDP;
        if !p.src.is_unicast() && !bootstrap {
            return Ingress::Dropped(DropReason::BadSource);
        }
        if me == Some(p.src) {
            return Ingress::Dropped(DropReason::BadSource);
        }
        let unicast_to_us = me == Some(p.dst);
        match p.protocol {
            ipv4::PROTO_UDP => {
                // While unconfigured any destination is passed up (DHCP offers
                // may be unicast to the offered address).
                if me.is_some() && !unicast_to_us && !broadcast {
                    return Ingress::Dropped(DropReason::NotForUs);
                }
                match udp::parse(p.src, p.dst, p.payload, self.cfg.accept_udp_zero_checksum) {
                    Ok(d) => Ingress::Udp(UdpIn {
                        src: Endpoint::new(p.src, d.src_port),
                        dst: Endpoint::new(p.dst, d.dst_port),
                        payload: d.payload,
                    }),
                    Err(e) => Ingress::Dropped(DropReason::Codec(e)),
                }
            }
            ipv4::PROTO_TCP | ipv4::PROTO_ICMP if me.is_none() => {
                Ingress::Dropped(DropReason::Unconfigured)
            }
            ipv4::PROTO_TCP if unicast_to_us => Ingress::Tcp(TcpIn {
                src: p.src,
                dst: p.dst,
                segment: p.payload,
            }),
            ipv4::PROTO_ICMP if unicast_to_us => self.ingress_icmp(src_mac, p.src, p.payload, tx),
            ipv4::PROTO_TCP | ipv4::PROTO_ICMP => Ingress::Dropped(DropReason::NotForUs),
            _ => Ingress::Dropped(DropReason::Unhandled),
        }
    }

    fn ingress_icmp<'a>(
        &self,
        src_mac: Mac,
        src: Ipv4Addr,
        data: &[u8],
        tx: &mut [u8],
    ) -> Ingress<'a> {
        let m = match icmp::parse(data) {
            Ok(m) => m,
            Err(e) => return Ingress::Dropped(DropReason::Codec(e)),
        };
        if m.kind != icmp::ECHO_REQUEST || m.code != 0 {
            return Ingress::Dropped(DropReason::Unhandled);
        }
        let n = match tx
            .get_mut(L4_OFFSET..)
            .map(|b| icmp::write_echo_reply(b, m.body))
        {
            Some(Ok(n)) => n,
            _ => return Ingress::Dropped(DropReason::NoBuffer),
        };
        match self.finish_ipv4(tx, src_mac, self.src_addr(), src, ipv4::PROTO_ICMP, n) {
            Ok(n) => Ingress::Reply(n),
            Err(_) => Ingress::Dropped(DropReason::NoBuffer),
        }
    }

    /// Next-hop MAC for `dst`. On a cache miss an ARP request may be written
    /// into `tx` (rate limited per address).
    pub fn route(&mut self, now: Instant, dst: Ipv4Addr, tx: &mut [u8]) -> Result<Mac, RouteError> {
        if self.is_broadcast_dst(dst) {
            return Ok(Mac::BROADCAST);
        }
        let cidr = self.cidr.ok_or(RouteError::NoRoute)?;
        if !dst.is_unicast() || dst == cidr.addr {
            return Err(RouteError::NoRoute);
        }
        let hop = if cidr.contains(dst) {
            dst
        } else {
            self.gateway.ok_or(RouteError::NoRoute)?
        };
        match self.arp.lookup(now, hop, &self.cfg.arp) {
            Lookup::Found(m) => Ok(m),
            Lookup::Waiting => Err(RouteError::ArpPending),
            Lookup::SendRequest => {
                let req = ArpPacket {
                    op: arp::OP_REQUEST,
                    sha: self.cfg.mac,
                    spa: cidr.addr,
                    tha: Mac([0; 6]),
                    tpa: hop,
                };
                match self.write_arp(tx, Mac::BROADCAST, &req) {
                    Ok(n) => Err(RouteError::ArpRequest(n)),
                    Err(_) => Err(RouteError::ArpPending),
                }
            }
        }
    }

    /// Complete a frame whose transport segment (`l4_len` bytes) is already
    /// at `tx[L4_OFFSET..]`: write the IPv4 and Ethernet headers, pad, and
    /// return the frame length.
    pub fn finish_ipv4(
        &self,
        tx: &mut [u8],
        dst_mac: Mac,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        protocol: u8,
        l4_len: usize,
    ) -> Result<usize, NetError> {
        let end = L4_OFFSET.checked_add(l4_len).ok_or(NetError::BufferFull)?;
        if end > tx.len() {
            return Err(NetError::BufferFull);
        }
        eth::write_header(tx, dst_mac, self.cfg.mac, eth::ETHERTYPE_IPV4)?;
        ipv4::write_header(
            tx.get_mut(IP_OFFSET..).ok_or(NetError::BufferFull)?,
            src,
            dst,
            protocol,
            l4_len,
        )?;
        eth::pad(tx, end)
    }

    /// Complete a UDP frame whose payload is already at
    /// `tx[UDP_PAYLOAD_OFFSET..]`.
    pub fn finish_udp(
        &self,
        tx: &mut [u8],
        dst_mac: Mac,
        src: Endpoint,
        dst: Endpoint,
        payload_len: usize,
    ) -> Result<usize, NetError> {
        let seg = tx.get_mut(L4_OFFSET..).ok_or(NetError::BufferFull)?;
        let n = udp::write_header(seg, src.addr, dst.addr, src.port, dst.port, payload_len)?;
        self.finish_ipv4(tx, dst_mac, src.addr, dst.addr, ipv4::PROTO_UDP, n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::checksum;

    const ME: Mac = Mac([2, 0, 0, 0, 0, 1]);
    const PEER: Mac = Mac([2, 0, 0, 0, 0, 2]);
    const MY_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
    const PEER_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

    fn iface() -> Interface<4> {
        let mut i = Interface::new(InterfaceConfig::new(ME));
        i.set_address(Ipv4Cidr::new(MY_IP, 24), Some(PEER_IP));
        i
    }

    fn arp_frame(op: u16, spa: Ipv4Addr, tpa: Ipv4Addr, dst: Mac) -> [u8; 60] {
        let mut b = [0u8; 60];
        eth::write_header(&mut b, dst, PEER, eth::ETHERTYPE_ARP).unwrap();
        ArpPacket {
            op,
            sha: PEER,
            spa,
            tha: Mac([0; 6]),
            tpa,
        }
        .emit(&mut b[14..])
        .unwrap();
        b
    }

    #[test]
    fn arp_request_reply_and_route() {
        let mut i = iface();
        let mut tx = [0u8; 128];
        // Route miss → ARP request.
        let n = match i.route(Instant(0), Ipv4Addr::new(8, 8, 8, 8), &mut tx) {
            Err(RouteError::ArpRequest(n)) => n,
            other => panic!("{other:?}"),
        };
        assert_eq!(n, 60);
        let req = ArpPacket::parse(&tx[14..42]).unwrap();
        assert_eq!(req.tpa, PEER_IP);
        assert_eq!(
            i.route(Instant(10), Ipv4Addr::new(8, 8, 8, 8), &mut tx),
            Err(RouteError::ArpPending)
        );
        // Reply from the gateway is learned.
        let reply = arp_frame(arp::OP_REPLY, PEER_IP, MY_IP, ME);
        assert_eq!(i.ingress(Instant(20), &reply, &mut tx), Ingress::Handled);
        assert_eq!(
            i.route(Instant(30), Ipv4Addr::new(8, 8, 8, 8), &mut tx),
            Ok(PEER)
        );
        // Request for us is answered.
        let q = arp_frame(
            arp::OP_REQUEST,
            Ipv4Addr::new(192, 168, 1, 7),
            MY_IP,
            Mac::BROADCAST,
        );
        assert_eq!(i.ingress(Instant(40), &q, &mut tx), Ingress::Reply(60));
        let r = ArpPacket::parse(&tx[14..42]).unwrap();
        assert_eq!(
            (r.op, r.sha, r.tpa),
            (arp::OP_REPLY, ME, Ipv4Addr::new(192, 168, 1, 7))
        );
        // Conflict and off-subnet senders are not learned.
        let c = arp_frame(arp::OP_REQUEST, MY_IP, PEER_IP, Mac::BROADCAST);
        assert_eq!(
            i.ingress(Instant(50), &c, &mut tx),
            Ingress::Dropped(DropReason::Conflict)
        );
        assert_eq!(
            i.route(Instant(60), Ipv4Addr::BROADCAST, &mut tx),
            Ok(Mac::BROADCAST)
        );
        assert_eq!(
            i.route(Instant(60), Ipv4Addr::new(192, 168, 1, 255), &mut tx),
            Ok(Mac::BROADCAST)
        );
        assert_eq!(
            i.route(Instant(60), MY_IP, &mut tx),
            Err(RouteError::NoRoute)
        );
        let mut u: Interface<1> = Interface::new(InterfaceConfig::new(ME));
        assert_eq!(
            u.route(Instant(0), PEER_IP, &mut tx),
            Err(RouteError::NoRoute)
        );
    }

    fn ip_frame(proto: u8, src: Ipv4Addr, dst: Ipv4Addr, l4: &[u8]) -> ([u8; 128], usize) {
        let mut b = [0u8; 128];
        b[L4_OFFSET..L4_OFFSET + l4.len()].copy_from_slice(l4);
        let peer: Interface<1> = Interface::new(InterfaceConfig::new(PEER));
        let n = peer
            .finish_ipv4(&mut b, ME, src, dst, proto, l4.len())
            .unwrap();
        (b, n)
    }

    #[test]
    fn icmp_echo_and_filters() {
        let mut i = iface();
        let mut tx = [0u8; 128];
        let mut ping = [icmp::ECHO_REQUEST, 0, 0, 0, 0, 1, 0, 2, 1, 2, 3];
        let c = checksum(&ping);
        ping[2..4].copy_from_slice(&c.to_be_bytes());
        let (f, n) = ip_frame(ipv4::PROTO_ICMP, PEER_IP, MY_IP, &ping);
        let Ingress::Reply(m) = i.ingress(Instant(0), &f[..n], &mut tx) else {
            panic!()
        };
        let e = eth::parse(&tx[..m]).unwrap();
        assert_eq!(e.dst, PEER);
        let p = ipv4::parse(e.payload).unwrap();
        assert_eq!((p.src, p.dst), (MY_IP, PEER_IP));
        assert_eq!(icmp::parse(p.payload).unwrap().kind, icmp::ECHO_REPLY);
        // Broadcast ping is ignored.
        let (f, n) = ip_frame(ipv4::PROTO_ICMP, PEER_IP, Ipv4Addr::BROADCAST, &ping);
        assert_eq!(
            i.ingress(Instant(0), &f[..n], &mut tx),
            Ingress::Dropped(DropReason::NotForUs)
        );
        // Martian source.
        let (f, n) = ip_frame(ipv4::PROTO_ICMP, Ipv4Addr::new(127, 0, 0, 1), MY_IP, &ping);
        assert_eq!(
            i.ingress(Instant(0), &f[..n], &mut tx),
            Ingress::Dropped(DropReason::BadSource)
        );
        // TCP to us is passed up; to another host it is dropped.
        let (f, n) = ip_frame(ipv4::PROTO_TCP, PEER_IP, MY_IP, &[0; 20]);
        assert!(matches!(
            i.ingress(Instant(0), &f[..n], &mut tx),
            Ingress::Tcp(_)
        ));
        let (f, n) = ip_frame(
            ipv4::PROTO_TCP,
            PEER_IP,
            Ipv4Addr::new(192, 168, 1, 99),
            &[0; 20],
        );
        assert_eq!(
            i.ingress(Instant(0), &f[..n], &mut tx),
            Ingress::Dropped(DropReason::NotForUs)
        );
    }

    #[test]
    fn udp_roundtrip_and_unconfigured() {
        let i = iface();
        let mut tx = [0u8; 128];
        tx[UDP_PAYLOAD_OFFSET..UDP_PAYLOAD_OFFSET + 3].copy_from_slice(b"abc");
        let n = i
            .finish_udp(
                &mut tx,
                PEER,
                Endpoint::new(MY_IP, 5000),
                Endpoint::new(PEER_IP, 53),
                3,
            )
            .unwrap();
        assert_eq!(n, 60); // padded
        // Feed the frame to the peer.
        let mut peer: Interface<1> = Interface::new(InterfaceConfig::new(PEER));
        peer.set_address(Ipv4Cidr::new(PEER_IP, 24), None);
        let mut f = tx;
        f[..6].copy_from_slice(&PEER.0);
        f[6..12].copy_from_slice(&ME.0);
        let mut t2 = [0u8; 64];
        match peer.ingress(Instant(0), &f[..n], &mut t2) {
            Ingress::Udp(u) => {
                assert_eq!(u.payload, b"abc");
                assert_eq!(u.src, Endpoint::new(MY_IP, 5000));
            }
            other => panic!("{other:?}"),
        }
        // Unconfigured: UDP to any address passes, TCP does not.
        let mut un: Interface<1> = Interface::new(InterfaceConfig::new(PEER));
        assert!(matches!(
            un.ingress(Instant(0), &f[..n], &mut t2),
            Ingress::Udp(_)
        ));
        let (g, m) = ip_frame(ipv4::PROTO_TCP, MY_IP, PEER_IP, &[0; 20]);
        let mut g = g;
        g[..6].copy_from_slice(&PEER.0);
        g[6..12].copy_from_slice(&ME.0);
        assert_eq!(
            un.ingress(Instant(0), &g[..m], &mut t2),
            Ingress::Dropped(DropReason::Unconfigured)
        );
        // Frames for another MAC.
        f[..6].copy_from_slice(&[2, 9, 9, 9, 9, 9]);
        assert_eq!(
            peer.ingress(Instant(0), &f[..n], &mut t2),
            Ingress::Dropped(DropReason::NotForUs)
        );
        // Small tx buffers fail cleanly.
        assert_eq!(
            i.finish_udp(
                &mut [0u8; 40],
                PEER,
                Endpoint::default(),
                Endpoint::default(),
                0
            ),
            Err(NetError::BufferFull)
        );
    }
}
