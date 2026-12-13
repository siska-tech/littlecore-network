//! DHCPv4 client state machine (RFC 2131 §4.4).

use crate::message::{self, MessageType, Request};
use littlecore_rng::{QualifiedRng, Randomness};
use littlecore_net::{Instant, Ipv4Addr, Ipv4Cidr, Mac};

/// Client state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DhcpState {
    /// Not running.
    Stopped,
    /// About to discover.
    Init,
    /// DISCOVER sent, waiting for an OFFER.
    Selecting,
    /// REQUEST sent for an offer.
    Requesting,
    /// Lease held.
    Bound,
    /// T1 passed: renewing with the leasing server (unicast).
    Renewing,
    /// T2 passed: rebinding with any server (broadcast).
    Rebinding,
}

/// Client configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DhcpConfig {
    /// Set the BROADCAST flag (for stacks that cannot receive unicast
    /// before configuration).
    pub broadcast_flag: bool,
    /// First retransmission delay (RFC 2131 §4.1: 4 s).
    pub initial_backoff_ms: u32,
    /// Retransmission delay cap (64 s).
    pub max_backoff_ms: u32,
    /// REQUEST retransmissions in REQUESTING before restarting.
    pub request_retries: u8,
    /// Shortest lease accepted (resource-exhaustion guard).
    pub min_lease_s: u32,
}

impl Default for DhcpConfig {
    fn default() -> Self {
        Self {
            broadcast_flag: true,
            initial_backoff_ms: 4000,
            max_backoff_ms: 64_000,
            request_retries: 4,
            min_lease_s: 60,
        }
    }
}

/// An acquired lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lease<const DNS: usize> {
    /// Address and prefix.
    pub cidr: Ipv4Cidr,
    /// Default router (first valid on-link router).
    pub router: Option<Ipv4Addr>,
    /// DNS servers (first `dns_count` valid).
    pub dns: [Ipv4Addr; DNS],
    /// Number of DNS servers.
    pub dns_count: u8,
    /// Server identifier.
    pub server: Ipv4Addr,
    /// Lease time (s; `u32::MAX` = infinite).
    pub lease_s: u32,
    /// Renewal time (s after binding).
    pub t1_s: u32,
    /// Rebinding time (s after binding).
    pub t2_s: u32,
}

impl<const DNS: usize> Lease<DNS> {
    /// Valid DNS servers.
    pub fn dns_servers(&self) -> &[Ipv4Addr] {
        self.dns.get(..usize::from(self.dns_count)).unwrap_or(&[])
    }
}

/// Configuration change reported to the stack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DhcpEvent {
    /// A lease was acquired or renewed: (re)apply [`DhcpClient::lease`].
    Bound,
    /// The lease is gone (NAK or expiry): remove the address.
    Lost,
}

const F_NEED_XID: u8 = 1;
const F_TX_DUE: u8 = 2;

/// DHCP client with room for `DNS` name servers.
#[derive(Clone, Debug)]
pub struct DhcpClient<const DNS: usize = 2> {
    mac: Mac,
    state: DhcpState,
    flags: u8,
    retx: u8,
    xid: u32,
    next_tx: Instant,
    acq_start: Instant,
    offered: Ipv4Addr,
    server: Ipv4Addr,
    anchor: Instant,
    elapsed_s: u32,
    lease: Option<Lease<DNS>>,
}

/// Where the due message goes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    /// Source address (unspecified before binding).
    pub src: Ipv4Addr,
    /// Destination (broadcast or the leasing server).
    pub dst: Ipv4Addr,
}

impl<const DNS: usize> DhcpClient<DNS> {
    /// Stopped client for `mac`.
    pub const fn new(mac: Mac) -> Self {
        Self {
            mac,
            state: DhcpState::Stopped,
            flags: 0,
            retx: 0,
            xid: 0,
            next_tx: Instant(0),
            acq_start: Instant(0),
            offered: Ipv4Addr::UNSPECIFIED,
            server: Ipv4Addr::UNSPECIFIED,
            anchor: Instant(0),
            elapsed_s: 0,
            lease: None,
        }
    }

    /// Current state.
    pub const fn state(&self) -> DhcpState {
        self.state
    }

    /// The lease in BOUND/RENEWING/REBINDING.
    pub fn lease(&self) -> Option<&Lease<DNS>> {
        self.lease.as_ref()
    }

    /// Current transaction ID.
    pub const fn xid(&self) -> u32 {
        self.xid
    }

    /// Begin acquisition.
    pub fn start(&mut self, now: Instant) {
        self.restart(now, now);
    }

    /// Stop (the lease, if any, is forgotten without RELEASE).
    pub fn stop(&mut self) {
        self.state = DhcpState::Stopped;
        self.flags = 0;
        self.lease = None;
    }

    fn restart(&mut self, now: Instant, at: Instant) {
        self.state = DhcpState::Init;
        self.flags = F_NEED_XID | F_TX_DUE;
        self.retx = 0;
        self.next_tx = at;
        self.acq_start = now;
        self.lease = None;
    }

    fn new_transaction(&mut self, now: Instant) {
        self.flags |= F_NEED_XID | F_TX_DUE;
        self.retx = 0;
        self.next_tx = now;
        self.acq_start = now;
    }

    fn tick(&mut self, now: Instant) {
        let secs = now.since(self.anchor) / 1000;
        self.elapsed_s = self.elapsed_s.saturating_add(secs);
        self.anchor = self.anchor.add_ms(secs.saturating_mul(1000));
    }

    fn lease_target(&self) -> Option<u32> {
        let l = self.lease.as_ref()?;
        match self.state {
            DhcpState::Bound => Some(l.t1_s),
            DhcpState::Renewing => Some(l.t2_s),
            DhcpState::Rebinding => Some(l.lease_s),
            _ => None,
        }
    }

    fn at_elapsed(&self, target_s: u32) -> Instant {
        // Long leases are re-evaluated at least every 2^30 ms.
        let remaining = target_s
            .saturating_sub(self.elapsed_s)
            .saturating_mul(1000)
            .min(1 << 30);
        self.anchor.add_ms(remaining)
    }

    /// Advance timers and draw a new transaction ID when one is needed.
    /// Returns a configuration change, if any.
    pub fn poll<R: QualifiedRng>(&mut self, now: Instant, rng: &mut R) -> Option<DhcpEvent> {
        self.poll_inner(now, rng)
    }

    /// [`DhcpClient::poll`] with the deterministic test generator.
    #[cfg(feature = "test-rng")]
    pub fn poll_with_test_rng(
        &mut self,
        now: Instant,
        rng: &mut littlecore_rng::test::DeterministicRng,
    ) -> Option<DhcpEvent> {
        self.poll_inner(now, rng)
    }

    fn poll_inner<R: Randomness + ?Sized>(
        &mut self,
        now: Instant,
        rng: &mut R,
    ) -> Option<DhcpEvent> {
        let mut ev = None;
        if self.lease.is_some() {
            self.tick(now);
            let l = self.lease.as_ref()?;
            let (t1, t2, lease) = (l.t1_s, l.t2_s, l.lease_s);
            let e = self.elapsed_s;
            if lease != u32::MAX && e >= lease {
                self.restart(now, now);
                ev = Some(DhcpEvent::Lost);
            } else if e >= t2 && matches!(self.state, DhcpState::Bound | DhcpState::Renewing) {
                self.state = DhcpState::Rebinding;
                self.new_transaction(now);
            } else if e >= t1 && self.state == DhcpState::Bound {
                self.state = DhcpState::Renewing;
                self.new_transaction(now);
            }
        }
        if self.flags & F_NEED_XID != 0 && self.state != DhcpState::Stopped {
            let mut b = [0u8; 4];
            if rng.try_fill(&mut b).is_err() {
                // No qualified randomness: do not transmit (no fallback).
                self.flags &= !F_TX_DUE;
                return ev;
            }
            self.xid = u32::from_be_bytes(b);
            self.flags &= !F_NEED_XID;
            self.flags |= F_TX_DUE;
        }
        ev
    }

    /// The due transmission's addresses, if one is due at `now`.
    pub fn transmit_due(&self, now: Instant) -> Option<Route> {
        if self.flags & F_NEED_XID != 0
            || self.state == DhcpState::Stopped
            || !now.reached(self.next_tx)
        {
            return None;
        }
        let ours = self
            .lease
            .map(|l| l.cidr.addr)
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        Some(match self.state {
            DhcpState::Renewing => Route {
                src: ours,
                dst: self.server,
            },
            DhcpState::Rebinding => Route {
                src: ours,
                dst: Ipv4Addr::BROADCAST,
            },
            DhcpState::Bound | DhcpState::Stopped => return None,
            _ => Route {
                src: Ipv4Addr::UNSPECIFIED,
                dst: Ipv4Addr::BROADCAST,
            },
        })
    }

    fn backoff(&self, cfg: &DhcpConfig) -> u32 {
        let base = cfg
            .initial_backoff_ms
            .checked_shl(u32::from(self.retx))
            .unwrap_or(u32::MAX)
            .min(cfg.max_backoff_ms);
        // ±1 s jitter derived from the (random) transaction ID.
        let j = (self.xid.rotate_left(u32::from(self.retx).saturating_mul(5)) & 0x7ff).min(2000);
        base.saturating_add(j).saturating_sub(1000).max(1000)
    }

    /// Write the due message into `out` (UDP payload) and schedule its
    /// retransmission. Call after [`DhcpClient::transmit_due`].
    pub fn transmit(&mut self, now: Instant, cfg: &DhcpConfig, out: &mut [u8]) -> Option<usize> {
        self.transmit_due(now)?;
        let secs = u16::try_from(now.since(self.acq_start) / 1000).unwrap_or(u16::MAX);
        let ours = self
            .lease
            .map(|l| l.cidr.addr)
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let mut req = Request {
            kind: MessageType::Discover,
            xid: self.xid,
            secs,
            broadcast: cfg.broadcast_flag,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: self.mac,
            requested_ip: None,
            server_id: None,
        };
        match self.state {
            DhcpState::Init | DhcpState::Selecting => self.state = DhcpState::Selecting,
            DhcpState::Requesting => {
                if self.retx > cfg.request_retries {
                    self.restart(now, now);
                    return None;
                }
                req.kind = MessageType::Request;
                req.requested_ip = Some(self.offered);
                req.server_id = Some(self.server);
            }
            DhcpState::Renewing | DhcpState::Rebinding => {
                req.kind = MessageType::Request;
                req.ciaddr = ours;
                req.broadcast = false;
            }
            _ => return None,
        }
        let n = message::write(out, &req).ok()?;
        let wait = match self.state {
            DhcpState::Renewing | DhcpState::Rebinding => {
                let target = self.lease_target().unwrap_or(0);
                let half = target.saturating_sub(self.elapsed_s) / 2;
                half.max(60).saturating_mul(1000).min(1 << 30)
            }
            _ => self.backoff(cfg),
        };
        self.next_tx = now.add_ms(wait);
        self.retx = self.retx.saturating_add(1);
        Some(n)
    }

    /// Process a reply received on port 68.
    pub fn process(&mut self, now: Instant, cfg: &DhcpConfig, data: &[u8]) -> Option<DhcpEvent> {
        let m = message::parse(data).ok()?;
        if m.op != 2 || m.xid != self.xid || m.chaddr != self.mac || self.flags & F_NEED_XID != 0 {
            return None;
        }
        let kind = m.options.message_type?;
        match (self.state, kind) {
            (DhcpState::Selecting, MessageType::Offer) => {
                let server = m.options.server_id.filter(|s| s.is_unicast())?;
                // Select only an offer whose ACK would be accepted: the same
                // lease validation, or REQUESTING would loop on an unusable
                // offer (found by the Linux interop run).
                Self::lease_from(cfg, &m, server)?;
                self.offered = m.yiaddr;
                self.server = server;
                self.state = DhcpState::Requesting;
                self.retx = 0;
                self.next_tx = now;
                self.flags |= F_TX_DUE;
                None
            }
            (
                DhcpState::Requesting | DhcpState::Renewing | DhcpState::Rebinding,
                MessageType::Ack,
            ) => {
                let server = m.options.server_id.filter(|s| s.is_unicast())?;
                if self.state != DhcpState::Rebinding && server != self.server {
                    return None;
                }
                if self.state == DhcpState::Requesting && m.yiaddr != self.offered {
                    return None;
                }
                let lease = Self::lease_from(cfg, &m, server)?;
                self.lease = Some(lease);
                self.server = server;
                self.state = DhcpState::Bound;
                self.flags = 0;
                self.anchor = now;
                self.elapsed_s = 0;
                Some(DhcpEvent::Bound)
            }
            (
                DhcpState::Requesting | DhcpState::Renewing | DhcpState::Rebinding,
                MessageType::Nak,
            ) => {
                if self.state != DhcpState::Rebinding && m.options.server_id != Some(self.server) {
                    return None;
                }
                let had = self.lease.is_some();
                // Restart after a short pause (RFC 2131 §3.1 step 5).
                self.restart(now, now.add_ms(1000));
                had.then_some(DhcpEvent::Lost)
            }
            _ => None,
        }
    }

    fn lease_from(
        cfg: &DhcpConfig,
        m: &message::Message<'_>,
        server: Ipv4Addr,
    ) -> Option<Lease<DNS>> {
        let ip = m.yiaddr;
        if !ip.is_unicast() {
            return None;
        }
        let cidr = match m.options.subnet_mask {
            Some(mask) => Ipv4Cidr::from_netmask(ip, mask)?,
            None => {
                // Classful default (RFC 2131 leaves it to the client).
                let p = match ip.octets()[0] {
                    0..=127 => 8,
                    128..=191 => 16,
                    _ => 24,
                };
                Ipv4Cidr::new(ip, p)?
            }
        };
        if cidr.broadcast() == Some(ip) || (cidr.prefix_len < 31 && ip.to_u32() & !cidr.mask() == 0)
        {
            return None;
        }
        let lease_s = m.options.lease_s?;
        if lease_s < cfg.min_lease_s {
            return None;
        }
        let def_t1 = lease_s / 2;
        let def_t2 = (lease_s / 8).saturating_mul(7);
        let (mut t1, mut t2) = (
            m.options.t1_s.unwrap_or(def_t1),
            m.options.t2_s.unwrap_or(def_t2),
        );
        if lease_s == u32::MAX {
            t1 = u32::MAX;
            t2 = u32::MAX;
        } else if !(t1 > 0 && t1 < t2 && t2 < lease_s) {
            t1 = def_t1;
            t2 = def_t2;
        }
        let router = m
            .options
            .routers
            .as_chunks::<4>()
            .0
            .iter()
            .map(|r| Ipv4Addr(*r))
            .find(|r| r.is_unicast() && cidr.contains(*r) && *r != ip);
        let mut dns = [Ipv4Addr::UNSPECIFIED; DNS];
        let mut n = 0usize;
        for d in m
            .options
            .dns
            .as_chunks::<4>()
            .0
            .iter()
            .map(|d| Ipv4Addr(*d))
            .filter(|d| d.is_unicast())
        {
            if let Some(slot) = dns.get_mut(n) {
                *slot = d;
                n = n.saturating_add(1);
            }
        }
        Some(Lease {
            cidr,
            router,
            dns,
            dns_count: n as u8,
            server,
            lease_s,
            t1_s: t1,
            t2_s: t2,
        })
    }

    /// Next instant at which [`DhcpClient::poll`] / transmit is needed.
    pub fn poll_at(&self) -> Option<Instant> {
        if self.state == DhcpState::Stopped {
            return None;
        }
        let tx = (self.flags & F_TX_DUE != 0
            || matches!(
                self.state,
                DhcpState::Selecting
                    | DhcpState::Requesting
                    | DhcpState::Renewing
                    | DhcpState::Rebinding
            ))
        .then_some(self.next_tx);
        let tx = if self.flags & F_NEED_XID != 0 {
            Some(self.next_tx)
        } else {
            tx
        };
        let lt = self
            .lease_target()
            .filter(|&t| t != u32::MAX)
            .map(|t| self.at_elapsed(t));
        let exp = match self.state {
            DhcpState::Renewing => self
                .lease
                .map(|l| l.lease_s)
                .filter(|&t| t != u32::MAX)
                .map(|t| self.at_elapsed(t)),
            _ => None,
        };
        Instant::min_opt(Instant::min_opt(tx, lt), exp)
    }
}
