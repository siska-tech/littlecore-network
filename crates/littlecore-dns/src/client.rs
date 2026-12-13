//! A-record stub resolver state machine.

use crate::DnsError;
use crate::message::{self, CLASS_IN, HEADER_LEN, Header, TYPE_A, TYPE_CNAME};
use littlecore_rng::{QualifiedRng, Randomness};
use littlecore_wire::Writer;
use littlecore_net::{Endpoint, Instant, Ipv4Addr};
use littlecore_uri::policy::{IpClass, classify_ipv4};

/// Server port.
pub const DNS_PORT: u16 = 53;
/// Maximum attempts per query (IDs and ports are drawn up front).
pub const MAX_ATTEMPTS: usize = 4;

/// Which answer addresses are acceptable (DNS rebinding defence).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RebindPolicy {
    /// Only globally routable addresses (default).
    PublicOnly,
    /// Also RFC 1918, CGNAT and link-local (for LAN services).
    AllowPrivate,
    /// Anything but unspecified, loopback, multicast and reserved space.
    AllowAll,
}

impl RebindPolicy {
    /// True if `ip` may be returned to the application.
    pub fn allows(self, ip: Ipv4Addr) -> bool {
        let c = classify_ipv4(ip.0);
        match self {
            RebindPolicy::PublicOnly => c == IpClass::Public,
            RebindPolicy::AllowPrivate => matches!(
                c,
                IpClass::Public | IpClass::Private | IpClass::Shared | IpClass::LinkLocal
            ),
            RebindPolicy::AllowAll => !matches!(
                c,
                IpClass::Unspecified | IpClass::Loopback | IpClass::Multicast | IpClass::Reserved
            ),
        }
    }
}

/// Resolver configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DnsConfig {
    /// Timeout of the first attempt; doubles each round over all servers.
    pub timeout_ms: u32,
    /// Attempts per query (1..=4), rotated over the servers.
    pub attempts: u8,
    /// Address policy.
    pub rebind: RebindPolicy,
    /// Longest CNAME chain followed inside one answer.
    pub max_cname: u8,
    /// TTL clamp (seconds).
    pub max_ttl_s: u32,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 2000,
            attempts: 4,
            rebind: RebindPolicy::PublicOnly,
            max_cname: 8,
            max_ttl_s: 86_400,
        }
    }
}

/// Successful resolution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Resolution<const ADDRS: usize> {
    /// Addresses (first `count` valid), in answer order.
    pub addrs: [Ipv4Addr; ADDRS],
    /// Number of valid addresses.
    pub count: u8,
    /// Smallest TTL of the records used, clamped.
    pub ttl_s: u32,
}

impl<const ADDRS: usize> Resolution<ADDRS> {
    /// The valid addresses.
    pub fn addresses(&self) -> &[Ipv4Addr] {
        self.addrs.get(..usize::from(self.count)).unwrap_or(&[])
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Idle,
    Pending,
    Done,
    Failed(DnsError),
}

/// What [`DnsClient::accept`] did with a datagram.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Accept {
    /// Not a response to the current attempt (spoofed, stale, other port):
    /// ignored, the query keeps waiting.
    Ignored,
    /// The query finished (successfully or not; see [`DnsClient::result`]).
    Finished,
    /// The server failed (SERVFAIL/REFUSED); the next attempt is due now.
    Retry,
}

/// One-query stub resolver. `NAME` bounds the stored question (wire bytes),
/// `ADDRS` the addresses kept.
#[derive(Clone, Debug)]
pub struct DnsClient<const NAME: usize = 64, const ADDRS: usize = 2> {
    name: [u8; NAME],
    name_len: u8,
    phase: Phase,
    attempt: u8,
    draws: [u32; MAX_ATTEMPTS],
    server: Ipv4Addr,
    deadline: Instant,
    result: Resolution<ADDRS>,
}

impl<const NAME: usize, const ADDRS: usize> Default for DnsClient<NAME, ADDRS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const NAME: usize, const ADDRS: usize> DnsClient<NAME, ADDRS> {
    /// Idle resolver.
    pub const fn new() -> Self {
        Self {
            name: [0; NAME],
            name_len: 0,
            phase: Phase::Idle,
            attempt: 0,
            draws: [0; MAX_ATTEMPTS],
            server: Ipv4Addr::UNSPECIFIED,
            deadline: Instant(0),
            result: Resolution {
                addrs: [Ipv4Addr::UNSPECIFIED; ADDRS],
                count: 0,
                ttl_s: 0,
            },
        }
    }

    fn begin<R: Randomness + ?Sized>(&mut self, name: &str, rng: &mut R) -> Result<(), DnsError> {
        if self.phase == Phase::Pending {
            return Err(DnsError::InvalidState);
        }
        let mut w = Writer::new(&mut self.name);
        let n = message::encode_name(name, &mut w).map_err(|e| {
            if e == DnsError::BufferFull {
                DnsError::InvalidName
            } else {
                e
            }
        })?;
        let mut bytes = [0u8; 4 * MAX_ATTEMPTS];
        rng.try_fill(&mut bytes).map_err(|_| DnsError::Rng)?;
        for (d, c) in self.draws.iter_mut().zip(bytes.as_chunks::<4>().0) {
            // Port in 49152..=65535 (RFC 6335 dynamic range), ID full 16 bits.
            *d = u32::from_be_bytes(*c) | 0xc000;
        }
        bytes.fill(0);
        self.name_len = n as u8;
        self.attempt = 0;
        self.result.count = 0;
        self.phase = Phase::Pending;
        Ok(())
    }

    /// Start resolving `name` (A record). IDs and source ports of all
    /// attempts are drawn now from qualified randomness.
    pub fn start<R: QualifiedRng>(&mut self, name: &str, rng: &mut R) -> Result<(), DnsError> {
        self.begin(name, rng)
    }

    /// [`DnsClient::start`] with the deterministic test generator.
    #[cfg(feature = "test-rng")]
    pub fn start_with_test_rng(
        &mut self,
        name: &str,
        rng: &mut littlecore_rng::test::DeterministicRng,
    ) -> Result<(), DnsError> {
        self.begin(name, rng)
    }

    /// Abandon the current query.
    pub fn cancel(&mut self) {
        self.phase = Phase::Idle;
    }

    fn qname(&self) -> &[u8] {
        self.name.get(..usize::from(self.name_len)).unwrap_or(&[])
    }

    fn current(&self) -> Option<(u16, u16)> {
        let i = usize::from(self.attempt).checked_sub(1)?;
        let d = *self.draws.get(i)?;
        Some(((d >> 16) as u16, d as u16))
    }

    /// Source port of the attempt in flight (for demultiplexing).
    pub fn local_port(&self) -> Option<u16> {
        if self.phase != Phase::Pending {
            return None;
        }
        self.current().map(|(_, p)| p)
    }

    /// `Ok(Some)` when done, `Ok(None)` while pending or idle, `Err` on
    /// failure.
    pub fn result(&self) -> Result<Option<&Resolution<ADDRS>>, DnsError> {
        match self.phase {
            Phase::Done => Ok(Some(&self.result)),
            Phase::Failed(e) => Err(e),
            _ => Ok(None),
        }
    }

    /// True while a query is outstanding.
    pub fn is_pending(&self) -> bool {
        self.phase == Phase::Pending
    }

    /// Next deadline while pending.
    pub fn poll_at(&self) -> Option<Instant> {
        (self.phase == Phase::Pending && self.attempt > 0).then_some(self.deadline)
    }

    /// Advance timers. Returns the server the next attempt must be sent to
    /// if one is due now (then call [`DnsClient::transmit`]).
    pub fn poll(
        &mut self,
        now: Instant,
        cfg: &DnsConfig,
        servers: &[Ipv4Addr],
    ) -> Option<Ipv4Addr> {
        if self.phase != Phase::Pending {
            return None;
        }
        let servers_n = servers.len();
        if servers_n == 0 {
            self.phase = Phase::Failed(DnsError::NoServer);
            return None;
        }
        if self.attempt > 0 && !now.reached(self.deadline) {
            return None;
        }
        let limit = cfg.attempts.clamp(1, MAX_ATTEMPTS as u8);
        if self.attempt >= limit {
            self.phase = Phase::Failed(DnsError::TimedOut);
            return None;
        }
        let idx = usize::from(self.attempt)
            .checked_rem(servers_n)
            .unwrap_or(0);
        servers.get(idx).copied().filter(|s| s.is_unicast())
    }

    /// Write the due attempt's query into `out` (a UDP payload). Returns the
    /// source port, destination and length.
    pub fn transmit(
        &mut self,
        now: Instant,
        cfg: &DnsConfig,
        servers: &[Ipv4Addr],
        out: &mut [u8],
    ) -> Option<(u16, Endpoint, usize)> {
        let server = self.poll(now, cfg, servers)?;
        self.attempt = self.attempt.saturating_add(1);
        let (id, port) = self.current()?;
        let n = message::write_query(out, id, self.qname(), TYPE_A).ok()?;
        let round = u32::from(self.attempt.saturating_sub(1))
            .checked_div(servers.len() as u32)
            .unwrap_or(0)
            .min(3);
        self.deadline = now.add_ms(cfg.timeout_ms.checked_shl(round).unwrap_or(u32::MAX));
        self.server = server;
        Some((port, Endpoint::new(server, DNS_PORT), n))
    }

    fn matches(&self, msg: &[u8]) -> Option<Header> {
        let h = Header::parse(msg).ok()?;
        let (id, _) = self.current()?;
        if h.id != id || !h.qr() || h.opcode() != 0 || h.qdcount != 1 {
            return None;
        }
        if message::name_eq_wire(msg, HEADER_LEN, self.qname()) != Ok(true) {
            return None;
        }
        let after = message::skip_name(msg, HEADER_LEN).ok()?;
        let tail = msg.get(after..after.saturating_add(4))?;
        (tail == [0, 1, 0, 1]).then_some(h)
    }

    /// Offer a UDP datagram received on [`DnsClient::local_port`].
    pub fn accept(
        &mut self,
        now: Instant,
        cfg: &DnsConfig,
        src: Endpoint,
        dst_port: u16,
        msg: &[u8],
    ) -> Accept {
        if self.phase != Phase::Pending
            || src != Endpoint::new(self.server, DNS_PORT)
            || self.local_port() != Some(dst_port)
        {
            return Accept::Ignored;
        }
        let Some(h) = self.matches(msg) else {
            return Accept::Ignored;
        };
        if h.tc() {
            self.phase = Phase::Failed(DnsError::UseTcp);
            return Accept::Finished;
        }
        self.finish(now, cfg, &h, msg)
    }

    /// The query for TCP fallback, length-prefixed, using the ID of the
    /// truncated attempt. Valid after [`DnsError::UseTcp`].
    pub fn write_tcp_query(&self, out: &mut [u8]) -> Result<usize, DnsError> {
        if self.phase != Phase::Failed(DnsError::UseTcp) {
            return Err(DnsError::InvalidState);
        }
        let (id, _) = self.current().ok_or(DnsError::InvalidState)?;
        let body = out.get_mut(2..).ok_or(DnsError::BufferFull)?;
        let n = message::write_query(body, id, self.qname(), TYPE_A)?;
        let len = u16::try_from(n).map_err(|_| DnsError::BufferFull)?;
        littlecore_wire::copy(
            out.get_mut(..2).ok_or(DnsError::BufferFull)?,
            &len.to_be_bytes(),
        );
        Ok(n.saturating_add(2))
    }

    /// Offer the reply received over TCP (without the length prefix).
    pub fn accept_tcp(&mut self, now: Instant, cfg: &DnsConfig, msg: &[u8]) -> Accept {
        if self.phase != Phase::Failed(DnsError::UseTcp) {
            return Accept::Ignored;
        }
        let Some(h) = self.matches(msg) else {
            return Accept::Ignored;
        };
        if h.tc() {
            self.phase = Phase::Failed(DnsError::Malformed);
            return Accept::Finished;
        }
        self.finish(now, cfg, &h, msg)
    }

    fn finish(&mut self, now: Instant, cfg: &DnsConfig, h: &Header, msg: &[u8]) -> Accept {
        match h.rcode() {
            0 => {}
            3 => {
                self.phase = Phase::Failed(DnsError::NotFound);
                return Accept::Finished;
            }
            2 | 5 if self.phase == Phase::Pending => {
                // SERVFAIL / REFUSED: next attempt now.
                self.deadline = now;
                return Accept::Retry;
            }
            rc => {
                self.phase = Phase::Failed(DnsError::ServerError(rc));
                return Accept::Finished;
            }
        }
        self.phase = match self.answers(cfg, h, msg) {
            Ok(()) => Phase::Done,
            Err(e) => Phase::Failed(e),
        };
        Accept::Finished
    }

    fn answers(&mut self, cfg: &DnsConfig, h: &Header, msg: &[u8]) -> Result<(), DnsError> {
        let q_end = message::skip_name(msg, HEADER_LEN)?.saturating_add(4);
        // Follow the CNAME chain: target starts at the question name.
        let mut target = HEADER_LEN;
        let mut ttl = cfg.max_ttl_s;
        let mut hops = 0u8;
        'chain: loop {
            let mut pos = q_end;
            for _ in 0..h.ancount {
                let (rr, next) = message::parse_record(msg, pos)?;
                pos = next;
                if rr.rtype == TYPE_CNAME
                    && rr.class == CLASS_IN
                    && message::names_eq(msg, rr.name_pos, target)?
                {
                    hops = hops.saturating_add(1);
                    if hops > cfg.max_cname {
                        return Err(DnsError::NoAddress);
                    }
                    message::skip_name(msg, rr.rdata_pos)?;
                    target = rr.rdata_pos;
                    ttl = ttl.min(rr.ttl);
                    continue 'chain;
                }
            }
            break;
        }
        let mut pos = q_end;
        let mut count = 0usize;
        let mut rejected = false;
        for _ in 0..h.ancount {
            let (rr, next) = message::parse_record(msg, pos)?;
            pos = next;
            if rr.rtype != TYPE_A
                || rr.class != CLASS_IN
                || !message::names_eq(msg, rr.name_pos, target)?
            {
                continue;
            }
            let &[a, b, c, d] = rr.rdata else {
                return Err(DnsError::Malformed);
            };
            let ip = Ipv4Addr::new(a, b, c, d);
            if !cfg.rebind.allows(ip) {
                rejected = true;
                continue;
            }
            if let Some(slot) = self.result.addrs.get_mut(count) {
                *slot = ip;
                count = count.saturating_add(1);
                ttl = ttl.min(rr.ttl);
            }
        }
        if count == 0 {
            return Err(if rejected {
                DnsError::Rebinding
            } else {
                DnsError::NoAddress
            });
        }
        self.result.count = count as u8;
        self.result.ttl_s = ttl;
        Ok(())
    }
}
