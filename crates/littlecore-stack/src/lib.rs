//! TinyStack — a fixed-capacity IPv4 stack composed of TinyNet, TinyTCP,
//! TinyDNS and TinyDHCP.
//!
//! The stack owns no frame buffers and no socket buffers: the driver hands
//! in one received frame at a time ([`Stack::receive`]) and a transmit
//! buffer to fill ([`Stack::transmit`], at most one frame per call). Both
//! return immediately. [`Stack::poll_at`] reports when the next timer is due,
//! so the caller can sleep until then or until a frame arrives.
//!
//! ```text
//! loop {
//!     if let Some(f) = driver.receive() { if let Some(n) = stack.receive(now, f, &mut tx) { driver.send(&tx[..n]) } }
//!     while let Some(n) = stack.transmit(now, &mut rng, &mut tx) { driver.send(&tx[..n]) }
//!     sleep_until(min(stack.poll_at(now), next_frame))
//! }
//! ```
//!
//! Randomness: [`Stack::transmit`] (DHCP transaction IDs),
//! [`Stack::tcp_connect`] / [`Stack::tcp_listen`] (ISN, ephemeral port) and
//! [`Stack::dns_query`] (IDs, ports) require [`littlecore_rng::QualifiedRng`]. Twins
//! taking `DeterministicRng` exist only with feature `test-rng`.
//!
//! Contract: `no_std`, no allocation, `forbid(unsafe_code)`, no panics.
//!
//! RNG boundary (`check-no-test-rng`, LN2): every entry point that draws
//! randomness accepts any `QualifiedRng`, and rejects the deterministic test
//! generator with E0277 even when `test-rng` makes that type available.
//!
//! ```
//! use littlecore_stack::Stack;
//! # use littlecore_net::{Endpoint, Instant};
//! fn product<R: littlecore_rng::QualifiedRng>(s: &mut Stack<'_, 1, 1>, r: &mut R) {
//!     let _ = s.tcp_connect(Instant(0), 0, Endpoint::default(), r);
//!     let _ = s.tcp_listen(0, 80, r);
//!     let _ = s.dns_query("example.net", r);
//!     let _ = s.transmit(Instant(0), r, &mut [0u8; 64]);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! use littlecore_stack::Stack;
//! # use littlecore_net::{Endpoint, Instant};
//! fn product(s: &mut Stack<'_, 1, 1>, r: &mut littlecore_rng::test::DeterministicRng) {
//!     let _ = s.tcp_connect(Instant(0), 0, Endpoint::default(), r);
//!     let _ = s.tcp_listen(0, 80, r);
//!     let _ = s.dns_query("example.net", r);
//!     let _ = s.transmit(Instant(0), r, &mut [0u8; 64]);
//! }
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

mod udp;

pub use littlecore_dhcp::{DhcpConfig, DhcpEvent, DhcpState};
pub use littlecore_dns::{DnsConfig, DnsError, RebindPolicy, Resolution};
pub use littlecore_net::iface::InterfaceConfig;
pub use littlecore_tcp::{TcpConfig, TcpError, TcpSocket};
pub use udp::UdpSocket;

use littlecore_rng::{QualifiedRng, Randomness};
use littlecore_dhcp::DhcpClient;
use littlecore_dhcp::message::{CLIENT_PORT, SERVER_PORT};
use littlecore_dns::DnsClient;
use littlecore_net::iface::{Ingress, Interface, L4_OFFSET, RouteError, UDP_PAYLOAD_OFFSET};
use littlecore_net::ipv4::PROTO_TCP;
use littlecore_net::{Endpoint, Instant, Ipv4Addr, Ipv4Cidr, Mac};
use littlecore_tcp::PollAt;

/// Out-of-order ranges per TCP socket in the stack.
pub const TCP_OOO: usize = 2;
/// Longest DNS name the stack resolver stores (wire bytes).
pub const DNS_NAME: usize = 64;

/// Stack configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StackConfig {
    /// Interface (MAC, ARP timing).
    pub iface: InterfaceConfig,
    /// TCP timers and MSS.
    pub tcp: TcpConfig,
    /// Resolver.
    pub dns: DnsConfig,
    /// DHCP client.
    pub dhcp: DhcpConfig,
}

impl StackConfig {
    /// Defaults for `mac`.
    pub fn new(mac: Mac) -> Self {
        Self {
            iface: InterfaceConfig::new(mac),
            tcp: TcpConfig::default(),
            dns: DnsConfig::default(),
            dhcp: DhcpConfig::default(),
        }
    }
}

/// Stack API error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StackError {
    /// Socket index out of range.
    BadHandle,
    /// The interface has no address.
    NoAddress,
    /// No free ephemeral port found.
    NoPort,
    /// TCP error.
    Tcp(TcpError),
    /// DNS error.
    Dns(DnsError),
}

/// The stack: `TCP` TCP sockets, `UDP` UDP sockets, an `ARP`-entry
/// neighbor cache and room for `DNS` resolver addresses.
pub struct Stack<'a, const TCP: usize, const UDP: usize, const ARP: usize = 4, const DNS: usize = 2>
{
    cfg: StackConfig,
    iface: Interface<ARP>,
    tcp: [TcpSocket<'a, TCP_OOO>; TCP],
    udp: [UdpSocket<'a>; UDP],
    dhcp: DhcpClient<DNS>,
    dns: DnsClient<DNS_NAME, 2>,
    servers: [Ipv4Addr; DNS],
    server_count: u8,
    use_dhcp: bool,
    rr: u8,
}

impl<'a, const TCP: usize, const UDP: usize, const ARP: usize, const DNS: usize>
    Stack<'a, TCP, UDP, ARP, DNS>
{
    /// Stack over caller-constructed sockets (their buffers are
    /// caller-owned).
    pub fn new(
        cfg: StackConfig,
        tcp: [TcpSocket<'a, TCP_OOO>; TCP],
        udp: [UdpSocket<'a>; UDP],
    ) -> Self {
        Self {
            cfg,
            iface: Interface::new(cfg.iface),
            tcp,
            udp,
            dhcp: DhcpClient::new(cfg.iface.mac),
            dns: DnsClient::new(),
            servers: [Ipv4Addr::UNSPECIFIED; DNS],
            server_count: 0,
            use_dhcp: false,
            rr: 0,
        }
    }

    /// Configuration.
    pub const fn config(&self) -> &StackConfig {
        &self.cfg
    }

    /// The interface.
    pub const fn iface(&self) -> &Interface<ARP> {
        &self.iface
    }

    /// Start DHCP (the address is applied when a lease is bound).
    pub fn start_dhcp(&mut self, now: Instant) {
        self.use_dhcp = true;
        self.dhcp.start(now);
    }

    /// DHCP state.
    pub fn dhcp_state(&self) -> DhcpState {
        self.dhcp.state()
    }

    /// Static configuration (stops DHCP).
    pub fn set_static(&mut self, cidr: Ipv4Cidr, gateway: Option<Ipv4Addr>, dns: &[Ipv4Addr]) {
        self.use_dhcp = false;
        self.dhcp.stop();
        self.iface.set_address(Some(cidr), gateway);
        self.set_servers(dns);
    }

    fn set_servers(&mut self, dns: &[Ipv4Addr]) {
        let mut n = 0usize;
        for (slot, s) in self
            .servers
            .iter_mut()
            .zip(dns.iter().filter(|s| s.is_unicast()))
        {
            *slot = *s;
            n = n.saturating_add(1);
        }
        self.server_count = n as u8;
    }

    /// DNS servers in use.
    pub fn dns_servers(&self) -> &[Ipv4Addr] {
        self.servers
            .get(..usize::from(self.server_count))
            .unwrap_or(&[])
    }

    /// TCP socket `h`.
    pub fn tcp(&mut self, h: usize) -> Option<&mut TcpSocket<'a, TCP_OOO>> {
        self.tcp.get_mut(h)
    }

    /// UDP socket `h`.
    pub fn udp(&mut self, h: usize) -> Option<&mut UdpSocket<'a>> {
        self.udp.get_mut(h)
    }

    // ---------------------------------------------------------- randomness

    fn port_in_use(&self, port: u16) -> bool {
        self.tcp
            .iter()
            .any(|s| s.is_active() && s.local().port == port)
            || self.udp.iter().any(|s| s.port() == port)
            || self.dns.local_port() == Some(port)
            || port == CLIENT_PORT
    }

    fn ephemeral<R: Randomness + ?Sized>(&self, rng: &mut R) -> Result<u16, StackError> {
        for _ in 0..16 {
            let mut b = [0u8; 2];
            rng.try_fill(&mut b)
                .map_err(|_| StackError::Tcp(TcpError::Rng))?;
            let p = u16::from_be_bytes(b) | 0xc000;
            if !self.port_in_use(p) {
                return Ok(p);
            }
        }
        Err(StackError::NoPort)
    }

    fn connect_inner(
        &mut self,
        now: Instant,
        h: usize,
        remote: Endpoint,
        port: u16,
        iss_draw: impl FnOnce(
            &mut TcpSocket<'a, TCP_OOO>,
            Instant,
            &TcpConfig,
            Endpoint,
            Endpoint,
        ) -> Result<(), TcpError>,
    ) -> Result<(), StackError> {
        let local = self.iface.cidr().ok_or(StackError::NoAddress)?.addr;
        let cfg = self.cfg.tcp;
        let s = self.tcp.get_mut(h).ok_or(StackError::BadHandle)?;
        iss_draw(s, now, &cfg, Endpoint::new(local, port), remote).map_err(StackError::Tcp)
    }

    /// Open TCP socket `h` to `remote` from a random ephemeral port.
    pub fn tcp_connect<R: QualifiedRng>(
        &mut self,
        now: Instant,
        h: usize,
        remote: Endpoint,
        rng: &mut R,
    ) -> Result<(), StackError> {
        let port = self.ephemeral(rng)?;
        self.connect_inner(now, h, remote, port, |s, now, cfg, l, r| {
            s.connect(now, cfg, l, r, rng)
        })
    }

    /// Listen on `port` with TCP socket `h`.
    pub fn tcp_listen<R: QualifiedRng>(
        &mut self,
        h: usize,
        port: u16,
        rng: &mut R,
    ) -> Result<(), StackError> {
        let s = self.tcp.get_mut(h).ok_or(StackError::BadHandle)?;
        s.listen(Endpoint::new(Ipv4Addr::UNSPECIFIED, port), rng)
            .map_err(StackError::Tcp)
    }

    /// Start resolving `name` (A record) with the configured servers.
    pub fn dns_query<R: QualifiedRng>(
        &mut self,
        name: &str,
        rng: &mut R,
    ) -> Result<(), StackError> {
        self.dns.start(name, rng).map_err(StackError::Dns)
    }

    /// Resolver result: `Ok(None)` while pending.
    pub fn dns_result(&self) -> Result<Option<&Resolution<2>>, DnsError> {
        self.dns.result()
    }

    /// [`Stack::tcp_connect`] with the deterministic test generator.
    #[cfg(feature = "test-rng")]
    pub fn tcp_connect_with_test_rng(
        &mut self,
        now: Instant,
        h: usize,
        remote: Endpoint,
        rng: &mut littlecore_rng::test::DeterministicRng,
    ) -> Result<(), StackError> {
        let port = self.ephemeral(rng)?;
        self.connect_inner(now, h, remote, port, |s, now, cfg, l, r| {
            s.connect_with_test_rng(now, cfg, l, r, rng)
        })
    }

    /// [`Stack::tcp_listen`] with the deterministic test generator.
    #[cfg(feature = "test-rng")]
    pub fn tcp_listen_with_test_rng(
        &mut self,
        h: usize,
        port: u16,
        rng: &mut littlecore_rng::test::DeterministicRng,
    ) -> Result<(), StackError> {
        let s = self.tcp.get_mut(h).ok_or(StackError::BadHandle)?;
        s.listen_with_test_rng(Endpoint::new(Ipv4Addr::UNSPECIFIED, port), rng)
            .map_err(StackError::Tcp)
    }

    /// [`Stack::dns_query`] with the deterministic test generator.
    #[cfg(feature = "test-rng")]
    pub fn dns_query_with_test_rng(
        &mut self,
        name: &str,
        rng: &mut littlecore_rng::test::DeterministicRng,
    ) -> Result<(), StackError> {
        self.dns
            .start_with_test_rng(name, rng)
            .map_err(StackError::Dns)
    }

    // -------------------------------------------------------------- ingress

    /// Process one received Ethernet frame. Returns the length of a reply
    /// frame written to `tx` (ARP reply, ICMP echo reply, TCP reset).
    pub fn receive(&mut self, now: Instant, frame: &[u8], tx: &mut [u8]) -> Option<usize> {
        match self.iface.ingress(now, frame, tx) {
            Ingress::Reply(n) => Some(n),
            Ingress::Udp(u) => {
                self.receive_udp(now, u.src, u.dst, u.payload);
                None
            }
            Ingress::Tcp(t) => self.receive_tcp(now, t.src, t.dst, t.segment, tx),
            Ingress::Handled | Ingress::Dropped(_) => None,
        }
    }

    fn apply_dhcp(&mut self, ev: Option<DhcpEvent>) {
        match ev {
            Some(DhcpEvent::Bound) => {
                if let Some(l) = self.dhcp.lease().copied() {
                    if self.iface.cidr() != Some(l.cidr) {
                        // Address changed: connections bound to the old one die.
                        for s in &mut self.tcp {
                            if s.is_active()
                                && s.local().addr != l.cidr.addr
                                && !s.local().addr.is_unspecified()
                            {
                                s.abort();
                            }
                        }
                    }
                    self.iface.set_address(Some(l.cidr), l.router);
                    self.set_servers(l.dns_servers());
                }
            }
            Some(DhcpEvent::Lost) => {
                self.iface.set_address(None, None);
                self.server_count = 0;
                for s in &mut self.tcp {
                    if s.is_active() {
                        s.abort();
                    }
                }
            }
            None => {}
        }
    }

    fn receive_udp(&mut self, now: Instant, src: Endpoint, dst: Endpoint, payload: &[u8]) {
        if dst.port == CLIENT_PORT && src.port == SERVER_PORT {
            if self.use_dhcp {
                let ev = self.dhcp.process(now, &self.cfg.dhcp, payload);
                self.apply_dhcp(ev);
            }
            return;
        }
        let ours = self.iface.cidr().map(|c| c.addr);
        if ours.is_none() {
            return; // only DHCP before configuration
        }
        if ours == Some(dst.addr) && self.dns.local_port() == Some(dst.port) {
            self.dns.accept(now, &self.cfg.dns, src, dst.port, payload);
            return;
        }
        if let Some(s) = self
            .udp
            .iter_mut()
            .find(|s| s.port() != 0 && s.port() == dst.port)
        {
            let _ = s.deliver(src, payload);
        }
    }

    fn receive_tcp(
        &mut self,
        now: Instant,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        seg: &[u8],
        tx: &mut [u8],
    ) -> Option<usize> {
        let (repr, payload) = littlecore_tcp::segment::parse(src, dst, seg).ok()?;
        let cfg = self.cfg.tcp;
        let exact = self
            .tcp
            .iter()
            .position(|s| s.state() != littlecore_tcp::State::Listen && s.accepts(src, dst, &repr));
        let idx = exact.or_else(|| self.tcp.iter().position(|s| s.accepts(src, dst, &repr)));
        let reply = match idx.and_then(|i| self.tcp.get_mut(i)) {
            Some(s) => s.process(now, &cfg, src, dst, &repr, payload),
            None => littlecore_tcp::reset_for(&repr, payload.len()),
        }?;
        let mac = match self.iface.route(now, src, tx) {
            Ok(m) => m,
            Err(RouteError::ArpRequest(n)) => return Some(n),
            Err(_) => return None,
        };
        let n = littlecore_tcp::segment::emit(&reply, dst, src, tx.get_mut(L4_OFFSET..)?, 0).ok()?;
        self.iface.finish_ipv4(tx, mac, dst, src, PROTO_TCP, n).ok()
    }

    // --------------------------------------------------------------- egress

    /// Produce at most one frame into `tx`; call until `None`.
    pub fn transmit<R: QualifiedRng>(
        &mut self,
        now: Instant,
        rng: &mut R,
        tx: &mut [u8],
    ) -> Option<usize> {
        if self.use_dhcp {
            let ev = self.dhcp.poll(now, rng);
            self.apply_dhcp(ev);
        }
        self.transmit_inner(now, tx)
    }

    /// [`Stack::transmit`] with the deterministic test generator.
    #[cfg(feature = "test-rng")]
    pub fn transmit_with_test_rng(
        &mut self,
        now: Instant,
        rng: &mut littlecore_rng::test::DeterministicRng,
        tx: &mut [u8],
    ) -> Option<usize> {
        if self.use_dhcp {
            let ev = self.dhcp.poll_with_test_rng(now, rng);
            self.apply_dhcp(ev);
        }
        self.transmit_inner(now, tx)
    }

    fn route(&mut self, now: Instant, dst: Ipv4Addr, tx: &mut [u8]) -> Result<Mac, Option<usize>> {
        match self.iface.route(now, dst, tx) {
            Ok(m) => Ok(m),
            Err(RouteError::ArpRequest(n)) => Err(Some(n)),
            Err(_) => Err(None),
        }
    }

    fn transmit_inner(&mut self, now: Instant, tx: &mut [u8]) -> Option<usize> {
        if self.use_dhcp
            && let Some(r) = self.dhcp.transmit_due(now)
        {
            match self.route(now, r.dst, tx) {
                Ok(mac) => {
                    let out = tx.get_mut(UDP_PAYLOAD_OFFSET..)?;
                    if let Some(n) = self.dhcp.transmit(now, &self.cfg.dhcp, out) {
                        let src = Endpoint::new(r.src, CLIENT_PORT);
                        return self
                            .iface
                            .finish_udp(tx, mac, src, Endpoint::new(r.dst, SERVER_PORT), n)
                            .ok();
                    }
                }
                Err(Some(n)) => return Some(n),
                Err(None) => {}
            }
        }
        if let Some(server) = self.dns.poll(
            now,
            &self.cfg.dns,
            self.servers
                .get(..usize::from(self.server_count))
                .unwrap_or(&[]),
        ) {
            match self.route(now, server, tx) {
                Ok(mac) => {
                    let servers = self
                        .servers
                        .get(..usize::from(self.server_count))
                        .unwrap_or(&[]);
                    let out = tx.get_mut(UDP_PAYLOAD_OFFSET..)?;
                    if let Some((port, dst, n)) =
                        self.dns.transmit(now, &self.cfg.dns, servers, out)
                    {
                        let src = Endpoint::new(self.iface.src_addr(), port);
                        return self.iface.finish_udp(tx, mac, src, dst, n).ok();
                    }
                }
                Err(Some(n)) => return Some(n),
                Err(None) => {}
            }
        }
        for i in 0..UDP {
            let Some((dst, len)) = self
                .udp
                .get(i)
                .and_then(|s| s.pending_tx())
                .map(|(d, p)| (d, p.len()))
            else {
                continue;
            };
            if self.iface.cidr().is_none() {
                continue;
            }
            match self.route(now, dst.addr, tx) {
                Ok(mac) => {
                    let s = self.udp.get_mut(i)?;
                    let (_, data) = s.pending_tx()?;
                    let end = UDP_PAYLOAD_OFFSET.checked_add(len)?;
                    let out = tx.get_mut(UDP_PAYLOAD_OFFSET..end);
                    let Some(out) = out else {
                        s.sent(); // does not fit the frame: drop
                        continue;
                    };
                    littlecore_wire::copy(out, data);
                    let src = Endpoint::new(self.iface.src_addr(), s.port());
                    s.sent();
                    return self.iface.finish_udp(tx, mac, src, dst, len).ok();
                }
                Err(Some(n)) => return Some(n),
                Err(None) => {
                    if let Some(s) = self.udp.get_mut(i) {
                        s.sent(); // unroutable: drop
                    }
                }
            }
        }
        let cfg = self.cfg.tcp;
        for k in 0..TCP {
            let i = usize::from(self.rr)
                .saturating_add(k)
                .checked_rem(TCP)
                .unwrap_or(0);
            let due = match self.tcp.get(i).map(|s| s.poll_at(&cfg)) {
                Some(PollAt::Now) => true,
                Some(PollAt::At(t)) => now.reached(t),
                _ => false,
            };
            if !due {
                continue;
            }
            let remote = self.tcp.get(i)?.remote().addr;
            let mac = match self.route(now, remote, tx) {
                Ok(m) => m,
                Err(Some(n)) => return Some(n),
                Err(None) => {
                    // Unroutable: let timers run (the connection times out).
                    let mut scratch = [0u8; 64];
                    let _ = self.tcp.get_mut(i)?.dispatch(now, &cfg, &mut scratch);
                    continue;
                }
            };
            let s = self.tcp.get_mut(i)?;
            let (src, dst) = (s.local().addr, s.remote().addr);
            if let Some(n) = s.dispatch(now, &cfg, tx.get_mut(L4_OFFSET..)?) {
                self.rr = i.saturating_add(1).checked_rem(TCP).unwrap_or(0) as u8;
                return self.iface.finish_ipv4(tx, mac, src, dst, PROTO_TCP, n).ok();
            }
        }
        None
    }

    /// When [`Stack::transmit`] should next be called (`now` if
    /// immediately).
    pub fn poll_at(&self, now: Instant) -> Option<Instant> {
        let mut t = if self.use_dhcp {
            self.dhcp.poll_at()
        } else {
            None
        };
        if self.dns.is_pending() {
            t = Instant::min_opt(t, Some(self.dns.poll_at().unwrap_or(now)));
        }
        if self.udp.iter().any(|s| s.pending_tx().is_some()) {
            t = Some(now);
        }
        for s in &self.tcp {
            t = match s.poll_at(&self.cfg.tcp) {
                PollAt::Now => Some(now),
                PollAt::At(x) => Instant::min_opt(t, Some(x)),
                PollAt::Idle => t,
            };
        }
        t
    }
}

#[cfg(all(test, feature = "test-rng"))]
mod tests;
