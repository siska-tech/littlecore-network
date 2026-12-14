//! SNTP client state machine (one synchronization round at a time).

use littlecore_rng::{QualifiedRng, Randomness};
use littlecore_net::{Endpoint, Instant, Ipv4Addr};

use crate::SntpError;
use crate::packet::{self, NTP_PORT, PACKET_LEN, Packet};

/// Attempts per round (and random nonce/port pairs drawn at start).
pub const MAX_ATTEMPTS: usize = 8;
/// Servers considered per round (exclusion mask width).
pub const MAX_SERVERS: usize = 8;

/// Round and acceptance parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SntpConfig {
    /// Wait for a response per attempt (ms).
    pub timeout_ms: u32,
    /// Attempts per round, rotating over the servers (1..=[`MAX_ATTEMPTS`]).
    pub attempts: u8,
    /// Reject samples whose network round trip exceeds this (ms).
    pub max_round_trip_ms: u32,
    /// Reject servers whose root distance (root delay / 2 + root
    /// dispersion) exceeds this (ms; RFC 5905 MAXDIST is 1.5 s).
    pub max_root_distance_ms: u32,
    /// A sample farther than this from the running estimate is a step and
    /// needs [`SntpConfig::step_confirm`] agreeing samples (ms).
    pub max_step_ms: u32,
    /// Agreeing samples, from distinct servers, needed for the first
    /// synchronization (1 = trust one server).
    pub initial_confirm: u8,
    /// Agreeing samples, from distinct servers, needed to accept a step.
    pub step_confirm: u8,
    /// Two samples agree when they differ by at most this plus their error
    /// bounds (ms).
    pub agree_ms: u32,
    /// Times before this (Unix seconds, e.g. the firmware build time) are
    /// impossible; it also selects the NTP era. Times 2^31 s or more after it
    /// are rejected.
    pub floor_unix_s: i64,
    /// The estimate expires this long after the sample (ms; must stay below
    /// 2^31 ms so the wrapping clock is unambiguous).
    pub max_age_ms: u32,
    /// Local oscillator tolerance for the growing error bound (ppm).
    pub drift_ppm: u32,
    /// Server UDP port (123).
    pub server_port: u16,
}

impl Default for SntpConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 2_000,
            attempts: 4,
            max_round_trip_ms: 2_000,
            max_root_distance_ms: 1_500,
            max_step_ms: 60_000,
            initial_confirm: 1,
            step_confirm: 2,
            agree_ms: 1_000,
            floor_unix_s: 1_767_225_600, // 2026-01-01
            max_age_ms: 24 * 3_600 * 1_000,
            drift_ppm: 200,
            server_port: NTP_PORT,
        }
    }
}

/// Why a matching (nonce-correct) response was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reject {
    /// Not mode 4 (server).
    Mode,
    /// Version other than 3 or 4.
    Version,
    /// Leap indicator 3 or stratum 16 or more.
    Unsynchronized,
    /// Zero, or receive after transmit, or processing longer than the
    /// round trip.
    Timestamps,
    /// Round trip above the limit.
    RoundTrip,
    /// Root distance above the limit.
    RootDistance,
    /// Before the floor or too far after it.
    Range,
}

/// Outcome of offering a datagram to [`SntpClient::accept`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Accept {
    /// Not for the current attempt (wrong source, port or nonce, stale,
    /// duplicate): no state changed.
    Ignored,
    /// Matched but invalid; the next attempt is due now.
    Rejected(Reject),
    /// Kiss-o'-death (stratum 0) with this code; the server is not used
    /// again this round and the next attempt is due now.
    Kiss([u8; 4]),
    /// Valid sample, waiting for confirmation by another server; the next
    /// attempt is due now.
    Sample(Estimate),
    /// Round finished: the clock is set to this estimate.
    Synchronized(Estimate),
}

/// Unauthenticated time estimate: the Unix time (ms) at local instant
/// `at`, with an error bound.
///
/// SNTP is not authenticated: an on-path attacker can choose this value.
/// It is deliberately not convertible to the trusted time type of TinyTLS; see
/// [`Estimate::corroborated_by`] and the crate documentation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Estimate {
    /// Unix milliseconds at `at` (from an unauthenticated source).
    pub unauthenticated_unix_ms: i64,
    /// Local instant of the estimate.
    pub at: Instant,
    /// Error bound at `at` (ms): half the round trip plus root distance.
    pub error_ms: u32,
}

impl Estimate {
    /// The estimate carried forward to `now`.
    pub fn unauthenticated_unix_ms_at(&self, now: Instant) -> i64 {
        self.unauthenticated_unix_ms.saturating_add(i64::from(now.since(self.at)))
    }

    /// Error bound at `now`, growing with the local oscillator tolerance.
    pub fn error_ms_at(&self, now: Instant, drift_ppm: u32) -> u32 {
        let drift = u64::from(now.since(self.at)).saturating_mul(u64::from(drift_ppm)) / 1_000_000;
        self.error_ms.saturating_add(u32::try_from(drift).unwrap_or(u32::MAX))
    }

    /// Unix seconds at `now`, only if they lie within `tolerance_s` of a
    /// reference time the caller already trusts (for example an RTC set at
    /// provisioning). This narrows a trusted but coarse clock; it never
    /// makes SNTP alone a trusted source.
    pub fn corroborated_by(&self, now: Instant, trusted_reference_unix_s: i64, tolerance_s: u32) -> Option<i64> {
        let t = self.unauthenticated_unix_ms_at(now).div_euclid(1000);
        (t.abs_diff(trusted_reference_unix_s) <= u64::from(tolerance_s)).then_some(t)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Idle,
    Pending,
    Done,
    Failed(SntpError),
}

#[derive(Clone, Copy, Debug, Default)]
struct Slot {
    nonce: u64,
    port: u16,
    used: bool,
}

#[derive(Clone, Copy, Debug)]
struct Candidate {
    sample: Estimate,
    count: u8,
    servers: u8,
}

/// SNTPv4 client.
///
/// A round is started with [`SntpClient::start`], which draws a fresh
/// random source port and transmit-timestamp nonce for every attempt. The
/// caller then loops: [`SntpClient::transmit`] when [`SntpClient::poll_at`]
/// is reached, and [`SntpClient::accept`] for each datagram received on
/// [`SntpClient::local_port`].
#[derive(Clone, Debug)]
pub struct SntpClient {
    phase: Phase,
    slots: [Slot; MAX_ATTEMPTS],
    attempt: u8,
    deadline: Instant,
    sent_at: Instant,
    server: Ipv4Addr,
    server_idx: u8,
    excluded: u8,
    last_kiss: Option<[u8; 4]>,
    candidate: Option<Candidate>,
    clock: Option<Estimate>,
}

impl Default for SntpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl SntpClient {
    /// Idle client without a clock.
    pub const fn new() -> Self {
        Self {
            phase: Phase::Idle,
            slots: [Slot { nonce: 0, port: 0, used: false }; MAX_ATTEMPTS],
            attempt: 0,
            deadline: Instant(0),
            sent_at: Instant(0),
            server: Ipv4Addr::UNSPECIFIED,
            server_idx: 0,
            excluded: 0,
            last_kiss: None,
            candidate: None,
            clock: None,
        }
    }

    /// Start a round. Draws every attempt's nonce and source port now.
    pub fn start<R: QualifiedRng>(&mut self, rng: &mut R) -> Result<(), SntpError> {
        self.begin(rng)
    }

    /// [`SntpClient::start`] with the deterministic test generator.
    #[cfg(feature = "test-rng")]
    pub fn start_with_test_rng(&mut self, rng: &mut littlecore_rng::test::DeterministicRng) -> Result<(), SntpError> {
        self.begin(rng)
    }

    fn begin<R: Randomness>(&mut self, rng: &mut R) -> Result<(), SntpError> {
        if self.phase == Phase::Pending {
            return Err(SntpError::InvalidState);
        }
        let mut raw = [0u8; MAX_ATTEMPTS * 10];
        if rng.try_fill(&mut raw).is_err() {
            self.phase = Phase::Failed(SntpError::Rng);
            return Err(SntpError::Rng);
        }
        for (slot, r) in self.slots.iter_mut().zip(raw.as_chunks::<10>().0) {
            let [n0, n1, n2, n3, n4, n5, n6, n7, p0, p1] = *r;
            let n = [n0, n1, n2, n3, n4, n5, n6, n7];
            let p = [p0, p1];
            // A zero transmit timestamp means "none" to servers.
            *slot = Slot { nonce: u64::from_be_bytes(n).max(1), port: 49_152 | (u16::from_be_bytes(p) & 0x3fff), used: false };
        }
        raw.fill(0);
        self.phase = Phase::Pending;
        self.attempt = 0;
        self.excluded = 0;
        self.last_kiss = None;
        self.candidate = None;
        Ok(())
    }

    /// Abandon the round (the clock is kept).
    pub fn cancel(&mut self) {
        if self.phase == Phase::Pending {
            self.phase = Phase::Idle;
        }
    }

    /// True while a round runs.
    pub fn is_pending(&self) -> bool {
        self.phase == Phase::Pending
    }

    /// Source port of the current attempt (bind the UDP socket to it).
    pub fn local_port(&self) -> Option<u16> {
        let i = usize::from(self.attempt).checked_sub(1)?;
        (self.phase == Phase::Pending).then(|| self.slots.get(i).map(|s| s.port)).flatten()
    }

    /// Next deadline while a round runs (`None` right after [`SntpClient::start`]:
    /// the first attempt is due immediately).
    pub fn poll_at(&self) -> Option<Instant> {
        (self.phase == Phase::Pending && self.attempt > 0).then_some(self.deadline)
    }

    /// Result of the last round: `Ok(None)` while idle or pending.
    pub fn result(&self) -> Result<Option<Estimate>, SntpError> {
        match self.phase {
            Phase::Done => Ok(self.clock),
            Phase::Failed(e) => Err(e),
            _ => Ok(None),
        }
    }

    /// The current estimate, unless it is older than `cfg.max_age_ms`.
    pub fn estimate(&self, now: Instant, cfg: &SntpConfig) -> Option<Estimate> {
        self.clock.filter(|c| now.since(c.at) <= cfg.max_age_ms.min(i32::MAX as u32) && !now.is_before(c.at))
    }

    /// Forget the clock (for example after a suspected attack).
    pub fn forget(&mut self) {
        self.clock = None;
        self.candidate = None;
    }

    fn fail(&mut self) {
        let e = if self.candidate.is_some() {
            SntpError::StepUnconfirmed
        } else if let Some(k) = self.last_kiss {
            SntpError::KissOfDeath(k)
        } else {
            SntpError::TimedOut
        };
        self.candidate = None;
        self.phase = Phase::Failed(e);
    }

    /// Advance timers. Returns the server index the next attempt goes to if
    /// one is due now (then call [`SntpClient::transmit`]).
    pub fn poll(&mut self, now: Instant, cfg: &SntpConfig, servers: &[Ipv4Addr]) -> Option<usize> {
        if self.phase != Phase::Pending {
            return None;
        }
        let n = servers.len().min(MAX_SERVERS);
        if n == 0 {
            self.phase = Phase::Failed(SntpError::NoServer);
            return None;
        }
        if self.attempt > 0 && !now.reached(self.deadline) {
            return None;
        }
        let limit = cfg.attempts.clamp(1, MAX_ATTEMPTS as u8);
        if self.attempt >= limit {
            self.fail();
            return None;
        }
        // Rotate from the attempt number, skipping excluded servers.
        let base = usize::from(self.attempt);
        let pick = (0..n).map(|k| base.wrapping_add(k).checked_rem(n).unwrap_or(0)).find(|&i| self.excluded & (1u8 << (i & 7)) == 0);
        match pick {
            Some(i) if servers.get(i).is_some_and(|s| s.is_unicast()) => Some(i),
            Some(_) => {
                // Unusable address: consume the attempt.
                self.attempt = self.attempt.saturating_add(1);
                self.deadline = now;
                None
            }
            None => {
                self.fail();
                None
            }
        }
    }

    /// Write the due attempt's request into `out`. Returns the source
    /// port, destination and length.
    pub fn transmit(&mut self, now: Instant, cfg: &SntpConfig, servers: &[Ipv4Addr], out: &mut [u8]) -> Option<(u16, Endpoint, usize)> {
        let idx = self.poll(now, cfg, servers)?;
        let server = *servers.get(idx)?;
        let slot = *self.slots.get(usize::from(self.attempt))?;
        let len = packet::write_request(out, slot.nonce)?;
        self.attempt = self.attempt.saturating_add(1);
        self.server = server;
        self.server_idx = u8::try_from(idx).unwrap_or(0);
        self.sent_at = now;
        self.deadline = now.add_ms(cfg.timeout_ms);
        Some((slot.port, Endpoint::new(server, cfg.server_port), len))
    }

    fn next_now(&mut self, now: Instant) {
        self.deadline = now;
    }

    /// Offer a UDP datagram received on [`SntpClient::local_port`].
    pub fn accept(&mut self, now: Instant, cfg: &SntpConfig, src: Endpoint, dst_port: u16, msg: &[u8]) -> Accept {
        if self.phase != Phase::Pending || self.attempt == 0 {
            return Accept::Ignored;
        }
        let i = usize::from(self.attempt).saturating_sub(1);
        let Some(slot) = self.slots.get(i).copied() else { return Accept::Ignored };
        if slot.used || dst_port != slot.port || src != Endpoint::new(self.server, cfg.server_port) {
            return Accept::Ignored;
        }
        let Some(p) = Packet::parse(msg) else { return Accept::Ignored };
        // The nonce is the only proof that this answers our request.
        if p.origin != slot.nonce {
            return Accept::Ignored;
        }
        if let Some(s) = self.slots.get_mut(i) {
            s.used = true;
        }
        match self.sample(now, cfg, &p) {
            Ok(sample) => self.consider(now, cfg, sample),
            Err(Some(r)) => {
                self.next_now(now);
                Accept::Rejected(r)
            }
            Err(None) => {
                self.excluded |= 1u8 << (self.server_idx & 7);
                self.last_kiss = Some(p.reference_id);
                self.next_now(now);
                Accept::Kiss(p.reference_id)
            }
        }
    }

    /// Validate and turn a packet into an estimate (`Err(None)`: kiss).
    fn sample(&self, now: Instant, cfg: &SntpConfig, p: &Packet) -> Result<Estimate, Option<Reject>> {
        if p.mode != 4 {
            return Err(Some(Reject::Mode));
        }
        if !matches!(p.version, 3 | 4) {
            return Err(Some(Reject::Version));
        }
        if p.stratum == 0 {
            return Err(None);
        }
        if p.leap == 3 || p.stratum >= 16 {
            return Err(Some(Reject::Unsynchronized));
        }
        if p.receive == 0 || p.transmit == 0 {
            return Err(Some(Reject::Timestamps));
        }
        let processing = packet::diff_ms(p.receive, p.transmit);
        let elapsed = i64::from(now.since(self.sent_at));
        let rtt = elapsed.checked_sub(processing).filter(|_| processing >= 0).ok_or(Some(Reject::Timestamps))?;
        if rtt < 0 {
            return Err(Some(Reject::Timestamps));
        }
        if rtt > i64::from(cfg.max_round_trip_ms) {
            return Err(Some(Reject::RoundTrip));
        }
        let distance = (packet::short_ms(p.root_delay) / 2).saturating_add(packet::short_ms(p.root_dispersion));
        if distance > cfg.max_root_distance_ms {
            return Err(Some(Reject::RootDistance));
        }
        let t3 = packet::to_unix_ms(p.transmit, cfg.floor_unix_s).ok_or(Some(Reject::Range))?;
        let limit = cfg.floor_unix_s.saturating_add(1 << 31).saturating_mul(1000);
        if t3 >= limit {
            return Err(Some(Reject::Range));
        }
        let half = rtt.saturating_add(1) / 2;
        Ok(Estimate {
            unauthenticated_unix_ms: t3.saturating_add(half),
            at: now,
            error_ms: u32::try_from(half).unwrap_or(u32::MAX).saturating_add(distance).saturating_add(1),
        })
    }

    fn agree(a: &Estimate, b: &Estimate, now: Instant, cfg: &SntpConfig) -> bool {
        let gap = a.unauthenticated_unix_ms_at(now).abs_diff(b.unauthenticated_unix_ms_at(now));
        let slack = u64::from(cfg.agree_ms).saturating_add(u64::from(a.error_ms_at(now, cfg.drift_ppm))).saturating_add(u64::from(b.error_ms_at(now, cfg.drift_ppm)));
        gap <= slack
    }

    fn consider(&mut self, now: Instant, cfg: &SntpConfig, sample: Estimate) -> Accept {
        let needed = match self.estimate(now, cfg) {
            Some(clock) => {
                let gap = clock.unauthenticated_unix_ms_at(now).abs_diff(sample.unauthenticated_unix_ms);
                let slack = u64::from(cfg.max_step_ms).saturating_add(u64::from(clock.error_ms_at(now, cfg.drift_ppm))).saturating_add(u64::from(sample.error_ms));
                if gap <= slack { 1 } else { cfg.step_confirm.max(1) }
            }
            None => cfg.initial_confirm.max(1),
        };
        let bit = 1u8 << (self.server_idx & 7);
        let (count, best) = match self.candidate {
            Some(c) if Self::agree(&c.sample, &sample, now, cfg) => {
                if c.servers & bit != 0 {
                    // Same server again: no independent confirmation.
                    (c.count, c)
                } else {
                    let best = if sample.error_ms < c.sample.error_ms_at(now, cfg.drift_ppm) { sample } else { c.sample };
                    let n = c.count.saturating_add(1);
                    (n, Candidate { sample: best, count: n, servers: c.servers | bit })
                }
            }
            _ => (1, Candidate { sample, count: 1, servers: bit }),
        };
        if count >= needed {
            self.clock = Some(best.sample);
            self.candidate = None;
            self.phase = Phase::Done;
            Accept::Synchronized(best.sample)
        } else {
            self.candidate = Some(best);
            self.next_now(now);
            Accept::Sample(sample)
        }
    }

    /// Length of a request datagram.
    pub const fn request_len() -> usize {
        PACKET_LEN
    }
}
