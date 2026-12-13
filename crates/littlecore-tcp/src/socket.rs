//! The TCP connection state machine (RFC 9293 §3.10) over caller-owned
//! buffers.
//!
//! Data ownership: bytes the application writes are copied once into the
//! transmit ring and stay there — that region *is* the retransmission
//! buffer — until they are acknowledged; every (re)transmission copies them
//! from the ring into the caller's frame. Received payload is copied once
//! from the frame into the receive ring, at its sequence offset (so
//! out-of-order data needs no second buffer), and read by the application
//! with [`TcpSocket::recv_slice`] or in place with [`TcpSocket::recv_with`].

use crate::assembler::Assembler;
use crate::ring::Ring;
use crate::segment::{self, ACK, DEFAULT_MSS, FIN, PSH, RST, SYN, TcpRepr};
use crate::seq::SeqNum;
use crate::{CloseReason, TcpConfig, TcpError};
use littlecore_rng::{QualifiedRng, Randomness};
use littlecore_net::io::{IoError, NbStream};
use littlecore_net::{Endpoint, Instant, Ipv4Addr};

/// Connection state (RFC 9293 §3.3.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// No connection.
    Closed,
    /// Waiting for a SYN.
    Listen,
    /// SYN sent.
    SynSent,
    /// SYN received, SYN-ACK sent.
    SynReceived,
    /// Open.
    Established,
    /// We closed; FIN queued or sent.
    FinWait1,
    /// Our FIN acknowledged; waiting for the peer's.
    FinWait2,
    /// Peer closed; we may still send.
    CloseWait,
    /// Both closed simultaneously.
    Closing,
    /// Peer closed, then we closed; waiting for the ACK of our FIN.
    LastAck,
    /// Waiting out old duplicates.
    TimeWait,
}

/// What [`TcpSocket::poll_at`] reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PollAt {
    /// Something can be sent now.
    Now,
    /// A timer fires at this instant.
    At(Instant),
    /// Nothing to do until a segment arrives or the application acts.
    Idle,
}

const F_ACK_NOW: u16 = 1 << 0;
const F_FIN_QUEUED: u16 = 1 << 1;
const F_FIN_SENT: u16 = 1 << 2;
const F_TIMER: u16 = 1 << 3;
const F_RTT: u16 = 1 << 4;
const F_RECOVERY: u16 = 1 << 5;
const F_RST_PENDING: u16 = 1 << 6;
const F_PASSIVE: u16 = 1 << 7;
const F_RETX_ONE: u16 = 1 << 8;
const F_PROBE: u16 = 1 << 9;
const F_PEER_FIN: u16 = 1 << 10;

/// One TCP connection endpoint. `OOO` is the number of out-of-order ranges
/// the receiver tracks (0 disables out-of-order buffering).
#[derive(Debug)]
pub struct TcpSocket<'a, const OOO: usize = 2> {
    rx: Ring<'a>,
    tx: Ring<'a>,
    ooo: Assembler<OOO>,
    local: Endpoint,
    remote: Endpoint,
    state: State,
    flags: u16,
    retries: u8,
    dupacks: u8,
    reason: Option<CloseReason>,
    snd_una: SeqNum,
    snd_nxt: SeqNum,
    snd_max: SeqNum,
    snd_wl1: SeqNum,
    snd_wl2: SeqNum,
    recover: SeqNum,
    rcv_nxt: SeqNum,
    rcv_adv: SeqNum,
    rtt_seq: SeqNum,
    rtt_start: Instant,
    timer: Instant,
    srtt8: u32,
    rttvar4: u32,
    rto: u32,
    snd_wnd: u16,
    max_snd_wnd: u16,
    rmss: u16,
    cwnd: u16,
    ssthresh: u16,
}

#[inline]
fn u32_of(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[inline]
fn u16_of(n: u32) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

impl<'a, const OOO: usize> TcpSocket<'a, OOO> {
    /// Closed socket over caller-owned receive and transmit buffers (each
    /// used up to 65 535 bytes; the receive capacity is the largest window
    /// advertised, the transmit capacity bounds unacknowledged data).
    pub fn new(rx: &'a mut [u8], tx: &'a mut [u8]) -> Self {
        Self {
            rx: Ring::new(rx),
            tx: Ring::new(tx),
            ooo: Assembler::new(),
            local: Endpoint::default(),
            remote: Endpoint::default(),
            state: State::Closed,
            flags: 0,
            retries: 0,
            dupacks: 0,
            reason: None,
            snd_una: SeqNum(0),
            snd_nxt: SeqNum(0),
            snd_max: SeqNum(0),
            snd_wl1: SeqNum(0),
            snd_wl2: SeqNum(0),
            recover: SeqNum(0),
            rcv_nxt: SeqNum(0),
            rcv_adv: SeqNum(0),
            rtt_seq: SeqNum(0),
            rtt_start: Instant(0),
            timer: Instant(0),
            srtt8: 0,
            rttvar4: 0,
            rto: 0,
            snd_wnd: 0,
            max_snd_wnd: 0,
            rmss: DEFAULT_MSS,
            cwnd: 0,
            ssthresh: u16::MAX,
        }
    }

    // ------------------------------------------------------------ queries

    /// Current state.
    pub const fn state(&self) -> State {
        self.state
    }
    /// Local endpoint.
    pub const fn local(&self) -> Endpoint {
        self.local
    }
    /// Remote endpoint.
    pub const fn remote(&self) -> Endpoint {
        self.remote
    }
    /// Why the connection last ended (cleared by the next open).
    pub const fn close_reason(&self) -> Option<CloseReason> {
        self.reason
    }
    /// Current retransmission timeout (ms).
    pub const fn rto_ms(&self) -> u32 {
        self.rto
    }
    /// Congestion window (bytes).
    pub const fn cwnd(&self) -> u16 {
        self.cwnd
    }
    /// Bytes waiting to be read.
    pub fn recv_queue(&self) -> usize {
        self.rx.len()
    }
    /// Bytes queued for sending, including unacknowledged ones.
    pub fn send_queue(&self) -> usize {
        self.tx.len()
    }
    /// Free space in the transmit ring.
    pub fn send_capacity(&self) -> usize {
        self.tx.free()
    }
    /// True unless closed (including TIME-WAIT, which still holds the
    /// four-tuple).
    pub fn is_active(&self) -> bool {
        self.state != State::Closed || self.flags & F_RST_PENDING != 0
    }
    /// True once the handshake completed and the send side is open.
    pub fn may_send(&self) -> bool {
        matches!(self.state, State::Established | State::CloseWait)
            && self.flags & F_FIN_QUEUED == 0
    }
    /// True while data can still arrive or is buffered.
    pub fn may_recv(&self) -> bool {
        self.rx.len() > 0
            || matches!(
                self.state,
                State::Established
                    | State::FinWait1
                    | State::FinWait2
                    | State::SynSent
                    | State::SynReceived
            )
    }

    /// Does this (listening or connected) socket take the segment?
    pub fn accepts(&self, src: Ipv4Addr, dst: Ipv4Addr, seg: &TcpRepr) -> bool {
        match self.state {
            State::Closed => false,
            State::Listen => {
                seg.dst_port == self.local.port
                    && (self.local.addr.is_unspecified() || self.local.addr == dst)
            }
            _ => {
                self.local == Endpoint::new(dst, seg.dst_port)
                    && self.remote == Endpoint::new(src, seg.src_port)
            }
        }
    }

    // ------------------------------------------------------------ opening

    fn reset_tcb(&mut self) {
        self.rx.clear();
        self.tx.clear();
        self.ooo.clear();
        self.flags = 0;
        self.retries = 0;
        self.dupacks = 0;
        self.reason = None;
        self.srtt8 = 0;
        self.rttvar4 = 0;
        self.snd_wnd = 0;
        self.max_snd_wnd = 0;
        self.rmss = DEFAULT_MSS;
        self.cwnd = 0;
        self.ssthresh = u16::MAX;
    }

    fn set_iss(&mut self, iss: u32) {
        let s = SeqNum(iss);
        self.snd_una = s;
        self.snd_nxt = s;
        self.snd_max = s;
        self.recover = s;
    }

    fn draw_u32<R: Randomness + ?Sized>(rng: &mut R) -> Result<u32, TcpError> {
        let mut b = [0u8; 4];
        rng.try_fill(&mut b).map_err(|_| TcpError::Rng)?;
        Ok(u32::from_be_bytes(b))
    }

    fn open_active(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        local: Endpoint,
        remote: Endpoint,
        iss: u32,
    ) -> Result<(), TcpError> {
        if self.is_active() {
            return Err(TcpError::InvalidState);
        }
        if local.port == 0
            || remote.port == 0
            || !remote.addr.is_unicast()
            || !local.addr.is_unicast()
        {
            return Err(TcpError::InvalidEndpoint);
        }
        self.reset_tcb();
        self.local = local;
        self.remote = remote;
        self.set_iss(iss);
        self.rto = cfg.rto_initial_ms;
        self.state = State::SynSent;
        self.timer = now;
        Ok(())
    }

    fn open_passive(&mut self, local: Endpoint, iss: u32) -> Result<(), TcpError> {
        if self.is_active() {
            return Err(TcpError::InvalidState);
        }
        if local.port == 0 {
            return Err(TcpError::InvalidEndpoint);
        }
        self.reset_tcb();
        self.local = local;
        self.remote = Endpoint::default();
        // The ISS for the connection this listener will accept is drawn now,
        // so segment processing never needs randomness.
        self.set_iss(iss);
        self.state = State::Listen;
        Ok(())
    }

    /// Active open. The ISN is drawn from qualified randomness (RFC 9293
    /// §3.4.1 / RFC 6528 intent: unpredictable to off-path attackers).
    pub fn connect<R: QualifiedRng>(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        local: Endpoint,
        remote: Endpoint,
        rng: &mut R,
    ) -> Result<(), TcpError> {
        let iss = Self::draw_u32(rng)?;
        self.open_active(now, cfg, local, remote, iss)
    }

    /// Passive open on `local` (address may be unspecified). Accepts one
    /// connection; listen again after it closes.
    pub fn listen<R: QualifiedRng>(
        &mut self,
        local: Endpoint,
        rng: &mut R,
    ) -> Result<(), TcpError> {
        let iss = Self::draw_u32(rng)?;
        self.open_passive(local, iss)
    }

    /// [`TcpSocket::connect`] with the deterministic test generator. Test
    /// builds only (feature `test-rng`).
    #[cfg(feature = "test-rng")]
    pub fn connect_with_test_rng(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        local: Endpoint,
        remote: Endpoint,
        rng: &mut littlecore_rng::test::DeterministicRng,
    ) -> Result<(), TcpError> {
        let iss = Self::draw_u32(rng)?;
        self.open_active(now, cfg, local, remote, iss)
    }

    /// [`TcpSocket::listen`] with the deterministic test generator.
    #[cfg(feature = "test-rng")]
    pub fn listen_with_test_rng(
        &mut self,
        local: Endpoint,
        rng: &mut littlecore_rng::test::DeterministicRng,
    ) -> Result<(), TcpError> {
        let iss = Self::draw_u32(rng)?;
        self.open_passive(local, iss)
    }

    /// Test hook: open with an explicit ISN (wraparound tests).
    #[cfg(all(test, feature = "test-rng"))]
    /// Liveness invariant (tests): a socket with unsent or unacknowledged
    /// data or FIN must never report [`PollAt::Idle`], or the driver would
    /// never call `dispatch` again.
    #[cfg(test)]
    pub(crate) fn is_live(&self, cfg: &TcpConfig) -> bool {
        let open = !matches!(self.state, State::Closed | State::Listen | State::TimeWait);
        let fin_pending = self.flags & F_FIN_QUEUED != 0 && matches!(self.state, State::FinWait1 | State::Closing | State::LastAck);
        let pending = self.tx.len() > 0 || fin_pending || self.snd_nxt != self.snd_una;
        !(open && pending && matches!(self.poll_at(cfg), PollAt::Idle))
    }

    #[cfg(test)]
    pub(crate) fn connect_with_iss(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        local: Endpoint,
        remote: Endpoint,
        iss: u32,
    ) -> Result<(), TcpError> {
        self.open_active(now, cfg, local, remote, iss)
    }

    // ------------------------------------------------------- application

    /// Queue data for sending; returns bytes accepted (0 when full).
    pub fn send_slice(&mut self, data: &[u8]) -> Result<usize, TcpError> {
        self.check_send()?;
        Ok(self.tx.push(data))
    }

    /// Write directly into the transmit ring: `f` gets the largest
    /// contiguous free region and returns how many bytes it filled.
    pub fn send_with(&mut self, f: impl FnOnce(&mut [u8]) -> usize) -> Result<usize, TcpError> {
        self.check_send()?;
        let room = self.tx.free_slice();
        let max = room.len();
        let n = f(room).min(max);
        self.tx.commit(n);
        Ok(n)
    }

    fn check_send(&self) -> Result<(), TcpError> {
        if self.flags & F_FIN_QUEUED != 0 {
            return Err(TcpError::InvalidState);
        }
        match self.state {
            State::SynSent | State::SynReceived | State::Established | State::CloseWait => Ok(()),
            State::Closed => Err(self.reason.map_or(TcpError::InvalidState, TcpError::Closed)),
            _ => Err(TcpError::InvalidState),
        }
    }

    fn check_recv(&self) -> Result<(), TcpError> {
        if self.rx.len() > 0 {
            return Ok(());
        }
        if self.flags & F_PEER_FIN != 0 {
            return Err(TcpError::Finished);
        }
        match self.state {
            State::Closed | State::Listen => {
                Err(self.reason.map_or(TcpError::InvalidState, TcpError::Closed))
            }
            _ => Ok(()),
        }
    }

    /// Read received data; returns 0 when none is buffered yet and
    /// [`TcpError::Finished`] after the peer's FIN.
    pub fn recv_slice(&mut self, out: &mut [u8]) -> Result<usize, TcpError> {
        self.check_recv()?;
        let n = self.rx.read_at(0, out);
        self.rx.consume(n);
        self.after_read();
        Ok(n)
    }

    /// Read in place: `f` gets the longest contiguous received run and
    /// returns how many bytes it consumed.
    pub fn recv_with(&mut self, f: impl FnOnce(&[u8]) -> usize) -> Result<usize, TcpError> {
        self.check_recv()?;
        let s = self.rx.front_slice();
        let n = f(s).min(s.len());
        self.rx.consume(n);
        self.after_read();
        Ok(n)
    }

    fn after_read(&mut self) {
        if self.window_update_due() {
            self.flags |= F_ACK_NOW;
        }
    }

    /// Close the sending direction after all queued data (FIN).
    pub fn close(&mut self) {
        match self.state {
            // Nothing was synchronized: drop the TCB (RFC 9293 §3.10.4). Queued
            // data is discarded, so SYN-SENT reports `Aborted`.
            State::Listen => self.terminate(CloseReason::Normal),
            State::SynSent => self.terminate(CloseReason::Aborted),
            State::SynReceived | State::Established => {
                self.flags |= F_FIN_QUEUED;
                self.state = State::FinWait1;
            }
            State::CloseWait => {
                self.flags |= F_FIN_QUEUED;
                self.state = State::LastAck;
            }
            _ => {}
        }
    }

    /// Abort: discard queues and send RST if synchronized.
    pub fn abort(&mut self) {
        let synced = !matches!(
            self.state,
            State::Closed | State::Listen | State::SynSent | State::TimeWait
        );
        self.terminate(CloseReason::Aborted);
        if synced {
            self.flags |= F_RST_PENDING;
        }
    }

    fn terminate(&mut self, why: CloseReason) {
        self.state = State::Closed;
        self.flags &= F_PEER_FIN;
        self.tx.clear();
        self.ooo.clear();
        self.reason = Some(why);
    }

    // ------------------------------------------------------------ windows

    fn rcv_wnd(&self) -> u32 {
        u32_of(self.rx.free())
    }

    fn adv_window(&self) -> u16 {
        u16_of(self.rcv_wnd())
    }

    fn window_update_due(&self) -> bool {
        if !matches!(
            self.state,
            State::Established | State::FinWait1 | State::FinWait2
        ) {
            return false;
        }
        let edge = self.rcv_nxt.add(self.rcv_wnd());
        let grow = edge.dist(self.rcv_adv);
        if self.rcv_adv.ge(edge) {
            return false;
        }
        let thresh = u32_of(self.rx.cap() / 2).min(u32::from(self.rmss)).max(1);
        grow >= thresh || self.rcv_adv == self.rcv_nxt
    }

    fn eff_mss(&self, cfg: &TcpConfig, room: usize) -> u32 {
        let room = u32_of(room.saturating_sub(segment::HEADER_LEN));
        u32::from(self.rmss.min(cfg.mss)).min(room).max(1)
    }

    fn on_established(&mut self, cfg: &TcpConfig) {
        self.state = State::Established;
        let mss = u32::from(self.rmss.min(cfg.mss));
        // RFC 5681 §3.1 initial window.
        let iw = if mss > 2190 {
            2 * mss
        } else if mss > 1095 {
            3 * mss
        } else {
            4 * mss
        };
        self.cwnd = u16_of(iw);
        self.ssthresh = u16::MAX;
    }

    // ---------------------------------------------------------------- RTT

    fn rtt_sample(&mut self, cfg: &TcpConfig, r: u32) {
        let r = r.max(1);
        if self.srtt8 == 0 {
            self.srtt8 = r.saturating_mul(8);
            self.rttvar4 = r.saturating_mul(2);
        } else {
            let srtt = self.srtt8 / 8;
            let delta = srtt.abs_diff(r);
            self.rttvar4 = self
                .rttvar4
                .saturating_sub(self.rttvar4 / 4)
                .saturating_add(delta);
            self.srtt8 = self.srtt8.saturating_sub(self.srtt8 / 8).saturating_add(r);
        }
        // Not `clamp`: it panics when a caller configures min > max. Here
        // `rto_max_ms` wins (found by the strict no-panic link).
        self.rto = (self.srtt8 / 8)
            .saturating_add(self.rttvar4.max(1))
            .max(cfg.rto_min_ms)
            .min(cfg.rto_max_ms);
    }

    fn arm(&mut self, now: Instant) {
        self.timer = now.add_ms(self.rto);
        self.flags |= F_TIMER;
    }

    // ---------------------------------------------------------- receiving

    /// Process one segment addressed to this socket (see
    /// [`TcpSocket::accepts`]). Returns a reset to transmit immediately, if
    /// RFC 9293 calls for one.
    pub fn process(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        seg: &TcpRepr,
        payload: &[u8],
    ) -> Option<TcpRepr> {
        match self.state {
            State::Closed => None,
            State::Listen => self.process_listen(now, cfg, src, dst, seg, payload),
            State::SynSent => self.process_syn_sent(now, cfg, seg, payload),
            _ => self.process_sync(now, cfg, seg, payload),
        }
    }

    fn process_listen(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        seg: &TcpRepr,
        payload: &[u8],
    ) -> Option<TcpRepr> {
        if seg.has(RST) {
            return None;
        }
        if seg.has(ACK) {
            return segment::reset_for(seg, payload.len());
        }
        if !seg.has(SYN) || !src.is_unicast() {
            return None;
        }
        self.local = Endpoint::new(dst, seg.dst_port);
        self.remote = Endpoint::new(src, seg.src_port);
        self.rcv_nxt = seg.seq.add(1);
        self.rcv_adv = self.rcv_nxt;
        self.rmss = seg.mss.unwrap_or(DEFAULT_MSS);
        self.snd_wnd = seg.window;
        self.max_snd_wnd = seg.window;
        self.snd_wl1 = seg.seq;
        self.snd_wl2 = self.snd_una;
        self.rto = cfg.rto_initial_ms;
        self.flags |= F_PASSIVE | F_ACK_NOW;
        self.state = State::SynReceived;
        self.timer = now;
        // SYN payload is not accepted (the peer retransmits it).
        None
    }

    fn process_syn_sent(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        seg: &TcpRepr,
        _payload: &[u8],
    ) -> Option<TcpRepr> {
        let iss = self.snd_una;
        let ack_ok = seg.has(ACK);
        if ack_ok && (seg.ack.le(iss) || seg.ack.gt(self.snd_max)) {
            if seg.has(RST) {
                return None;
            }
            return segment::reset_for(seg, 0);
        }
        if seg.has(RST) {
            if ack_ok {
                self.terminate(CloseReason::Refused);
            }
            return None;
        }
        if !seg.has(SYN) {
            return None;
        }
        self.rcv_nxt = seg.seq.add(1);
        self.rcv_adv = self.rcv_nxt;
        self.rmss = seg.mss.unwrap_or(DEFAULT_MSS);
        self.snd_wnd = seg.window;
        self.max_snd_wnd = seg.window;
        self.snd_wl1 = seg.seq;
        self.snd_wl2 = seg.ack;
        self.flags |= F_ACK_NOW;
        if ack_ok {
            self.snd_una = seg.ack;
            if self.flags & F_RTT != 0 && self.retries == 0 {
                self.rtt_sample(cfg, now.since(self.rtt_start));
            }
            self.flags &= !(F_RTT | F_TIMER);
            self.retries = 0;
            self.on_established(cfg);
        } else {
            // Simultaneous open: answer with SYN-ACK.
            self.state = State::SynReceived;
            self.snd_nxt = iss;
            self.timer = now;
        }
        None
    }

    fn in_window(&self, s: SeqNum, wnd: u32) -> bool {
        s.dist(self.rcv_nxt) < wnd
    }

    fn process_sync(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        seg: &TcpRepr,
        payload: &[u8],
    ) -> Option<TcpRepr> {
        let plen = u32_of(payload.len());
        let seg_len = seg.seg_len(payload.len());
        let wnd = self.rcv_wnd();
        let acceptable = match (seg_len, wnd) {
            (0, 0) => seg.seq == self.rcv_nxt,
            (0, _) => self.in_window(seg.seq, wnd),
            (_, 0) => false,
            _ => {
                self.in_window(seg.seq, wnd)
                    || self.in_window(seg.seq.add(seg_len.saturating_sub(1)), wnd)
            }
        };
        // RFC 9293: with a zero window, ACK/RST at RCV.NXT are still processed.
        let ack_only = !acceptable && wnd == 0 && seg.seq == self.rcv_nxt;
        if ack_only && seg_len > 0 {
            self.flags |= F_ACK_NOW;
        }
        if !acceptable && !ack_only {
            if !seg.has(RST) {
                self.flags |= F_ACK_NOW;
            }
            return None;
        }
        // RST (RFC 5961 §3.2): exact match resets, in-window gets a challenge.
        if seg.has(RST) {
            if seg.seq != self.rcv_nxt {
                self.flags |= F_ACK_NOW;
                return None;
            }
            let why = match self.state {
                State::Closing | State::LastAck | State::TimeWait => CloseReason::Normal,
                _ => CloseReason::Reset,
            };
            self.terminate(why);
            return None;
        }
        // SYN in a synchronized state (RFC 5961 §4): challenge ACK.
        if seg.has(SYN) {
            self.flags |= F_ACK_NOW;
            return None;
        }
        if !seg.has(ACK) {
            return None;
        }
        let was_syn_rcvd = self.state == State::SynReceived;
        if was_syn_rcvd {
            if !(self.snd_una.lt(seg.ack) && seg.ack.le(self.snd_max)) {
                return segment::reset_for(seg, payload.len());
            }
            self.on_established(cfg);
        }
        if !self.process_ack(now, cfg, seg, plen, was_syn_rcvd) {
            return None;
        }
        if !ack_only {
            self.process_data(seg, payload);
            self.process_fin(now, cfg, seg, plen);
        }
        None
    }

    /// Returns false if the segment must be dropped.
    fn process_ack(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        seg: &TcpRepr,
        plen: u32,
        syn_in_flight: bool,
    ) -> bool {
        if seg.ack.gt(self.snd_max) {
            self.flags |= F_ACK_NOW;
            return false;
        }
        let lower = self.snd_una.sub(u32::from(self.max_snd_wnd.max(1)));
        if seg.ack.lt(lower) {
            // RFC 5961 §5.2: blind data injection defence.
            self.flags |= F_ACK_NOW;
            return false;
        }
        let mss = u32::from(self.rmss.min(cfg.mss));
        let mut fin_acked = false;
        if seg.ack.gt(self.snd_una) {
            let acked = seg.ack.dist(self.snd_una);
            let mut data = acked.saturating_sub(u32::from(syn_in_flight));
            let queued = u32_of(self.tx.len());
            if self.flags & F_FIN_SENT != 0 && data > queued {
                fin_acked = true;
                data = queued;
            }
            self.tx.consume(data as usize);
            self.tx.rewind_if_empty();
            self.snd_una = seg.ack;
            if self.snd_nxt.lt(self.snd_una) {
                self.snd_nxt = self.snd_una;
            }
            if self.flags & F_RTT != 0 && seg.ack.ge(self.rtt_seq) {
                if self.retries == 0 {
                    self.rtt_sample(cfg, now.since(self.rtt_start));
                }
                self.flags &= !F_RTT;
            }
            self.retries = 0;
            // Congestion control (RFC 5681, NewReno RFC 6582 simplified).
            if self.flags & F_RECOVERY != 0 {
                if seg.ack.ge(self.recover) {
                    self.cwnd = self.ssthresh;
                    self.flags &= !F_RECOVERY;
                    self.dupacks = 0;
                } else {
                    self.flags |= F_RETX_ONE;
                    let c = u32::from(self.cwnd)
                        .saturating_sub(acked)
                        .saturating_add(mss);
                    self.cwnd = u16_of(c);
                }
            } else {
                self.dupacks = 0;
                let c = u32::from(self.cwnd);
                let inc = if c < u32::from(self.ssthresh) {
                    acked.min(mss)
                } else {
                    mss.saturating_mul(mss)
                        .checked_div(c.max(1))
                        .unwrap_or(1)
                        .max(1)
                };
                self.cwnd = u16_of(c.saturating_add(inc));
            }
            if self.snd_una == self.snd_max {
                self.flags &= !(F_TIMER | F_PROBE);
            } else {
                self.arm(now);
            }
        } else if seg.ack == self.snd_una
            && plen == 0
            && !seg.has(FIN)
            && seg.window == self.snd_wnd
            && self.snd_max != self.snd_una
            && self.snd_wnd != 0
        {
            self.dupacks = self.dupacks.saturating_add(1);
            if self.dupacks == 3 && self.flags & F_RECOVERY == 0 {
                let flight = self.snd_max.dist(self.snd_una);
                let ss = (flight / 2).max(mss.saturating_mul(2));
                self.ssthresh = u16_of(ss);
                self.cwnd = u16_of(ss.saturating_add(mss.saturating_mul(3)));
                self.recover = self.snd_max;
                self.flags = (self.flags | F_RECOVERY | F_RETX_ONE) & !F_RTT;
            } else if self.dupacks > 3 {
                self.cwnd = u16_of(u32::from(self.cwnd).saturating_add(mss));
            }
        }
        // Window update (RFC 9293 §3.10.7.4, SND.WL1/WL2 rule).
        if self.snd_wl1.lt(seg.seq) || (self.snd_wl1 == seg.seq && self.snd_wl2.le(seg.ack)) {
            self.snd_wnd = seg.window;
            self.max_snd_wnd = self.max_snd_wnd.max(seg.window);
            self.snd_wl1 = seg.seq;
            self.snd_wl2 = seg.ack;
        }
        // A zero-window peer that keeps answering is alive (persist state).
        if self.snd_wnd == 0 {
            self.retries = 0;
        }
        if fin_acked {
            match self.state {
                State::FinWait1 => self.state = State::FinWait2,
                State::Closing => self.enter_time_wait(now, cfg),
                State::LastAck => {
                    self.terminate(CloseReason::Normal);
                    return false;
                }
                _ => {}
            }
        }
        true
    }

    fn process_data(&mut self, seg: &TcpRepr, payload: &[u8]) {
        if payload.is_empty()
            || !matches!(
                self.state,
                State::Established | State::FinWait1 | State::FinWait2
            )
        {
            return;
        }
        let wnd = self.rcv_wnd();
        let mut off = seg.seq.diff(self.rcv_nxt);
        let mut data = payload;
        if off < 0 {
            data = data.get(off.unsigned_abs() as usize..).unwrap_or(&[]);
            off = 0;
        }
        let off = off.unsigned_abs();
        let room = wnd.saturating_sub(off);
        let data = data.get(..data.len().min(room as usize)).unwrap_or(&[]);
        self.flags |= F_ACK_NOW;
        if data.is_empty() {
            return;
        }
        let base = self.rx.len();
        if off == 0 {
            let n = self.rx.write_at(base, data);
            self.rx.commit(n);
            let mut advanced = u32_of(n);
            self.ooo.advance(u16_of(advanced));
            let more = self.ooo.front();
            if more > 0 {
                self.rx.commit(usize::from(more));
                self.ooo.advance(more);
                advanced = advanced.saturating_add(u32::from(more));
            }
            self.rcv_nxt = self.rcv_nxt.add(advanced);
        } else {
            let end = off.saturating_add(u32_of(data.len()));
            if self.ooo.add(u16_of(off), u16_of(end)) {
                self.rx.write_at(base.saturating_add(off as usize), data);
            }
        }
    }

    fn process_fin(&mut self, now: Instant, cfg: &TcpConfig, seg: &TcpRepr, plen: u32) {
        if !seg.has(FIN) {
            return;
        }
        let fin_seq = seg.seq.add(plen);
        if fin_seq != self.rcv_nxt {
            return; // out of order: the peer retransmits it
        }
        self.rcv_nxt = self.rcv_nxt.add(1);
        self.flags |= F_ACK_NOW | F_PEER_FIN;
        match self.state {
            State::SynReceived | State::Established => self.state = State::CloseWait,
            State::FinWait1 => self.state = State::Closing,
            State::FinWait2 => self.enter_time_wait(now, cfg),
            State::TimeWait => self.enter_time_wait(now, cfg),
            _ => {}
        }
    }

    fn enter_time_wait(&mut self, now: Instant, cfg: &TcpConfig) {
        self.state = State::TimeWait;
        self.timer = now.add_ms(cfg.time_wait_ms);
        self.flags |= F_TIMER;
    }

    // ------------------------------------------------------------ sending

    /// When this socket next needs [`TcpSocket::dispatch`].
    pub fn poll_at(&self, cfg: &TcpConfig) -> PollAt {
        if self.flags & (F_RST_PENDING | F_ACK_NOW | F_RETX_ONE | F_PROBE) != 0 {
            return PollAt::Now;
        }
        match self.state {
            State::Closed | State::Listen => return PollAt::Idle,
            State::SynSent | State::SynReceived if self.snd_nxt == self.snd_una => {
                return PollAt::Now;
            }
            State::Established | State::FinWait1 | State::Closing | State::CloseWait | State::LastAck
                if self.sendable_now(cfg) =>
            {
                return PollAt::Now;
            }
            _ => {}
        }
        if self.flags & F_TIMER != 0 {
            PollAt::At(self.timer)
        } else {
            PollAt::Idle
        }
    }

    fn sendable_now(&self, cfg: &TcpConfig) -> bool {
        let queued = u32_of(self.tx.len());
        let sent = self.snd_nxt.dist(self.snd_una).min(queued);
        let unsent = queued.saturating_sub(sent);
        let fin_due = self.flags & (F_FIN_QUEUED | F_FIN_SENT) == F_FIN_QUEUED && unsent == 0;
        if fin_due {
            return true;
        }
        if unsent == 0 {
            return false;
        }
        let flight = self.snd_nxt.dist(self.snd_una);
        let win = u32::from(self.snd_wnd.min(self.cwnd));
        if flight == 0 && self.flags & F_TIMER == 0 {
            // Either sendable, or dispatch arms the persist / SWS-override timer.
            return true;
        }
        if self.snd_wnd == 0 {
            return false;
        }
        let usable = win.saturating_sub(flight);
        let mss = u32::from(self.rmss.min(cfg.mss));
        usable >= mss.min(unsent) && !(cfg.nagle && flight > 0 && unsent < mss)
    }

    /// Emit at most one segment into `seg_buf` (the transport region of a
    /// frame, see `littlecore_net::iface::L4_OFFSET`). Returns the segment length;
    /// the IP addresses are [`TcpSocket::local`] and [`TcpSocket::remote`].
    pub fn dispatch(&mut self, now: Instant, cfg: &TcpConfig, seg_buf: &mut [u8]) -> Option<usize> {
        if self.flags & F_RST_PENDING != 0 {
            self.flags &= !F_RST_PENDING;
            let r = TcpRepr {
                src_port: self.local.port,
                dst_port: self.remote.port,
                seq: self.snd_nxt,
                ack: self.rcv_nxt,
                flags: RST | ACK,
                window: 0,
                mss: None,
            };
            return segment::emit(&r, self.local.addr, self.remote.addr, seg_buf, 0).ok();
        }
        match self.state {
            State::Closed | State::Listen => None,
            State::TimeWait => {
                if self.flags & F_TIMER != 0 && now.reached(self.timer) {
                    self.terminate(CloseReason::Normal);
                    return None;
                }
                if self.flags & F_ACK_NOW != 0 {
                    self.emit(cfg, seg_buf, ACK, 0, 0)
                } else {
                    None
                }
            }
            State::SynSent | State::SynReceived => self.dispatch_syn(now, cfg, seg_buf),
            _ => {
                if self.flags & F_TIMER != 0 && now.reached(self.timer) && self.on_timeout(now, cfg)
                {
                    return self.dispatch(now, cfg, seg_buf);
                }
                self.dispatch_data(now, cfg, seg_buf)
            }
        }
    }

    fn dispatch_syn(&mut self, now: Instant, cfg: &TcpConfig, seg_buf: &mut [u8]) -> Option<usize> {
        if self.flags & F_TIMER != 0 && now.reached(self.timer) {
            self.retries = self.retries.saturating_add(1);
            if self.retries > cfg.syn_retries {
                let passive = self.flags & F_PASSIVE != 0;
                self.terminate(CloseReason::TimedOut);
                if passive {
                    self.flags |= F_RST_PENDING;
                    return self.dispatch(now, cfg, seg_buf);
                }
                return None;
            }
            self.rto = self.rto.saturating_mul(2).min(cfg.rto_max_ms);
            self.snd_nxt = self.snd_una;
            self.flags &= !F_RTT;
        }
        if self.snd_nxt != self.snd_una && self.flags & F_ACK_NOW == 0 {
            return None;
        }
        let flags = if self.state == State::SynSent {
            SYN
        } else {
            SYN | ACK
        };
        let r = TcpRepr {
            src_port: self.local.port,
            dst_port: self.remote.port,
            seq: self.snd_una,
            ack: self.rcv_nxt,
            flags,
            window: self.adv_window(),
            mss: Some(cfg.mss),
        };
        let n = segment::emit(&r, self.local.addr, self.remote.addr, seg_buf, 0).ok()?;
        if self.snd_nxt == self.snd_una && self.retries == 0 && self.flags & F_RTT == 0 {
            self.flags |= F_RTT;
            self.rtt_seq = self.snd_una.add(1);
            self.rtt_start = now;
        }
        self.snd_nxt = self.snd_una.add(1);
        self.snd_max = self.snd_max.max(self.snd_nxt);
        self.flags &= !F_ACK_NOW;
        if self.flags & F_TIMER == 0 || now.reached(self.timer) {
            self.arm(now);
        }
        self.rcv_adv = self.rcv_nxt.add(self.rcv_wnd());
        Some(n)
    }

    /// Retransmission / persist timeout. Returns true if a reset was queued.
    fn on_timeout(&mut self, now: Instant, cfg: &TcpConfig) -> bool {
        let flight = self.snd_max.dist(self.snd_una);
        let queued = u32_of(self.tx.len());
        if flight == 0 {
            if queued > 0 {
                // Persist (zero window) or SWS override (RFC 9293 §3.8.6.2.1):
                // send despite the window rule; not counted as a retry.
                self.flags |= F_PROBE;
                if self.snd_wnd == 0 {
                    self.rto = self.rto.saturating_mul(2).min(cfg.rto_max_ms);
                }
                self.arm(now);
            } else {
                self.flags &= !F_TIMER;
            }
            return false;
        }
        self.retries = self.retries.saturating_add(1);
        if self.retries > cfg.data_retries {
            self.terminate(CloseReason::TimedOut);
            self.flags |= F_RST_PENDING;
            return true;
        }
        let mss = u32::from(self.rmss.min(cfg.mss));
        self.ssthresh = u16_of((flight / 2).max(mss.saturating_mul(2)));
        self.cwnd = u16_of(mss);
        self.rto = self.rto.saturating_mul(2).min(cfg.rto_max_ms);
        self.dupacks = 0;
        // Go back N: resend from SND.UNA (FIN included again if it was sent).
        self.snd_nxt = self.snd_una;
        self.flags &= !(F_RECOVERY | F_RTT | F_FIN_SENT | F_RETX_ONE);
        if self.snd_wnd == 0 && queued > 0 {
            self.flags |= F_PROBE;
        }
        self.arm(now);
        false
    }

    fn dispatch_data(
        &mut self,
        now: Instant,
        cfg: &TcpConfig,
        seg_buf: &mut [u8],
    ) -> Option<usize> {
        let mss = self.eff_mss(cfg, seg_buf.len());
        let queued = u32_of(self.tx.len());
        let fin_capable = matches!(
            self.state,
            State::FinWait1 | State::LastAck | State::Closing
        ) && self.flags & F_FIN_QUEUED != 0;

        if self.flags & F_RETX_ONE != 0 {
            self.flags &= !F_RETX_ONE;
            let len = mss.min(queued);
            let fin = self.flags & F_FIN_SENT != 0 && len == queued;
            let flags = ACK | if fin { FIN } else { 0 };
            if len > 0 || fin {
                let n = self.emit_at(cfg, seg_buf, self.snd_una, flags, 0, len)?;
                self.arm(now);
                return Some(n);
            }
        }

        let sent = self.snd_nxt.dist(self.snd_una).min(queued);
        let unsent = queued.saturating_sub(sent);
        let flight = self.snd_nxt.dist(self.snd_una);
        let mut len = 0u32;
        if self.flags & F_PROBE != 0 {
            self.flags &= !F_PROBE;
            len = if self.snd_wnd == 0 {
                unsent.min(1)
            } else {
                let usable = u32::from(self.snd_wnd.min(self.cwnd)).saturating_sub(flight);
                unsent.min(usable.max(1)).min(mss)
            };
        } else if self.snd_wnd > 0 && unsent > 0 {
            let win = u32::from(self.snd_wnd.min(self.cwnd));
            let usable = win.saturating_sub(flight);
            len = unsent.min(usable).min(mss);
            // Retransmissions (go-back-N after an RTO) are never held back.
            let retransmit = self.snd_nxt.lt(self.snd_max);
            if !retransmit && len < mss && len < unsent && len < u32::from(self.max_snd_wnd) / 2 {
                len = 0; // sender SWS avoidance (RFC 9293 §3.8.6.2.1)
            }
            if !retransmit
                && len > 0
                && len == unsent
                && len < mss
                && cfg.nagle
                && flight > 0
                && !fin_capable
            {
                len = 0; // Nagle
            }
        }
        if len == 0 && unsent > 0 && flight == 0 && self.flags & F_TIMER == 0 {
            self.arm(now); // persist or SWS-override timer
        }
        let fin = fin_capable && self.flags & F_FIN_SENT == 0 && sent.saturating_add(len) == queued;
        if len == 0 && !fin && self.flags & F_ACK_NOW == 0 && !self.window_update_due() {
            return None;
        }
        let mut flags = ACK;
        if fin {
            flags |= FIN;
        }
        if len > 0 && len == unsent {
            flags |= PSH;
        }
        let new_data = self.snd_nxt.add(len).gt(self.snd_max);
        let n = self.emit_at(cfg, seg_buf, self.snd_nxt, flags, sent, len)?;
        self.snd_nxt = self.snd_nxt.add(len).add(u32::from(fin));
        self.snd_max = self.snd_max.max(self.snd_nxt);
        if fin {
            self.flags |= F_FIN_SENT;
        }
        if len > 0 || fin {
            if self.flags & F_TIMER == 0 {
                self.arm(now);
            }
            if new_data && self.flags & F_RTT == 0 && self.retries == 0 {
                self.flags |= F_RTT;
                self.rtt_seq = self.snd_nxt;
                self.rtt_start = now;
            }
        }
        Some(n)
    }

    fn emit(
        &mut self,
        cfg: &TcpConfig,
        seg_buf: &mut [u8],
        flags: u8,
        ring_off: u32,
        len: u32,
    ) -> Option<usize> {
        self.emit_at(cfg, seg_buf, self.snd_nxt, flags, ring_off, len)
    }

    fn emit_at(
        &mut self,
        _cfg: &TcpConfig,
        seg_buf: &mut [u8],
        seq: SeqNum,
        flags: u8,
        ring_off: u32,
        len: u32,
    ) -> Option<usize> {
        let window = self.adv_window();
        let r = TcpRepr {
            src_port: self.local.port,
            dst_port: self.remote.port,
            seq,
            ack: self.rcv_nxt,
            flags,
            window,
            mss: None,
        };
        let hl = r.header_len();
        let end = hl.checked_add(len as usize)?;
        let dst = seg_buf.get_mut(hl..end)?;
        let copied = self.tx.read_at(ring_off as usize, dst);
        if copied != len as usize {
            return None;
        }
        let n = segment::emit(&r, self.local.addr, self.remote.addr, seg_buf, copied).ok()?;
        self.flags &= !F_ACK_NOW;
        self.rcv_adv = self.rcv_nxt.add(u32::from(window));
        Some(n)
    }
}

impl<const OOO: usize> NbStream for TcpSocket<'_, OOO> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
        match self.recv_slice(buf) {
            Ok(0) if !buf.is_empty() => Err(IoError::WouldBlock),
            Ok(n) => Ok(n),
            Err(e) => Err(e.into()),
        }
    }

    fn write(&mut self, data: &[u8]) -> Result<usize, IoError> {
        match self.send_slice(data) {
            Ok(0) if !data.is_empty() => Err(IoError::WouldBlock),
            Ok(n) => Ok(n),
            Err(e) => Err(e.into()),
        }
    }

    fn close(&mut self) {
        TcpSocket::close(self);
    }
}
