//! L2CAP LE Credit Based Connection-oriented Channels (Core Specification
//! Vol 3 Part A §4.22–4.24, §10.2), one table per connection.
//!
//! Signaling PDUs (CID 0x0005) are parsed and answered in caller buffers;
//! SDUs are segmented into K-frames straight from the caller's SDU and
//! reassembled into a caller buffer. Credits are enforced both ways: a
//! K-frame received without credit, larger than our MPS, or overrunning its
//! SDU, and a credit grant that overflows 65 535, are protocol violations
//! that close the channel (§10.1).

/// The LE signaling channel.
pub const SIG_CID: u16 = 0x0005;
/// First / last LE dynamic CID.
pub const DYNAMIC: core::ops::RangeInclusive<u16> = 0x0040..=0x007F;

/// Signaling codes.
pub mod sig {
    /// Command Reject.
    pub const COMMAND_REJECT: u8 = 0x01;
    /// Disconnection Request.
    pub const DISCONNECTION_REQ: u8 = 0x06;
    /// Disconnection Response.
    pub const DISCONNECTION_RSP: u8 = 0x07;
    /// LE Credit Based Connection Request.
    pub const LE_CREDIT_CONN_REQ: u8 = 0x14;
    /// LE Credit Based Connection Response.
    pub const LE_CREDIT_CONN_RSP: u8 = 0x15;
    /// Flow Control Credit Indication.
    pub const FLOW_CONTROL_CREDIT_IND: u8 = 0x16;
}

/// Connection results.
pub mod result {
    /// Success.
    pub const SUCCESS: u16 = 0x0000;
    /// SPSM not supported.
    pub const SPSM_NOT_SUPPORTED: u16 = 0x0002;
    /// No resources available.
    pub const NO_RESOURCES: u16 = 0x0004;
    /// Insufficient authentication.
    pub const INSUFFICIENT_AUTHENTICATION: u16 = 0x0005;
    /// Insufficient encryption.
    pub const INSUFFICIENT_ENCRYPTION: u16 = 0x0008;
    /// Invalid Source CID.
    pub const INVALID_SOURCE_CID: u16 = 0x0009;
    /// Source CID already allocated.
    pub const SOURCE_CID_ALREADY_ALLOCATED: u16 = 0x000A;
    /// Unacceptable parameters.
    pub const UNACCEPTABLE_PARAMETERS: u16 = 0x000B;
}

/// Our receive parameters for a channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Local {
    /// Largest SDU we accept (≥ 23).
    pub mtu: u16,
    /// Largest K-frame payload we accept (23..=65533).
    pub mps: u16,
    /// Credits we keep granted.
    pub credits: u16,
}

/// The application's answer to an incoming connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Accept with these receive parameters.
    Accept(Local),
    /// Refuse with this result code.
    Refuse(u16),
}

/// A generation-checked channel reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChanId {
    slot: u8,
    generation: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Opening(u8),
    Open,
    Closing(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Chan {
    id: ChanId,
    state: State,
    spsm: u16,
    local_cid: u16,
    peer_cid: u16,
    local: Local,
    peer_mtu: u16,
    peer_mps: u16,
    tx_credits: u16,
    rx_credits: u16,
    rx_sdu: u16,
    rx_have: u16,
}

/// Signaling outcomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigEvent {
    /// Our connection request was accepted.
    Opened(ChanId),
    /// Our connection request was refused (result).
    Refused(ChanId, u16),
    /// The peer opened a channel to us.
    Accepted(ChanId),
    /// A channel closed (by either side).
    Closed(ChanId),
    /// The peer granted credits.
    Credits(ChanId),
    /// The peer broke the credit rules: the channel is closing (a
    /// Disconnection Request is in the reply buffer).
    Violation(ChanId),
    /// A malformed or unknown command (a Command Reject may be in the
    /// reply buffer).
    Rejected,
    /// Nothing for the application.
    None,
}

/// Received K-frame outcomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxEvent {
    /// More K-frames needed.
    Partial,
    /// An SDU of this length is complete in the caller buffer.
    Complete(u16),
    /// Protocol violation: close the channel ([`Coc::disconnect`]).
    Violation(ChanId),
    /// Not a channel of this table (or not open).
    Unknown,
}

/// Errors of the local API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CocError {
    /// The id is stale or the channel is not open.
    Stale,
    /// The table is full.
    Full,
    /// No transmit credit: wait for [`SigEvent::Credits`].
    NoCredits,
    /// The SDU exceeds the peer's MTU.
    TooLong,
    /// Parameters out of range or the buffer is too small.
    Invalid,
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CocStats {
    /// K-frames sent.
    pub tx_frames: u32,
    /// K-frames received.
    pub rx_frames: u32,
    /// Protocol violations by the peer.
    pub violations: u32,
    /// Signaling commands rejected.
    pub rejected: u32,
}

/// The channel table of one connection.
#[derive(Debug)]
pub struct Coc<const C: usize> {
    chans: [Option<Chan>; C],
    ident: u8,
    generation: u16,
    /// Counters.
    pub stats: CocStats,
}

impl<const C: usize> Default for Coc<C> {
    fn default() -> Self {
        Self::new()
    }
}

fn le16(p: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*p.get(at)?, *p.get(at + 1)?]))
}

/// Writes a signaling command into `out`; returns its length.
fn command(out: &mut [u8], code: u8, ident: u8, data: &[u16]) -> Option<usize> {
    let n = 4 + 2 * data.len();
    let b = out.get_mut(..n)?;
    let (head, body) = b.split_at_mut(4);
    let [l0, l1] = ((2 * data.len()) as u16).to_le_bytes();
    head.copy_from_slice(&[code, ident, l0, l1]);
    for (d, v) in body.as_chunks_mut::<2>().0.iter_mut().zip(data) {
        d.copy_from_slice(&v.to_le_bytes());
    }
    Some(n)
}

const fn valid(l: &Local) -> bool {
    l.mtu >= 23 && l.mps >= 23 && l.mps <= 65533
}

impl<const C: usize> Coc<C> {
    /// An empty table (`C <= 64`, bounded by the LE dynamic CID range `0x0040..=0x007F`).
    pub const fn new() -> Self {
        const { assert!(C <= 64, "Coc capacity exceeds LE dynamic CID range (64)") };
        Self { chans: [None; C], ident: 0, generation: 0, stats: CocStats { tx_frames: 0, rx_frames: 0, violations: 0, rejected: 0 } }
    }

    fn next_ident(&mut self) -> u8 {
        for _ in 0..255 {
            self.ident = if self.ident == 255 { 1 } else { self.ident + 1 };
            let in_use = self.chans.iter().flatten().any(|c| matches!(c.state, State::Opening(i) | State::Closing(i) if i == self.ident));
            if !in_use {
                break;
            }
        }
        self.ident
    }

    fn get(&self, id: ChanId) -> Option<&Chan> {
        self.chans.get(id.slot as usize)?.as_ref().filter(|c| c.id == id)
    }

    fn get_mut(&mut self, id: ChanId) -> Option<&mut Chan> {
        self.chans.get_mut(id.slot as usize)?.as_mut().filter(|c| c.id == id)
    }

    fn alloc(&mut self, spsm: u16, local: Local, state: State) -> Option<&mut Chan> {
        let slot = self.chans.iter().position(Option::is_none)?;
        self.generation = self.generation.wrapping_add(1);
        let id = ChanId { slot: slot as u8, generation: self.generation };
        let c = self.chans.get_mut(slot)?;
        *c = Some(Chan { id, state, spsm, local_cid: 0x0040 + slot as u16, peer_cid: 0, local, peer_mtu: 0, peer_mps: 0, tx_credits: 0, rx_credits: local.credits, rx_sdu: 0, rx_have: 0 });
        c.as_mut()
    }

    fn release(&mut self, id: ChanId) {
        if let Some(c) = self.chans.get_mut(id.slot as usize).filter(|c| c.is_some_and(|c| c.id == id)) {
            *c = None;
        }
    }

    /// The peer's MTU and our transmit credits, if open.
    pub fn tx_window(&self, id: ChanId) -> Option<(u16, u16)> {
        self.get(id).filter(|c| c.state == State::Open).map(|c| (c.peer_mtu, c.tx_credits))
    }

    /// The (local, peer) CIDs of a channel.
    pub fn cids(&self, id: ChanId) -> Option<(u16, u16)> {
        self.get(id).map(|c| (c.local_cid, c.peer_cid))
    }

    /// Opens a channel to `spsm`; the signaling PDU is written to `out`.
    pub fn connect(&mut self, spsm: u16, local: Local, out: &mut [u8]) -> Result<(ChanId, usize), CocError> {
        if !valid(&local) || spsm == 0 || out.len() < 14 {
            return Err(CocError::Invalid);
        }
        let ident = self.next_ident();
        let c = self.alloc(spsm, local, State::Opening(ident)).ok_or(CocError::Full)?;
        let (id, cid) = (c.id, c.local_cid);
        let n = command(out, sig::LE_CREDIT_CONN_REQ, ident, &[spsm, cid, local.mtu, local.mps, local.credits]).ok_or(CocError::Invalid)?;
        Ok((id, n))
    }

    /// Closes a channel; the Disconnection Request is written to `out`.
    pub fn disconnect(&mut self, id: ChanId, out: &mut [u8]) -> Result<usize, CocError> {
        if out.len() < 8 {
            return Err(CocError::Invalid);
        }
        let ident = self.next_ident();
        let c = self.get_mut(id).ok_or(CocError::Stale)?;
        let (d, s) = (c.peer_cid, c.local_cid);
        let n = command(out, sig::DISCONNECTION_REQ, ident, &[d, s]).ok_or(CocError::Invalid)?;
        c.state = State::Closing(ident);
        Ok(n)
    }

    /// The link went down (or the controller reset): all channels close.
    pub fn reset(&mut self) {
        self.chans = [None; C];
        self.generation = self.generation.wrapping_add(1);
    }

    fn violation(&mut self, id: ChanId, out: &mut [u8]) -> (SigEvent, Option<usize>) {
        self.stats.violations = self.stats.violations.saturating_add(1);
        match self.disconnect(id, out) {
            Ok(n) => (SigEvent::Violation(id), Some(n)),
            Err(_) => (SigEvent::None, None),
        }
    }

    fn reject(&mut self, ident: u8, reason: u16, out: &mut [u8]) -> (SigEvent, Option<usize>) {
        self.stats.rejected = self.stats.rejected.saturating_add(1);
        (SigEvent::Rejected, command(out, sig::COMMAND_REJECT, ident, &[reason]))
    }

    /// Consumes one signaling PDU (the payload of a CID 0x0005 frame);
    /// a reply, if any, is written to `out` and its length returned.
    pub fn on_signal(&mut self, pdu: &[u8], out: &mut [u8], mut accept: impl FnMut(u16) -> Decision) -> (SigEvent, Option<usize>) {
        let (Some(&code), Some(&ident), Some(len)) = (pdu.first(), pdu.get(1), le16(pdu, 2)) else {
            return self.reject(0, 0, out);
        };
        if ident == 0 {
            return self.reject(0, 0, out);
        }
        let d = match pdu.get(4..) {
            Some(d) if d.len() == len as usize => d,
            _ => return self.reject(ident, 0, out),
        };
        match (code, d.len()) {
            (sig::LE_CREDIT_CONN_REQ, 10) => {
                let f = |i: usize| le16(d, 2 * i).unwrap_or(0);
                let (spsm, scid, mtu, mps, credits) = (f(0), f(1), f(2), f(3), f(4));
                if spsm == 0 {
                    return (SigEvent::None, command(out, sig::LE_CREDIT_CONN_RSP, ident, &[0, 0, 0, 0, result::SPSM_NOT_SUPPORTED]));
                }
                if !DYNAMIC.contains(&scid) {
                    return (SigEvent::None, command(out, sig::LE_CREDIT_CONN_RSP, ident, &[0, 0, 0, 0, result::INVALID_SOURCE_CID]));
                }
                if self.chans.iter().flatten().any(|c| c.peer_cid == scid) {
                    return (SigEvent::None, command(out, sig::LE_CREDIT_CONN_RSP, ident, &[0, 0, 0, 0, result::SOURCE_CID_ALREADY_ALLOCATED]));
                }
                if mtu < 23 || !(23..=65533).contains(&mps) {
                    return (SigEvent::None, command(out, sig::LE_CREDIT_CONN_RSP, ident, &[0, 0, 0, 0, result::UNACCEPTABLE_PARAMETERS]));
                }
                if out.len() < 14 {
                    return (SigEvent::None, None);
                }
                let local = match accept(spsm) {
                    Decision::Accept(l) if valid(&l) => l,
                    Decision::Accept(_) => return (SigEvent::None, command(out, sig::LE_CREDIT_CONN_RSP, ident, &[0, 0, 0, 0, result::NO_RESOURCES])),
                    Decision::Refuse(r) => return (SigEvent::None, command(out, sig::LE_CREDIT_CONN_RSP, ident, &[0, 0, 0, 0, r])),
                };
                let Some(c) = self.alloc(spsm, local, State::Open) else { return (SigEvent::None, command(out, sig::LE_CREDIT_CONN_RSP, ident, &[0, 0, 0, 0, result::NO_RESOURCES])) };
                c.peer_cid = scid;
                c.peer_mtu = mtu;
                c.peer_mps = mps;
                c.tx_credits = credits;
                let (id, dcid) = (c.id, c.local_cid);
                (SigEvent::Accepted(id), command(out, sig::LE_CREDIT_CONN_RSP, ident, &[dcid, local.mtu, local.mps, local.credits, result::SUCCESS]))
            }
            (sig::LE_CREDIT_CONN_RSP, 10) => {
                let f = |i: usize| le16(d, 2 * i).unwrap_or(0);
                let (dcid, mtu, mps, credits, res) = (f(0), f(1), f(2), f(3), f(4));
                let dup_peer = DYNAMIC.contains(&dcid) && self.chans.iter().flatten().any(|c| c.peer_cid == dcid);
                let Some(c) = self.chans.iter_mut().flatten().find(|c| c.state == State::Opening(ident)) else {
                    return (SigEvent::None, None);
                };
                let id = c.id;
                if res != result::SUCCESS {
                    self.release(id);
                    return (SigEvent::Refused(id, res), None);
                }
                if !DYNAMIC.contains(&dcid) || dup_peer || mtu < 23 || !(23..=65533).contains(&mps) {
                    // Invalid acceptance: close what the peer opened.
                    c.peer_cid = dcid;
                    return self.violation(id, out);
                }
                c.state = State::Open;
                c.peer_cid = dcid;
                c.peer_mtu = mtu;
                c.peer_mps = mps;
                c.tx_credits = credits;
                (SigEvent::Opened(id), None)
            }
            (sig::FLOW_CONTROL_CREDIT_IND, 4) => {
                let (cid, credits) = (le16(d, 0).unwrap_or(0), le16(d, 2).unwrap_or(0));
                if credits == 0 {
                    // Vol 3 Part A §4.24: zero credits shall be ignored.
                    return (SigEvent::None, None);
                }
                let Some(c) = self.chans.iter_mut().flatten().find(|c| c.peer_cid == cid && c.state == State::Open) else {
                    return (SigEvent::None, None);
                };
                let id = c.id;
                match c.tx_credits.checked_add(credits) {
                    Some(t) => {
                        c.tx_credits = t;
                        (SigEvent::Credits(id), None)
                    }
                    None => self.violation(id, out),
                }
            }
            (sig::DISCONNECTION_REQ, 4) => {
                let (dcid, scid) = (le16(d, 0).unwrap_or(0), le16(d, 2).unwrap_or(0));
                let Some(c) = self.chans.iter().flatten().find(|c| !matches!(c.state, State::Opening(_)) && c.local_cid == dcid && c.peer_cid == scid) else {
                    // Invalid CID in request.
                    return self.reject(ident, 0x0002, out);
                };
                if out.len() < 8 {
                    return (SigEvent::None, None);
                }
                let id = c.id;
                self.release(id);
                (SigEvent::Closed(id), command(out, sig::DISCONNECTION_RSP, ident, &[dcid, scid]))
            }
            (sig::DISCONNECTION_RSP, 4) => {
                let (dcid, scid) = (le16(d, 0).unwrap_or(0), le16(d, 2).unwrap_or(0));
                let Some(c) = self.chans.iter().flatten().find(|c| c.state == State::Closing(ident) && c.peer_cid == dcid && c.local_cid == scid) else {
                    return (SigEvent::None, None);
                };
                let id = c.id;
                self.release(id);
                (SigEvent::Closed(id), None)
            }
            (sig::COMMAND_REJECT, _) => {
                // Our request was not understood: fail what it opened.
                let Some(c) = self.chans.iter().flatten().find(|c| matches!(c.state, State::Opening(i) | State::Closing(i) if i == ident)) else {
                    return (SigEvent::None, None);
                };
                let (id, opening) = (c.id, matches!(c.state, State::Opening(_)));
                self.release(id);
                (if opening { SigEvent::Refused(id, result::SPSM_NOT_SUPPORTED) } else { SigEvent::Closed(id) }, None)
            }
            _ => self.reject(ident, 0, out),
        }
    }

    /// Writes the next K-frame of `sdu` (from `*offset`) into `out` and
    /// consumes one credit. Returns the peer CID (to address the L2CAP
    /// header) and the payload length, or `None` when the SDU is complete.
    pub fn send(&mut self, id: ChanId, sdu: &[u8], offset: &mut usize, out: &mut [u8]) -> Result<Option<(u16, usize)>, CocError> {
        let c = self.get_mut(id).filter(|c| c.state == State::Open).ok_or(CocError::Stale)?;
        if sdu.len() > c.peer_mtu as usize {
            return Err(CocError::TooLong);
        }
        if *offset >= sdu.len() && !(sdu.is_empty() && *offset == 0) {
            return Ok(None);
        }
        if c.tx_credits == 0 {
            return Err(CocError::NoCredits);
        }
        let mps = c.peer_mps as usize;
        let (head, room) = if *offset == 0 { (2, mps - 2) } else { (0, mps) };
        let take = (sdu.len() - *offset).min(room);
        let b = out.get_mut(..head + take).ok_or(CocError::Invalid)?;
        let (len, body) = b.split_at_mut(head);
        for (d, s) in len.iter_mut().zip((sdu.len() as u16).to_le_bytes()) {
            *d = s;
        }
        body.copy_from_slice(sdu.get(*offset..*offset + take).ok_or(CocError::Invalid)?);
        c.tx_credits -= 1;
        *offset += take.max(usize::from(sdu.is_empty()));
        let peer = c.peer_cid;
        self.stats.tx_frames = self.stats.tx_frames.saturating_add(1);
        Ok(Some((peer, head + take)))
    }

    /// Consumes a K-frame received on local CID `cid`, reassembling into
    /// `sdu` (≥ our MTU).
    pub fn receive(&mut self, cid: u16, payload: &[u8], sdu: &mut [u8]) -> RxEvent {
        let Some(c) = self.chans.iter_mut().flatten().find(|c| c.local_cid == cid && c.state == State::Open) else { return RxEvent::Unknown };
        let id = c.id;
        let bad = c.rx_credits == 0 || payload.len() > c.local.mps as usize;
        let mut data = payload;
        if !bad && c.rx_have == 0 && c.rx_sdu == 0 {
            match (le16(payload, 0), payload.get(2..)) {
                (Some(n), Some(rest)) if n <= c.local.mtu && n as usize <= sdu.len() => {
                    c.rx_sdu = n;
                    data = rest;
                }
                _ => return self.rx_violation(id),
            }
        }
        if bad || c.rx_have as usize + data.len() > c.rx_sdu as usize || c.rx_sdu as usize > sdu.len() {
            return self.rx_violation(id);
        }
        c.rx_credits -= 1;
        let at = c.rx_have as usize;
        let Some(d) = sdu.get_mut(at..at + data.len()) else {
            return self.rx_violation(id);
        };
        d.copy_from_slice(data);
        c.rx_have += data.len() as u16;
        self.stats.rx_frames = self.stats.rx_frames.saturating_add(1);
        if c.rx_have == c.rx_sdu {
            let n = c.rx_sdu;
            c.rx_sdu = 0;
            c.rx_have = 0;
            RxEvent::Complete(n)
        } else {
            RxEvent::Partial
        }
    }

    fn rx_violation(&mut self, id: ChanId) -> RxEvent {
        self.stats.violations = self.stats.violations.saturating_add(1);
        if let Some(c) = self.get_mut(id) {
            c.rx_sdu = 0;
            c.rx_have = 0;
        }
        RxEvent::Violation(id)
    }

    /// Returns consumed credits when fewer than half remain: the Flow
    /// Control Credit Indication is written to `out`.
    pub fn credits(&mut self, id: ChanId, out: &mut [u8]) -> Option<usize> {
        if out.len() < 8 {
            return None;
        }
        let (cid, grant) = {
            let c = self.get(id).filter(|c| c.state == State::Open)?;
            if c.rx_credits >= c.local.credits.div_ceil(2) {
                return None;
            }
            (c.local_cid, c.local.credits - c.rx_credits)
        };
        if grant == 0 {
            return None;
        }
        let ident = self.next_ident();
        let n = command(out, sig::FLOW_CONTROL_CREDIT_IND, ident, &[cid, grant])?;
        if let Some(c) = self.get_mut(id) {
            c.rx_credits = c.local.credits;
        }
        Some(n)
    }
}
