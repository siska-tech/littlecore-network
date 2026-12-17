//! Security Manager Protocol, LE Secure Connections only (Core
//! Specification Vol 3 Part H): Just Works, Numeric Comparison and Passkey
//! Entry; bonding with identity-key distribution. LE legacy pairing and
//! OOB are refused (`Authentication Requirements` / `OOB Not Available`).
//!
//! Sans-I/O: feed received SMP PDUs to [`Pairing::on_pdu`], user input to
//! [`Pairing::confirm`] / [`Pairing::passkey`], link encryption to
//! [`Pairing::encrypted`]; then drain [`Pairing::poll`], which writes
//! outgoing PDUs into a caller buffer (≥ [`MAX_PDU`] bytes) and reports the
//! actions the host must take. Randomness comes from the caller's [`Rng`].
//!
//! Hardening beyond the minimum: peer public keys are validated on the
//! curve, the debug key is refused unless allowed, a reflected public key
//! is refused, every PDU length is checked, unexpected PDUs fail the
//! pairing, the 30 s SMP timeout is enforced, and a pairing that would not
//! give MITM protection is refused when the policy requires it.

use crate::crypto::{self, B16, B32, KeyPair, Point};

/// Largest SMP PDU (Pairing Public Key).
pub const MAX_PDU: usize = 65;
/// SMP transaction timeout (Vol 3 Part H §3.4).
pub const TIMEOUT_US: u64 = 30_000_000;

/// PDU codes.
pub mod code {
    /// Pairing Request.
    pub const PAIRING_REQUEST: u8 = 0x01;
    /// Pairing Response.
    pub const PAIRING_RESPONSE: u8 = 0x02;
    /// Pairing Confirm.
    pub const PAIRING_CONFIRM: u8 = 0x03;
    /// Pairing Random.
    pub const PAIRING_RANDOM: u8 = 0x04;
    /// Pairing Failed.
    pub const PAIRING_FAILED: u8 = 0x05;
    /// Identity Information (IRK).
    pub const IDENTITY_INFORMATION: u8 = 0x08;
    /// Identity Address Information.
    pub const IDENTITY_ADDRESS_INFORMATION: u8 = 0x09;
    /// Security Request.
    pub const SECURITY_REQUEST: u8 = 0x0B;
    /// Pairing Public Key.
    pub const PAIRING_PUBLIC_KEY: u8 = 0x0C;
    /// Pairing DHKey Check.
    pub const PAIRING_DHKEY_CHECK: u8 = 0x0D;
    /// Keypress Notification.
    pub const KEYPRESS_NOTIFICATION: u8 = 0x0E;
}

/// Pairing Failed reasons.
pub mod reason {
    /// Passkey Entry Failed.
    pub const PASSKEY_ENTRY_FAILED: u8 = 0x01;
    /// OOB Not Available.
    pub const OOB_NOT_AVAILABLE: u8 = 0x02;
    /// Authentication Requirements.
    pub const AUTHENTICATION_REQUIREMENTS: u8 = 0x03;
    /// Confirm Value Failed.
    pub const CONFIRM_VALUE_FAILED: u8 = 0x04;
    /// Pairing Not Supported.
    pub const PAIRING_NOT_SUPPORTED: u8 = 0x05;
    /// Encryption Key Size.
    pub const ENCRYPTION_KEY_SIZE: u8 = 0x06;
    /// Command Not Supported.
    pub const COMMAND_NOT_SUPPORTED: u8 = 0x07;
    /// Unspecified Reason.
    pub const UNSPECIFIED: u8 = 0x08;
    /// Repeated Attempts (Vol 3 Part H §2.3.6).
    pub const REPEATED_ATTEMPTS: u8 = 0x09;
    /// Invalid Parameters.
    pub const INVALID_PARAMETERS: u8 = 0x0A;
    /// DHKey Check Failed.
    pub const DHKEY_CHECK_FAILED: u8 = 0x0B;
    /// Numeric Comparison Failed.
    pub const NUMERIC_COMPARISON_FAILED: u8 = 0x0C;
}

const AUTH_BONDING: u8 = 0x01;
const AUTH_MITM: u8 = 0x04;
const AUTH_SC: u8 = 0x08;
const DIST_ID: u8 = 0x02;

/// IO capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IoCap {
    /// Display only.
    DisplayOnly = 0,
    /// Display and yes/no.
    DisplayYesNo = 1,
    /// Keyboard only.
    KeyboardOnly = 2,
    /// No input, no output.
    NoInputNoOutput = 3,
    /// Keyboard and display.
    KeyboardDisplay = 4,
}

/// A device address: type (0 public, 1 random) and the address in HCI
/// (little-endian) byte order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Addr {
    /// Address type.
    pub kind: u8,
    /// Address, little-endian.
    pub addr: [u8; 6],
}

impl Addr {
    /// The 56-bit `A1` / `A2` value of `f5` / `f6`, big-endian.
    pub fn spec(&self) -> [u8; 7] {
        let a = self.addr;
        [self.kind & 1, a[5], a[4], a[3], a[2], a[1], a[0]]
    }
}

/// Local pairing policy and identity.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// IO capabilities.
    pub io: IoCap,
    /// Request bonding (keys are reported for storage).
    pub bonding: bool,
    /// Refuse pairings without MITM protection (Just Works).
    pub require_mitm: bool,
    /// Accept the specification's debug public key from the peer.
    pub allow_debug_keys: bool,
    /// Our identity resolving key, distributed when both sides agree.
    pub irk: Option<B16>,
    /// Our identity address.
    pub identity: Addr,
}

impl core::fmt::Debug for Policy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Policy")
            .field("io", &self.io)
            .field("bonding", &self.bonding)
            .field("require_mitm", &self.require_mitm)
            .field("allow_debug_keys", &self.allow_debug_keys)
            .field("has_irk", &self.irk.is_some())
            .field("identity", &self.identity)
            .finish()
    }
}

mod rng_seal {
    pub trait Sealed {}
    #[cfg(not(test))]
    impl<T: littlecore_rng::QualifiedRng> Sealed for T {}
    #[cfg(test)]
    impl<T> Sealed for T {}
}

#[cfg(not(test))]
impl<T: littlecore_rng::QualifiedRng> Rng for T {
    fn fill(&mut self, buf: &mut [u8]) -> bool {
        self.try_fill(buf).is_ok()
    }
}

/// Sealed source of keys, nonces and passkeys. Library builds accept a
/// `littlecore_rng::QualifiedRng`. An application cannot implement this trait
/// for an unapproved source.
///
/// ```compile_fail,E0277
/// use tinyble::smp::Rng;
/// struct Fixed;
/// impl Rng for Fixed {
///     fn fill(&mut self, _: &mut [u8]) -> bool { true }
/// }
/// ```
pub trait Rng: rng_seal::Sealed {
    /// Fills `buf`.
    fn fill(&mut self, buf: &mut [u8]) -> bool;
}

/// Pairing method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// Unauthenticated.
    JustWorks,
    /// Both sides display a six-digit value; the user confirms.
    NumericComparison,
    /// A six-digit passkey: shown on one side, typed on the other (or
    /// typed on both).
    Passkey {
        /// This side types it in (else: this side generates and shows it).
        local_inputs: bool,
    },
}

/// Selects the method (Vol 3 Part H Table 2.8, Secure Connections column).
pub fn method(init: IoCap, resp: IoCap, mitm: bool, local_is_initiator: bool) -> Method {
    use IoCap::*;
    if !mitm {
        return Method::JustWorks;
    }
    // (initiator inputs, responder inputs) for the passkey cases.
    let pk = |i: bool, r: bool| Method::Passkey { local_inputs: if local_is_initiator { i } else { r } };
    match (init, resp) {
        (NoInputNoOutput, _) | (_, NoInputNoOutput) => Method::JustWorks,
        (DisplayOnly, DisplayOnly) | (DisplayOnly, DisplayYesNo) | (DisplayYesNo, DisplayOnly) => Method::JustWorks,
        (DisplayYesNo, DisplayYesNo) | (DisplayYesNo, KeyboardDisplay) | (KeyboardDisplay, DisplayYesNo) | (KeyboardDisplay, KeyboardDisplay) => Method::NumericComparison,
        (DisplayOnly, KeyboardOnly) | (DisplayOnly, KeyboardDisplay) | (DisplayYesNo, KeyboardOnly) | (KeyboardDisplay, KeyboardOnly) => pk(false, true),
        (KeyboardOnly, DisplayOnly) | (KeyboardOnly, DisplayYesNo) | (KeyboardOnly, KeyboardDisplay) | (KeyboardDisplay, DisplayOnly) => pk(true, false),
        (KeyboardOnly, KeyboardOnly) => pk(true, true),
    }
}

/// Keys produced by a successful pairing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Keys {
    /// Long-term key, big-endian (HCI wants it little-endian: reverse).
    pub ltk: B16,
    /// Obtained with MITM protection.
    pub authenticated: bool,
    /// Encryption key size (always 16 here).
    pub key_size: u8,
    /// Peer identity resolving key, if distributed.
    pub peer_irk: Option<B16>,
    /// Peer identity address, if distributed.
    pub peer_identity: Option<Addr>,
    /// Whether keys should be stored (both sides requested bonding).
    pub bond: bool,
}

impl core::fmt::Debug for Keys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keys")
            .field("authenticated", &self.authenticated)
            .field("key_size", &self.key_size)
            .field("has_peer_irk", &self.peer_irk.is_some())
            .field("peer_identity", &self.peer_identity)
            .field("bond", &self.bond)
            .finish_non_exhaustive()
    }
}

/// What the host must do next.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Send `out[..n]` on the SMP channel (CID 0x0006).
    Send(usize),
    /// Show this passkey to the user.
    Display(u32),
    /// Show this value and ask the user to confirm ([`Pairing::confirm`]).
    Compare(u32),
    /// Ask the user for the passkey ([`Pairing::passkey`]).
    AskPasskey,
    /// Central: start encryption with this LTK (HCI LE Enable Encryption,
    /// EDIV 0, Rand 0). Peripheral: answer the next LTK request with
    /// [`Pairing::ltk`].
    Encrypt(B16),
    /// Pairing complete.
    Paired(Keys),
    /// Pairing failed with this reason (a Pairing Failed PDU, if any, was
    /// returned by an earlier `Send`).
    Failed(u8),
    /// Nothing to do now.
    Idle,
}

impl core::fmt::Debug for Action {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Send(n) => f.debug_tuple("Send").field(n).finish(),
            Self::Display(v) => f.debug_tuple("Display").field(v).finish(),
            Self::Compare(v) => f.debug_tuple("Compare").field(v).finish(),
            Self::AskPasskey => f.write_str("AskPasskey"),
            Self::Encrypt(_) => f.write_str("Encrypt([redacted])"),
            Self::Paired(k) => f.debug_tuple("Paired").field(k).finish(),
            Self::Failed(r) => f.debug_tuple("Failed").field(r).finish(),
            Self::Idle => f.write_str("Idle"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum St {
    Idle,
    WaitResponse,
    WaitPublicKey,
    WaitConfirm,
    WaitRandom,
    WaitUser,
    WaitCheck,
    WaitEncryption,
    WaitKeys,
    Done,
    Failed,
    /// Permanent link-scoped SMP timeout (Vol 3 Part H §3.4).
    TimedOut,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pend {
    Request,
    Response,
    PublicKey,
    Confirm(B16),
    Random(B16),
    Check(B16),
    Fail(u8),
    IdInfo,
    IdAddr,
    Display,
    Compare,
    AskPasskey,
    Encrypt,
    Paired,
    Failed(u8),
}

/// Base cooldown on repeated pairing attempts (1 s, doubles per failure up to 64 s).
const LOCKOUT_BASE_US: u64 = 1_000_000;

/// One pairing procedure on one link.
pub struct Pairing {
    initiator: bool,
    policy: Policy,
    local: Addr,
    peer: Addr,
    st: St,
    q: [Option<Pend>; 6],
    deadline: u64,
    lockout_until: u64,
    failures: u8,
    preq: [u8; 7],
    pres: [u8; 7],
    method: Method,
    keys: Option<KeyPair>,
    peer_pk: Point,
    dh: B32,
    na: B16,
    nb: B16,
    c_peer: B16,
    passkey: Option<u32>,
    round: u8,
    user_ok: bool,
    held_check: Option<B16>,
    mac: B16,
    ltk: B16,
    peer_irk: Option<B16>,
    peer_identity: Option<Addr>,
}

impl core::fmt::Debug for Pairing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pairing").field("initiator", &self.initiator).field("st", &self.st).field("method", &self.method).finish_non_exhaustive()
    }
}

fn rev16(b: &[u8]) -> Option<B16> {
    let mut o = [0u8; 16];
    let s = b.get(..16)?;
    for (d, x) in o.iter_mut().zip(s.iter().rev()) {
        *d = *x;
    }
    Some(o)
}

fn rev32(b: &[u8]) -> Option<B32> {
    let mut o = [0u8; 32];
    let s = b.get(..32)?;
    for (d, x) in o.iter_mut().zip(s.iter().rev()) {
        *d = *x;
    }
    Some(o)
}

fn put_rev(out: &mut [u8], at: usize, v: &[u8]) -> Option<()> {
    let d = out.get_mut(at..at + v.len())?;
    for (d, x) in d.iter_mut().zip(v.iter().rev()) {
        *d = *x;
    }
    Some(())
}

fn r_value(passkey: Option<u32>) -> B16 {
    let mut r = [0u8; 16];
    if let Some(p) = passkey {
        r[12..].copy_from_slice(&p.to_be_bytes());
    }
    r
}

impl Pairing {
    /// A pairing on a link between `local` and `peer`; `initiator` is the
    /// central. Call [`Pairing::start`] (central) or feed the peer's
    /// Pairing Request (peripheral).
    pub fn new(initiator: bool, policy: Policy, local: Addr, peer: Addr) -> Self {
        Self {
            initiator,
            policy,
            local,
            peer,
            st: St::Idle,
            q: [None; 6],
            deadline: u64::MAX,
            lockout_until: 0,
            failures: 0,
            preq: [0; 7],
            pres: [0; 7],
            method: Method::JustWorks,
            keys: None,
            peer_pk: Point { x: [0; 32], y: [0; 32] },
            dh: [0; 32],
            na: [0; 16],
            nb: [0; 16],
            c_peer: [0; 16],
            passkey: None,
            round: 0,
            user_ok: false,
            held_check: None,
            mac: [0; 16],
            ltk: [0; 16],
            peer_irk: None,
            peer_identity: None,
        }
    }

    /// The selected method (valid after the feature exchange).
    pub fn method(&self) -> Method {
        self.method
    }

    /// Whether the procedure has ended (paired, failed or timed out).
    pub fn finished(&self) -> bool {
        matches!(self.st, St::Done | St::Failed | St::TimedOut)
    }

    fn push(&mut self, p: Pend) {
        if let Some(s) = self.q.iter_mut().find(|s| s.is_none()) {
            *s = Some(p);
        } else {
            self.fail(reason::UNSPECIFIED, false);
        }
    }

    fn wipe_ephemeral(&mut self) {
        self.keys = None;
        crypto::zeroize(&mut self.dh);
        crypto::zeroize(&mut self.na);
        crypto::zeroize(&mut self.nb);
        crypto::zeroize(&mut self.c_peer);
        crypto::zeroize(&mut self.mac);
        self.passkey = None;
        self.held_check = None;
    }

    fn wipe_all_secrets(&mut self) {
        self.wipe_ephemeral();
        crypto::zeroize(&mut self.ltk);
        if let Some(ref mut irk) = self.peer_irk {
            crypto::zeroize(irk);
        }
        self.peer_irk = None;
        if let Some(ref mut irk) = self.policy.irk {
            crypto::zeroize(irk);
        }
    }

    fn fail(&mut self, reason: u8, send: bool) {
        self.q = [None; 6];
        if send {
            self.push(Pend::Fail(reason));
        }
        self.push(Pend::Failed(reason));
        self.st = St::Failed;
        self.wipe_ephemeral();
        crypto::zeroize(&mut self.ltk);
        if let Some(ref mut irk) = self.peer_irk {
            crypto::zeroize(irk);
        }
        self.peer_irk = None;
    }

    fn features(&self, code: u8) -> [u8; 7] {
        let mut auth = AUTH_SC;
        if self.policy.bonding {
            auth |= AUTH_BONDING;
        }
        if self.policy.require_mitm || !matches!(self.policy.io, IoCap::NoInputNoOutput) {
            auth |= AUTH_MITM;
        }
        let bond_ok = self.policy.bonding && (code != code::PAIRING_RESPONSE || self.preq[3] & AUTH_BONDING != 0);
        let dist = if bond_ok { DIST_ID } else { 0 };
        let (idist, rdist) = if code == code::PAIRING_RESPONSE {
            (self.preq[5] & dist, self.preq[6] & if self.policy.irk.is_some() { dist } else { 0 })
        } else {
            (if self.policy.irk.is_some() { dist } else { 0 }, dist)
        };
        [code, self.policy.io as u8, 0, auth, 16, idist, rdist]
    }

    /// Central: starts pairing (queues the Pairing Request).
    pub fn start(&mut self, now: u64) {
        if self.initiator && self.st == St::Idle {
            self.preq = self.features(code::PAIRING_REQUEST);
            self.push(Pend::Request);
            self.st = St::WaitResponse;
            self.deadline = now.saturating_add(TIMEOUT_US);
        }
    }

    fn random<const N: usize>(&mut self, rng: &mut impl Rng) -> Option<[u8; N]> {
        let mut b = [0u8; N];
        if !rng.fill(&mut b) || b.iter().all(|&x| x == 0) {
            return None;
        }
        Some(b)
    }

    fn keypair(&mut self, rng: &mut impl Rng) -> bool {
        for _ in 0..4 {
            let Some(mut seed) = self.random::<32>(rng) else { return false };
            let r = KeyPair::from_seed(&seed);
            crypto::zeroize(&mut seed);
            if let Ok(k) = r {
                self.keys = Some(k);
                return true;
            }
        }
        false
    }

    fn new_passkey(&mut self, rng: &mut impl Rng) -> bool {
        for _ in 0..8 {
            let mut b = [0u8; 4];
            if !rng.fill(&mut b) {
                return false;
            }
            let v = u32::from_le_bytes(b);
            // Rejection sampling: no modulo bias.
            if v < 4_294_000_000 {
                self.passkey = Some(v % 1_000_000);
                return true;
            }
        }
        false
    }

    /// Checks a peer feature PDU; selects the method.
    fn negotiate(&mut self) -> Result<(), u8> {
        let (q, r) = (self.preq, self.pres);
        let peer = if self.initiator { r } else { q };
        if peer[1] > 4 || !(7..=16).contains(&peer[4]) {
            return Err(reason::INVALID_PARAMETERS);
        }
        if peer[2] != 0 {
            return Err(reason::OOB_NOT_AVAILABLE);
        }
        if peer[3] & AUTH_SC == 0 {
            // LE legacy pairing is not supported.
            return Err(reason::AUTHENTICATION_REQUIREMENTS);
        }
        if peer[4] < 16 {
            return Err(reason::ENCRYPTION_KEY_SIZE);
        }
        let io = |b: u8| match b {
            0 => IoCap::DisplayOnly,
            1 => IoCap::DisplayYesNo,
            2 => IoCap::KeyboardOnly,
            3 => IoCap::NoInputNoOutput,
            _ => IoCap::KeyboardDisplay,
        };
        let mitm = (q[3] | r[3]) & AUTH_MITM != 0;
        self.method = method(io(q[1]), io(r[1]), mitm, self.initiator);
        if self.policy.require_mitm && self.method == Method::JustWorks {
            return Err(reason::AUTHENTICATION_REQUIREMENTS);
        }
        Ok(())
    }

    fn pk_a(&self) -> Option<(B32, B32)> {
        let own = self.keys.as_ref()?.public.x;
        Some(if self.initiator { (own, self.peer_pk.x) } else { (self.peer_pk.x, own) })
    }

    fn r_bit(&self) -> u8 {
        let p = self.passkey.unwrap_or(0);
        0x80 | ((p >> self.round) & 1) as u8
    }

    /// Our confirm value for the current step.
    fn own_confirm(&self) -> Option<B16> {
        let (pka, pkb) = self.pk_a()?;
        Some(match (self.initiator, self.method) {
            (false, Method::JustWorks | Method::NumericComparison) => crypto::f4(&pkb, &pka, &self.nb, 0),
            (true, Method::Passkey { .. }) => crypto::f4(&pka, &pkb, &self.na, self.r_bit()),
            (false, Method::Passkey { .. }) => crypto::f4(&pkb, &pka, &self.nb, self.r_bit()),
            _ => return None,
        })
    }

    fn derive(&mut self) {
        let (a, b) = if self.initiator { (self.local, self.peer) } else { (self.peer, self.local) };
        let (mac, ltk) = crypto::f5(&self.dh, &self.na, &self.nb, &a.spec(), &b.spec());
        self.mac = mac;
        self.ltk = ltk;
    }

    fn check_value(&self, for_initiator: bool) -> B16 {
        let (a, b) = if self.initiator { (self.local, self.peer) } else { (self.peer, self.local) };
        let r = r_value(if matches!(self.method, Method::Passkey { .. }) { self.passkey } else { None });
        let io = |f: &[u8; 7]| [f[3], f[2], f[1]];
        if for_initiator {
            crypto::f6(&self.mac, &self.na, &self.nb, &r, &io(&self.preq), &a.spec(), &b.spec())
        } else {
            crypto::f6(&self.mac, &self.nb, &self.na, &r, &io(&self.pres), &b.spec(), &a.spec())
        }
    }

    /// After the public keys: start authentication stage 1.
    fn stage1(&mut self, rng: &mut impl Rng) -> Result<(), u8> {
        match self.method {
            Method::JustWorks | Method::NumericComparison => {
                if self.initiator {
                    self.na = self.random::<16>(rng).ok_or(reason::UNSPECIFIED)?;
                    self.st = St::WaitConfirm;
                } else {
                    self.nb = self.random::<16>(rng).ok_or(reason::UNSPECIFIED)?;
                    let c = self.own_confirm().ok_or(reason::UNSPECIFIED)?;
                    self.push(Pend::Confirm(c));
                    self.st = St::WaitRandom;
                }
            }
            Method::Passkey { local_inputs } => {
                if local_inputs {
                    self.push(Pend::AskPasskey);
                } else {
                    if !self.new_passkey(rng) {
                        return Err(reason::UNSPECIFIED);
                    }
                    self.push(Pend::Display);
                }
                self.round = 0;
                self.passkey_round(rng)?;
            }
        }
        Ok(())
    }

    /// Passkey round start: the initiator sends Cai once it knows the key.
    fn passkey_round(&mut self, rng: &mut impl Rng) -> Result<(), u8> {
        if self.initiator {
            if self.passkey.is_some() {
                self.na = self.random::<16>(rng).ok_or(reason::UNSPECIFIED)?;
                let c = self.own_confirm().ok_or(reason::UNSPECIFIED)?;
                self.push(Pend::Confirm(c));
                self.st = St::WaitConfirm;
            } else {
                self.st = St::WaitUser;
            }
        } else {
            self.st = St::WaitConfirm;
        }
        Ok(())
    }

    /// Responder, passkey: answer a held Cai once the key is known.
    fn passkey_answer(&mut self, rng: &mut impl Rng) -> Result<(), u8> {
        if self.passkey.is_some() {
            self.nb = self.random::<16>(rng).ok_or(reason::UNSPECIFIED)?;
            let c = self.own_confirm().ok_or(reason::UNSPECIFIED)?;
            self.push(Pend::Confirm(c));
            self.st = St::WaitRandom;
        } else {
            self.st = St::WaitUser;
        }
        Ok(())
    }

    /// Feeds one received SMP PDU.
    pub fn on_pdu(&mut self, pdu: &[u8], rng: &mut impl Rng, now: u64) {
        if self.st == St::TimedOut {
            // Vol 3 Part H §3.4: after SMP timeout, no further SMP procedures
            // may run on this physical link.
            return;
        }
        if let Err(r) = self.handle(pdu, rng, now) {
            // A Pairing Failed is not answered; an aborted pairing is not
            // restarted by anything but a new request.
            let send = pdu.first() != Some(&code::PAIRING_FAILED);
            self.failures = self.failures.saturating_add(1).min(6);
            let backoff = LOCKOUT_BASE_US << self.failures.saturating_sub(1);
            self.lockout_until = now.saturating_add(backoff);
            self.fail(r, send);
        }
    }

    fn handle(&mut self, pdu: &[u8], rng: &mut impl Rng, now: u64) -> Result<(), u8> {
        let Some(&c) = pdu.first() else { return Err(reason::INVALID_PARAMETERS) };
        if self.st == St::TimedOut {
            return Ok(());
        }
        if self.st == St::Failed || self.st == St::Done {
            // A new Pairing Request may restart a finished procedure (subject
            // to Vol 3 Part H §2.3.6 repeated-attempts lockout after failure).
            if !(c == code::PAIRING_REQUEST && !self.initiator) {
                return Ok(());
            }
            if self.st == St::Failed && now < self.lockout_until {
                return Err(reason::REPEATED_ATTEMPTS);
            }
            let (lockout_until, failures) = (self.lockout_until, self.failures);
            *self = Self::new(false, self.policy, self.local, self.peer);
            self.lockout_until = lockout_until;
            self.failures = failures;
        }
        let want = |n: usize| if pdu.len() == n { Ok(()) } else { Err(reason::INVALID_PARAMETERS) };
        if !matches!(self.st, St::Idle | St::Done | St::Failed | St::TimedOut) {
            // Refresh the 30 s SMP transaction timer on peer PDU progress (§3.4).
            self.deadline = now.saturating_add(TIMEOUT_US);
        }
        match (c, self.st) {
            (code::PAIRING_FAILED, _) => {
                want(2)?;
                return Err(pdu.get(1).copied().unwrap_or(reason::UNSPECIFIED));
            }
            (code::PAIRING_REQUEST, St::Idle) if !self.initiator => {
                want(7)?;
                self.preq.copy_from_slice(pdu);
                self.deadline = now.saturating_add(TIMEOUT_US);
                // Our response first: the method depends on both PDUs.
                self.pres = self.features(code::PAIRING_RESPONSE);
                self.negotiate()?;
                self.push(Pend::Response);
                if !self.keypair(rng) {
                    return Err(reason::UNSPECIFIED);
                }
                self.st = St::WaitPublicKey;
            }
            (code::PAIRING_RESPONSE, St::WaitResponse) => {
                want(7)?;
                self.pres.copy_from_slice(pdu);
                self.negotiate()?;
                if !self.keypair(rng) {
                    return Err(reason::UNSPECIFIED);
                }
                self.push(Pend::PublicKey);
                self.st = St::WaitPublicKey;
            }
            (code::PAIRING_PUBLIC_KEY, St::WaitPublicKey) => {
                want(65)?;
                let x = rev32(pdu.get(1..33).ok_or(reason::INVALID_PARAMETERS)?).ok_or(reason::INVALID_PARAMETERS)?;
                let y = rev32(pdu.get(33..65).ok_or(reason::INVALID_PARAMETERS)?).ok_or(reason::INVALID_PARAMETERS)?;
                self.peer_pk = Point { x, y };
                let keys = self.keys.as_ref().ok_or(reason::UNSPECIFIED)?;
                self.dh = keys.dh_key(&self.peer_pk, self.policy.allow_debug_keys).map_err(|_| reason::DHKEY_CHECK_FAILED)?;
                if !self.initiator {
                    self.push(Pend::PublicKey);
                }
                self.stage1(rng)?;
            }
            (code::PAIRING_CONFIRM, St::WaitConfirm) => {
                want(17)?;
                self.c_peer = rev16(pdu.get(1..).ok_or(reason::INVALID_PARAMETERS)?).ok_or(reason::INVALID_PARAMETERS)?;
                if self.initiator {
                    self.push(Pend::Random(self.na));
                    self.st = St::WaitRandom;
                } else {
                    // Passkey only (JW/NC responders send first).
                    if !matches!(self.method, Method::Passkey { .. }) {
                        return Err(reason::UNSPECIFIED);
                    }
                    self.passkey_answer(rng)?;
                }
            }
            (code::PAIRING_RANDOM, St::WaitRandom) => {
                want(17)?;
                let n = rev16(pdu.get(1..).ok_or(reason::INVALID_PARAMETERS)?).ok_or(reason::INVALID_PARAMETERS)?;
                let (pka, pkb) = self.pk_a().ok_or(reason::UNSPECIFIED)?;
                if self.initiator {
                    self.nb = n;
                    let expect = match self.method {
                        Method::Passkey { .. } => crypto::f4(&pkb, &pka, &n, self.r_bit()),
                        _ => crypto::f4(&pkb, &pka, &n, 0),
                    };
                    if !crypto::ct_eq(&expect, &self.c_peer) {
                        return Err(reason::CONFIRM_VALUE_FAILED);
                    }
                } else {
                    self.na = n;
                    if let Method::Passkey { .. } = self.method
                        && !crypto::ct_eq(&crypto::f4(&pka, &pkb, &n, self.r_bit()), &self.c_peer)
                    {
                        return Err(reason::CONFIRM_VALUE_FAILED);
                    }
                    self.push(Pend::Random(self.nb));
                }
                match self.method {
                    Method::JustWorks => self.after_stage1(),
                    Method::NumericComparison => {
                        self.push(Pend::Compare);
                        self.st = St::WaitUser;
                    }
                    Method::Passkey { .. } => {
                        self.round += 1;
                        if self.round >= 20 {
                            self.after_stage1();
                        } else {
                            self.passkey_round(rng)?;
                        }
                    }
                }
            }
            (code::PAIRING_DHKEY_CHECK, St::WaitCheck) | (code::PAIRING_DHKEY_CHECK, St::WaitUser) if !self.initiator => {
                want(17)?;
                let e = rev16(pdu.get(1..).ok_or(reason::INVALID_PARAMETERS)?).ok_or(reason::INVALID_PARAMETERS)?;
                if self.st == St::WaitUser {
                    // Numeric comparison: the user has not answered yet.
                    if self.method != Method::NumericComparison || self.held_check.is_some() {
                        return Err(reason::UNSPECIFIED);
                    }
                    self.held_check = Some(e);
                    return Ok(());
                }
                self.responder_check(e)?;
            }
            (code::PAIRING_DHKEY_CHECK, St::WaitCheck) => {
                want(17)?;
                let e = rev16(pdu.get(1..).ok_or(reason::INVALID_PARAMETERS)?).ok_or(reason::INVALID_PARAMETERS)?;
                if !crypto::ct_eq(&e, &self.check_value(false)) {
                    return Err(reason::DHKEY_CHECK_FAILED);
                }
                self.push(Pend::Encrypt);
                self.st = St::WaitEncryption;
            }
            (code::IDENTITY_INFORMATION, St::WaitKeys) if self.peer_irk.is_none() => {
                want(17)?;
                let irk = rev16(pdu.get(1..).ok_or(reason::INVALID_PARAMETERS)?).ok_or(reason::INVALID_PARAMETERS)?;
                if irk == [0u8; 16] {
                    return Err(reason::INVALID_PARAMETERS);
                }
                self.peer_irk = Some(irk);
            }
            (code::IDENTITY_ADDRESS_INFORMATION, St::WaitKeys) if self.peer_irk.is_some() && self.peer_identity.is_none() => {
                want(8)?;
                let kind = pdu.get(1).copied().ok_or(reason::INVALID_PARAMETERS)?;
                if kind > 1 {
                    return Err(reason::INVALID_PARAMETERS);
                }
                let mut addr = [0u8; 6];
                addr.copy_from_slice(pdu.get(2..8).ok_or(reason::INVALID_PARAMETERS)?);
                self.peer_identity = Some(Addr { kind, addr });
                self.keys_received();
            }
            (code::SECURITY_REQUEST, St::Idle) if self.initiator => {
                want(2)?;
                self.start(now);
            }
            (code::KEYPRESS_NOTIFICATION, St::WaitConfirm | St::WaitRandom | St::WaitUser) if matches!(self.method, Method::Passkey { .. }) => {
                want(2)?;
                if pdu.get(1).copied().unwrap_or(u8::MAX) > 4 {
                    return Err(reason::INVALID_PARAMETERS);
                }
            }
            (c, _) if c > code::KEYPRESS_NOTIFICATION || c == 0 => return Err(reason::COMMAND_NOT_SUPPORTED),
            _ => return Err(reason::UNSPECIFIED),
        }
        Ok(())
    }

    fn after_stage1(&mut self) {
        self.derive();
        if self.initiator {
            let e = self.check_value(true);
            self.push(Pend::Check(e));
        }
        self.st = St::WaitCheck;
        if let (false, Some(e)) = (self.initiator, self.held_check.take())
            && let Err(r) = self.responder_check(e) {
                self.fail(r, true);
            }
    }

    fn responder_check(&mut self, ea: B16) -> Result<(), u8> {
        if !crypto::ct_eq(&ea, &self.check_value(true)) {
            return Err(reason::DHKEY_CHECK_FAILED);
        }
        let eb = self.check_value(false);
        self.push(Pend::Check(eb));
        self.push(Pend::Encrypt);
        self.st = St::WaitEncryption;
        Ok(())
    }

    /// Numeric comparison answer.
    pub fn confirm(&mut self, ok: bool) {
        if self.st != St::WaitUser || self.method != Method::NumericComparison || self.user_ok {
            return;
        }
        if !ok {
            self.fail(reason::NUMERIC_COMPARISON_FAILED, true);
            return;
        }
        self.user_ok = true;
        self.after_stage1();
    }

    /// Passkey entered by the user (`None`: the user cancelled).
    pub fn passkey(&mut self, value: Option<u32>, rng: &mut impl Rng) {
        if !matches!(self.method, Method::Passkey { local_inputs: true })
            || self.passkey.is_some()
            || !matches!(self.st, St::WaitConfirm | St::WaitUser)
        {
            return;
        }
        match value {
            Some(v) if v < 1_000_000 => {
                self.passkey = Some(v);
                let r = if self.initiator {
                    if self.st == St::WaitUser { self.passkey_round(rng) } else { Ok(()) }
                } else if self.st == St::WaitUser {
                    self.passkey_answer(rng)
                } else {
                    Ok(())
                };
                if let Err(r) = r {
                    self.fail(r, true);
                }
            }
            _ => self.fail(reason::PASSKEY_ENTRY_FAILED, true),
        }
    }

    /// Peripheral: the LTK for the controller's LTK request (EDIV 0, Rand
    /// 0) once the DHKey checks passed.
    pub fn ltk(&self) -> Option<B16> {
        matches!(self.st, St::WaitEncryption | St::WaitKeys | St::Done).then_some(self.ltk)
    }

    fn dists(&self) -> (u8, u8) {
        if self.preq[3] & self.pres[3] & AUTH_BONDING == 0 {
            return (0, 0);
        }
        (self.preq[5] & self.pres[5], self.preq[6] & self.pres[6])
    }

    /// The link is now encrypted with the LTK: distribute keys.
    pub fn encrypted(&mut self) {
        if self.st != St::WaitEncryption {
            return;
        }
        let (idist, rdist) = self.dists();
        // The responder distributes first (Vol 3 Part H §3.6.1).
        if !self.initiator && rdist & DIST_ID != 0 {
            self.push(Pend::IdInfo);
            self.push(Pend::IdAddr);
        }
        let peer_sends = if self.initiator { rdist } else { idist };
        self.st = St::WaitKeys;
        if peer_sends & DIST_ID == 0 {
            self.keys_received();
        }
    }

    fn keys_received(&mut self) {
        let (idist, _) = self.dists();
        if self.initiator && idist & DIST_ID != 0 {
            self.push(Pend::IdInfo);
            self.push(Pend::IdAddr);
        }
        self.push(Pend::Paired);
        self.st = St::Done;
        self.failures = 0;
        self.lockout_until = 0;
        self.wipe_ephemeral();
    }

    /// Next action; PDUs are written into `out` (≥ [`MAX_PDU`] bytes).
    pub fn poll(&mut self, now: u64, out: &mut [u8]) -> Action {
        if !self.finished() && self.st != St::Idle && now >= self.deadline {
            // SMP timeout: no Pairing Failed is sent, and no new SMP procedure
            // may run on this physical link (§3.4).
            self.fail(reason::UNSPECIFIED, false);
            self.q = [None; 6];
            self.st = St::TimedOut;
            return Action::Failed(reason::UNSPECIFIED);
        }
        let Some(p) = self.q.first().copied().flatten() else { return Action::Idle };
        self.q.rotate_left(1);
        if let Some(last) = self.q.last_mut() {
            *last = None;
        }
        match self.emit(p, out) {
            Some(act) => act,
            None => {
                self.fail(reason::UNSPECIFIED, false);
                self.q = [None; 6];
                Action::Failed(reason::UNSPECIFIED)
            }
        }
    }

    fn emit(&mut self, p: Pend, out: &mut [u8]) -> Option<Action> {
        let mut pdu = |code: u8, v: &[u8]| -> Option<Action> {
            *out.first_mut()? = code;
            put_rev(out, 1, v)?;
            Some(Action::Send(1 + v.len()))
        };
        Some(match p {
            Pend::Request => {
                out.get_mut(..7)?.copy_from_slice(&self.preq);
                Action::Send(7)
            }
            Pend::Response => {
                out.get_mut(..7)?.copy_from_slice(&self.pres);
                Action::Send(7)
            }
            Pend::PublicKey => {
                let k = self.keys.as_ref()?.public;
                *out.first_mut()? = code::PAIRING_PUBLIC_KEY;
                put_rev(out, 1, &k.x)?;
                put_rev(out, 33, &k.y)?;
                Action::Send(65)
            }
            Pend::Confirm(c) => pdu(code::PAIRING_CONFIRM, &c)?,
            Pend::Random(n) => pdu(code::PAIRING_RANDOM, &n)?,
            Pend::Check(e) => pdu(code::PAIRING_DHKEY_CHECK, &e)?,
            Pend::Fail(r) => {
                out.get_mut(..2)?.copy_from_slice(&[code::PAIRING_FAILED, r]);
                Action::Send(2)
            }
            Pend::IdInfo => {
                let irk = self.policy.irk?;
                pdu(code::IDENTITY_INFORMATION, &irk)?
            }
            Pend::IdAddr => {
                let id = self.policy.identity;
                *out.first_mut()? = code::IDENTITY_ADDRESS_INFORMATION;
                *out.get_mut(1)? = id.kind;
                out.get_mut(2..8)?.copy_from_slice(&id.addr);
                Action::Send(8)
            }
            Pend::Display => Action::Display(self.passkey?),
            Pend::Compare => {
                let (pka, pkb) = self.pk_a()?;
                Action::Compare(crypto::g2(&pka, &pkb, &self.na, &self.nb))
            }
            Pend::AskPasskey => Action::AskPasskey,
            Pend::Encrypt => Action::Encrypt(self.ltk),
            Pend::Paired => Action::Paired(Keys {
                ltk: self.ltk,
                authenticated: self.method != Method::JustWorks,
                key_size: 16,
                peer_irk: self.peer_irk,
                peer_identity: self.peer_identity,
                bond: self.preq[3] & self.pres[3] & AUTH_BONDING != 0,
            }),
            Pend::Failed(r) => Action::Failed(r),
        })
    }
}

impl Drop for Pairing {
    fn drop(&mut self) {
        self.wipe_all_secrets();
    }
}
