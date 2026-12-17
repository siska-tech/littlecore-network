//! GAP connection lifecycle: a fixed table of links with generation-checked
//! ids, the central connection procedure with a deadline and cancel, the
//! peripheral side (advertising stops on connection), encryption start and
//! LTK requests, disconnection and controller reset.
//!
//! The table issues no HCI itself: methods return what to send, encoders in
//! [`cmd`] build the packets, and [`Gap::on_event`] consumes the events.

use crate::hci::{Event, Opcode, command};
use crate::smp::Addr;

/// Additional opcodes.
pub mod op {
    use crate::hci::Opcode;
    /// HCI_LE_Create_Connection.
    pub const LE_CREATE_CONNECTION: Opcode = Opcode::new(0x08, 0x000D);
    /// HCI_LE_Create_Connection_Cancel.
    pub const LE_CREATE_CONNECTION_CANCEL: Opcode = Opcode::new(0x08, 0x000E);
    /// HCI_LE_Enable_Encryption.
    pub const LE_ENABLE_ENCRYPTION: Opcode = Opcode::new(0x08, 0x0019);
    /// HCI_LE_Long_Term_Key_Request_Reply.
    pub const LE_LTK_REPLY: Opcode = Opcode::new(0x08, 0x001A);
    /// HCI_LE_Long_Term_Key_Request_Negative_Reply.
    pub const LE_LTK_NEGATIVE_REPLY: Opcode = Opcode::new(0x08, 0x001B);
}

/// Command encoders.
pub mod cmd {
    use super::{Addr, command, op};

    /// Connection parameters (controller units).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ConnParams {
        /// Scan interval, 0.625 ms.
        pub scan_interval: u16,
        /// Scan window, 0.625 ms.
        pub scan_window: u16,
        /// Minimum connection interval, 1.25 ms.
        pub interval_min: u16,
        /// Maximum connection interval, 1.25 ms.
        pub interval_max: u16,
        /// Peripheral latency.
        pub latency: u16,
        /// Supervision timeout, 10 ms.
        pub timeout: u16,
    }

    impl ConnParams {
        /// 60 ms scan, 30–50 ms interval, 4 s supervision timeout.
        pub const DEFAULT: Self = Self { scan_interval: 96, scan_window: 96, interval_min: 24, interval_max: 40, latency: 0, timeout: 400 };
    }

    /// HCI_LE_Create_Connection to `peer` (no filter accept list, public own
    /// address).
    pub fn le_create_connection(buf: &mut [u8], peer: &Addr, p: &ConnParams) -> Option<usize> {
        let mut b = [0u8; 25];
        let w = |b: &mut [u8; 25], at: usize, v: u16| {
            if let Some(d) = b.get_mut(at..at + 2) {
                d.copy_from_slice(&v.to_le_bytes());
            }
        };
        w(&mut b, 0, p.scan_interval);
        w(&mut b, 2, p.scan_window);
        b[4] = 0; // initiator filter policy: use peer address
        b[5] = peer.kind;
        b[6..12].copy_from_slice(&peer.addr);
        b[12] = 0; // own address type: public
        w(&mut b, 13, p.interval_min);
        w(&mut b, 15, p.interval_max);
        w(&mut b, 17, p.latency);
        w(&mut b, 19, p.timeout);
        // Minimum / maximum CE length: 0.
        command(buf, op::LE_CREATE_CONNECTION, &b)
    }

    /// HCI_LE_Create_Connection_Cancel.
    pub fn le_create_connection_cancel(buf: &mut [u8]) -> Option<usize> {
        command(buf, op::LE_CREATE_CONNECTION_CANCEL, &[])
    }

    /// HCI_LE_Enable_Encryption with an LE Secure Connections LTK
    /// (big-endian, as SMP reports it; EDIV and Rand are 0).
    pub fn le_enable_encryption(buf: &mut [u8], handle: u16, ltk: &[u8; 16]) -> Option<usize> {
        let mut b = [0u8; 28];
        b[..2].copy_from_slice(&handle.to_le_bytes());
        for (d, s) in b[12..].iter_mut().zip(ltk.iter().rev()) {
            *d = *s;
        }
        command(buf, op::LE_ENABLE_ENCRYPTION, &b)
    }

    /// HCI_LE_Long_Term_Key_Request_Reply (LTK big-endian).
    pub fn le_ltk_reply(buf: &mut [u8], handle: u16, ltk: &[u8; 16]) -> Option<usize> {
        let mut b = [0u8; 18];
        b[..2].copy_from_slice(&handle.to_le_bytes());
        for (d, s) in b[2..].iter_mut().zip(ltk.iter().rev()) {
            *d = *s;
        }
        command(buf, op::LE_LTK_REPLY, &b)
    }

    /// HCI_LE_Long_Term_Key_Request_Negative_Reply.
    pub fn le_ltk_negative_reply(buf: &mut [u8], handle: u16) -> Option<usize> {
        command(buf, op::LE_LTK_NEGATIVE_REPLY, &handle.to_le_bytes())
    }
}

/// Link role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// We initiated.
    Central,
    /// We advertised.
    Peripheral,
}

/// Link state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkState {
    /// Connected, not encrypted.
    Open,
    /// Encryption requested or LTK request pending.
    Encrypting,
    /// Encrypted.
    Encrypted,
    /// Disconnect requested.
    Closing,
}

/// A generation-checked link reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkId {
    slot: u8,
    generation: u16,
}

/// A connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    /// Controller handle.
    pub handle: u16,
    /// Our role.
    pub role: Role,
    /// Peer address as connected.
    pub peer: Addr,
    /// State.
    pub state: LinkState,
    id: LinkId,
}

impl Link {
    /// The link's id.
    pub fn id(&self) -> LinkId {
        self.id
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Connecting {
    Idle,
    Pending { peer: Addr, deadline: u64 },
    Cancelling,
}

/// Lifecycle notifications.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GapEvent {
    /// A link is up.
    Connected(LinkId),
    /// The controller reported a connection, but the table is full: send
    /// HCI_Disconnect for `handle` (reason 0x0D, low resources).
    Rejected(u16),
    /// The central connection attempt failed with this status.
    ConnectFailed(u8),
    /// The connection attempt was cancelled after its deadline.
    ConnectTimeout,
    /// A link is gone; its id is now stale.
    Disconnected(LinkId, u8),
    /// Encryption is on.
    Encrypted(LinkId),
    /// Encryption failed (status); e.g. 0x06 PIN or key missing on a
    /// bonded reconnection: the bond is no longer valid on the peer.
    EncryptionFailed(LinkId, u8),
    /// Peripheral: the controller asks for the LTK (reply with
    /// [`cmd::le_ltk_reply`] or the negative reply).
    LtkRequest(LinkId),
    /// Not a lifecycle event.
    None,
}

/// Errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GapError {
    /// A connection attempt is already in progress.
    Busy,
    /// The id is stale (link gone, or controller reset).
    Stale,
    /// The table is full.
    Full,
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GapStats {
    /// Links opened.
    pub connected: u32,
    /// Links closed.
    pub disconnected: u32,
    /// Connections refused for lack of a slot.
    pub rejected: u32,
    /// Events for unknown handles (ignored).
    pub unknown: u32,
}

/// The link table.
#[derive(Debug)]
pub struct Gap<const C: usize> {
    links: [Option<Link>; C],
    generation: u16,
    connecting: Connecting,
    advertising: bool,
    /// Counters.
    pub stats: GapStats,
}

impl<const C: usize> Default for Gap<C> {
    fn default() -> Self {
        Self::new()
    }
}

fn le16(p: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*p.get(at)?, *p.get(at + 1)?]))
}

impl<const C: usize> Gap<C> {
    /// An empty table.
    pub const fn new() -> Self {
        Self { links: [None; C], generation: 0, connecting: Connecting::Idle, advertising: false, stats: GapStats { connected: 0, disconnected: 0, rejected: 0, unknown: 0 } }
    }

    /// The link of `id`, if still current.
    pub fn link(&self, id: LinkId) -> Option<&Link> {
        self.links.get(id.slot as usize)?.as_ref().filter(|l| l.id == id)
    }

    /// The link with controller handle `handle`.
    pub fn by_handle(&self, handle: u16) -> Option<&Link> {
        self.links.iter().flatten().find(|l| l.handle == handle)
    }

    fn by_handle_mut(&mut self, handle: u16) -> Option<&mut Link> {
        self.links.iter_mut().flatten().find(|l| l.handle == handle)
    }

    /// Open links.
    pub fn count(&self) -> usize {
        self.links.iter().flatten().count()
    }

    /// Whether we are advertising (as far as the table knows).
    pub fn advertising(&self) -> bool {
        self.advertising
    }

    /// Record that advertising was enabled / disabled.
    pub fn set_advertising(&mut self, on: bool) {
        self.advertising = on;
    }

    /// Starts a central connection attempt (send
    /// [`cmd::le_create_connection`] next).
    pub fn connect(&mut self, peer: Addr, now: u64, timeout_us: u64) -> Result<(), GapError> {
        if self.connecting != Connecting::Idle {
            return Err(GapError::Busy);
        }
        if self.links.iter().all(Option::is_some) {
            return Err(GapError::Full);
        }
        self.connecting = Connecting::Pending { peer, deadline: now.saturating_add(timeout_us) };
        Ok(())
    }

    /// `true` when the attempt's deadline passed: send
    /// [`cmd::le_create_connection_cancel`].
    pub fn poll(&mut self, now: u64) -> bool {
        if let Connecting::Pending { deadline, .. } = self.connecting
            && now >= deadline
        {
            self.connecting = Connecting::Cancelling;
            return true;
        }
        false
    }

    /// Requests a disconnection (send HCI_Disconnect with the handle).
    pub fn disconnect(&mut self, id: LinkId) -> Result<u16, GapError> {
        let l = self.links.get_mut(id.slot as usize).and_then(Option::as_mut).filter(|l| l.id == id).ok_or(GapError::Stale)?;
        l.state = LinkState::Closing;
        Ok(l.handle)
    }

    /// Central: encryption requested (send [`cmd::le_enable_encryption`]).
    pub fn encrypting(&mut self, id: LinkId) -> Result<u16, GapError> {
        let l = self.links.get_mut(id.slot as usize).and_then(Option::as_mut).filter(|l| l.id == id).ok_or(GapError::Stale)?;
        l.state = LinkState::Encrypting;
        Ok(l.handle)
    }

    /// Controller reset: every link is gone and every id stale.
    pub fn reset(&mut self) {
        self.links = [None; C];
        self.generation = self.generation.wrapping_add(1);
        self.connecting = Connecting::Idle;
        self.advertising = false;
    }

    fn open(&mut self, handle: u16, role: Role, peer: Addr) -> GapEvent {
        if self.by_handle(handle).is_some() {
            // Duplicate handle: the controller and the table disagree.
            self.stats.unknown = self.stats.unknown.saturating_add(1);
            return GapEvent::Rejected(handle);
        }
        let Some(slot) = self.links.iter().position(Option::is_none) else {
            self.stats.rejected = self.stats.rejected.saturating_add(1);
            return GapEvent::Rejected(handle);
        };
        self.generation = self.generation.wrapping_add(1);
        let id = LinkId { slot: slot as u8, generation: self.generation };
        if let Some(s) = self.links.get_mut(slot) {
            *s = Some(Link { handle, role, peer, state: LinkState::Open, id });
        }
        self.stats.connected = self.stats.connected.saturating_add(1);
        GapEvent::Connected(id)
    }

    /// Consumes an HCI event.
    pub fn on_event(&mut self, ev: &Event<'_>) -> GapEvent {
        match *ev {
            Event::LeConnected { status, handle, role, peer_type, peer } => {
                let peer = Addr { kind: peer_type & 1, addr: peer };
                if status != 0 {
                    // Core Vol 4 Part E §7.7.65.1: on failure other fields
                    // (including `role`) are undefined; clear any pending
                    // outbound connection attempt regardless of `role`.
                    if !matches!(self.connecting, Connecting::Idle) {
                        let was = core::mem::replace(&mut self.connecting, Connecting::Idle);
                        return match (status, was) {
                            (0x02, Connecting::Cancelling) => GapEvent::ConnectTimeout,
                            (s, _) => GapEvent::ConnectFailed(s),
                        };
                    }
                    return if role == 0 { GapEvent::ConnectFailed(status) } else { GapEvent::None };
                }
                if role == 0 {
                    self.connecting = Connecting::Idle;
                    self.open(handle, Role::Central, peer)
                } else {
                    // Legacy advertising stops when a connection is made.
                    self.advertising = false;
                    self.open(handle, Role::Peripheral, peer)
                }
            }
            Event::Disconnected { status: 0, handle, reason } => {
                let Some(l) = self.by_handle(handle).copied() else {
                    self.stats.unknown = self.stats.unknown.saturating_add(1);
                    return GapEvent::None;
                };
                if let Some(s) = self.links.get_mut(l.id.slot as usize) {
                    *s = None;
                }
                self.stats.disconnected = self.stats.disconnected.saturating_add(1);
                GapEvent::Disconnected(l.id, reason)
            }
            Event::Other(0x08, p) if p.len() == 4 => {
                // Encryption Change v1: status, handle, enabled.
                let (Some(&status), Some(handle), Some(&on)) = (p.first(), le16(p, 1), p.get(3)) else { return GapEvent::None };
                let Some(l) = self.by_handle_mut(handle & 0x0FFF) else { return GapEvent::None };
                if status == 0 && on != 0 {
                    l.state = LinkState::Encrypted;
                    GapEvent::Encrypted(l.id)
                } else {
                    l.state = LinkState::Open;
                    GapEvent::EncryptionFailed(l.id, if status == 0 { 0xFF } else { status })
                }
            }
            Event::Other(0x30, p) if p.len() == 3 => {
                // Encryption Key Refresh Complete.
                let (Some(&status), Some(handle)) = (p.first(), le16(p, 1)) else { return GapEvent::None };
                let Some(l) = self.by_handle_mut(handle & 0x0FFF) else { return GapEvent::None };
                if status == 0 {
                    l.state = LinkState::Encrypted;
                    GapEvent::Encrypted(l.id)
                } else {
                    GapEvent::EncryptionFailed(l.id, status)
                }
            }
            Event::Other(0x3E, p) if p.first() == Some(&0x05) && p.len() == 13 => {
                // LE Long Term Key Request: handle, Rand(8), EDIV(2).
                let Some(handle) = le16(p, 1) else { return GapEvent::None };
                let Some(l) = self.by_handle_mut(handle & 0x0FFF) else { return GapEvent::None };
                if l.role != Role::Peripheral || l.state == LinkState::Closing {
                    return GapEvent::None;
                }
                l.state = LinkState::Encrypting;
                GapEvent::LtkRequest(l.id)
            }
            Event::CommandComplete { opcode, ret, .. } if opcode == op::LE_CREATE_CONNECTION_CANCEL && ret.first().is_some_and(|&s| s != 0) => {
                if matches!(self.connecting, Connecting::Cancelling) {
                    self.connecting = Connecting::Idle;
                    return GapEvent::ConnectTimeout;
                }
                GapEvent::None
            }
            Event::CommandStatus { status, opcode, .. } if opcode == op::LE_CREATE_CONNECTION && status != 0 => {
                self.connecting = Connecting::Idle;
                GapEvent::ConnectFailed(status)
            }
            _ => GapEvent::None,
        }
    }

    /// Whether `opcode` is one of this module's commands.
    pub fn is_gap_opcode(opcode: Opcode) -> bool {
        [op::LE_CREATE_CONNECTION, op::LE_CREATE_CONNECTION_CANCEL, op::LE_ENABLE_ENCRYPTION, op::LE_LTK_REPLY, op::LE_LTK_NEGATIVE_REPLY].contains(&opcode)
    }
}
