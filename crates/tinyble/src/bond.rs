//! Bonding persistence over a caller-owned storage contract.
//!
//! The core owns no storage and no filesystem: a [`BondStore`] reads and
//! writes fixed [`RECORD`]-byte records by slot number (a flash page, an
//! EEPROM region, a LittleDOʳS resource — the caller decides). Records are
//! self-describing (magic, version, checksum), so erased (0xFF) or zeroed
//! storage and torn writes read as empty slots, never as keys.
//!
//! Key management on reconnection: [`find`] matches a peer by identity
//! address or by resolving a resolvable private address with the stored
//! IRK; [`accept_repair`] refuses to replace an authenticated bond with an
//! unauthenticated one (downgrade); [`save`] replaces the bond of the same
//! identity, else an empty slot, else the least recently used one.

use crate::crypto::{self, B16};
use crate::smp::{Addr, Keys};

/// Record size.
pub const RECORD: usize = 64;
const MAGIC: u8 = 0xB1;
const VERSION: u8 = 1;

/// A stored bond.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Bond {
    /// The peer's identity (its identity address if distributed, else the
    /// address it connected with).
    pub peer: Addr,
    /// The peer's IRK, if distributed.
    pub peer_irk: Option<B16>,
    /// Long-term key (big-endian).
    pub ltk: B16,
    /// Obtained with MITM protection.
    pub authenticated: bool,
    /// Key size.
    pub key_size: u8,
    /// Client Characteristic Configuration bits ([`crate::gatt::Conn`]).
    pub cccd: u32,
    /// Use counter (higher = more recent).
    pub seq: u32,
}

impl core::fmt::Debug for Bond {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Bond")
            .field("peer", &self.peer)
            .field("has_irk", &self.peer_irk.is_some())
            .field("authenticated", &self.authenticated)
            .field("key_size", &self.key_size)
            .field("cccd", &self.cccd)
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl Bond {
    /// A bond from fresh pairing keys with a peer seen at `addr`.
    pub fn from_keys(addr: Addr, k: &Keys, seq: u32) -> Self {
        Self { peer: k.peer_identity.unwrap_or(addr), peer_irk: k.peer_irk, ltk: k.ltk, authenticated: k.authenticated, key_size: k.key_size, cccd: 0, seq }
    }

    /// Whether this bond belongs to a peer seen at `addr`.
    pub fn matches(&self, addr: &Addr) -> bool {
        if self.peer == *addr {
            return true;
        }
        match (self.peer_irk, addr.kind) {
            (Some(irk), 1) => crypto::resolves(&irk, &addr.addr),
            _ => false,
        }
    }

    /// Encodes the record.
    pub fn encode(&self) -> [u8; RECORD] {
        let mut r = [0u8; RECORD];
        r[0] = MAGIC;
        r[1] = VERSION;
        r[2] = (self.authenticated as u8) | ((self.peer_irk.is_some() as u8) << 1);
        r[3] = self.key_size;
        r[4] = self.peer.kind;
        r[5..11].copy_from_slice(&self.peer.addr);
        r[11..27].copy_from_slice(&self.ltk);
        r[27..43].copy_from_slice(&self.peer_irk.unwrap_or([0; 16]));
        r[43..47].copy_from_slice(&self.cccd.to_le_bytes());
        r[47..51].copy_from_slice(&self.seq.to_le_bytes());
        let c = checksum(&r[..62]);
        r[62..].copy_from_slice(&c.to_le_bytes());
        r
    }

    /// Decodes a record; `None` for empty, erased, foreign or damaged
    /// records.
    pub fn decode(r: &[u8; RECORD]) -> Option<Self> {
        if r[0] != MAGIC || r[1] != VERSION || u16::from_le_bytes([r[62], r[63]]) != checksum(&r[..62]) {
            return None;
        }
        if r[2] & !0b11 != 0 || r[4] > 1 || !(7..=16).contains(&r[3]) {
            return None;
        }
        if r[51..62].iter().any(|&b| b != 0) {
            return None;
        }
        let mut addr = [0u8; 6];
        addr.copy_from_slice(&r[5..11]);
        let mut ltk = [0u8; 16];
        ltk.copy_from_slice(&r[11..27]);
        if ltk == [0u8; 16] {
            return None;
        }
        let mut irk = [0u8; 16];
        irk.copy_from_slice(&r[27..43]);
        let peer_irk = if r[2] & 2 != 0 {
            if irk == [0u8; 16] {
                return None;
            }
            Some(irk)
        } else {
            None
        };
        Some(Self {
            peer: Addr { kind: r[4], addr },
            peer_irk,
            ltk,
            authenticated: r[2] & 1 != 0,
            key_size: r[3],
            cccd: u32::from_le_bytes([r[43], r[44], r[45], r[46]]),
            seq: u32::from_le_bytes([r[47], r[48], r[49], r[50]]),
        })
    }
}

/// Fletcher-16 (integrity against torn writes and erased storage, not an
/// authenticator).
fn checksum(b: &[u8]) -> u16 {
    let (mut a, mut s) = (0u16, 0u16);
    for &x in b {
        a = (a + x as u16) % 255;
        s = (s + a) % 255;
    }
    (s << 8) | a
}

/// Storage failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The slot does not exist.
    Slot,
    /// The medium failed.
    Io,
    /// Replacing an existing bond would downgrade authentication or key size
    /// (or the bond carries an invalid all-zero key/IRK).
    Downgrade,
}

/// Caller-owned bond storage.
pub trait BondStore {
    /// Number of slots.
    fn slots(&self) -> u8;
    /// Reads slot `n`.
    fn read(&mut self, n: u8, rec: &mut [u8; RECORD]) -> Result<(), StoreError>;
    /// Writes slot `n` (an all-zero record erases it).
    fn write(&mut self, n: u8, rec: &[u8; RECORD]) -> Result<(), StoreError>;
}

/// Finds the bond of a peer seen at `addr`.
pub fn find(store: &mut impl BondStore, addr: &Addr) -> Result<Option<(u8, Bond)>, StoreError> {
    let mut rec = [0u8; RECORD];
    for n in 0..store.slots() {
        store.read(n, &mut rec)?;
        if let Some(b) = Bond::decode(&rec)
            && b.matches(addr) {
                return Ok(Some((n, b)));
            }
    }
    Ok(None)
}

/// Whether a new pairing may replace `existing` (no downgrade from an
/// authenticated bond to an unauthenticated one, nor to a shorter key).
pub fn accept_repair(existing: &Bond, new: &Keys) -> bool {
    (new.authenticated || !existing.authenticated) && new.key_size >= existing.key_size
}

/// Stores `bond`: over the same peer (refusing authentication or key-size
/// downgrade), else an empty slot, else the least recently used. Any
/// duplicate slot for the same peer is cleared. Returns the slot.
pub fn save(store: &mut impl BondStore, bond: &Bond) -> Result<u8, StoreError> {
    if bond.ltk == [0u8; 16] || bond.peer_irk == Some([0u8; 16]) {
        return Err(StoreError::Downgrade);
    }
    let mut rec = [0u8; RECORD];
    let (mut matched, mut empty, mut lru): (Option<u8>, Option<u8>, Option<(u8, u32)>) = (None, None, None);
    let slots = store.slots();
    // First pass: check all matching slots for downgrade before writing.
    for n in 0..slots {
        store.read(n, &mut rec)?;
        match Bond::decode(&rec) {
            Some(b) if b.peer == bond.peer || bond.peer_irk.is_some_and(|i| b.peer_irk.is_some_and(|bi| crypto::ct_eq(&bi, &i))) => {
                let allowed = (bond.authenticated || !b.authenticated) && bond.key_size >= b.key_size;
                if !allowed {
                    return Err(StoreError::Downgrade);
                }
                if matched.is_none() {
                    matched = Some(n);
                }
            }
            Some(b) => {
                if lru.is_none_or(|(_, s)| b.seq < s) {
                    lru = Some((n, b.seq));
                }
            }
            None => {
                if empty.is_none() {
                    empty = Some(n);
                }
            }
        }
    }
    let target = matched.or(empty).or(lru.map(|(n, _)| n)).ok_or(StoreError::Slot)?;
    let encoded = bond.encode();
    store.write(target, &encoded)?;
    // Clear any stale duplicate records matching this peer/IRK.
    if matched.is_some() {
        for n in (target + 1)..slots {
            store.read(n, &mut rec)?;
            if let Some(b) = Bond::decode(&rec)
                && (b.peer == bond.peer || bond.peer_irk.is_some_and(|i| b.peer_irk.is_some_and(|bi| crypto::ct_eq(&bi, &i))))
            {
                store.write(n, &[0; RECORD])?;
            }
        }
    }
    Ok(target)
}

/// Erases slot `n`.
pub fn remove(store: &mut impl BondStore, n: u8) -> Result<(), StoreError> {
    store.write(n, &[0; RECORD])
}
