//! Caller-owned frame pool with per-class reservations and generation-checked
//! handles.
//!
//! One contiguous, 4-byte-aligned region supplied by the caller is cut into
//! equal slots. Every slot belongs to at most one [`Class`] at a time.
//! Each class has a *reserve*: slots only that class may take. The remaining
//! slots are shared. Because `sum(reserve) <= slots` is checked at
//! construction and a class below its reserve is always served first from
//! the free set, **no class can be starved by another**: Wi-Fi RX flooding
//! cannot take the slot Bluetooth or the control path needs (the cyw43 0.7.0
//! failure mode where a full Bluetooth RX queue stalls the Wi-Fi runner).
//!
//! Handles carry a generation. [`FramePool::reset`] (controller reset) bumps
//! every generation, so a handle from before the reset can never reach a
//! slot that was reused after it. Slots handed to the transport for DMA are
//! not recycled by a reset until the transport releases them
//! ([`Owner::Transport`] → quarantine).

use core::ops::Range;

/// Buffer classes. The reserve of each is set in [`PoolConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Class {
    /// Frames received from the WLAN function (data, events, ioctl replies).
    WifiRx = 0,
    /// Ethernet frames to send.
    WifiTx = 1,
    /// HCI packets from the controller.
    BtRx = 2,
    /// HCI packets to the controller.
    BtTx = 3,
    /// ioctl / iovar requests.
    Control = 4,
}

/// Number of classes.
pub const CLASSES: usize = 5;

/// Who may touch a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// The driver core.
    Driver,
    /// The upper layer (network stack / Bluetooth host): zero-copy hand-off.
    Upper,
    /// The transport (DMA in flight). Not recycled until released.
    Transport,
}

/// Pool geometry.
#[derive(Clone, Copy, Debug)]
pub struct PoolConfig {
    /// Bytes per slot (multiple of 4).
    pub slot_size: usize,
    /// Reserved slots per class, indexed by `Class as usize`.
    pub reserve: [u8; CLASSES],
}

/// A generation-checked reference to a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle {
    index: u8,
    generation: u16,
}

impl Handle {
    /// Slot index (diagnostics only).
    pub fn index(&self) -> u8 {
        self.index
    }
}

/// Pool errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolError {
    /// Region not 4-byte aligned, slot size not a multiple of 4, too many
    /// slots for the metadata, or reserves exceed the slot count.
    Config,
    /// No slot available for this class (its reserve is in use and the
    /// shared part is exhausted).
    Exhausted,
    /// Handle from an earlier generation or already freed.
    Stale,
    /// Operation not allowed for the slot's current owner.
    Owner,
    /// Length larger than the slot.
    Length,
}

#[derive(Clone, Copy, Debug)]
struct Meta {
    generation: u16,
    /// `CLASSES` = free.
    class: u8,
    owner: Owner,
    len: u16,
    /// Quarantined by a reset while the transport held it.
    quarantined: bool,
}

const FREE: u8 = CLASSES as u8;

/// The pool. `N` is the metadata capacity (maximum slot count, ≤ 64).
pub struct FramePool<'a, const N: usize> {
    mem: &'a mut [u8],
    slot: usize,
    slots: usize,
    meta: [Meta; N],
    in_use: [u8; CLASSES],
    reserve: [u8; CLASSES],
    /// Allocation failures per class.
    pub exhausted: [u32; CLASSES],
}

impl<'a, const N: usize> FramePool<'a, N> {
    /// Cuts `mem` into `mem.len() / slot_size` slots (at most `N`).
    pub fn new(mem: &'a mut [u8], cfg: PoolConfig) -> Result<Self, PoolError> {
        // Pointer-to-integer casts are safe Rust: DMA needs word alignment.
        let aligned = (mem.as_ptr() as usize).is_multiple_of(4);
        if !aligned || cfg.slot_size == 0 || !cfg.slot_size.is_multiple_of(4) || cfg.slot_size > u16::MAX as usize || N > 64 {
            return Err(PoolError::Config);
        }
        let slots = (mem.len() / cfg.slot_size).min(N);
        let reserved: usize = cfg.reserve.iter().map(|&r| r as usize).sum();
        if slots == 0 || reserved > slots {
            return Err(PoolError::Config);
        }
        Ok(Self {
            mem,
            slot: cfg.slot_size,
            slots,
            meta: [Meta { generation: 0, class: FREE, owner: Owner::Driver, len: 0, quarantined: false }; N],
            in_use: [0; CLASSES],
            reserve: cfg.reserve,
            exhausted: [0; CLASSES],
        })
    }

    /// Slot count.
    pub fn slots(&self) -> usize {
        self.slots
    }

    /// Bytes per slot.
    pub fn slot_size(&self) -> usize {
        self.slot
    }

    /// Slots of `class` in use.
    pub fn in_use(&self, class: Class) -> u8 {
        self.in_use.get(class as usize).copied().unwrap_or(0)
    }

    fn free_count(&self) -> usize {
        self.meta.iter().take(self.slots).filter(|m| m.class == FREE && !m.quarantined).count()
    }

    /// Slots still promised to classes below their reserve.
    fn outstanding_reserve(&self, except: usize) -> usize {
        (0..CLASSES)
            .filter(|&c| c != except)
            .map(|c| {
                let r = self.reserve.get(c).copied().unwrap_or(0);
                let u = self.in_use.get(c).copied().unwrap_or(0);
                r.saturating_sub(u) as usize
            })
            .sum()
    }

    /// Takes a slot for `class`, owned by the driver, length 0.
    pub fn alloc(&mut self, class: Class) -> Result<Handle, PoolError> {
        let c = class as usize;
        let used = self.in_use.get(c).copied().unwrap_or(0);
        let below_reserve = used < self.reserve.get(c).copied().unwrap_or(0);
        let free = self.free_count();
        let shared_ok = free > self.outstanding_reserve(c);
        if !(below_reserve && free > 0) && !shared_ok {
            if let Some(e) = self.exhausted.get_mut(c) {
                *e = e.saturating_add(1);
            }
            return Err(PoolError::Exhausted);
        }
        let Some((index, m)) = self
            .meta
            .iter_mut()
            .take(self.slots)
            .enumerate()
            .find(|(_, m)| m.class == FREE && !m.quarantined)
        else {
            return Err(PoolError::Exhausted);
        };
        m.class = class as u8;
        m.owner = Owner::Driver;
        m.len = 0;
        if let Some(u) = self.in_use.get_mut(c) {
            *u = u.saturating_add(1);
        }
        Ok(Handle { index: index as u8, generation: m.generation })
    }

    fn meta_of(&self, h: Handle) -> Result<&Meta, PoolError> {
        match self.meta.get(h.index as usize) {
            Some(m) if (h.index as usize) < self.slots && m.class != FREE && m.generation == h.generation => Ok(m),
            _ => Err(PoolError::Stale),
        }
    }

    fn meta_mut(&mut self, h: Handle) -> Result<&mut Meta, PoolError> {
        let slots = self.slots;
        match self.meta.get_mut(h.index as usize) {
            Some(m) if (h.index as usize) < slots && m.class != FREE && m.generation == h.generation => Ok(m),
            _ => Err(PoolError::Stale),
        }
    }

    fn range(&self, h: Handle) -> Range<usize> {
        let start = (h.index as usize).saturating_mul(self.slot);
        start..start.saturating_add(self.slot)
    }

    /// Returns a slot to the free set. Not allowed while the transport owns it.
    pub fn free(&mut self, h: Handle) -> Result<(), PoolError> {
        let m = self.meta_mut(h)?;
        if m.owner == Owner::Transport {
            return Err(PoolError::Owner);
        }
        let c = m.class as usize;
        m.class = FREE;
        m.generation = m.generation.wrapping_add(1);
        if let Some(u) = self.in_use.get_mut(c) {
            *u = u.saturating_sub(1);
        }
        Ok(())
    }

    /// Hands the slot to `owner` (ownership transfer without copying).
    pub fn set_owner(&mut self, h: Handle, owner: Owner) -> Result<(), PoolError> {
        self.meta_mut(h)?.owner = owner;
        Ok(())
    }

    /// Current owner.
    pub fn owner(&self, h: Handle) -> Result<Owner, PoolError> {
        Ok(self.meta_of(h)?.owner)
    }

    /// Records the valid length of the slot's content.
    pub fn set_len(&mut self, h: Handle, len: usize) -> Result<(), PoolError> {
        let slot = self.slot;
        let m = self.meta_mut(h)?;
        if len > slot {
            return Err(PoolError::Length);
        }
        m.len = len as u16;
        Ok(())
    }

    /// Valid length.
    pub fn len(&self, h: Handle) -> Result<usize, PoolError> {
        Ok(self.meta_of(h)?.len as usize)
    }

    /// The whole slot, read-only.
    pub fn bytes(&self, h: Handle) -> Result<&[u8], PoolError> {
        self.meta_of(h)?;
        self.mem.get(self.range(h)).ok_or(PoolError::Stale)
    }

    /// The whole slot, writable (not while the transport owns it).
    pub fn bytes_mut(&mut self, h: Handle) -> Result<&mut [u8], PoolError> {
        if self.meta_of(h)?.owner == Owner::Transport {
            return Err(PoolError::Owner);
        }
        let r = self.range(h);
        self.mem.get_mut(r).ok_or(PoolError::Stale)
    }

    /// Two different slots at once: `src` read-only, `dst` writable (not
    /// while the transport owns it). Lets a reply be built from a received
    /// frame without copying it (safe: `split_at_mut` on disjoint ranges).
    pub fn pair(&mut self, src: Handle, dst: Handle) -> Result<(&[u8], &mut [u8]), PoolError> {
        self.meta_of(src)?;
        if self.meta_of(dst)?.owner == Owner::Transport {
            return Err(PoolError::Owner);
        }
        let (rs, rd) = (self.range(src), self.range(dst));
        if rs.start == rd.start {
            return Err(PoolError::Stale);
        }
        let mid = rs.start.max(rd.start);
        let (lo, hi) = self.mem.split_at_mut_checked(mid).ok_or(PoolError::Stale)?;
        if rs.start < rd.start {
            Ok((lo.get(rs).ok_or(PoolError::Stale)?, hi.get_mut(..rd.len()).ok_or(PoolError::Stale)?))
        } else {
            Ok((hi.get(..rs.len()).ok_or(PoolError::Stale)?, lo.get_mut(rd).ok_or(PoolError::Stale)?))
        }
    }

    /// Controller reset: every handle becomes stale. Slots the transport
    /// still holds are quarantined until [`Self::release_quarantine`].
    pub fn reset(&mut self) {
        for m in self.meta.iter_mut().take(self.slots) {
            if m.class != FREE && m.owner == Owner::Transport {
                m.quarantined = true;
            }
            m.class = FREE;
            m.owner = Owner::Driver;
            m.len = 0;
            m.generation = m.generation.wrapping_add(1);
        }
        self.in_use = [0; CLASSES];
    }

    /// The slot's bytes for the transport executing an operation on it.
    /// Only allowed while the transport owns the slot.
    pub fn transport_bytes_mut(&mut self, h: Handle) -> Result<&mut [u8], PoolError> {
        if self.meta_of(h)?.owner != Owner::Transport {
            return Err(PoolError::Owner);
        }
        let r = self.range(h);
        self.mem.get_mut(r).ok_or(PoolError::Stale)
    }

    /// Whether `h` names a live slot.
    pub fn is_live(&self, h: Handle) -> bool {
        self.meta_of(h).is_ok()
    }

    /// The transport confirmed that DMA on quarantined slots has stopped.
    pub fn release_quarantine(&mut self) {
        for m in self.meta.iter_mut().take(self.slots) {
            m.quarantined = false;
        }
    }

    /// Quarantined slot count.
    pub fn quarantined(&self) -> usize {
        self.meta.iter().take(self.slots).filter(|m| m.quarantined).count()
    }
}
