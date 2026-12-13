//! Deterministic transport simulator.
//!
//! Protocol code in LittleCore-Network is incremental: it consumes whatever a
//! transport delivers. The simulator reproduces hostile delivery patterns from
//! a seed so failures replay exactly:
//!
//! * [`ChunkPlan`] — arbitrary split points of a byte stream, including empty
//!   reads ("would block") and single-byte dribbles.
//! * [`StreamSim`] — a reader over a borrowed stream that follows a plan and
//!   can inject truncation or a single corrupted byte.
//! * [`LinkSim`] — a fixed-capacity datagram link with loss, duplication,
//!   reordering and corruption, for LN2 (IPv4/UDP/TCP) tests.
//!
//! Randomness comes only from [`littlecore_rng::test::DeterministicRng`]; this crate
//! must never be a dependency of product code.
//!
//! Type separation check (LN1 §4): the simulator's generator satisfies
//! [`littlecore_rng::Randomness`] but can never stand in for production randomness.
//!
//! ```
//! fn protocol_logic<R: littlecore_rng::Randomness>(_: &mut R) {}
//! protocol_logic(&mut littlecore_rng::test::DeterministicRng::from_seed(1));
//! ```
//!
//! ```compile_fail,E0277
//! fn product_entry<R: littlecore_rng::QualifiedRng>(_: &mut R) {}
//! product_entry(&mut littlecore_rng::test::DeterministicRng::from_seed(1));
//! ```

#![no_std]
#![forbid(unsafe_code)]

use littlecore_rng::test::DeterministicRng;

/// How a [`ChunkPlan`] picks chunk sizes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SplitMode {
    /// Every chunk has exactly this many bytes (last may be shorter).
    Fixed(usize),
    /// Uniform sizes in `1..=max`, with empty reads at rate `empty_per_256`.
    Random {
        /// Largest chunk.
        max: usize,
        /// Probability (out of 256) of a zero-length read.
        empty_per_256: u8,
    },
}

/// Seeded sequence of chunk lengths.
#[derive(Clone, Debug)]
pub struct ChunkPlan {
    mode: SplitMode,
    rng: DeterministicRng,
}

impl ChunkPlan {
    /// Plan for `mode`, seeded with `seed`.
    pub const fn new(mode: SplitMode, seed: u64) -> Self {
        Self { mode, rng: DeterministicRng::from_seed(seed) }
    }

    /// Next chunk length (may be 0 in random mode).
    pub fn next_len(&mut self) -> usize {
        match self.mode {
            SplitMode::Fixed(n) => n.max(1),
            SplitMode::Random { max, empty_per_256 } => {
                if self.rng.below(256) < u64::from(empty_per_256) {
                    return 0;
                }
                let max = max.max(1) as u64;
                (self.rng.below(max) as usize).saturating_add(1)
            }
        }
    }
}

/// Fault to inject into a [`StreamSim`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamFault {
    /// Deliver the stream unchanged.
    None,
    /// End the stream after this many bytes.
    TruncateAt(usize),
    /// XOR the byte at `at` with `mask`.
    Corrupt {
        /// Byte offset.
        at: usize,
        /// Non-zero XOR mask.
        mask: u8,
    },
}

/// Result of one simulated read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    /// This many bytes were copied into the caller buffer (may be 0: would
    /// block).
    Data(usize),
    /// The stream ended.
    End,
}

/// Stream reader that delivers a borrowed byte string according to a plan.
#[derive(Clone, Debug)]
pub struct StreamSim<'a> {
    data: &'a [u8],
    pos: usize,
    plan: ChunkPlan,
    fault: StreamFault,
}

impl<'a> StreamSim<'a> {
    /// Simulator over `data`.
    pub fn new(data: &'a [u8], plan: ChunkPlan, fault: StreamFault) -> Self {
        Self { data, pos: 0, plan, fault }
    }

    fn end(&self) -> usize {
        match self.fault {
            StreamFault::TruncateAt(n) => n.min(self.data.len()),
            _ => self.data.len(),
        }
    }

    /// Bytes delivered so far.
    pub const fn delivered(&self) -> usize {
        self.pos
    }

    /// Copy the next chunk into `buf`.
    pub fn read(&mut self, buf: &mut [u8]) -> Delivery {
        let end = self.end();
        if self.pos >= end {
            return Delivery::End;
        }
        let want = self.plan.next_len().min(buf.len()).min(end - self.pos);
        let src = self.data.get(self.pos..self.pos + want).unwrap_or(&[]);
        let dst = buf.get_mut(..want).unwrap_or(&mut []);
        dst.copy_from_slice(src);
        if let StreamFault::Corrupt { at, mask } = self.fault
            && at >= self.pos
            && at < self.pos + want
            && let Some(b) = dst.get_mut(at - self.pos)
        {
            *b ^= mask;
        }
        self.pos += want;
        Delivery::Data(want)
    }

    /// Borrowing variant: the next chunk as a slice of the original stream
    /// (corruption is not applied; use [`StreamSim::read`] for that).
    pub fn next_slice(&mut self) -> Option<&'a [u8]> {
        let end = self.end();
        if self.pos >= end {
            return None;
        }
        let want = self.plan.next_len().min(end - self.pos);
        let out = self.data.get(self.pos..self.pos + want);
        self.pos += want;
        out
    }
}

/// Impairment rates for [`LinkSim`], each out of 256.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Impairment {
    /// Datagram dropped.
    pub loss: u8,
    /// Datagram delivered twice.
    pub duplicate: u8,
    /// Datagram swapped with the next queued one.
    pub reorder: u8,
    /// One byte of the datagram flipped.
    pub corrupt: u8,
}

/// Link simulator error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkError {
    /// Datagram larger than the slot size.
    TooLarge,
    /// All slots are occupied; the datagram was dropped (tail drop).
    QueueFull,
}

/// Fixed-capacity datagram link: `SLOTS` queued datagrams of at most `MTU`
/// bytes each, with seeded impairments.
pub struct LinkSim<const SLOTS: usize, const MTU: usize> {
    slots: [[u8; MTU]; SLOTS],
    lens: [usize; SLOTS],
    head: usize,
    count: usize,
    rng: DeterministicRng,
    imp: Impairment,
    /// Datagrams dropped by impairment or tail drop.
    pub dropped: u32,
}

impl<const SLOTS: usize, const MTU: usize> LinkSim<SLOTS, MTU> {
    /// Empty link.
    pub const fn new(imp: Impairment, seed: u64) -> Self {
        Self {
            slots: [[0; MTU]; SLOTS],
            lens: [0; SLOTS],
            head: 0,
            count: 0,
            rng: DeterministicRng::from_seed(seed),
            imp,
            dropped: 0,
        }
    }

    /// Datagrams waiting.
    pub const fn len(&self) -> usize {
        self.count
    }

    /// True when nothing is queued.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn roll(&mut self, rate: u8) -> bool {
        self.rng.below(256) < u64::from(rate)
    }

    fn enqueue(&mut self, data: &[u8]) -> Result<(), LinkError> {
        if SLOTS == 0 || self.count >= SLOTS {
            self.dropped = self.dropped.saturating_add(1);
            return Err(LinkError::QueueFull);
        }
        let idx = (self.head + self.count) % SLOTS;
        let slot = self.slots.get_mut(idx).ok_or(LinkError::QueueFull)?;
        slot.get_mut(..data.len()).ok_or(LinkError::TooLarge)?.copy_from_slice(data);
        if let Some(l) = self.lens.get_mut(idx) {
            *l = data.len();
        }
        self.count += 1;
        Ok(())
    }

    /// Offer a datagram to the link.
    pub fn send(&mut self, data: &[u8]) -> Result<(), LinkError> {
        if data.len() > MTU {
            return Err(LinkError::TooLarge);
        }
        if self.roll(self.imp.loss) {
            self.dropped = self.dropped.saturating_add(1);
            return Ok(());
        }
        self.enqueue(data)?;
        if self.roll(self.imp.corrupt) && !data.is_empty() {
            let idx = (self.head + self.count - 1) % SLOTS;
            let at = self.rng.below(data.len() as u64) as usize;
            if let Some(b) = self.slots.get_mut(idx).and_then(|s| s.get_mut(at)) {
                *b ^= 0x01;
            }
        }
        if self.roll(self.imp.duplicate) {
            // A full queue simply loses the duplicate.
            let _ = self.enqueue(data);
        }
        if self.count >= 2 && self.roll(self.imp.reorder) {
            let a = (self.head + self.count - 1) % SLOTS;
            let b = (self.head + self.count - 2) % SLOTS;
            self.slots.swap(a, b);
            self.lens.swap(a, b);
        }
        Ok(())
    }

    /// Deliver the next datagram into `buf`; returns its length.
    pub fn recv(&mut self, buf: &mut [u8]) -> Option<usize> {
        if self.count == 0 {
            return None;
        }
        let idx = self.head;
        let len = self.lens.get(idx).copied().unwrap_or(0);
        let src = self.slots.get(idx).and_then(|s| s.get(..len))?;
        let n = len.min(buf.len());
        buf.get_mut(..n)?.copy_from_slice(src.get(..n)?);
        self.head = (self.head + 1) % SLOTS;
        self.count -= 1;
        Some(n)
    }
}

/// Timing model of a [`TimedLink`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Timing {
    /// One-way base delay (ms).
    pub delay_ms: u32,
    /// Uniform extra delay `0..=jitter_ms` (reorders datagrams).
    pub jitter_ms: u32,
    /// Serialisation time per KiB (ms), modelling a bandwidth limit.
    pub ms_per_kib: u32,
}

/// Datagram link with delay, jitter, bandwidth, impairments and outage
/// windows (disconnection), driven by caller time in milliseconds.
pub struct TimedLink<const SLOTS: usize, const MTU: usize> {
    slots: [[u8; MTU]; SLOTS],
    lens: [usize; SLOTS],
    due: [u64; SLOTS],
    used: [bool; SLOTS],
    rng: DeterministicRng,
    imp: Impairment,
    timing: Timing,
    busy_until: u64,
    /// `[start, end)` intervals (ms) during which everything sent is lost.
    pub outages: [(u64, u64); 4],
    /// Datagrams lost (impairment, outage or full queue).
    pub dropped: u32,
    /// Datagrams delivered.
    pub delivered: u32,
}

impl<const SLOTS: usize, const MTU: usize> TimedLink<SLOTS, MTU> {
    /// Empty link.
    pub const fn new(imp: Impairment, timing: Timing, seed: u64) -> Self {
        Self {
            slots: [[0; MTU]; SLOTS],
            lens: [0; SLOTS],
            due: [0; SLOTS],
            used: [false; SLOTS],
            rng: DeterministicRng::from_seed(seed),
            imp,
            timing,
            busy_until: 0,
            outages: [(0, 0); 4],
            dropped: 0,
            delivered: 0,
        }
    }

    fn roll(&mut self, rate: u8) -> bool {
        self.rng.below(256) < u64::from(rate)
    }

    fn put(&mut self, now: u64, data: &[u8]) {
        let Some(i) = self.used.iter().position(|u| !u) else {
            self.dropped += 1;
            return;
        };
        let ser = u64::from(self.timing.ms_per_kib) * data.len() as u64 / 1024;
        self.busy_until = self.busy_until.max(now) + ser;
        let jitter = if self.timing.jitter_ms == 0 { 0 } else { self.rng.below(u64::from(self.timing.jitter_ms) + 1) };
        self.due[i] = self.busy_until + u64::from(self.timing.delay_ms) + jitter;
        self.slots[i][..data.len()].copy_from_slice(data);
        self.lens[i] = data.len();
        self.used[i] = true;
        if self.roll(self.imp.corrupt) && !data.is_empty() {
            let at = self.rng.below(data.len() as u64) as usize;
            self.slots[i][at] ^= 1 << self.rng.below(8);
        }
    }

    /// Offer a datagram at time `now`.
    pub fn send(&mut self, now: u64, data: &[u8]) -> Result<(), LinkError> {
        if data.len() > MTU {
            return Err(LinkError::TooLarge);
        }
        if self.outages.iter().any(|&(a, b)| now >= a && now < b) || self.roll(self.imp.loss) {
            self.dropped += 1;
            return Ok(());
        }
        self.put(now, data);
        if self.roll(self.imp.duplicate) {
            self.put(now, data);
        }
        Ok(())
    }

    /// Deliver the earliest datagram due at or before `now`.
    pub fn recv(&mut self, now: u64, buf: &mut [u8]) -> Option<usize> {
        let i = (0..SLOTS).filter(|&i| self.used[i] && self.due[i] <= now).min_by_key(|&i| self.due[i])?;
        self.used[i] = false;
        let n = self.lens[i].min(buf.len());
        buf[..n].copy_from_slice(&self.slots[i][..n]);
        self.delivered += 1;
        Some(n)
    }

    /// Earliest pending delivery time.
    pub fn next_due(&self) -> Option<u64> {
        (0..SLOTS).filter(|&i| self.used[i]).map(|i| self.due[i]).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_replays_identically_for_a_seed() {
        let data: [u8; 64] = core::array::from_fn(|i| i as u8);
        let plan = ChunkPlan::new(SplitMode::Random { max: 7, empty_per_256: 64 }, 42);
        let mut a = StreamSim::new(&data, plan.clone(), StreamFault::None);
        let mut b = StreamSim::new(&data, plan, StreamFault::None);
        let mut out = [0u8; 64];
        let mut n = 0;
        let mut empties = 0;
        loop {
            let mut buf = [0u8; 16];
            match (a.read(&mut buf), b.next_slice()) {
                (Delivery::End, None) => break,
                (Delivery::Data(k), Some(s)) => {
                    assert_eq!(&buf[..k], s);
                    out[n..n + k].copy_from_slice(s);
                    n += k;
                    empties += usize::from(k == 0);
                }
                other => panic!("diverged {other:?}"),
            }
        }
        assert_eq!(&out[..n], &data[..]);
        assert!(empties > 0, "random plan should include would-block reads");
    }

    #[test]
    fn truncation_and_corruption_are_applied() {
        let data = *b"abcdef";
        let mut t = StreamSim::new(&data, ChunkPlan::new(SplitMode::Fixed(4), 0), StreamFault::TruncateAt(5));
        let mut buf = [0u8; 8];
        assert_eq!(t.read(&mut buf), Delivery::Data(4));
        assert_eq!(t.read(&mut buf), Delivery::Data(1));
        assert_eq!(t.read(&mut buf), Delivery::End);
        let mut c = StreamSim::new(&data, ChunkPlan::new(SplitMode::Fixed(6), 0), StreamFault::Corrupt { at: 2, mask: 0x20 });
        assert_eq!(c.read(&mut buf), Delivery::Data(6));
        assert_eq!(&buf[..6], b"abCdef");
    }

    #[test]
    fn link_impairments_are_bounded_and_deterministic() {
        let imp = Impairment { loss: 40, duplicate: 40, reorder: 40, corrupt: 40 };
        let mut link: LinkSim<4, 8> = LinkSim::new(imp, 9);
        let mut got = 0;
        let mut buf = [0u8; 8];
        for i in 0..100u8 {
            let _ = link.send(&[i; 3]);
            while let Some(n) = link.recv(&mut buf) {
                assert_eq!(n, 3);
                got += 1;
            }
        }
        assert!(got > 50 && link.dropped > 0, "got {got} dropped {}", link.dropped);
        assert_eq!(link.send(&[0; 9]), Err(LinkError::TooLarge));
    }
}

#[cfg(test)]
mod timed_tests {
    use super::*;

    #[test]
    fn delay_jitter_outage() {
        let t = Timing { delay_ms: 10, jitter_ms: 5, ms_per_kib: 8 };
        let mut l: TimedLink<8, 64> = TimedLink::new(Impairment::default(), t, 1);
        l.outages[0] = (100, 200);
        l.send(0, &[1; 64]).unwrap();
        let mut b = [0u8; 64];
        assert_eq!(l.recv(9, &mut b), None);
        assert_eq!(l.recv(30, &mut b), Some(64));
        l.send(150, &[2; 8]).unwrap();
        assert_eq!(l.dropped, 1);
        assert_eq!(l.next_due(), None);
        l.send(250, &[3; 8]).unwrap();
        assert!(l.next_due().unwrap() >= 260);
    }
}
