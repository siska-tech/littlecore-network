//! Firmware, NVRAM, CLM and Bluetooth patch streaming.
//!
//! All images are read in place (typically from Flash XIP); nothing is
//! staged in RAM except one ≤ 64-byte bus transfer, which the transport
//! may even DMA straight from XIP. The download state machines emit
//! [`Op::BulkWrite`] with a [`Source`] offset; the adapter resolves the
//! bytes. A streaming CRC-32 checks the image against a manifest before or
//! during download (a flipped bit in Flash is caught before the chip is
//! started, which cyw43 0.7.0 cannot detect).

use crate::bytes::round4;
use crate::consts::{ATCM_RAM_BASE, BACKPLANE_ADDRESS_MASK, BACKPLANE_MAX_TRANSFER, BACKPLANE_WINDOW_SIZE, CHIP_RAM_SIZE};
use crate::gspi::{Op, Source};

/// A bulk download of `len` bytes from `src` to backplane address `base`,
/// cut at 64-byte and 32 KiB-window boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Download {
    base: u32,
    len: u32,
    pos: u32,
    nvram: bool,
}

impl Download {
    /// Wi-Fi firmware at chip RAM address 0.
    pub const fn wifi(len: u32) -> Self {
        Self { base: ATCM_RAM_BASE, len, pos: 0, nvram: false }
    }

    /// NVRAM at the top of chip RAM (zero-padded to 4 bytes).
    pub const fn nvram(len: u32) -> Self {
        let l = nvram_layout(len);
        Self { base: l.addr, len: l.padded_len, pos: 0, nvram: true }
    }

    /// Bytes written so far.
    pub const fn progress(&self) -> u32 {
        self.pos
    }

    /// Restart from the beginning (retry after a failed attempt).
    pub fn rewind(&mut self) {
        self.pos = 0;
    }

    /// Absolute backplane address of the next transfer, if any.
    pub fn next_addr(&self) -> Option<u32> {
        (self.pos < self.len).then_some(self.base.wrapping_add(self.pos))
    }

    /// The next transfer (the caller programs the window for
    /// [`Self::next_addr`] first). `addr` in the op is windowed.
    pub fn next_op(&mut self) -> Option<Op> {
        let addr = self.next_addr()?;
        let window_left = BACKPLANE_WINDOW_SIZE - (addr & BACKPLANE_ADDRESS_MASK);
        let n = (self.len - self.pos).min(BACKPLANE_MAX_TRANSFER as u32).min(window_left);
        let src = if self.nvram { Source::Nvram { offset: self.pos } } else { Source::WifiFirmware { offset: self.pos } };
        self.pos += n;
        Some(Op::BulkWrite { addr: addr & BACKPLANE_ADDRESS_MASK, len: n as u16, src })
    }
}

/// Where NVRAM goes and the length word that follows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvramLayout {
    /// Start address.
    pub addr: u32,
    /// Length rounded up to 4.
    pub padded_len: u32,
    /// Address of the length word.
    pub magic_addr: u32,
    /// `(!words << 16) | words`.
    pub magic: u32,
}

/// NVRAM placement for `len` bytes, or `None` if `len` exceeds chip RAM
/// (`CHIP_RAM_SIZE - 4`).
pub const fn checked_nvram_layout(len: u32) -> Option<NvramLayout> {
    if len > CHIP_RAM_SIZE - 4 {
        return None;
    }
    let padded = round4(len as usize) as u32;
    if padded > CHIP_RAM_SIZE - 4 {
        return None;
    }
    let words = padded / 4;
    Some(NvramLayout {
        addr: ATCM_RAM_BASE + CHIP_RAM_SIZE - 4 - padded,
        padded_len: padded,
        magic_addr: ATCM_RAM_BASE + CHIP_RAM_SIZE - 4,
        magic: ((!words) << 16) | (words & 0xFFFF),
    })
}

/// NVRAM placement for `len` bytes (as cyw43 0.7.0 `Runner::init`).
/// Clamps oversized lengths to `CHIP_RAM_SIZE - 4`; use
/// [`checked_nvram_layout`] to validate untrusted lengths.
pub const fn nvram_layout(len: u32) -> NvramLayout {
    let clamped = if len > CHIP_RAM_SIZE - 4 { CHIP_RAM_SIZE - 4 } else { len };
    let padded = round4(clamped as usize) as u32;
    let words = padded / 4;
    NvramLayout {
        addr: ATCM_RAM_BASE + CHIP_RAM_SIZE - 4 - padded,
        padded_len: padded,
        magic_addr: ATCM_RAM_BASE + CHIP_RAM_SIZE - 4,
        magic: ((!words) << 16) | (words & 0xFFFF),
    }
}

/// Streaming CRC-32 (IEEE, reflected) with a 16-entry nibble table (64 B
/// of Flash).
#[derive(Clone, Copy, Debug)]
pub struct Crc32(u32);

const CRC_NIBBLE: [u32; 16] = {
    let mut t = [0u32; 16];
    let mut i = 0;
    while i < 16 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 4 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            k += 1;
        }
        // Compile-time evaluation: an out-of-range index would be a build error.
        #[allow(clippy::indexing_slicing)]
        {
            t[i] = c;
        }
        i += 1;
    }
    t
};

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    /// Initial state.
    pub const fn new() -> Self {
        Self(0xFFFF_FFFF)
    }

    /// Feeds bytes.
    #[expect(clippy::indexing_slicing, reason = "index is masked to 0..16 on a 16-entry table")]
    pub fn update(&mut self, data: &[u8]) {
        let mut c = self.0;
        for &b in data {
            c ^= b as u32;
            c = (c >> 4) ^ CRC_NIBBLE[(c & 0xF) as usize];
            c = (c >> 4) ^ CRC_NIBBLE[(c & 0xF) as usize];
        }
        self.0 = c;
    }

    /// Final value.
    pub const fn finish(&self) -> u32 {
        !self.0
    }
}

/// CRC-32 of a whole image (verification before download).
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = Crc32::new();
    c.update(data);
    c.finish()
}

/// Expected image lengths and CRC-32s, stored next to the images.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// Wi-Fi firmware (length, CRC-32).
    pub wifi: (u32, u32),
    /// CLM blob.
    pub clm: (u32, u32),
    /// NVRAM.
    pub nvram: (u32, u32),
    /// Bluetooth patch (0, 0 if absent).
    pub bt: (u32, u32),
}

/// Image verification failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageError {
    /// Wrong length.
    Length,
    /// CRC mismatch.
    Digest,
}

/// Checks `data` against `(len, crc)`.
pub fn verify(data: &[u8], expect: (u32, u32)) -> Result<(), ImageError> {
    if data.len() as u64 != expect.0 as u64 {
        return Err(ImageError::Length);
    }
    if crc32(data) != expect.1 { Err(ImageError::Digest) } else { Ok(()) }
}

/// CLM download through `clmload` iovar requests, `chunk` bytes at a time,
/// written straight from the CLM image into the control slot. The chunk is
/// chosen to fit the caller's control slot (cyw43 0.7.0 uses a fixed 1 KiB
/// chunk and a 1,044-byte buffer inside the `Control::init` future).
#[derive(Clone, Copy, Debug)]
pub struct ClmLoad {
    pos: usize,
    chunk: usize,
}

/// Bytes of a `clmload` request before the CLM data.
pub const CLM_REQ_HEADER: usize = 8 + 12;

impl ClmLoad {
    /// New loader with the given chunk size (≥ 64).
    pub fn new(chunk: usize) -> Self {
        Self { pos: 0, chunk: chunk.max(64) }
    }

    /// Writes the next request into `slot` (at the control data offset)
    /// and returns its payload length, or `None` when done or the slot is
    /// too small.
    pub fn next_request(&mut self, slot: &mut [u8], clm: &[u8]) -> Option<usize> {
        let rest = clm.get(self.pos..)?;
        if rest.is_empty() {
            return None;
        }
        let n = rest.len().min(self.chunk);
        let data = rest.get(..n)?;
        let mut flag: u16 = 1 << 12; // DOWNLOAD_FLAG_HANDLER_VER
        if self.pos == 0 {
            flag |= 0x0002; // BEGIN
        }
        if self.pos + n == clm.len() {
            flag |= 0x0004; // END
        }
        let base = crate::sdpcm::CTRL_DATA_OFFSET;
        let total = CLM_REQ_HEADER + n;
        let dst = slot.get_mut(base..base.checked_add(total)?)?;
        let (hdr, body) = dst.split_at_mut(CLM_REQ_HEADER);
        hdr.get_mut(..8)?.copy_from_slice(b"clmload\0");
        let h = hdr.get_mut(8..20)?;
        h.get_mut(0..2)?.copy_from_slice(&flag.to_le_bytes());
        h.get_mut(2..4)?.copy_from_slice(&2u16.to_le_bytes()); // DOWNLOAD_TYPE_CLM
        h.get_mut(4..8)?.copy_from_slice(&(n as u32).to_le_bytes());
        h.get_mut(8..12)?.copy_from_slice(&0u32.to_le_bytes());
        body.copy_from_slice(data);
        self.pos += n;
        Some(total)
    }

    /// Whether every byte was sent.
    pub fn done(&self, clm: &[u8]) -> bool {
        self.pos >= clm.len()
    }
}

/// One data record of the Bluetooth patch, borrowed from the image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtRecord<'a> {
    /// Destination address in the chip's Bluetooth space (absolute).
    pub addr: u32,
    /// Bytes to write.
    pub data: &'a [u8],
}

/// Bluetooth patch format errors (cyw43 0.7.0 indexes the image without
/// bounds checks and panics on a truncated or corrupt patch).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchError {
    /// Header or record runs past the end of the image.
    Truncated,
    /// Record data larger than 255 or address record too short.
    Record,
}

/// Streaming parser of the CYW43 Bluetooth patch (an Intel-HEX-like
/// binary: `[len][addr16 BE][type][data...]`), zero-copy.
#[derive(Clone, Copy, Debug)]
pub struct BtPatch<'a> {
    rest: &'a [u8],
    hi: u32,
    mode: u8,
    linear: u32,
    done: bool,
}

impl<'a> BtPatch<'a> {
    /// Skips the version header.
    pub fn new(image: &'a [u8]) -> Result<Self, PatchError> {
        let vlen = *image.first().ok_or(PatchError::Truncated)? as usize;
        let rest = image.get(vlen + 2..).ok_or(PatchError::Truncated)?;
        Ok(Self { rest, hi: 0, mode: 1, linear: 0, done: false })
    }

    /// The next data record.
    pub fn next_record(&mut self) -> Option<Result<BtRecord<'a>, PatchError>> {
        loop {
            if self.done {
                return None;
            }
            let Some((&n, r)) = self.rest.split_first() else {
                self.done = true;
                return Some(Err(PatchError::Truncated));
            };
            let n = n as usize;
            let (Some(&a0), Some(&a1), Some(&kind)) = (r.first(), r.get(1), r.get(2)) else {
                self.done = true;
                return Some(Err(PatchError::Truncated));
            };
            if n == 0 {
                self.done = true;
                return None;
            }
            let Some(data) = r.get(3..3 + n) else {
                self.done = true;
                return Some(Err(PatchError::Truncated));
            };
            self.rest = r.get(3 + n..).unwrap_or(&[]);
            let addr16 = (a0 as u32) << 8 | a1 as u32;
            let word = |k: usize| data.get(k).copied().unwrap_or(0) as u32;
            match kind {
                0 => {
                    let addr = match self.mode {
                        1 => addr16 + (self.hi << 16),
                        2 => addr16 + (self.hi << 4),
                        3 => addr16.wrapping_add(self.linear),
                        _ => addr16,
                    };
                    return Some(Ok(BtRecord { addr: addr.wrapping_add(crate::consts::BLUETOOTH_BASE), data }));
                }
                4 | 2 if n >= 2 => {
                    self.hi = word(0) << 8 | word(1);
                    self.mode = if kind == 4 { 1 } else { 2 };
                }
                5 if n >= 4 => {
                    self.linear = word(0) << 24 | word(1) << 16 | word(2) << 8 | word(3);
                    self.mode = 3;
                }
                2 | 4 | 5 => {
                    self.done = true;
                    return Some(Err(PatchError::Record));
                }
                _ => {}
            }
        }
    }
}

/// How to write `len` bytes at a possibly unaligned `addr` with word
/// accesses: read-modify-write the partial head / tail words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Aligned {
    /// Word-aligned start.
    pub start: u32,
    /// Bytes of the first word to preserve.
    pub head: u32,
    /// Word-aligned end (exclusive).
    pub end: u32,
    /// Bytes of the last word to preserve.
    pub tail: u32,
}

/// Alignment plan for a write of `len` bytes at `addr`.
pub const fn align_write(addr: u32, len: u32) -> Aligned {
    let start = addr & !3;
    let end_raw = addr.wrapping_add(len);
    let end = end_raw.wrapping_add(3) & !3;
    Aligned { start, head: addr - start, end, tail: end.wrapping_sub(end_raw) }
}
