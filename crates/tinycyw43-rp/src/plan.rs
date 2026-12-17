//! Op → gSPI word stream.
//!
//! The word layouts are those of Embassy `cyw43` 0.7.0 `spi.rs` (MIT OR
//! Apache-2.0): every transaction is `command [data…]` out, then
//! `[response-delay] [data…] status` in, with the status word always
//! enabled (`STATUS_ENABLE`); backplane reads carry one response-delay word
//! (`REG_BUS_RESPONSE_DELAY` = 4 bytes); register reads and writes in
//! 16-bit mode swap the halves of the command and value. Unlike 0.7.0,
//! WLAN writes are not copied into a 513-word command buffer: the frame
//! slot already starts with its command word.

use tinycyw43::consts::{BACKPLANE_MAX_TRANSFER, FUNC_BACKPLANE, FUNC_WLAN};
use tinycyw43::gspi::{Op, Source, cmd_word, swap16};

/// Outgoing data after the CPU-written head words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxData {
    /// None.
    None,
    /// `bytes` (multiple of 4) from the lent slot at `offset`.
    Slot {
        /// Byte offset in the slot (4-aligned).
        offset: u16,
        /// Byte count, multiple of 4.
        bytes: u16,
    },
    /// `bytes` from a firmware image at `offset`, zero-padded to words.
    Image {
        /// Wi-Fi firmware (`true`) or NVRAM.
        firmware: bool,
        /// Byte offset in the image.
        offset: u32,
        /// Byte count (≤ 64).
        bytes: u16,
    },
}

/// Incoming data after the response-delay words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxData {
    /// None.
    None,
    /// One register value, returned to the core.
    Value,
    /// `bytes` (multiple of 4) into the lent slot at `offset`.
    Slot {
        /// Byte offset (4-aligned).
        offset: u16,
        /// Byte count, multiple of 4.
        bytes: u16,
    },
    /// `words` read and discarded.
    Discard {
        /// Word count.
        words: u16,
    },
}

/// One transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Words the CPU writes before any DMA (command, register value).
    pub head: [u32; 2],
    /// Number of valid `head` words (0..=2).
    pub head_len: u8,
    /// Outgoing data.
    pub tx: TxData,
    /// Response-delay words discarded before `rx`.
    pub skip: u8,
    /// Incoming data.
    pub rx: RxData,
    /// Mask applied to a returned register value.
    pub mask: u32,
    /// Swap the halves of the returned value (16-bit mode).
    pub swapped: bool,
    /// WL_ON level instead of a bus transaction.
    pub power: Option<bool>,
}

/// Why an op cannot be planned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// A length is zero, too large or not a multiple of 4 where required.
    Length,
    /// An offset is not 4-aligned.
    Align,
}

const fn words(bytes: u32) -> u32 {
    bytes.div_ceil(4)
}

impl Plan {
    const fn empty() -> Self {
        Self { head: [0; 2], head_len: 0, tx: TxData::None, skip: 0, rx: RxData::None, mask: u32::MAX, swapped: false, power: None }
    }

    /// Words clocked out (head + data).
    pub const fn tx_words(&self) -> u32 {
        self.head_len as u32
            + match self.tx {
                TxData::None => 0,
                TxData::Slot { bytes, .. } => words(bytes as u32),
                TxData::Image { bytes, .. } => words(bytes as u32),
            }
    }

    /// Words clocked in before the status word (delay + data).
    pub const fn rx_data_words(&self) -> u32 {
        self.skip as u32
            + match self.rx {
                RxData::None => 0,
                RxData::Value => 1,
                RxData::Slot { bytes, .. } => words(bytes as u32),
                RxData::Discard { words } => words as u32,
            }
    }

    /// PIO X: write bit count − 1.
    pub const fn write_bits(&self) -> u32 {
        (self.tx_words() * 32).saturating_sub(1)
    }

    /// PIO Y: read bit count − 1 (data and the status word).
    pub const fn read_bits(&self) -> u32 {
        (self.rx_data_words() + 1) * 32 - 1
    }

    /// Value returned to the core for a register read.
    pub const fn fix(&self, raw: u32) -> u32 {
        let v = if self.swapped { swap16(raw) } else { raw };
        v & self.mask
    }
}

/// Plans `op`.
pub fn plan(op: Op) -> Result<Plan, PlanError> {
    let mut p = Plan::empty();
    match op {
        Op::Power(on) => p.power = Some(on),
        Op::Read(r) => {
            p.head = [r.cmd(false), 0];
            p.head_len = 1;
            p.skip = (r.read_words() - 1) as u8;
            p.rx = RxData::Value;
            p.mask = match r.len {
                1 => 0xFF,
                2 => 0xFFFF,
                4 => u32::MAX,
                _ => return Err(PlanError::Length),
            };
            p.swapped = r.swapped;
        }
        Op::Write(r, v) => {
            if !matches!(r.len, 1 | 2 | 4) {
                return Err(PlanError::Length);
            }
            p.head = [r.cmd(true), if r.swapped { swap16(v) } else { v }];
            p.head_len = 2;
        }
        Op::BulkWrite { addr, len, src } => {
            if len == 0 || len as usize > BACKPLANE_MAX_TRANSFER {
                return Err(PlanError::Length);
            }
            p.head = [cmd_word(true, true, FUNC_BACKPLANE, addr, len as u32), 0];
            p.head_len = 1;
            p.tx = match src {
                Source::WifiFirmware { offset } => TxData::Image { firmware: true, offset, bytes: len },
                Source::Nvram { offset } => TxData::Image { firmware: false, offset, bytes: len },
                Source::Slot { offset, .. } => {
                    if offset % 4 != 0 {
                        return Err(PlanError::Align);
                    }
                    TxData::Slot { offset, bytes: (words(len as u32) * 4) as u16 }
                }
            };
        }
        Op::WlanRead { len, .. } => {
            if len == 0 || len > 2048 {
                return Err(PlanError::Length);
            }
            let bytes = (words(len as u32) * 4) as u16;
            p.head = [cmd_word(false, true, FUNC_WLAN, 0, bytes as u32), 0];
            p.head_len = 1;
            p.rx = RxData::Slot { offset: 0, bytes };
        }
        Op::WlanDrain { len } => {
            if len == 0 || len > 2048 {
                return Err(PlanError::Length);
            }
            let w = words(len as u32);
            p.head = [cmd_word(false, true, FUNC_WLAN, 0, w * 4), 0];
            p.head_len = 1;
            p.rx = RxData::Discard { words: w as u16 };
        }
        Op::WlanWrite { len, .. } => {
            // The slot starts with the command word (written by the core).
            if len < 8 || len % 4 != 0 || len > 2048 + 4 {
                return Err(PlanError::Length);
            }
            p.tx = TxData::Slot { offset: 0, bytes: len };
        }
        Op::BpRead { addr, len, offset, .. } => {
            if len == 0 || len as usize > BACKPLANE_MAX_TRANSFER || len % 4 != 0 {
                return Err(PlanError::Length);
            }
            if offset % 4 != 0 {
                return Err(PlanError::Align);
            }
            p.head = [cmd_word(false, true, FUNC_BACKPLANE, addr, len as u32), 0];
            p.head_len = 1;
            p.skip = 1;
            p.rx = RxData::Slot { offset, bytes: len };
        }
    }
    Ok(p)
}
