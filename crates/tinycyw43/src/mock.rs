//! A behavioural model of the CYW43439 gSPI interface for host tests,
//! recorded-trace replay and fault injection (feature `mock`).
//!
//! Bring-up part (TC0): the 16-bit-swapped pre-init bus, the test registers,
//! the F1 clock / watermark registers, the backplane window, the AI core
//! reset/ioctrl registers, chip RAM writes (as a CRC of the downloaded image
//! and the NVRAM length word) and the HT / F2 readiness that depends on a
//! correct firmware image.
//!
//! Steady-state part (TC1), modelled on what Embassy `cyw43` and Infineon
//! WHD expect from the firmware — **not** on observed hardware:
//! - F2: SDPCM framing, credits, the status and interrupt registers;
//! - ioctl / iovar replies (`cur_etheraddr`, `clmload`, `escan`, join,
//!   disassociation, power save, AP, GPIO) and the events they cause;
//! - an access point with a configurable SSID / passphrase / security, and
//!   two extra BSSes (one hidden) for scans;
//! - data frames: echoed back with source and destination swapped;
//! - Bluetooth: patch memory (read-modify-write visible), FW_RDY / AWAKE
//!   handshake, the shared-memory rings at a base that straddles a 32 KiB
//!   window, and an HCI controller that answers commands with Command
//!   Complete and echoes ACL data (with Number Of Completed Packets).
//!
//! Faults are injected through [`Faults`]. Time is virtual: every operation
//! costs [`OP_COST_US`]. The model is fixed-size (no allocation) and large
//! (~40 KiB): host tests only.

#![allow(clippy::indexing_slicing, clippy::collapsible_match)] // test model; indices are bounded by construction

use crate::adapter::{BlockingBus, Transport, TransportError};
use crate::consts::*;
use crate::fw::{Crc32, nvram_layout};
use crate::gspi::{Op, Source, swap16};
use crate::pool::FramePool;
use crate::time::Instant;

/// Virtual cost of one bus operation.
pub const OP_COST_US: u64 = 4;

/// Base of the Bluetooth rings in the model: crosses a 32 KiB window
/// boundary 0x100 bytes in, to exercise window-safe chunking.
pub const BT_RING_BASE: u32 = 0x0003_7F00;

/// Injected faults.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Faults {
    /// Every read returns 0xFFFF_FFFF (no power / broken wiring).
    pub dead_bus: bool,
    /// TEST_RW does not hold the written value.
    pub test_rw_corrupt: bool,
    /// F2 watermark register ignores writes.
    pub watermark_stuck: bool,
    /// ALP never becomes available.
    pub alp_never: bool,
    /// HT clock never becomes available (bus wake timeout test).
    pub ht_never: bool,
    /// Chip id reported.
    pub chip_id: Option<u16>,
    /// WLAN core stays in reset.
    pub core_stuck: bool,
    /// F2 never ready.
    pub f2_never: bool,
    /// Fail the transfer with this operation index (0-based).
    pub transport_fail_at: Option<u32>,
    /// Flip one bit of the firmware stream at this offset.
    pub corrupt_fw_at: Option<u32>,
    /// Never answer this ioctl command (timeout test).
    pub drop_ioctl: Option<u32>,
    /// Answer this ioctl command with firmware status -1.
    pub fail_ioctl: Option<u32>,
    /// Flip a byte in the next N received frames (header corruption).
    pub corrupt_rx: u8,
    /// Report bus error interrupts.
    pub bus_error_irq: bool,
    /// Bluetooth firmware never signals ready.
    pub bt_never_ready: bool,
    /// Bluetooth controller never consumes the host-to-BT ring (ring full).
    pub bt_stall_h2b: bool,
    /// Bluetooth controller never wakes.
    pub bt_never_awake: bool,
    /// SET_SSID is acknowledged but no join event ever follows (AP gone
    /// silent mid-join).
    pub join_silent: bool,
}

/// The access point and radio environment the model presents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network<'a> {
    /// SSID of the joinable network.
    pub ssid: &'a [u8],
    /// Passphrase (`None` = open network).
    pub passphrase: Option<&'a [u8]>,
    /// Network accepts SAE (WPA3) only.
    pub wpa3_only: bool,
    /// BSSID.
    pub bssid: [u8; 6],
    /// Channel.
    pub channel: u8,
}

const RXQ: usize = 12;
const RXQ_BYTES: usize = 1600;
const OUTBOX: usize = 16;
const LOG: usize = 96;
const PATCH_WORDS: usize = 2048;

/// The model.
#[derive(Clone, Debug)]
pub struct MockChip<'a> {
    fw: &'a [u8],
    nvram: &'a [u8],
    /// Injected faults.
    pub faults: Faults,
    /// The radio environment.
    pub net: Network<'a>,
    /// Chip MAC address.
    pub mac: [u8; 6],
    expected_fw_crc: u32,
    now: Instant,
    powered: bool,
    word_mode: bool,
    test_rw: u32,
    clock_csr: u32,
    alp_ready_at: Option<Instant>,
    watermark: u32,
    window: u32,
    ioctrl: [u32; 2],
    resetctrl: [u32; 2],
    fw_crc: Crc32,
    fw_bytes: u32,
    nvram_ok: bool,
    ht_ready_at: Option<Instant>,
    f2_ready: bool,
    // --- F2 firmware model
    rxq: [[u8; RXQ_BYTES]; RXQ],
    rxq_len: [u16; RXQ],
    rxq_head: usize,
    rxq_n: usize,
    chip_seq: u8,
    host_seq: u8,
    irq_errors: u32,
    pmk: [u8; 64],
    pmk_len: usize,
    sae: [u8; 128],
    sae_len: usize,
    wpa_auth: u32,
    wsec: u32,
    /// Bytes of CLM received through `clmload`.
    pub clm_bytes: u32,
    /// Last `country` iovar (abbrev).
    pub country: [u8; 2],
    /// Last power-save mode (WLC_SET_PM).
    pub pm: u32,
    /// GPIO output state set through `gpioout`.
    pub gpio: u32,
    /// AP mode up.
    pub ap_up: bool,
    /// Associated to `net`.
    pub associated: bool,
    /// Data frames received from the host.
    pub tx_data: u32,
    /// Peer mode: transmitted frames go to an outbox ([`Self::take_tx`])
    /// instead of being echoed, and [`Self::inject_rx`] delivers frames
    /// from a simulated network (host-stack integration tests).
    pub peer: bool,
    outbox: [[u8; 1514]; OUTBOX],
    outbox_len: [u16; OUTBOX],
    outbox_head: usize,
    outbox_n: usize,
    /// Frames lost because the outbox was full.
    pub outbox_overflow: u32,
    /// Frames the model could not queue (RX queue full).
    pub rx_overflow: u32,
    log: [(u32, [u8; 24]); LOG],
    log_n: usize,
    // --- Bluetooth model
    bt_powered: bool,
    bt_patch_bytes: u32,
    bt_ready_at: Option<Instant>,
    host_ctrl: u32,
    sdio_int: u32,
    bt_ram: [u8; 0x2010],
    patch: [(u32, u32); PATCH_WORDS],
    patch_n: usize,
    /// HCI packets the controller received (all kinds).
    pub bt_rx_packets: u32,
    /// Records dropped because the BT-to-host ring was full.
    pub bt_overflow: u32,
    /// Transfers that crossed a backplane window (must stay 0).
    pub window_violations: u32,
    /// Operations executed.
    pub ops: u32,
    /// Bytes downloaded to chip RAM.
    pub downloaded: u32,
}

/// Content of chip memory that was never written (to make read-modify-write
/// of unaligned patch edges observable).
pub const fn initial_word(addr: u32) -> u32 {
    (addr ^ 0xA5A5_5A5A).rotate_left(7)
}

fn put_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn get_u32(b: &[u8], off: usize) -> u32 {
    b.get(off..off + 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn get_u16(b: &[u8], off: usize) -> u16 {
    b.get(off..off + 2).map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}

impl<'a> MockChip<'a> {
    /// A chip that will accept exactly `fw` (CRC match) and `nvram`.
    pub fn new(fw: &'a [u8], nvram: &'a [u8]) -> Self {
        Self {
            fw,
            nvram,
            faults: Faults::default(),
            net: Network { ssid: b"TinyNet", passphrase: Some(b"correct horse"), wpa3_only: false, bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55], channel: 6 },
            mac: [0x28, 0xCD, 0xC1, 0x00, 0x00, 0x01],
            expected_fw_crc: crate::fw::crc32(fw),
            now: Instant(0),
            powered: false,
            word_mode: false,
            test_rw: 0,
            clock_csr: 0,
            alp_ready_at: None,
            watermark: 0,
            window: 0,
            ioctrl: [0; 2],
            resetctrl: [AI_RESETCTRL_BIT_RESET; 2],
            fw_crc: Crc32::new(),
            fw_bytes: 0,
            nvram_ok: false,
            ht_ready_at: None,
            f2_ready: false,
            rxq: [[0; RXQ_BYTES]; RXQ],
            rxq_len: [0; RXQ],
            rxq_head: 0,
            rxq_n: 0,
            chip_seq: 0,
            host_seq: 0,
            irq_errors: 0,
            pmk: [0; 64],
            pmk_len: 0,
            sae: [0; 128],
            sae_len: 0,
            wpa_auth: 0,
            wsec: 0,
            clm_bytes: 0,
            country: [0; 2],
            pm: 0,
            gpio: 0,
            ap_up: false,
            associated: false,
            tx_data: 0,
            peer: false,
            outbox: [[0; 1514]; OUTBOX],
            outbox_len: [0; OUTBOX],
            outbox_head: 0,
            outbox_n: 0,
            outbox_overflow: 0,
            rx_overflow: 0,
            log: [(0, [0; 24]); LOG],
            log_n: 0,
            bt_powered: false,
            bt_patch_bytes: 0,
            bt_ready_at: None,
            host_ctrl: 0,
            sdio_int: 0,
            bt_ram: [0; 0x2010],
            patch: [(0, 0); PATCH_WORDS],
            patch_n: 0,
            bt_rx_packets: 0,
            bt_overflow: 0,
            window_violations: 0,
            ops: 0,
            downloaded: 0,
        }
    }

    /// Current virtual time.
    pub fn time(&self) -> Instant {
        self.now
    }

    /// Advances virtual time.
    pub fn advance_to(&mut self, t: Instant) {
        if t > self.now {
            self.now = t;
        }
    }

    /// The ioctls received, in order: (command, iovar name for GET/SET_VAR).
    pub fn ioctl_log(&self) -> impl Iterator<Item = (u32, &str)> {
        self.log.iter().take(self.log_n).map(|(c, n)| {
            let end = n.iter().position(|&b| b == 0).unwrap_or(n.len());
            (*c, core::str::from_utf8(&n[..end]).unwrap_or("?"))
        })
    }

    /// Clears the ioctl log.
    pub fn clear_log(&mut self) {
        self.log_n = 0;
    }

    /// Patch memory word as the controller sees it.
    pub fn patch_word(&self, addr: u32) -> u32 {
        self.patch.iter().take(self.patch_n).find(|(a, _)| *a == addr).map_or(initial_word(addr), |(_, v)| *v)
    }

    /// All patch words written (address, value).
    pub fn patch_words(&self) -> &[(u32, u32)] {
        &self.patch[..self.patch_n]
    }

    fn core_index(addr: u32) -> Option<usize> {
        let base = addr & !0xFFF;
        if base == ARM_CORE_BASE {
            Some(0)
        } else if base == SOCSRAM_WRAPPER_BASE {
            Some(1)
        } else {
            None
        }
    }

    fn bp_addr(&self, reg_addr: u32) -> u32 {
        (self.window & !BACKPLANE_ADDRESS_MASK) | (reg_addr & BACKPLANE_ADDRESS_MASK)
    }

    fn wlan_up(&self) -> bool {
        self.ioctrl[0] & (AI_IOCTRL_BIT_FGC | AI_IOCTRL_BIT_CLOCK_EN) == AI_IOCTRL_BIT_CLOCK_EN && self.resetctrl[0] & AI_RESETCTRL_BIT_RESET == 0
    }

    fn bt_fw_ready(&self) -> bool {
        self.bt_ready_at.is_some_and(|t| self.now.reached(t)) && !self.faults.bt_never_ready
    }

    fn ring_index(&self, a: u32) -> Option<usize> {
        if self.bt_fw_ready() && (BT_RING_BASE..BT_RING_BASE + 0x2010).contains(&a) { Some((a - BT_RING_BASE) as usize) } else { None }
    }

    fn read(&mut self, func: u32, addr: u32, len: u8, swapped: bool) -> u32 {
        if self.faults.dead_bus || !self.powered {
            return 0xFFFF_FFFF;
        }
        let v = match func {
            FUNC_BUS => match addr {
                REG_BUS_TEST_RO => FEEDBEAD,
                REG_BUS_TEST_RW => {
                    if self.faults.test_rw_corrupt { self.test_rw ^ 0x10 } else { self.test_rw }
                }
                REG_BUS_STATUS => {
                    let mut s = if self.f2_ready { STATUS_F2_RX_READY } else { 0 };
                    if self.rxq_n > 0 {
                        let len = self.rxq_len[self.rxq_head] as u32;
                        s |= STATUS_F2_PKT_AVAILABLE | (len << STATUS_F2_PKT_LEN_SHIFT);
                    }
                    s
                }
                REG_BUS_INTERRUPT => {
                    let mut i = self.irq_errors;
                    if self.faults.bus_error_irq {
                        i |= IRQ_DATA_ERROR;
                    }
                    if self.rxq_n > 0 {
                        i |= IRQ_F2_PACKET_AVAILABLE;
                    }
                    i
                }
                _ => 0,
            },
            FUNC_BACKPLANE if addr >= 0x10000 => match addr {
                REG_BACKPLANE_CHIP_CLOCK_CSR => {
                    let mut v = self.clock_csr;
                    if self.alp_ready_at.is_some_and(|t| self.now.reached(t)) {
                        v |= ALP_AVAIL;
                    }
                    if self.ht_ready_at.is_some_and(|t| self.now.reached(t)) {
                        v |= HT_AVAIL;
                    }
                    v
                }
                REG_BACKPLANE_FUNCTION2_WATERMARK => self.watermark,
                _ => 0,
            },
            FUNC_BACKPLANE => {
                let a = self.bp_addr(addr);
                if a == CHIPCOMMON_BASE {
                    self.faults.chip_id.map_or(CHIP_ID_43439, |c| c as u32)
                } else if let Some(i) = Self::core_index(a) {
                    match a & 0xFFF {
                        0x408 => self.ioctrl[i],
                        0x800 => self.resetctrl[i],
                        _ => 0,
                    }
                } else if a == BT_CTRL_REG_ADDR {
                    let mut v = 0;
                    if self.bt_fw_ready() {
                        v |= BTSDIO_REG_FW_RDY_BITMASK;
                        if !self.faults.bt_never_awake {
                            v |= BTSDIO_REG_BT_AWAKE_BITMASK;
                        }
                    }
                    v
                } else if a == HOST_CTRL_REG_ADDR {
                    self.host_ctrl
                } else if a == WLAN_RAM_BASE_REG_ADDR {
                    if self.bt_fw_ready() { BT_RING_BASE } else { 0 }
                } else if a == SDIOD_CORE_BASE + SDIO_INT_STATUS {
                    self.sdio_int
                } else if let Some(i) = self.ring_index(a) {
                    get_u32(&self.bt_ram, i)
                } else if (BLUETOOTH_BASE..BLUETOOTH_BASE + 0x0100_0000).contains(&a) {
                    self.patch_word(a & !3)
                } else {
                    0
                }
            }
            _ => 0,
        };
        let v = match len {
            1 => v & 0xFF,
            2 => v & 0xFFFF,
            _ => v,
        };
        // Before word mode only swapped accesses decode correctly, after it
        // only plain ones.
        if swapped != !self.word_mode { swap16(v) ^ 0x5A5A } else { v }
    }

    fn write(&mut self, func: u32, addr: u32, val: u32, swapped: bool) {
        if !self.powered || swapped == self.word_mode {
            return;
        }
        match func {
            FUNC_BUS => match addr {
                REG_BUS_TEST_RW => self.test_rw = val,
                REG_BUS_CTRL => self.word_mode = val & WORD_LENGTH_32 != 0,
                REG_BUS_INTERRUPT => self.irq_errors &= !val,
                _ => {}
            },
            FUNC_BACKPLANE if addr >= 0x10000 => match addr {
                REG_BACKPLANE_ADDRESS_LOW => self.window = (self.window & !0xFF00) | ((val & 0xFF) << 8),
                REG_BACKPLANE_ADDRESS_MID => self.window = (self.window & !0xFF_0000) | ((val & 0xFF) << 16),
                REG_BACKPLANE_ADDRESS_HIGH => self.window = (self.window & !0xFF00_0000) | ((val & 0xFF) << 24),
                REG_BACKPLANE_CHIP_CLOCK_CSR => {
                    self.clock_csr = val & !(ALP_AVAIL | HT_AVAIL);
                    if val & ALP_AVAIL_REQ != 0 && !self.faults.alp_never {
                        self.alp_ready_at = Some(self.now.after_us(300));
                    }
                    if val & HT_AVAIL_REQ != 0 {
                        if !self.faults.ht_never {
                            self.ht_ready_at = Some(self.now.after_us(50));
                        } else {
                            self.ht_ready_at = None;
                        }
                    } else if val == 0 && self.wlan_up() {
                        self.ht_ready_at = None;
                    }
                }
                REG_BACKPLANE_FUNCTION2_WATERMARK => {
                    if !self.faults.watermark_stuck {
                        self.watermark = val & 0xFF;
                    }
                }
                _ => {}
            },
            FUNC_BACKPLANE => {
                let a = self.bp_addr(addr);
                if a == nvram_layout(self.nvram.len() as u32).magic_addr {
                    self.nvram_ok = val == nvram_layout(self.nvram.len() as u32).magic;
                } else if let Some(i) = Self::core_index(a) {
                    let was_up = self.wlan_up();
                    match a & 0xFFF {
                        0x408 => self.ioctrl[i] = val,
                        0x800 => {
                            if !(i == 0 && self.faults.core_stuck) {
                                self.resetctrl[i] = val;
                            }
                        }
                        _ => {}
                    }
                    if i == 0 && !was_up && self.wlan_up() {
                        self.boot();
                    }
                } else if a == BLUETOOTH_BASE + BT2WLAN_PWRUP_ADDR {
                    self.bt_powered = val == BT2WLAN_PWRUP_WAKE;
                } else if a == HOST_CTRL_REG_ADDR {
                    let toggled = (self.host_ctrl ^ val) & BTSDIO_REG_DATA_VALID_BITMASK != 0;
                    self.host_ctrl = val;
                    if toggled {
                        self.bt_service();
                    }
                } else if a == SDIOD_CORE_BASE + SDIO_INT_STATUS {
                    self.sdio_int &= !val;
                } else if let Some(i) = self.ring_index(a) {
                    put_u32(&mut self.bt_ram, i, val);
                } else if (BLUETOOTH_BASE..BLUETOOTH_BASE + 0x0100_0000).contains(&a) {
                    self.patch_store(a & !3, val);
                }
            }
            _ => {}
        }
    }

    fn patch_store(&mut self, addr: u32, val: u32) {
        if let Some(e) = self.patch.iter_mut().take(self.patch_n).find(|(a, _)| *a == addr) {
            e.1 = val;
        } else if self.patch_n < PATCH_WORDS {
            self.patch[self.patch_n] = (addr, val);
            self.patch_n += 1;
        }
        if self.bt_powered {
            self.bt_patch_bytes += 4;
            // The controller boots a few ms after the last patch write.
            self.bt_ready_at = Some(self.now.after_ms(5));
        }
    }

    fn boot(&mut self) {
        let image_ok = self.fw_bytes == self.fw.len() as u32 && self.fw_crc.finish() == self.expected_fw_crc && self.nvram_ok;
        if image_ok {
            // HT clock in ~29 ms (cyw43 0.7.0 comment), F2 ready after it.
            self.ht_ready_at = Some(self.now.after_ms(29));
            self.f2_ready = !self.faults.f2_never;
        }
    }

    fn check_window(&mut self, addr: u32, len: u16) {
        if (addr & BACKPLANE_ADDRESS_MASK) + len as u32 > BACKPLANE_WINDOW_SIZE || len as u32 > BACKPLANE_MAX_TRANSFER as u32 {
            self.window_violations += 1;
        }
    }

    fn bulk(&mut self, addr: u32, len: u16, src: Source, data: Option<&[u8]>) {
        self.check_window(addr, len);
        let a = self.bp_addr(addr);
        self.downloaded = self.downloaded.saturating_add(len as u32);
        match src {
            Source::WifiFirmware { offset } => {
                let s = offset as usize;
                let Some(bytes) = self.fw.get(s..s + len as usize) else { return };
                if a == offset {
                    for (k, &b) in bytes.iter().enumerate() {
                        let b = if self.faults.corrupt_fw_at == Some(offset + k as u32) { b ^ 1 } else { b };
                        self.fw_crc.update(&[b]);
                    }
                    self.fw_bytes = self.fw_bytes.saturating_add(len as u32);
                }
            }
            Source::Nvram { .. } => {}
            Source::Slot { .. } => {
                let Some(d) = data else { return };
                for (k, w) in d.chunks(4).enumerate() {
                    let mut b = [0u8; 4];
                    b[..w.len()].copy_from_slice(w);
                    let at = a + 4 * k as u32;
                    if let Some(i) = self.ring_index(at) {
                        self.bt_ram[i..i + 4].copy_from_slice(&b);
                    } else if (BLUETOOTH_BASE..BLUETOOTH_BASE + 0x0100_0000).contains(&at) {
                        self.patch_store(at, u32::from_le_bytes(b));
                    }
                }
            }
        }
    }

    // --- F2 firmware model -------------------------------------------------

    fn push_frame(&mut self, channel: u8, body: &[u8]) {
        if self.rxq_n >= RXQ {
            self.rx_overflow += 1;
            return;
        }
        let hdr = if channel == CHANNEL_TYPE_CONTROL { 12 } else { 12 + 2 };
        let total = hdr + body.len();
        if total > RXQ_BYTES {
            self.rx_overflow += 1;
            return;
        }
        let i = (self.rxq_head + self.rxq_n) % RXQ;
        let f = &mut self.rxq[i];
        put_u16(f, 0, total as u16);
        put_u16(f, 2, !(total as u16));
        f[4] = self.chip_seq;
        f[5] = channel;
        f[6] = 0;
        f[7] = hdr as u8;
        f[8] = 0;
        f[9] = self.host_seq.wrapping_add(8);
        f[10] = 0;
        f[11] = 0;
        f[12] = 0;
        f[13] = 0;
        f[hdr..total].copy_from_slice(body);
        self.chip_seq = self.chip_seq.wrapping_add(1);
        self.rxq_len[i] = total as u16;
        self.rxq_n += 1;
    }

    fn push_event(&mut self, code: u32, status: u32, reason: u32, flags: u16, data: &[u8]) {
        let mut b = [0u8; 4 + 72 + 400];
        let n = 4 + 72 + data.len();
        if n > b.len() {
            return;
        }
        b[0] = BDC_VERSION << BDC_VERSION_SHIFT;
        let f = &mut b[4..];
        f[0..6].copy_from_slice(&[0xff; 6]);
        f[6..12].copy_from_slice(&self.mac);
        f[12..14].copy_from_slice(&0x886cu16.to_be_bytes());
        f[14..16].copy_from_slice(&0x8001u16.to_be_bytes());
        f[16..18].copy_from_slice(&((data.len() + 58) as u16).to_be_bytes());
        f[19..22].copy_from_slice(&[0x00, 0x10, 0x18]);
        f[22..24].copy_from_slice(&1u16.to_be_bytes());
        let m = 24;
        f[m..m + 2].copy_from_slice(&2u16.to_be_bytes());
        f[m + 2..m + 4].copy_from_slice(&flags.to_be_bytes());
        f[m + 4..m + 8].copy_from_slice(&code.to_be_bytes());
        f[m + 8..m + 12].copy_from_slice(&status.to_be_bytes());
        f[m + 12..m + 16].copy_from_slice(&reason.to_be_bytes());
        f[m + 20..m + 24].copy_from_slice(&(data.len() as u32).to_be_bytes());
        f[72..72 + data.len()].copy_from_slice(data);
        self.push_frame(CHANNEL_TYPE_EVENT, &b[..n]);
    }

    fn push_escan(&mut self, bssid: [u8; 6], ssid: &[u8], rssi: i16, chan: u8, rsn: bool) {
        let ies: &[u8] = if rsn { &[0x30, 0x14, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0] } else { &[] };
        let rec_len = 128 + ies.len();
        let mut d = [0u8; 12 + 128 + 32];
        let total = 12 + rec_len;
        put_u32(&mut d, 0, total as u32);
        put_u32(&mut d, 4, 109);
        put_u16(&mut d, 8, 7);
        put_u16(&mut d, 10, 1);
        let r = &mut d[12..];
        put_u32(r, 0, 109);
        put_u32(r, 4, rec_len as u32);
        r[8..14].copy_from_slice(&bssid);
        put_u16(r, 16, if rsn { 0x0411 } else { 0x0401 });
        r[18] = ssid.len() as u8;
        r[19..19 + ssid.len()].copy_from_slice(ssid);
        put_u16(r, 72, 0x1000 | chan as u16);
        put_u16(r, 78, rssi as u16);
        r[88] = chan;
        put_u16(r, 116, 128);
        put_u32(r, 120, ies.len() as u32);
        r[128..128 + ies.len()].copy_from_slice(ies);
        self.push_event(crate::event::code::ESCAN_RESULT, crate::event::status::PARTIAL, 0, 0, &d[..total]);
    }

    fn log_ioctl(&mut self, cmd: u32, name: &[u8]) {
        if self.log_n < LOG {
            let mut n = [0u8; 24];
            let l = name.len().min(23);
            n[..l].copy_from_slice(&name[..l]);
            self.log[self.log_n] = (cmd, n);
            self.log_n += 1;
        }
    }

    fn wlan_write(&mut self, frame: &[u8]) {
        // frame = command word + SDPCM.
        let f = match frame.get(4..) {
            Some(f) if f.len() >= 12 => f,
            _ => return,
        };
        let len = get_u16(f, 0) as usize;
        if get_u16(f, 2) != !(len as u16) || len > f.len() {
            return;
        }
        self.host_seq = f[4];
        let channel = f[5] & 0x0F;
        let hdr = f[7] as usize;
        let Some(body) = f.get(hdr..len) else { return };
        match channel {
            CHANNEL_TYPE_CONTROL => self.on_ioctl(body),
            CHANNEL_TYPE_DATA => {
                let off = body.get(3).copied().unwrap_or(0) as usize * 4;
                let Some(eth) = body.get(4 + off..) else { return };
                self.tx_data += 1;
                if self.peer && eth.len() >= 14 && eth.len() <= 1514 {
                    if self.outbox_n == OUTBOX {
                        self.outbox_overflow += 1;
                        return;
                    }
                    let i = (self.outbox_head + self.outbox_n) % OUTBOX;
                    self.outbox[i][..eth.len()].copy_from_slice(eth);
                    self.outbox_len[i] = eth.len() as u16;
                    self.outbox_n += 1;
                } else if eth.len() >= 14 && eth.len() <= 1514 {
                    let mut b = [0u8; 4 + 1514];
                    b[0] = BDC_VERSION << BDC_VERSION_SHIFT;
                    let e = &mut b[4..4 + eth.len()];
                    e.copy_from_slice(eth);
                    e[0..6].copy_from_slice(&eth[6..12]);
                    e[6..12].copy_from_slice(&eth[0..6]);
                    self.push_frame(CHANNEL_TYPE_DATA, &b[..4 + eth.len()]);
                }
            }
            _ => {}
        }
    }

    fn on_ioctl(&mut self, b: &[u8]) {
        use crate::event::{code, status};
        if b.len() < 16 {
            return;
        }
        let cmd = get_u32(b, 0);
        let dlen = get_u32(b, 4) as usize;
        let flags = get_u16(b, 8);
        let id = get_u16(b, 10);
        let data = b.get(16..16 + dlen.min(b.len() - 16)).unwrap_or(&[]);
        let name_end = data.iter().position(|&c| c == 0).unwrap_or(0);
        let is_var = cmd == IOCTL_CMD_GET_VAR || cmd == IOCTL_CMD_SET_VAR;
        let (name, val) = if is_var { (&data[..name_end], data.get(name_end + 1..).unwrap_or(&[])) } else { (&[][..], data) };
        self.log_ioctl(cmd, name);
        let _ = flags;
        if self.faults.drop_ioctl == Some(cmd) {
            return;
        }
        let mut reply = [0u8; 16 + 64];
        let mut rlen = 0usize;
        let mut events: [(u32, u32, u32, u16); 6] = [(0, 0, 0, 0); 6];
        let mut ne = 0;
        let mut scan = false;
        match cmd {
            IOCTL_CMD_GET_VAR => match name {
                b"cur_etheraddr" => {
                    reply[16..22].copy_from_slice(&self.mac);
                    rlen = 6;
                }
                _ => rlen = dlen.min(64),
            },
            IOCTL_CMD_SET_VAR => match name {
                b"clmload" => self.clm_bytes += val.len().saturating_sub(12) as u32,
                b"country" if val.len() >= 2 => self.country = [val[0], val[1]],
                b"escan" => scan = true,
                b"sae_password" if val.len() >= 2 => {
                    let l = (get_u16(val, 0) as usize).min(128);
                    self.sae_len = l;
                    self.sae[..l].copy_from_slice(val.get(2..2 + l).unwrap_or(&[]));
                }
                b"gpioout" if val.len() >= 8 => {
                    let (mask, v) = (get_u32(val, 0), get_u32(val, 4));
                    self.gpio = (self.gpio & !mask) | (v & mask);
                }
                b"bss" if val.len() >= 8 => self.ap_up = get_u32(val, 4) == 1,
                _ => {}
            },
            IOCTL_CMD_GET_RSSI => {
                reply[16..20].copy_from_slice(&(-42i32).to_le_bytes());
                rlen = 4;
            }
            IOCTL_CMD_SET_PM => self.pm = get_u32(val, 0),
            IOCTL_CMD_SET_WPA_AUTH => self.wpa_auth = get_u32(val, 0),
            IOCTL_CMD_SET_WSEC => self.wsec = get_u32(val, 0),
            IOCTL_CMD_SET_WSEC_PMK => {
                let l = (get_u16(val, 0) as usize).min(64);
                self.pmk_len = l;
                self.pmk[..l].copy_from_slice(val.get(4..4 + l).unwrap_or(&[]));
            }
            IOCTL_CMD_SET_SSID => {
                let l = (get_u32(val, 0) as usize).min(32);
                let ssid = val.get(4..4 + l).unwrap_or(&[]);
                let found = ssid == self.net.ssid;
                if !found {
                    events[0] = (code::SET_SSID, status::NO_NETWORKS, 0, 0);
                    ne = 1;
                } else {
                    let key_ok = match self.net.passphrase {
                        None => self.wpa_auth == WPA_AUTH_DISABLED,
                        Some(p) => {
                            let wpa2_ok = !self.net.wpa3_only && self.wpa_auth == WPA_AUTH_WPA2_PSK && &self.pmk[..self.pmk_len] == p;
                            let wpa3_ok = self.wpa_auth == WPA_AUTH_WPA3_SAE_PSK && &self.sae[..self.sae_len] == p;
                            wpa2_ok || wpa3_ok
                        }
                    };
                    events[0] = (code::AUTH, status::SUCCESS, 0, 0);
                    events[1] = (code::LINK, status::SUCCESS, 0, 1);
                    events[2] = (code::JOIN, status::SUCCESS, 0, 0);
                    events[3] = (code::SET_SSID, status::SUCCESS, 0, 0);
                    ne = 4;
                    if self.net.passphrase.is_some() {
                        events[4] = if key_ok { (code::PSK_SUP, status::UNSOLICITED, 0, 0) } else { (code::PSK_SUP, 1, 15, 0) };
                        ne = 5;
                    }
                    self.associated = key_ok;
                }
                if self.faults.join_silent {
                    ne = 0;
                    self.associated = false;
                }
            }
            IOCTL_CMD_DISASSOC => {
                if self.associated {
                    events[0] = (code::LINK, status::SUCCESS, 0, 0);
                    ne = 1;
                }
                self.associated = false;
            }
            _ => {}
        }
        // Reply: CDC header + data.
        put_u32(&mut reply, 0, cmd);
        put_u32(&mut reply, 4, rlen as u32);
        put_u16(&mut reply, 8, flags);
        put_u16(&mut reply, 10, id);
        let st: i32 = if self.faults.fail_ioctl == Some(cmd) { -1 } else { 0 };
        put_u32(&mut reply, 12, st as u32);
        self.push_frame(CHANNEL_TYPE_CONTROL, &reply[..16 + rlen]);
        for &(c, s, r, fl) in events.iter().take(ne) {
            self.push_event(c, s, r, fl, &[]);
        }
        if scan {
            let net = self.net;
            self.push_escan(net.bssid, net.ssid, -42, net.channel, net.passphrase.is_some());
            self.push_escan([0x02, 0x99, 0, 0, 0, 1], b"Neighbour", -70, 1, true);
            self.push_escan([0x02, 0x99, 0, 0, 0, 2], b"", -80, 11, false);
            // A duplicate (firmware repeats BSSes across channels).
            self.push_escan(net.bssid, net.ssid, -43, net.channel, net.passphrase.is_some());
            self.push_event(code::ESCAN_RESULT, status::SUCCESS, 0, 0, &[0; 12]);
        }
    }

    fn wlan_read(&mut self, dst: &mut [u8], len: usize) {
        if self.rxq_n == 0 {
            dst.iter_mut().take(len).for_each(|b| *b = 0);
            return;
        }
        let i = self.rxq_head;
        let n = (self.rxq_len[i] as usize).min(len).min(dst.len());
        dst[..n].copy_from_slice(&self.rxq[i][..n]);
        if self.faults.corrupt_rx > 0 && n > 4 {
            self.faults.corrupt_rx -= 1;
            dst[2] ^= 0x40;
        }
        self.rxq_head = (self.rxq_head + 1) % RXQ;
        self.rxq_n -= 1;
    }

    // --- Bluetooth controller model ---------------------------------------

    fn ring_u32(&self, off: u32) -> u32 {
        get_u32(&self.bt_ram, off as usize)
    }

    /// Controller side: consume host-to-BT records and answer them.
    fn bt_service(&mut self) {
        if self.faults.bt_stall_h2b {
            return;
        }
        let mut guard = 0;
        loop {
            guard += 1;
            if guard > 64 {
                break;
            }
            let h2b_in = self.ring_u32(BTSDIO_OFFSET_HOST2BT_IN) % BTSDIO_FWBUF_SIZE;
            let mut out = self.ring_u32(BTSDIO_OFFSET_HOST2BT_OUT) % BTSDIO_FWBUF_SIZE;
            if out == h2b_in {
                break;
            }
            let hdr = |k: u32| self.bt_ram[((out + k) % BTSDIO_FWBUF_SIZE) as usize];
            let len = hdr(0) as u32 | (hdr(1) as u32) << 8 | (hdr(2) as u32) << 16;
            let kind = hdr(3);
            let mut pkt = [0u8; 1024];
            let l = (len as usize).min(pkt.len());
            for (k, b) in pkt.iter_mut().enumerate().take(l) {
                *b = self.bt_ram[((out + 4 + k as u32) % BTSDIO_FWBUF_SIZE) as usize];
            }
            out = (out + 4 + ((len + 3) & !3)) % BTSDIO_FWBUF_SIZE;
            put_u32(&mut self.bt_ram, BTSDIO_OFFSET_HOST2BT_OUT as usize, out);
            self.bt_rx_packets += 1;
            match kind {
                1 if l >= 3 => {
                    let opcode = u16::from_le_bytes([pkt[0], pkt[1]]);
                    let mut ev = [0u8; 16];
                    ev[0] = 0x0E;
                    ev[2] = 1;
                    ev[3..5].copy_from_slice(&opcode.to_le_bytes());
                    ev[5] = 0;
                    let mut n = 6;
                    match opcode {
                        0x2002 => {
                            ev[6..8].copy_from_slice(&251u16.to_le_bytes());
                            ev[8] = 8;
                            n = 9;
                        }
                        0x1009 => {
                            ev[6..12].copy_from_slice(&[0x01, 0x00, 0x00, 0xC1, 0xCD, 0x28]);
                            n = 12;
                        }
                        _ => {}
                    }
                    ev[1] = (n - 2) as u8;
                    self.bt_push(4, &ev[..n]);
                }
                2 if l >= 4 => {
                    // Echo the ACL packet and report it completed.
                    let handle = u16::from_le_bytes([pkt[0], pkt[1]]) & 0x0FFF;
                    let copy = pkt;
                    self.bt_push(2, &copy[..l]);
                    let mut ev = [0x13, 5, 1, 0, 0, 1, 0];
                    ev[3..5].copy_from_slice(&handle.to_le_bytes());
                    self.bt_push(4, &ev);
                }
                _ => {}
            }
        }
    }

    /// Peer mode: the oldest frame the host transmitted, copied to `out`.
    pub fn take_tx(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.outbox_n == 0 {
            return None;
        }
        let i = self.outbox_head;
        let n = self.outbox_len[i] as usize;
        out.get_mut(..n)?.copy_from_slice(&self.outbox[i][..n]);
        self.outbox_head = (i + 1) % OUTBOX;
        self.outbox_n -= 1;
        Some(n)
    }

    /// Delivers an Ethernet frame from the network to the host (data
    /// channel, BDC header). Counted in `rx_overflow` if the queue is full.
    pub fn inject_rx(&mut self, eth: &[u8]) {
        if eth.len() < 14 || eth.len() > 1514 {
            return;
        }
        let mut b = [0u8; 4 + 1514];
        b[0] = BDC_VERSION << BDC_VERSION_SHIFT;
        b[4..4 + eth.len()].copy_from_slice(eth);
        self.push_frame(CHANNEL_TYPE_DATA, &b[..4 + eth.len()]);
    }

    /// Controller side: append an HCI record to the BT-to-host ring.
    pub fn bt_push(&mut self, kind: u8, pkt: &[u8]) {
        let len = pkt.len() as u32;
        self.bt_push_raw([len as u8, (len >> 8) as u8, (len >> 16) as u8, kind], pkt);
    }

    /// Controller side: append a record with an arbitrary header (for
    /// corrupt-record tests).
    pub fn bt_push_raw(&mut self, header: [u8; 4], pkt: &[u8]) {
        let b2h_in = self.ring_u32(BTSDIO_OFFSET_BT2HOST_IN) % BTSDIO_FWBUF_SIZE;
        let b2h_out = self.ring_u32(BTSDIO_OFFSET_BT2HOST_OUT) % BTSDIO_FWBUF_SIZE;
        let rounded = (pkt.len() as u32 + 3) & !3;
        let free = b2h_out.wrapping_sub(b2h_in + 4) % BTSDIO_FWBUF_SIZE;
        if free < 4 + rounded {
            self.bt_overflow += 1;
            return;
        }
        let base = BTSDIO_OFFSET_HOST_READ_BUF;
        let mut at = b2h_in;
        for &b in header.iter().chain(pkt.iter()).chain([0u8; 3].iter().take((rounded - pkt.len() as u32) as usize)) {
            self.bt_ram[(base + at) as usize] = b;
            at = (at + 1) % BTSDIO_FWBUF_SIZE;
        }
        put_u32(&mut self.bt_ram, BTSDIO_OFFSET_BT2HOST_IN as usize, at);
        self.sdio_int |= I_HMB_FC_CHANGE;
    }

    fn reset_power(&mut self) {
        let (faults, peer) = (self.faults, self.peer);
        let (fw, nvram, now, ops, dl, net, mac) = (self.fw, self.nvram, self.now, self.ops, self.downloaded, self.net, self.mac);
        *self = Self::new(fw, nvram);
        self.faults = faults;
        self.peer = peer;
        self.now = now;
        self.ops = ops;
        self.downloaded = dl;
        self.net = net;
        self.mac = mac;
    }

    fn tick(&mut self) -> Result<(), TransportError> {
        if self.faults.transport_fail_at == Some(self.ops) {
            self.ops += 1;
            return Err(TransportError);
        }
        self.ops += 1;
        self.now = self.now.after_us(OP_COST_US);
        Ok(())
    }

    fn exec_plain(&mut self, op: Op) -> u32 {
        match op {
            Op::Power(on) => {
                if !on {
                    self.reset_power();
                }
                self.powered = on;
                0
            }
            Op::Read(r) => self.read(r.func, r.addr, r.len, r.swapped),
            Op::Write(r, v) => {
                self.write(r.func, r.addr, v, r.swapped);
                0
            }
            Op::BulkWrite { addr, len, src } => {
                if self.powered {
                    self.bulk(addr, len, src, None);
                }
                0
            }
            Op::WlanDrain { .. } => {
                let mut sink = [0u8; 0];
                self.wlan_read(&mut sink, 0);
                0
            }
            // Slot operations need the pool (see `Transport`).
            Op::WlanRead { .. } | Op::WlanWrite { .. } | Op::BpRead { .. } => 0,
        }
    }
}

impl BlockingBus for MockChip<'_> {
    fn exec(&mut self, op: Op) -> Result<u32, TransportError> {
        self.tick()?;
        Ok(self.exec_plain(op))
    }

    fn wait_until(&mut self, t: Instant) {
        self.advance_to(t);
    }

    fn now(&self) -> Instant {
        self.now
    }
}

impl Transport for MockChip<'_> {
    fn exec<const N: usize>(&mut self, op: Op, pool: &mut FramePool<'_, N>) -> Result<u32, TransportError> {
        self.tick()?;
        if !self.powered {
            return Ok(0);
        }
        let Some(h) = op.slot() else { return Ok(self.exec_plain(op)) };
        // The transport may touch the slot only while it owns it.
        let Ok(slot) = pool.transport_bytes_mut(h) else { return Err(TransportError) };
        match op {
            Op::WlanRead { len, .. } => {
                let n = (len as usize + 3) & !3;
                if n > slot.len() {
                    return Err(TransportError);
                }
                self.wlan_read(slot, len as usize);
            }
            Op::WlanWrite { len, .. } => {
                let Some(f) = slot.get(..len as usize) else { return Err(TransportError) };
                let mut tmp = [0u8; 1600 + 32];
                let n = f.len().min(tmp.len());
                tmp[..n].copy_from_slice(&f[..n]);
                self.wlan_write(&tmp[..n]);
            }
            Op::BpRead { addr, len, offset, .. } => {
                self.check_window(addr, len);
                let a = self.bp_addr(addr);
                let Some(dst) = slot.get_mut(offset as usize..offset as usize + len as usize) else { return Err(TransportError) };
                for (k, w) in dst.chunks_mut(4).enumerate() {
                    let at = a + 4 * k as u32;
                    let v = match self.ring_index(at) {
                        Some(i) => get_u32(&self.bt_ram, i),
                        None => 0,
                    };
                    let b = v.to_le_bytes();
                    w.copy_from_slice(&b[..w.len()]);
                }
            }
            Op::BulkWrite { addr, len, src } => {
                let Source::Slot { offset, .. } = src else { return Ok(0) };
                let Some(d) = slot.get(offset as usize..offset as usize + len as usize) else { return Err(TransportError) };
                let mut tmp = [0u8; 64];
                let n = d.len().min(64);
                tmp[..n].copy_from_slice(&d[..n]);
                self.bulk(addr, len, src, Some(&tmp[..n]));
            }
            _ => {}
        }
        Ok(0)
    }
}
