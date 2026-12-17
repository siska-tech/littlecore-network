//! Bus and chip bring-up as a table-driven state machine.
//!
//! The sequence is the one of cyw43 0.7.0 (`SpiBus::init` + `Runner::init`)
//! expressed as a constant micro-program (`PROGRAM`) that a small
//! interpreter walks. Every register poll has a deadline (cyw43 0.7.0 spins
//! forever on `TEST_RO` and on the HT clock, and asserts on `TEST_RW`,
//! the F2 watermark and the WLAN core state); every failure is an
//! [`InitError`] naming the step, and the caller may retry from the start
//! with [`Init::restart`] — nothing has to be torn down because the
//! interpreter owns no buffers.
//!
//! Protocol: call [`Init::step`] with the result of the previously
//! returned [`Op`] (any value for the first call and after a wait).

use crate::consts::*;
use crate::fw::{Download, checked_nvram_layout};
use crate::gspi::{Op, Reg, Window};
use crate::time::Instant;

/// What the caller must do next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Execute this bus operation and pass its result to the next `step`.
    Op(Op),
    /// Call `step` again at (or after) this time.
    WaitUntil(Instant),
    /// Finished.
    Done(Result<(), InitError>),
}

/// Why bring-up failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// `TEST_RO` never read 0xFEEDBEAD (dead bus / no power).
    BusDead,
    /// Test register mismatch after configuration.
    TestPattern,
    /// F2 watermark did not stick.
    Watermark,
    /// ALP clock did not come up.
    AlpClock,
    /// Unexpected chip id.
    ChipId,
    /// WLAN core not up after reset.
    CoreDown,
    /// HT clock did not come up (also: firmware rejected by the chip).
    HtClock,
    /// F2 never became ready.
    F2Ready,
    /// Invalid bring-up configuration (e.g. firmware or NVRAM larger than chip RAM).
    Config,
    /// The transport reported a failed transfer.
    Transport,
}

/// A bring-up failure at program step `at`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitError {
    /// Program counter of the failing instruction.
    pub at: u16,
    /// Cause.
    pub fault: Fault,
}

/// Bring-up parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Wi-Fi firmware length.
    pub fw_len: u32,
    /// NVRAM length.
    pub nvram_len: u32,
    /// Enable the Bluetooth interrupt sources.
    pub bluetooth: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ins {
    Power(bool),
    DelayMs(u16),
    /// Bus-function register write (`swapped` before word mode).
    W { addr: u32, len: u8, val: u32, sw: bool },
    /// Read once; `(v & mask) == val` or fail.
    Expect { addr: u32, len: u8, mask: u32, val: u32, sw: bool, fault: Fault },
    /// Read until `(v & mask) == val` or the deadline.
    Poll { addr: u32, len: u8, mask: u32, val: u32, sw: bool, ms: u16, fault: Fault },
    /// Backplane F1 register write/poll (addresses 0x1000x, not windowed).
    F1W { addr: u32, val: u32 },
    F1Expect { addr: u32, mask: u32, val: u32, fault: Fault },
    F1Poll { addr: u32, mask: u32, val: u32, ms: u16, fault: Fault },
    F1Read { addr: u32 },
    /// Windowed backplane write / read / expect.
    BpW { addr: u32, len: u8, val: u32 },
    BpR { addr: u32, len: u8 },
    BpExpect { addr: u32, len: u8, mask: u32, val: u32, fault: Fault },
    /// Skip the next `n` instructions if `(bp_read8(addr) & mask) != 0`.
    BpSkipIfSet { addr: u32, mask: u32, n: u8 },
    /// Download the Wi-Fi firmware / NVRAM (+ its length word).
    FwDownload,
    NvramDownload,
    NvramMagic,
    /// Only executed when Bluetooth is enabled.
    IfBt,
}

const fn core_disable(base: u32) -> [Ins; 7] {
    [
        Ins::BpR { addr: base + AI_RESETCTRL_OFFSET, len: 1 },
        Ins::BpSkipIfSet { addr: base + AI_RESETCTRL_OFFSET, mask: AI_RESETCTRL_BIT_RESET, n: 5 },
        Ins::BpW { addr: base + AI_IOCTRL_OFFSET, len: 1, val: 0 },
        Ins::BpR { addr: base + AI_IOCTRL_OFFSET, len: 1 },
        Ins::DelayMs(1),
        Ins::BpW { addr: base + AI_RESETCTRL_OFFSET, len: 1, val: AI_RESETCTRL_BIT_RESET },
        Ins::BpR { addr: base + AI_RESETCTRL_OFFSET, len: 1 },
    ]
}

const fn core_reset_tail(base: u32) -> [Ins; 7] {
    [
        Ins::BpW { addr: base + AI_IOCTRL_OFFSET, len: 1, val: AI_IOCTRL_BIT_FGC | AI_IOCTRL_BIT_CLOCK_EN },
        Ins::BpR { addr: base + AI_IOCTRL_OFFSET, len: 1 },
        Ins::BpW { addr: base + AI_RESETCTRL_OFFSET, len: 1, val: 0 },
        Ins::DelayMs(1),
        Ins::BpW { addr: base + AI_IOCTRL_OFFSET, len: 1, val: AI_IOCTRL_BIT_CLOCK_EN },
        Ins::BpR { addr: base + AI_IOCTRL_OFFSET, len: 1 },
        Ins::DelayMs(1),
    ]
}

const BUS_CTRL_VAL: u32 = WORD_LENGTH_32
    | HIGH_SPEED
    | INTERRUPT_POLARITY_HIGH
    | WAKE_UP
    | (0x4 << (8 * REG_BUS_RESPONSE_DELAY))
    | (STATUS_ENABLE << (8 * REG_BUS_STATUS_ENABLE))
    | (INTR_WITH_STATUS << (8 * REG_BUS_STATUS_ENABLE));
const IRQ_ENABLE: u32 =
    IRQ_F2_F3_FIFO_RD_UNDERFLOW | IRQ_F2_F3_FIFO_WR_OVERFLOW | IRQ_COMMAND_ERROR | IRQ_DATA_ERROR | IRQ_F2_PACKET_AVAILABLE | IRQ_F1_OVERFLOW;

macro_rules! program {
    ($($part:expr),* $(,)?) => {{
        const LEN: usize = 0 $(+ $part.len())*;
        // Compile-time evaluation: an out-of-range index is a build error.
        #[allow(clippy::indexing_slicing)]
        const P: [Ins; LEN] = {
            let mut out = [Ins::DelayMs(0); LEN];
            let mut i = 0;
            $(
                let part = $part;
                let mut k = 0;
                while k < part.len() { out[i] = part[k]; i += 1; k += 1; }
            )*
            let _ = i;
            out
        };
        P
    }};
}

const HEAD: [Ins; 19] = [
    Ins::Power(false),
    Ins::DelayMs(20),
    Ins::Power(true),
    Ins::DelayMs(250),
    Ins::Poll { addr: REG_BUS_TEST_RO, len: 4, mask: !0, val: FEEDBEAD, sw: true, ms: 500, fault: Fault::BusDead },
    Ins::W { addr: REG_BUS_TEST_RW, len: 4, val: TEST_PATTERN, sw: true },
    Ins::Expect { addr: REG_BUS_TEST_RW, len: 4, mask: !0, val: TEST_PATTERN, sw: true, fault: Fault::TestPattern },
    Ins::W { addr: REG_BUS_CTRL, len: 4, val: BUS_CTRL_VAL, sw: true },
    Ins::Expect { addr: REG_BUS_TEST_RO, len: 4, mask: !0, val: FEEDBEAD, sw: false, fault: Fault::TestPattern },
    Ins::Expect { addr: REG_BUS_TEST_RW, len: 4, mask: !0, val: TEST_PATTERN, sw: false, fault: Fault::TestPattern },
    Ins::W { addr: SPI_RESP_DELAY_F1, len: 1, val: BACKPLANE_READ_PAD, sw: false },
    Ins::W { addr: REG_BUS_INTERRUPT, len: 1, val: IRQ_DATA_UNAVAILABLE | IRQ_COMMAND_ERROR | IRQ_DATA_ERROR | IRQ_F1_OVERFLOW, sw: false },
    Ins::W { addr: REG_BUS_INTERRUPT_ENABLE, len: 2, val: IRQ_ENABLE, sw: false },
    Ins::IfBt,
    Ins::W { addr: REG_BUS_INTERRUPT_ENABLE, len: 2, val: IRQ_ENABLE | IRQ_F1_INTR, sw: false },
    // Runner::init (SPI)
    Ins::F1W { addr: REG_BACKPLANE_CHIP_CLOCK_CSR, val: ALP_AVAIL_REQ },
    Ins::F1W { addr: REG_BACKPLANE_FUNCTION2_WATERMARK, val: 0x10 },
    Ins::F1Expect { addr: REG_BACKPLANE_FUNCTION2_WATERMARK, mask: 0xFF, val: 0x10, fault: Fault::Watermark },
    Ins::F1Poll { addr: REG_BACKPLANE_CHIP_CLOCK_CSR, mask: ALP_AVAIL, val: ALP_AVAIL, ms: 100, fault: Fault::AlpClock },
];

const MID: [Ins; 2] = [
    Ins::F1W { addr: REG_BACKPLANE_CHIP_CLOCK_CSR, val: 0 },
    Ins::BpExpect { addr: CHIPCOMMON_BASE, len: 2, mask: 0xFFFF, val: CHIP_ID_43439, fault: Fault::ChipId },
];

const LOAD: [Ins; 5] = [
    Ins::BpW { addr: SOCSRAM_BASE + 0x10, len: 4, val: 3 },
    Ins::BpW { addr: SOCSRAM_BASE + 0x44, len: 4, val: 0 },
    Ins::FwDownload,
    Ins::NvramDownload,
    Ins::NvramMagic,
];

const START: [Ins; 2] = [
    // core_is_up(WLAN)
    Ins::BpExpect { addr: ARM_CORE_BASE + AI_IOCTRL_OFFSET, len: 1, mask: AI_IOCTRL_BIT_FGC | AI_IOCTRL_BIT_CLOCK_EN, val: AI_IOCTRL_BIT_CLOCK_EN, fault: Fault::CoreDown },
    Ins::BpExpect { addr: ARM_CORE_BASE + AI_RESETCTRL_OFFSET, len: 1, mask: AI_RESETCTRL_BIT_RESET, val: 0, fault: Fault::CoreDown },
];

const TAIL: [Ins; 14] = [
    Ins::F1Poll { addr: REG_BACKPLANE_CHIP_CLOCK_CSR, mask: HT_AVAIL, val: HT_AVAIL, ms: 1000, fault: Fault::HtClock },
    Ins::BpW { addr: SDIOD_CORE_BASE + SDIO_INT_HOST_MASK, len: 4, val: I_HMB_SW_MASK },
    Ins::IfBt,
    Ins::BpW { addr: SDIOD_CORE_BASE + SDIO_INT_HOST_MASK, len: 4, val: I_HMB_SW_MASK | I_HMB_FC_CHANGE },
    Ins::W { addr: REG_BUS_INTERRUPT_ENABLE, len: 2, val: IRQ_F2_PACKET_AVAILABLE, sw: false },
    Ins::IfBt,
    Ins::W { addr: REG_BUS_INTERRUPT_ENABLE, len: 2, val: IRQ_F2_PACKET_AVAILABLE | IRQ_F1_INTR, sw: false },
    Ins::F1W { addr: REG_BACKPLANE_FUNCTION2_WATERMARK, val: SPI_F2_WATERMARK },
    Ins::Poll { addr: REG_BUS_STATUS, len: 4, mask: STATUS_F2_RX_READY, val: STATUS_F2_RX_READY, sw: false, ms: 1000, fault: Fault::F2Ready },
    Ins::F1W { addr: REG_BACKPLANE_PULL_UP, val: 0 },
    Ins::F1Read { addr: REG_BACKPLANE_PULL_UP },
    Ins::F1W { addr: REG_BACKPLANE_CHIP_CLOCK_CSR, val: HT_AVAIL_REQ },
    Ins::F1Poll { addr: REG_BACKPLANE_CHIP_CLOCK_CSR, mask: HT_AVAIL, val: HT_AVAIL, ms: 1000, fault: Fault::HtClock },
    Ins::DelayMs(0),
];

/// The bring-up micro-program: bus init, then core_disable(WLAN),
/// core_disable(SOCSRAM), core_reset(SOCSRAM), download, core_reset(WLAN),
/// core_is_up(WLAN), clocks and F2.
const PROGRAM: &[Ins] = &program!(
    HEAD,
    MID,
    core_disable(ARM_CORE_BASE),
    core_disable(SOCSRAM_WRAPPER_BASE),
    core_disable(SOCSRAM_WRAPPER_BASE),
    core_reset_tail(SOCSRAM_WRAPPER_BASE),
    LOAD,
    core_disable(ARM_CORE_BASE),
    core_reset_tail(ARM_CORE_BASE),
    START,
    TAIL,
);

/// Interval between two reads of a polled register.
pub const POLL_INTERVAL_US: u64 = 250;

/// Number of instructions in the bring-up program.
pub const PROGRAM_LEN: usize = PROGRAM.len();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    /// Nothing outstanding: fetch the instruction at `pc`.
    Fetch,
    /// Window writes in progress for the instruction at `pc`.
    Window,
    /// The main op of the instruction was issued; its result is pending.
    Result,
    /// Delay running.
    Delay,
    /// Download in progress.
    Download(u8),
}

/// The bring-up interpreter (≈ 64 bytes of state).
#[derive(Clone, Debug)]
pub struct Init {
    cfg: Config,
    pc: u16,
    wait: Wait,
    window: Window,
    deadline: Option<Instant>,
    dl: Download,
    failed: Option<InitError>,
    /// Bus operations issued (diagnostics).
    pub ops: u32,
}

const fn bus(addr: u32, len: u8, sw: bool) -> Reg {
    Reg { func: FUNC_BUS, addr, len, swapped: sw }
}

const fn f1(addr: u32) -> Reg {
    Reg { func: FUNC_BACKPLANE, addr, len: 1, swapped: false }
}

impl Init {
    /// New bring-up for `cfg`.
    pub const fn new(cfg: Config) -> Self {
        Self { cfg, pc: 0, wait: Wait::Fetch, window: Window::new(), deadline: None, dl: Download::wifi(cfg.fw_len), failed: None, ops: 0 }
    }

    /// Start over (after a failure, power is cycled by the program).
    pub fn restart(&mut self) {
        *self = Self::new(self.cfg);
    }

    /// Current program counter (diagnostics, trace replay).
    pub fn pc(&self) -> u16 {
        self.pc
    }

    fn fail(&mut self, fault: Fault) -> Step {
        self.wait = Wait::Fetch;
        let err = InitError { at: self.pc, fault };
        self.failed = Some(err);
        Step::Done(Err(err))
    }

    fn advance(&mut self) {
        self.pc = self.pc.saturating_add(1);
        self.wait = Wait::Fetch;
        self.deadline = None;
    }

    fn issue(&mut self, op: Op) -> Step {
        self.ops = self.ops.saturating_add(1);
        Step::Op(op)
    }

    /// Advances the bring-up. `result` is the value returned by the last
    /// [`Step::Op`] (ignored otherwise).
    pub fn step(&mut self, now: Instant, result: u32) -> Step {
        if let Some(err) = self.failed {
            return Step::Done(Err(err));
        }
        if self.cfg.fw_len > CHIP_RAM_SIZE || checked_nvram_layout(self.cfg.nvram_len).is_none() {
            return self.fail(Fault::Config);
        }
        // Bounded: each iteration either returns or advances `pc`.
        for _ in 0..=PROGRAM_LEN {
            let Some(&ins) = PROGRAM.get(self.pc as usize) else {
                return Step::Done(Ok(()));
            };
            match (ins, self.wait) {
                (Ins::IfBt, _) => {
                    self.advance();
                    if !self.cfg.bluetooth {
                        self.advance();
                    }
                }
                (Ins::Power(on), Wait::Fetch) => {
                    self.window.invalidate();
                    self.wait = Wait::Result;
                    return self.issue(Op::Power(on));
                }
                (Ins::DelayMs(0), Wait::Fetch) => self.advance(),
                (Ins::DelayMs(ms), Wait::Fetch) => {
                    let t = now.after_ms(ms as u64);
                    self.deadline = Some(t);
                    self.wait = Wait::Delay;
                    return Step::WaitUntil(t);
                }
                (Ins::DelayMs(_), Wait::Delay) => {
                    if self.deadline.is_some_and(|d| now.reached(d)) {
                        self.advance();
                    } else if let Some(d) = self.deadline {
                        return Step::WaitUntil(d);
                    }
                }
                (Ins::W { addr, len, val, sw }, Wait::Fetch) => {
                    self.wait = Wait::Result;
                    return self.issue(Op::Write(bus(addr, len, sw), val));
                }
                (Ins::F1W { addr, val }, Wait::Fetch) => {
                    self.wait = Wait::Result;
                    return self.issue(Op::Write(f1(addr), val));
                }
                (Ins::F1Read { addr }, Wait::Fetch) => {
                    self.wait = Wait::Result;
                    return self.issue(Op::Read(f1(addr)));
                }
                (Ins::Expect { addr, len, sw, .. }, Wait::Fetch) | (Ins::Poll { addr, len, sw, .. }, Wait::Fetch) => {
                    if let Ins::Poll { ms, .. } = ins
                        && self.deadline.is_none()
                    {
                        self.deadline = Some(now.after_ms(ms as u64));
                    }
                    self.wait = Wait::Result;
                    return self.issue(Op::Read(bus(addr, len, sw)));
                }
                (Ins::F1Expect { addr, .. }, Wait::Fetch) | (Ins::F1Poll { addr, .. }, Wait::Fetch) => {
                    if let Ins::F1Poll { ms, .. } = ins
                        && self.deadline.is_none()
                    {
                        self.deadline = Some(now.after_ms(ms as u64));
                    }
                    self.wait = Wait::Result;
                    return self.issue(Op::Read(f1(addr)));
                }
                (Ins::BpW { addr, .. } | Ins::BpR { addr, .. } | Ins::BpExpect { addr, .. } | Ins::BpSkipIfSet { addr, .. }, Wait::Fetch | Wait::Window) => {
                    if let Some(op) = self.window.next_op(addr) {
                        self.wait = Wait::Window;
                        return self.issue(op);
                    }
                    self.wait = Wait::Result;
                    let op = match ins {
                        Ins::BpW { addr, len, val } => Op::Write(Window::reg(addr, len), val),
                        Ins::BpR { addr, len } | Ins::BpExpect { addr, len, .. } => Op::Read(Window::reg(addr, len)),
                        _ => Op::Read(Window::reg(addr, 1)),
                    };
                    return self.issue(op);
                }
                (Ins::Power(_) | Ins::W { .. } | Ins::F1W { .. } | Ins::F1Read { .. } | Ins::BpW { .. } | Ins::BpR { .. }, Wait::Result) => {
                    self.advance();
                }
                (Ins::Expect { mask, val, fault, .. } | Ins::F1Expect { mask, val, fault, .. } | Ins::BpExpect { mask, val, fault, .. }, Wait::Result) => {
                    if result & mask != val {
                        return self.fail(fault);
                    }
                    self.advance();
                }
                (Ins::Poll { mask, val, fault, .. } | Ins::F1Poll { mask, val, fault, .. }, Wait::Result) => {
                    if result & mask == val {
                        self.advance();
                    } else if self.deadline.is_some_and(|d| now.reached(d)) {
                        return self.fail(fault);
                    } else {
                        self.wait = Wait::Fetch;
                        return Step::WaitUntil(now.after_us(POLL_INTERVAL_US));
                    }
                }
                (Ins::BpSkipIfSet { mask, n, .. }, Wait::Result) => {
                    self.advance();
                    if result & mask != 0 {
                        self.pc = self.pc.saturating_add(n as u16);
                    }
                }
                (Ins::FwDownload | Ins::NvramDownload, Wait::Fetch) => {
                    self.dl = if matches!(ins, Ins::FwDownload) { Download::wifi(self.cfg.fw_len) } else { Download::nvram(self.cfg.nvram_len) };
                    self.wait = Wait::Download(0);
                }
                (Ins::FwDownload | Ins::NvramDownload, Wait::Download(_)) => {
                    let Some(addr) = self.dl.next_addr() else {
                        self.advance();
                        continue;
                    };
                    if let Some(op) = self.window.next_op(addr) {
                        return self.issue(op);
                    }
                    if let Some(op) = self.dl.next_op() {
                        return self.issue(op);
                    }
                    self.advance();
                }
                (Ins::NvramMagic, Wait::Fetch | Wait::Window) => {
                    let Some(l) = checked_nvram_layout(self.cfg.nvram_len) else {
                        return self.fail(Fault::Config);
                    };
                    if let Some(op) = self.window.next_op(l.magic_addr) {
                        self.wait = Wait::Window;
                        return self.issue(op);
                    }
                    self.wait = Wait::Result;
                    return self.issue(Op::Write(Window::reg(l.magic_addr, 4), l.magic));
                }
                (Ins::NvramMagic, _) => self.advance(),
                // Unreachable combinations: restart the instruction.
                _ => self.wait = Wait::Fetch,
            }
        }
        Step::Done(Err(InitError { at: self.pc, fault: Fault::Transport }))
    }

    /// The transport failed the last operation: bring-up stops here.
    pub fn transport_failed(&mut self) -> InitError {
        self.wait = Wait::Fetch;
        let err = InitError { at: self.pc, fault: Fault::Transport };
        self.failed = Some(err);
        err
    }
}
