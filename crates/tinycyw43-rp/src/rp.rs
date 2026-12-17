//! RP2040 / RP2350 register backend (rp-pac 7.0.0).
//!
//! Resource ownership: an [`RpPort`] exclusively owns, for its lifetime,
//! one state machine of one PIO block, the instruction-memory range its
//! program is loaded into, that block's IRQ flag 0 (the program raises it on
//! host-wake), one DMA channel, and the four gSPI GPIOs (WL_ON, DIO, CS,
//! CLK). It reads, but never writes, the 64-bit microsecond timer. It does
//! not use NVIC interrupts: the engine polls, and the owner of the PIO IRQ
//! line (an executor or an OS) may wake on the IRQ flag.
//!
//! Hardware behaviour assumed and not yet observed on a board (HW-PENDING):
//! the DMA `CHAN_ABORT` bit clears within the engine's stop timeout, the
//! PIO keeps clock edges stalled while the RX FIFO is full (autopush), and
//! the 12 mA / fast-slew pad settings of Embassy `cyw43-pio` are adequate.

use core::sync::atomic::{Ordering, fence};

use rp_pac as pac;

use crate::hw::Hw;
use crate::pio::{self, OUT_X_32, OUT_Y_32, PULL, Variant};

/// gSPI GPIO numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pins {
    /// WL_ON (chip power / reset).
    pub wl_on: u8,
    /// DIO (bidirectional data, host-wake when CS is high).
    pub dio: u8,
    /// CS (active low).
    pub cs: u8,
    /// CLK.
    pub clk: u8,
}

impl Pins {
    /// Pico W and Pico 2 W wiring.
    pub const PICO_W: Self = Self { wl_on: 23, dio: 24, cs: 25, clk: 29 };
}

/// Port configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortConfig {
    /// PIO block (0, 1; 2 on RP2350).
    pub pio: u8,
    /// State machine (0..=3).
    pub sm: u8,
    /// Instruction-memory origin of the program.
    pub origin: u8,
    /// DMA channel.
    pub dma: u8,
    /// Clock divider, integer part (≥ 1).
    pub div_int: u16,
    /// Clock divider, 1/256ths.
    pub div_frac: u8,
    /// Program variant (see [`Variant::for_pio_hz`]).
    pub variant: Variant,
    /// GPIOs.
    pub pins: Pins,
}

impl PortConfig {
    /// Pico W defaults: PIO0 SM0 at 0, DMA channel 0, divider 2 with the
    /// low-speed program (RP2040, 133 MHz → 33.25 MHz gSPI, as Embassy).
    pub const PICO_W: Self = Self { pio: 0, sm: 0, origin: 0, dma: 0, div_int: 2, div_frac: 0, variant: Variant::LowSpeed, pins: Pins::PICO_W };
    /// Pico 2 W defaults: as [`Self::PICO_W`] with the high-speed program
    /// (RP2350, 150 MHz / 2 = 75 MHz PIO clock, as Embassy).
    pub const PICO_2_W: Self = Self { variant: Variant::HighSpeed, ..Self::PICO_W };
}

/// Why a port cannot be configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortError {
    /// PIO block, state machine, DMA channel, GPIO or divider out of range,
    /// or the program does not fit at `origin`.
    Config,
}

/// One gSPI port.
pub struct RpPort {
    cfg: PortConfig,
    pio: pac::pio::Pio,
}

const FUNCSEL_SIO: u8 = 5;

fn pio_block(n: u8) -> Option<pac::pio::Pio> {
    match n {
        0 => Some(pac::PIO0),
        1 => Some(pac::PIO1),
        #[cfg(feature = "rp235x")]
        2 => Some(pac::PIO2),
        _ => None,
    }
}

#[cfg(feature = "rp2040")]
const TIMER: pac::timer::Timer = pac::TIMER;
#[cfg(feature = "rp235x")]
const TIMER: pac::timer::Timer = pac::TIMER0;

const SET_PINS_0: u16 = 0xE000;

impl RpPort {
    /// Configures the pads, loads the program and sets up the state
    /// machine. WL_ON starts low (chip off), CS high.
    ///
    /// # Safety
    /// The caller transfers to the returned port, for its lifetime,
    /// exclusive use of: state machine `cfg.sm` of PIO block `cfg.pio`,
    /// instruction memory `cfg.origin..cfg.origin + program length` of that
    /// block, its IRQ flag 0, DMA channel `cfg.dma`, and the GPIOs in
    /// `cfg.pins` — no other code may touch them. The PIO block, DMA,
    /// IO_BANK0, PADS_BANK0 and the timer must already be out of reset and
    /// clocked. Memory safety of the transfers themselves is argued at the
    /// call sites in [`crate::engine`].
    #[allow(unsafe_code)]
    pub unsafe fn new(cfg: PortConfig) -> Result<Self, PortError> {
        let code = cfg.variant.code();
        let pio = pio_block(cfg.pio).ok_or(PortError::Config)?;
        let pins = [cfg.pins.wl_on, cfg.pins.dio, cfg.pins.cs, cfg.pins.clk];
        if cfg.sm > 3 || cfg.dma > 11 || cfg.div_int == 0 || cfg.origin as usize + code.len() > 32 || pins.iter().any(|&p| p > 29) {
            return Err(PortError::Config);
        }
        let port = Self { cfg, pio };
        port.setup_pads();
        port.setup_sm(code);
        Ok(port)
    }

    /// Updates the PIO gSPI clock divider (for dynamic `clk_sys` frequency
    /// scaling). Call only when the transport engine is quiesced (`Engine::quiesced()`).
    pub fn set_clkdiv(&mut self, div_int: u16, div_frac: u8) -> Result<(), PortError> {
        if div_int == 0 {
            return Err(PortError::Config);
        }
        self.cfg.div_int = div_int;
        self.cfg.div_frac = div_frac;
        let sm_n = self.sm_idx();
        let sm = self.pio.sm(sm_n);
        sm.clkdiv().write(|w| {
            w.set_int(div_int);
            w.set_frac(div_frac);
        });
        self.pio.ctrl().modify(|w| w.set_clkdiv_restart(1 << sm_n));
        Ok(())
    }

    fn sm_idx(&self) -> usize {
        (self.cfg.sm & 3) as usize
    }

    fn dma_idx(&self) -> usize {
        self.cfg.dma.min(11) as usize
    }

    fn setup_pads(&self) {
        let p = self.cfg.pins;
        let funcsel_pio = 6 + self.cfg.pio;
        for (pin, func) in [(p.wl_on, FUNCSEL_SIO), (p.cs, FUNCSEL_SIO), (p.dio, funcsel_pio), (p.clk, funcsel_pio)] {
            let idx = pin.min(29) as usize;
            pac::PADS_BANK0.gpio(idx).write(|w| {
                w.set_ie(true);
                w.set_od(false);
                w.set_pue(false);
                w.set_pde(false);
                w.set_schmitt(true);
                w.set_slewfast(true);
                w.set_drive(pac::pads::vals::Drive::_12M_A);
                #[cfg(feature = "rp235x")]
                w.set_iso(false);
            });
            pac::IO_BANK0.gpio(idx).ctrl().write(|w| w.set_funcsel(func));
        }
        // CS high (idle), WL_ON low (off); both outputs.
        pac::SIO.gpio_out(0).value_set().write_value(1 << (p.cs & 31));
        pac::SIO.gpio_out(0).value_clr().write_value(1 << (p.wl_on & 31));
        pac::SIO.gpio_oe(0).value_set().write_value((1 << (p.cs & 31)) | (1 << (p.wl_on & 31)));
        // DIO is sampled without the 2-cycle synchroniser (as Embassy).
        self.pio.input_sync_bypass().modify(|v| *v |= 1 << (p.dio & 31));
    }

    fn exec(&self, insn: u16) {
        self.pio.sm(self.sm_idx()).instr().write(|w| w.set_instr(insn));
    }

    fn setup_sm(&self, code: &[u16]) {
        let (sm_n, origin) = (self.sm_idx(), self.cfg.origin);
        self.run(false);
        for (i, &insn) in code.iter().enumerate() {
            let slot = ((origin as usize) + i) & 31;
            self.pio.instr_mem(slot).write(|w| w.set_instr_mem(pio::relocate(insn, origin)));
        }
        let sm = self.pio.sm(sm_n);
        sm.clkdiv().write(|w| {
            w.set_int(self.cfg.div_int);
            w.set_frac(self.cfg.div_frac);
        });
        sm.execctrl().write(|w| {
            w.set_side_en(false);
            w.set_side_pindir(false);
            w.set_wrap_bottom(origin);
            w.set_wrap_top(origin + code.len() as u8 - 1);
        });
        sm.shiftctrl().write(|w| {
            w.set_autopull(true);
            w.set_autopush(true);
            w.set_out_shiftdir(false); // left: MSB first
            w.set_in_shiftdir(false);
            w.set_pull_thresh(0); // 32
            w.set_push_thresh(0);
        });
        let p = self.cfg.pins;
        // CLK: output, low (via a temporary SET base).
        sm.pinctrl().write(|w| {
            w.set_set_base(p.clk);
            w.set_set_count(1);
        });
        self.exec(pio::set_pindirs(1));
        self.exec(SET_PINS_0);
        sm.pinctrl().write(|w| {
            w.set_out_base(p.dio);
            w.set_out_count(1);
            w.set_set_base(p.dio);
            w.set_set_count(1);
            w.set_in_base(p.dio);
            w.set_sideset_base(p.clk);
            w.set_sideset_count(1);
        });
        self.exec(pio::set_pindirs(1));
        self.exec(SET_PINS_0);
        self.pio.ctrl().modify(|w| w.set_clkdiv_restart(1 << sm_n));
    }

    fn run(&self, on: bool) {
        let bit = 1u8 << (self.cfg.sm & 3);
        self.pio.ctrl().modify(|w| {
            let e = w.sm_enable();
            w.set_sm_enable(if on { e | bit } else { e & !bit });
        });
    }

    fn treq(&self, rx: bool) -> pac::dma::vals::TreqSel {
        pac::dma::vals::TreqSel::from_bits(self.cfg.pio * 8 + if rx { 4 } else { 0 } + (self.cfg.sm & 3))
    }

    fn start_dma(&self, read: u32, write: u32, words: u32, incr_read: bool, incr_write: bool, rx: bool) {
        let ch = pac::DMA.ch(self.dma_idx());
        ch.read_addr().write_value(read);
        ch.write_addr().write_value(write);
        #[cfg(feature = "rp2040")]
        ch.trans_count().write_value(words);
        #[cfg(feature = "rp235x")]
        ch.trans_count().write(|w| w.set_count(words));
        // Hardware memory barrier: SRAM writes before the trigger are visible to DMA.
        fence(Ordering::SeqCst);
        let treq = self.treq(rx);
        let me = self.dma_idx() as u8;
        ch.ctrl_trig().write(|w| {
            w.set_data_size(pac::dma::vals::DataSize::SIZE_WORD);
            w.set_incr_read(incr_read);
            w.set_incr_write(incr_write);
            w.set_treq_sel(treq);
            w.set_chain_to(me); // chaining to itself = no chain
            w.set_irq_quiet(true);
            w.set_en(true);
        });
    }
}

impl Hw for RpPort {
    fn now_us(&self) -> u64 {
        loop {
            let hi = TIMER.timerawh().read();
            let lo = TIMER.timerawl().read();
            if TIMER.timerawh().read() == hi {
                return ((hi as u64) << 32) | lo as u64;
            }
        }
    }

    fn power(&mut self, on: bool) {
        let m = 1 << (self.cfg.pins.wl_on & 31);
        if on {
            pac::SIO.gpio_out(0).value_set().write_value(m);
        } else {
            // pico-sdk / Embassy prepare_reset: hold DIO low and CS high across WL_ON reset.
            self.run(false);
            self.exec(pio::set_pindirs(1));
            self.exec(SET_PINS_0);
            pac::SIO.gpio_out(0).value_set().write_value(1 << (self.cfg.pins.cs & 31));
            pac::SIO.gpio_out(0).value_clr().write_value(m);
        }
    }

    fn select(&mut self, on: bool) {
        let m = 1 << (self.cfg.pins.cs & 31);
        if on {
            pac::SIO.gpio_out(0).value_clr().write_value(m);
        } else {
            pac::SIO.gpio_out(0).value_set().write_value(m);
        }
    }

    fn prepare(&mut self, write_bits: u32, read_bits: u32) {
        let sm_n = self.sm_idx();
        self.run(false);
        self.pio.ctrl().modify(|w| w.set_sm_restart(1 << sm_n));
        // Toggling FJOIN_RX clears both FIFOs.
        let sm = self.pio.sm(sm_n);
        sm.shiftctrl().modify(|w| w.set_fjoin_rx(!w.fjoin_rx()));
        sm.shiftctrl().modify(|w| w.set_fjoin_rx(!w.fjoin_rx()));
        self.pio.txf(sm_n).write_value(write_bits);
        self.exec(PULL);
        self.exec(OUT_X_32);
        self.pio.txf(sm_n).write_value(read_bits);
        self.exec(PULL);
        self.exec(OUT_Y_32);
        self.exec(pio::set_pindirs(1));
        self.exec(pio::jmp(self.cfg.origin));
    }

    fn run(&mut self, on: bool) {
        RpPort::run(self, on);
    }

    fn push(&mut self, w: u32) -> bool {
        let sm = self.sm_idx();
        if self.pio.fstat().read().txfull() & (1 << sm) != 0 {
            return false;
        }
        self.pio.txf(sm).write_value(w);
        true
    }

    fn pull(&mut self) -> Option<u32> {
        let sm = self.sm_idx();
        if self.pio.fstat().read().rxempty() & (1 << sm) != 0 {
            return None;
        }
        Some(self.pio.rxf(sm).read())
    }

    #[allow(unsafe_code)]
    unsafe fn dma_to_pio(&mut self, src: *const u32, words: u32) {
        let txf = self.pio.txf(self.sm_idx()).as_ptr() as u32;
        self.start_dma(src as u32, txf, words, true, false, false);
    }

    #[allow(unsafe_code)]
    unsafe fn dma_from_pio(&mut self, dst: *mut u32, words: u32, incr: bool) {
        let rxf = self.pio.rxf(self.sm_idx()).as_ptr() as u32;
        self.start_dma(rxf, dst as u32, words, false, incr, true);
    }

    fn dma_busy(&self) -> bool {
        let ch = self.dma_idx();
        let busy = pac::DMA.ch(ch).ctrl_trig().read().busy() || pac::DMA.chan_abort().read().chan_abort() & (1 << ch) != 0;
        // Hardware memory barrier: DMA writes are visible to the CPU after the channel reads idle.
        fence(Ordering::SeqCst);
        busy
    }

    fn dma_abort(&mut self) {
        let ch = self.dma_idx();
        // Clear EN through the non-triggering alias first (RP2040-E13:
        // an abort of an enabled channel can raise a spurious completion),
        // then abort and clear any pending interrupt flag of the channel.
        let c = pac::DMA.ch(ch);
        c.al1_ctrl().write_value(c.al1_ctrl().read() & !1);
        pac::DMA.chan_abort().write(|w| w.set_chan_abort(1 << ch));
        pac::DMA.intr(0).write_value(1 << ch);
    }

    fn event(&self) -> bool {
        self.pio.irq().read().irq() & 1 != 0
    }

    fn clear_event(&mut self) {
        self.pio.irq().write(|w| w.set_irq(1));
    }
}
