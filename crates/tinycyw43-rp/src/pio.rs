//! The gSPI PIO programs as instruction words.
//!
//! Source: Embassy `cyw43-pio` 0.10.0 `lib.rs` (MIT OR Apache-2.0), which
//! states that the programs are based on the pico-sdk
//! `src/rp2_common/pico_cyw43_driver/cyw43_bus_pio_spi.pio`
//! (BSD-3-Clause, Raspberry Pi Ltd). Hand-assembled here (`.side_set 1`,
//! side-set in bit 12) so that the crate needs no assembler; the encodings
//! are checked against the RP2040 datasheet §3.4 in the tests below.
//!
//! ```text
//! .side_set 1            ; CLK
//! .wrap_target
//! lp:  out pins, 1   side 0
//!      jmp x-- lp    side 1
//!      set pindirs, 0 side 0
//!      nop           side 1      ; high-speed / overclock
//!     [nop           side 0]     ; overclock only
//! lp2: in pins, 1    side 0/1    ; edge depends on the variant
//!      jmp y-- lp2   side 1/0
//!      wait 1 pin 0  side 0      ; host-wake (DIO high) ...
//!      irq 0         side 0      ; ... raises PIO IRQ flag 0
//! .wrap
//! ```

/// Program variants, chosen by the PIO clock (Embassy's experimentally
/// determined cut-offs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// PIO clock < 75 MHz (e.g. RP2040 133 MHz / 2).
    LowSpeed,
    /// 75 MHz ≤ PIO clock ≤ 100 MHz (e.g. RP2350 150 MHz / 2).
    HighSpeed,
    /// PIO clock > 100 MHz (gSPI above the 50 MHz rating).
    Overclock,
}

impl Variant {
    /// The variant Embassy selects for this PIO clock.
    pub const fn for_pio_hz(hz: u32) -> Self {
        if hz > 100_000_000 {
            Variant::Overclock
        } else if hz >= 75_000_000 {
            Variant::HighSpeed
        } else {
            Variant::LowSpeed
        }
    }

    /// Instruction words with jump targets relative to 0.
    pub const fn code(self) -> &'static [u16] {
        match self {
            Variant::LowSpeed => &LOW,
            Variant::HighSpeed => &HIGH,
            Variant::Overclock => &OVERCLOCK,
        }
    }
}

const LOW: [u16; 8] = [0x6001, 0x1040, 0xE080, 0xA042, 0x5001, 0x0084, 0x20A0, 0xC000];
const HIGH: [u16; 8] = [0x6001, 0x1040, 0xE080, 0xB042, 0x4001, 0x1084, 0x20A0, 0xC000];
const OVERCLOCK: [u16; 9] = [0x6001, 0x1040, 0xE080, 0xB042, 0xA042, 0x5001, 0x0085, 0x20A0, 0xC000];

/// Relocates instruction `insn` of a program loaded at `origin`.
pub const fn relocate(insn: u16, origin: u8) -> u16 {
    if insn & 0xE000 == 0 {
        // JMP: address in bits 4:0.
        (insn & !0x1F) | (((insn & 0x1F) + origin as u16) & 0x1F)
    } else {
        insn
    }
}

/// `set pindirs, v` (side 0), executed to turn DIO around.
pub const fn set_pindirs(v: u8) -> u16 {
    0xE080 | (v as u16 & 0x1F)
}

/// `pull noblock`: TX FIFO → OSR (used to load X / Y as Embassy does).
pub const PULL: u16 = 0x8080;
/// `out x, 32`: OSR → X, leaving the OSR empty so that the first
/// program `out` autopulls the command word (a `mov x, osr` would leave
/// the OSR full and clock the stale value out).
pub const OUT_X_32: u16 = 0x6020;
/// `out y, 32`.
pub const OUT_Y_32: u16 = 0x6040;

/// `jmp addr` (side 0).
pub const fn jmp(addr: u8) -> u16 {
    addr as u16 & 0x1F
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    // Field encoder for the checks (RP2040 datasheet §3.4.1, side-set
    // count 1 so side-set is bit 12 and delay bits 11:8 are 0).
    const fn enc(op: u16, side: u16, arg: u16) -> u16 {
        (op << 13) | (side << 12) | arg
    }

    #[test]
    fn encodings() {
        let out_pins_1 = enc(0b011, 0, 1);
        let jmp_xdec = |a: u16, s| enc(0b000, s, (0b010 << 5) | a);
        let jmp_ydec = |a: u16, s| enc(0b000, s, (0b100 << 5) | a);
        let set_pindirs_0 = enc(0b111, 0, 0b100 << 5);
        let nop = |s| enc(0b101, s, (0b010 << 5) | 0b010);
        let in_pins_1 = |s| enc(0b010, s, 1);
        let wait_1_pin_0 = enc(0b001, 0, (1 << 7) | (0b01 << 5));
        let irq_0 = enc(0b110, 0, 0);
        assert_eq!(LOW, [out_pins_1, jmp_xdec(0, 1), set_pindirs_0, nop(0), in_pins_1(1), jmp_ydec(4, 0), wait_1_pin_0, irq_0]);
        assert_eq!(HIGH, [out_pins_1, jmp_xdec(0, 1), set_pindirs_0, nop(1), in_pins_1(0), jmp_ydec(4, 1), wait_1_pin_0, irq_0]);
        assert_eq!(OVERCLOCK, [out_pins_1, jmp_xdec(0, 1), set_pindirs_0, nop(1), nop(0), in_pins_1(1), jmp_ydec(5, 0), wait_1_pin_0, irq_0]);
        // pull noblock: 100 | 0 | 1 (pull) | 0 (ifempty) | 0 (block) …
        assert_eq!(PULL, enc(0b100, 0, 1 << 7));
        // out x, 32 / out y, 32 (bit count 32 encodes as 0).
        assert_eq!(OUT_X_32, enc(0b011, 0, 0b001 << 5));
        assert_eq!(OUT_Y_32, enc(0b011, 0, 0b010 << 5));
    }

    #[test]
    fn relocation_and_selection() {
        assert_eq!(relocate(0x1040, 20), 0x1040 | 20);
        assert_eq!(relocate(0x0084, 20), 0x0080 | 24);
        assert_eq!(relocate(0x6001, 20), 0x6001);
        assert_eq!(Variant::for_pio_hz(66_500_000), Variant::LowSpeed);
        assert_eq!(Variant::for_pio_hz(75_000_000), Variant::HighSpeed);
        assert_eq!(Variant::for_pio_hz(133_000_000), Variant::Overclock);
    }
}
