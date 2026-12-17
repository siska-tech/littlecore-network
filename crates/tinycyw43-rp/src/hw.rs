//! The hardware the engine drives: one PIO state machine running a gSPI
//! program ([`crate::pio`]), one DMA channel, the CS and WL_ON GPIOs and a
//! microsecond clock.

/// A gSPI port. Register-level operations are safe; the two operations
/// that hand memory to the DMA engine are `unsafe` and state their
/// contract.
pub trait Hw {
    /// Monotonic microseconds.
    fn now_us(&self) -> u64;
    /// Drives WL_ON.
    fn power(&mut self, on: bool);
    /// Drives CS (`true` = selected, i.e. low).
    fn select(&mut self, on: bool);
    /// Disables the state machine, clears both FIFOs, loads X = `write_bits`
    /// and Y = `read_bits`, sets DIO to output and jumps to the wrap target.
    fn prepare(&mut self, write_bits: u32, read_bits: u32);
    /// Enables (`true`) or disables the state machine.
    fn run(&mut self, on: bool);
    /// Pushes a word into the TX FIFO; `false` if it is full.
    fn push(&mut self, w: u32) -> bool;
    /// Pops a word from the RX FIFO, if any.
    fn pull(&mut self) -> Option<u32>;
    /// Starts a DMA transfer of `words` words from `src` to the TX FIFO.
    ///
    /// # Safety
    /// `src` must be 4-aligned and valid for reads of `words * 4` bytes,
    /// and stay valid and unmodified until the transfer has completed
    /// (`dma_busy()` false) or been aborted and observed idle.
    #[allow(unsafe_code)]
    unsafe fn dma_to_pio(&mut self, src: *const u32, words: u32);
    /// Starts a DMA transfer of `words` words from the RX FIFO to `dst`
    /// (incrementing, or all into `dst[0]` if `!incr`).
    ///
    /// # Safety
    /// `dst` must be 4-aligned and valid for writes of `words * 4` bytes
    /// (4 if `!incr`), not accessed by anyone else, and stay valid until the
    /// transfer has completed or been aborted and observed idle.
    #[allow(unsafe_code)]
    unsafe fn dma_from_pio(&mut self, dst: *mut u32, words: u32, incr: bool);
    /// Whether the DMA channel is still running (or an abort is in
    /// progress).
    fn dma_busy(&self) -> bool;
    /// Requests an abort of the DMA channel (does not wait).
    fn dma_abort(&mut self);
    /// Whether the chip raised its host-wake event (PIO IRQ flag).
    fn event(&self) -> bool;
    /// Clears the host-wake flag.
    fn clear_event(&mut self);
}
