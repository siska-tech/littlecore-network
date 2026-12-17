//! Minimal firmware-free usage example for `tinycyw43` (TC2-E).
//!
//! Demonstrates caller-owned fixed-capacity `FramePool`, in-place SDPCM frame
//! sealing/parsing, and driving `Runner::poll` without an executor, heap, or
//! any CYW43439 firmware binary.

use tinycyw43::pool::{Class, FramePool, PoolConfig};
use tinycyw43::runner::{Action, Runner, RunnerConfig};
use tinycyw43::sdpcm::{self, ETH_TX_OFFSET, Payload, RX_SLOT_MIN, TX_SLOT_MIN};
use tinycyw43::time::Instant;

const SLOT_SIZE: usize = if TX_SLOT_MIN > RX_SLOT_MIN { TX_SLOT_MIN } else { RX_SLOT_MIN };
const SLOTS: usize = 4; // Nano profile: 4 x 1,564 B = 6,256 B caller-owned RAM.

fn main() {
    // 1. Caller-owned, fixed-capacity buffer pool with per-class reservations.
    let mut mem = [0u8; SLOT_SIZE * SLOTS];
    let Ok(mut pool) = FramePool::<SLOTS>::new(
        &mut mem,
        PoolConfig { slot_size: SLOT_SIZE, reserve: [1, 1, 0, 0, 1] },
    ) else {
        return;
    };

    // 2. Zero-copy TX frame preparation inside a Wi-Fi TX slot.
    let Ok(tx_slot) = pool.alloc(Class::WifiTx) else {
        return;
    };
    let eth_frame = [0xFFu8; 64];
    let sealed_len = if let Ok(buf) = pool.bytes_mut(tx_slot)
        && let Some(dst) = buf.get_mut(ETH_TX_OFFSET..ETH_TX_OFFSET + eth_frame.len())
    {
        dst.copy_from_slice(&eth_frame);
        sdpcm::seal_data(buf, eth_frame.len(), 1).unwrap_or(0)
    } else {
        0
    };
    // Verify the sealed SDPCM frame round-trips in place (skipping 4 B gSPI cmd word).
    let frame_end = 4 + sdpcm::SDPCM_LEN + 2 + sdpcm::BDC_LEN + eth_frame.len();
    if let Ok(buf) = pool.bytes(tx_slot)
        && sealed_len >= frame_end
        && let Some(wire) = buf.get(4..frame_end)
        && let Ok(rx) = sdpcm::parse(wire)
        && let Payload::Data(range) = rx.payload
    {
        println!("Sealed & verified Ethernet frame in place: {} bytes (total bus xfer {} B)", range.len(), sealed_len);
    }
    let _ = pool.free(tx_slot);

    // 3. Executor-independent sans-I/O runner poll loop.
    let mut runner = Runner::new(RunnerConfig::DEFAULT);
    match runner.poll(Instant(1_000), &mut pool) {
        Action::Op(op) => println!("Runner requested bus op: {:?}", op),
        Action::Out(out) => println!("Runner produced output: {:?}", out),
        Action::Idle(until) => println!("Runner idle until {} us", until.0),
    }
}
