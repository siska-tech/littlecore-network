//! Shared helpers for the integration tests.
#![allow(dead_code, clippy::indexing_slicing, clippy::unwrap_used)]

use std::path::PathBuf;

/// Firmware images (gitignored; copied from cyw43-firmware 0.1.0). Tests that
/// need them report `SKIP` and pass when they are absent, so the result
/// table distinguishes "ran on the real blob" from "skipped".
pub fn firmware(name: &str) -> Option<Vec<u8>> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../firmware").join(name);
    match std::fs::read(&p) {
        Ok(b) => Some(b),
        Err(_) => {
            eprintln!("SKIP: {} not present", p.display());
            None
        }
    }
}

/// Deterministic pseudo-random bytes (xorshift32).
pub fn noise(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed.max(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// xorshift32 step.
pub fn rng(x: &mut u32) -> u32 {
    *x ^= *x << 13;
    *x ^= *x >> 17;
    *x ^= *x << 5;
    *x
}

/// A firmware event Ethernet frame (header + `data`).
pub fn event_frame(code: u32, status: u32, reason: u32, flags: u16, auth: u32, data: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 72];
    f[0..6].copy_from_slice(&[0xff; 6]);
    f[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    f[12..14].copy_from_slice(&0x886cu16.to_be_bytes());
    f[14..16].copy_from_slice(&0x8001u16.to_be_bytes());
    f[16..18].copy_from_slice(&((data.len() + 58) as u16).to_be_bytes());
    f[18] = 0;
    f[19..22].copy_from_slice(&[0x00, 0x10, 0x18]);
    f[22..24].copy_from_slice(&1u16.to_be_bytes());
    let m = 24;
    f[m..m + 2].copy_from_slice(&2u16.to_be_bytes());
    f[m + 2..m + 4].copy_from_slice(&flags.to_be_bytes());
    f[m + 4..m + 8].copy_from_slice(&code.to_be_bytes());
    f[m + 8..m + 12].copy_from_slice(&status.to_be_bytes());
    f[m + 12..m + 16].copy_from_slice(&reason.to_be_bytes());
    f[m + 16..m + 20].copy_from_slice(&auth.to_be_bytes());
    f[m + 20..m + 24].copy_from_slice(&(data.len() as u32).to_be_bytes());
    f.extend_from_slice(data);
    f
}

/// An ESCAN result payload carrying one `wl_bss_info` record (layout of
/// Embassy main d5005bd9, `BssInfo::SIZE` = 128 incl. the corrected offsets).
pub fn escan_data(bssid: [u8; 6], ssid: &[u8], rssi: i16, chan: u8, ies: &[u8]) -> Vec<u8> {
    let rec_len = 128 + ies.len();
    let mut d = vec![0u8; 12 + rec_len];
    let total = d.len() as u32;
    d[0..4].copy_from_slice(&total.to_le_bytes());
    d[4..8].copy_from_slice(&109u32.to_le_bytes());
    d[8..10].copy_from_slice(&7u16.to_le_bytes());
    d[10..12].copy_from_slice(&1u16.to_le_bytes());
    let r = &mut d[12..];
    r[0..4].copy_from_slice(&109u32.to_le_bytes());
    r[4..8].copy_from_slice(&(rec_len as u32).to_le_bytes());
    r[8..14].copy_from_slice(&bssid);
    r[16..18].copy_from_slice(&0x0411u16.to_le_bytes());
    r[18] = ssid.len() as u8;
    r[19..19 + ssid.len()].copy_from_slice(ssid);
    r[72..74].copy_from_slice(&(0x1000u16 | chan as u16).to_le_bytes());
    r[78..80].copy_from_slice(&(rssi as u16).to_le_bytes());
    r[88] = chan;
    r[116..118].copy_from_slice(&128u16.to_le_bytes());
    r[120..124].copy_from_slice(&(ies.len() as u32).to_le_bytes());
    r[128..128 + ies.len()].copy_from_slice(ies);
    d
}
