//! Firmware / NVRAM / CLM streaming, CRC, the Bluetooth patch parser
//! (against a port of the cyw43 0.7.0 parser on the real patch) and the
//! Bluetooth shared-memory ring.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use proptest::prelude::*;
use tinycyw43::bt::{HciPacket, Kind, Ring, RingError};
use tinycyw43::consts::{BLUETOOTH_BASE, BTSDIO_FWBUF_SIZE, BTSDIO_OFFSET_HOST_READ_BUF};
use tinycyw43::fw::*;
use tinycyw43::gspi::{Op, Source};
use tinycyw43::sdpcm::CTRL_DATA_OFFSET;

#[test]
fn crc32_reference_vectors() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0);
    let d = common::noise(9, 10_000);
    let mut c = Crc32::new();
    for part in d.chunks(37) {
        c.update(part);
    }
    assert_eq!(c.finish(), crc32(&d));
    assert_eq!(verify(&d, (10_000, crc32(&d))), Ok(()));
    assert_eq!(verify(&d, (9_999, crc32(&d))), Err(ImageError::Length));
    assert_eq!(verify(&d, (10_000, crc32(&d) ^ 1)), Err(ImageError::Digest));
}

#[test]
fn real_images_digest() {
    for (name, want) in [("43439A0.bin", 231_077usize), ("43439A0_clm.bin", 984), ("43439A0_btfw.bin", 6_164)] {
        if let Some(b) = common::firmware(name) {
            assert_eq!(b.len(), want, "{name}");
            eprintln!("{name}: len {} crc32 {:08x}", b.len(), crc32(&b));
        }
    }
}

proptest! {
    #[test]
    fn download_covers_image_exactly(len in 0u32..200_000, nv in 0u32..2_000) {
        for mut d in [Download::wifi(len), Download::nvram(nv)] {
            let mut expect_off = 0u32;
            let start = d.next_addr();
            while let Some(op) = d.next_op() {
                let Op::BulkWrite { addr, len: n, src } = op else { panic!() };
                let off = match src { Source::WifiFirmware { offset } | Source::Nvram { offset } => offset, Source::Slot { .. } => continue };
                prop_assert_eq!(off, expect_off);
                prop_assert!(n > 0 && n <= 64);
                prop_assert!(addr + n as u32 <= 0x8000);
                expect_off += n as u32;
            }
            let _ = start;
            prop_assert_eq!(expect_off, d.progress());
        }
        let l = nvram_layout(nv);
        prop_assert_eq!(l.addr + l.padded_len, l.magic_addr);
        prop_assert_eq!(l.magic >> 16, (!(l.padded_len / 4)) & 0xFFFF);
    }

    #[test]
    fn align_write_plan(addr in 0u32..1_000_000, len in 1u32..300) {
        let a = align_write(addr, len);
        prop_assert_eq!(a.start % 4, 0);
        prop_assert_eq!(a.end % 4, 0);
        prop_assert_eq!(a.start + a.head, addr);
        prop_assert_eq!(a.end - a.tail, addr + len);
        prop_assert!(a.head < 4 && a.tail < 4);
    }
}

#[test]
fn clm_chunks_reassemble() {
    let clm = common::firmware("43439A0_clm.bin").unwrap_or_else(|| common::noise(2, 984));
    for chunk in [64usize, 200, 1024] {
        let mut slot = vec![0u8; CTRL_DATA_OFFSET + CLM_REQ_HEADER + chunk];
        let mut l = ClmLoad::new(chunk);
        let mut out = Vec::new();
        let mut first = true;
        while let Some(n) = l.next_request(&mut slot, &clm) {
            let p = &slot[CTRL_DATA_OFFSET..CTRL_DATA_OFFSET + n];
            assert_eq!(&p[..8], b"clmload\0");
            let flag = u16::from_le_bytes([p[8], p[9]]);
            assert_eq!(flag & 2 != 0, first);
            first = false;
            let dl = u32::from_le_bytes([p[12], p[13], p[14], p[15]]) as usize;
            assert_eq!(dl, n - CLM_REQ_HEADER);
            out.extend_from_slice(&p[CLM_REQ_HEADER..]);
            if l.done(&clm) {
                assert_ne!(flag & 4, 0, "END on last chunk");
            }
        }
        assert_eq!(out, clm);
    }
    let mut tiny = vec![0u8; CTRL_DATA_OFFSET + 10];
    assert_eq!(ClmLoad::new(64).next_request(&mut tiny, &clm), None, "slot too small: no panic");
}

/// Port of cyw43 0.7.0 `read_firmware_patch_line` (bluetooth.rs:115-170),
/// kept as the reference. Includes its quirk: the 32-bit base is local to
/// one call.
fn upstream_records(fw: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let vlen = fw[0] as usize;
    let mut p = &fw[vlen + 2..];
    let (mut mode, mut hi) = (1, 0u32);
    let mut out = Vec::new();
    'outer: loop {
        let mut abs32 = 0u32;
        loop {
            let n = p[0] as usize;
            let addr = (p[1] as u32) << 8 | p[2] as u32;
            let t = p[3];
            p = &p[4..];
            if n == 0 {
                break 'outer;
            }
            let ds = &p[..n];
            p = &p[n..];
            match t {
                4 => { hi = (ds[0] as u32) << 8 | ds[1] as u32; mode = 1; }
                2 => { hi = (ds[0] as u32) << 8 | ds[1] as u32; mode = 2; }
                5 => { abs32 = u32::from_be_bytes([ds[0], ds[1], ds[2], ds[3]]); mode = 3; }
                0 => {
                    let dest = match mode { 1 => addr + (hi << 16), 2 => addr + (hi << 4), 3 => addr + abs32, _ => addr };
                    out.push((dest + BLUETOOTH_BASE, ds.to_vec()));
                    break;
                }
                _ => {}
            }
        }
    }
    out
}

#[test]
fn bt_patch_matches_upstream_on_real_image() {
    let Some(fw) = common::firmware("43439A0_btfw.bin") else { return };
    let want = upstream_records(&fw);
    let mut got = Vec::new();
    let mut p = BtPatch::new(&fw).unwrap();
    while let Some(r) = p.next_record() {
        let r = r.unwrap();
        got.push((r.addr, r.data.to_vec()));
    }
    assert_eq!(got.len(), want.len());
    assert_eq!(got, want);
    let bytes: usize = got.iter().map(|r| r.1.len()).sum();
    eprintln!("btfw: {} records, {} data bytes, largest {}", got.len(), bytes, got.iter().map(|r| r.1.len()).max().unwrap());
}

#[test]
fn bt_patch_truncation_never_panics() {
    let fw = common::firmware("43439A0_btfw.bin").unwrap_or_else(|| {
        // Synthetic: version "v1", one ext-address, two data records, end.
        vec![2, b'v', b'1', 0, 2, 0, 0, 4, 0x00, 0x01, 3, 0x10, 0x00, 0, 1, 2, 3, 1, 0x20, 0, 0, 9, 0, 0, 0, 1]
    });
    for cut in 0..fw.len() {
        let Ok(mut p) = BtPatch::new(&fw[..cut]) else { continue };
        let mut n = 0;
        while let Some(r) = p.next_record() {
            n += 1;
            assert!(n < 10_000);
            if r.is_err() {
                assert!(p.next_record().is_none(), "error is terminal");
                break;
            }
        }
    }
}

// ---------------------------------------------------------------- BT ring

#[test]
fn hci_packet_view() {
    let f = [4u8, 0x0e, 4, 1, 3, 0x0c, 0];
    let p = HciPacket::from_h4(&f).unwrap();
    assert_eq!((p.kind, p.bytes.len()), (Kind::Event, 6));
    assert!(HciPacket::from_h4(&[9, 1]).is_none());
    assert!(HciPacket::from_h4(&[]).is_none());
}

#[test]
fn rx_ring_resyncs_on_corrupt_header() {
    let base = 0x1000_0000;
    let mut r = Ring::new();
    assert_eq!(r.rx_header(base, 0), None);
    let h = r.rx_header(base, 16).unwrap();
    assert_eq!(h.addr, base + BTSDIO_OFFSET_HOST_READ_BUF);
    // Announces 100 bytes while only 12 are available.
    assert_eq!(r.plan_rx(base, 16, [100, 0, 0, 4], 300), Err(RingError::Corrupt));
    assert_eq!(r.b2h_read(), 16);
    // Unknown type.
    assert_eq!(r.plan_rx(base, 32, [4, 0, 0, 9], 300), Err(RingError::Corrupt));
    // Too long for the slot: skipped, ring stays consistent.
    assert_eq!(r.plan_rx(base, 32 + 12, [7, 0, 0, 4], 4), Err(RingError::TooLong));
    assert_eq!(r.b2h_read(), 44);
    // cyw43 0.7.0 panics above 1,023 B; here the slot size decides.
    let big = r.plan_rx(base, 44 + 4 + 1100, [0x4c, 0x04, 0, 2], 1200).unwrap();
    assert_eq!(big.len, 1100);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 3_000, ..ProptestConfig::default() })]

    /// A host writer and a simulated controller reader exchange random
    /// packets through the H2B ring; every plan stays inside the ring, never
    /// overwrites unread data, and the reader sees exactly what was written.
    #[test]
    fn tx_ring_model(lens in proptest::collection::vec(1u32..1100, 1..60), consume in proptest::collection::vec(any::<bool>(), 60)) {
        let mut ring = vec![0u8; BTSDIO_FWBUF_SIZE as usize];
        let mut r = Ring::new();
        let mut out = 0u32; // controller read pointer
        let mut queue: std::collections::VecDeque<(u32, u8)> = Default::default();
        let mut tag = 1u8;
        let drain = |out: &mut u32, ring: &[u8], queue: &mut std::collections::VecDeque<(u32, u8)>| {
            if let Some((len, t)) = queue.pop_front() {
                let at = *out as usize;
                let hl = ring[at] as u32 | (ring[(at + 1) % 4096] as u32) << 8 | (ring[(at + 2) % 4096] as u32) << 16;
                assert_eq!(hl, len);
                for k in 0..len {
                    assert_eq!(ring[(at + 4 + k as usize) % 4096], t);
                }
                *out = (*out + 4 + len.div_ceil(4) * 4) % BTSDIO_FWBUF_SIZE;
            }
        };
        for (i, &len) in lens.iter().enumerate() {
            match r.plan_tx(0, Kind::Acl, len, out) {
                Ok(p) => {
                    for (k, b) in p.header.iter().enumerate() {
                        ring[(p.header_at.addr as usize + k) % 4096] = *b;
                    }
                    for s in [Some(p.first), p.second].into_iter().flatten() {
                        prop_assert!(s.addr + s.len <= BTSDIO_FWBUF_SIZE);
                        for a in s.addr..s.addr + s.len { ring[a as usize] = tag; }
                    }
                    r.commit_tx(&p);
                    queue.push_back((len, tag));
                    tag = tag.wrapping_add(1).max(1);
                }
                Err(RingError::Full) => drain(&mut out, &ring, &mut queue),
                Err(e) => prop_assert!(false, "{:?}", e),
            }
            if consume[i % consume.len()] { drain(&mut out, &ring, &mut queue); }
        }
        while !queue.is_empty() { drain(&mut out, &ring, &mut queue); }
    }
}
