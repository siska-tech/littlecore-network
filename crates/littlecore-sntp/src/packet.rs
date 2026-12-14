//! SNTPv4 packet layout (RFC 4330 §4, RFC 5905 §7.3).

use littlecore_wire::{Reader, Writer};

/// Length of the fixed NTP header.
pub const PACKET_LEN: usize = 48;
/// Seconds from 1900-01-01 (NTP era 0) to 1970-01-01.
pub const NTP_UNIX_OFFSET: i64 = 2_208_988_800;
/// Server UDP port.
pub const NTP_PORT: u16 = 123;

/// Client request: LI 0, VN 4, mode 3 (client), transmit timestamp =
/// `nonce`, everything else zero (RFC 5905 §9 and the data-minimization
/// practice: the client reveals no clock).
pub fn write_request(out: &mut [u8], nonce: u64) -> Option<usize> {
    let mut w = Writer::new(out);
    w.u8(0x23).ok()?;
    w.put(&[0; 39]).ok()?;
    w.put(&nonce.to_be_bytes()).ok()?;
    Some(PACKET_LEN)
}

/// Fields of a server packet this client uses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Packet {
    /// Leap indicator (0..=3; 3 = clock unsynchronized).
    pub leap: u8,
    /// Version (3 or 4 accepted by the client).
    pub version: u8,
    /// Mode (4 = server).
    pub mode: u8,
    /// Stratum (0 = kiss-o'-death, 1..=15 valid, 16 = unsynchronized).
    pub stratum: u8,
    /// Root delay, NTP short format (16.16 seconds).
    pub root_delay: u32,
    /// Root dispersion, NTP short format.
    pub root_dispersion: u32,
    /// Reference ID (kiss code when stratum is 0).
    pub reference_id: [u8; 4],
    /// Origin timestamp (must echo the request's transmit timestamp).
    pub origin: u64,
    /// Receive timestamp (T2).
    pub receive: u64,
    /// Transmit timestamp (T3).
    pub transmit: u64,
}

impl Packet {
    /// Parse the 48-byte header. Extension fields and a MAC may follow;
    /// they are ignored (this client does not authenticate, see crate docs).
    pub fn parse(msg: &[u8]) -> Option<Self> {
        let mut r = Reader::new(msg);
        let b0 = r.u8().ok()?;
        let stratum = r.u8().ok()?;
        r.skip(2).ok()?; // poll, precision
        let root_delay = r.be_u32().ok()?;
        let root_dispersion = r.be_u32().ok()?;
        let reference_id = r.array::<4>().ok()?;
        r.skip(8).ok()?; // reference timestamp
        let origin = r.be_u64().ok()?;
        let receive = r.be_u64().ok()?;
        let transmit = r.be_u64().ok()?;
        Some(Self { leap: b0 >> 6, version: (b0 >> 3) & 7, mode: b0 & 7, stratum, root_delay, root_dispersion, reference_id, origin, receive, transmit })
    }
}

/// `(b - a)` for two NTP timestamps, in milliseconds (valid while the true
/// distance is below 68 years; wrap-safe across era boundaries).
pub fn diff_ms(a: u64, b: u64) -> i64 {
    let d = b.wrapping_sub(a) as i64;
    // Arithmetic shift of the 32.32 difference scaled by 1000.
    (i128::from(d).wrapping_mul(1000) >> 32) as i64
}

/// NTP short format (16.16 seconds) in milliseconds, rounded up.
pub fn short_ms(v: u32) -> u32 {
    let ms = u64::from(v).wrapping_mul(1000);
    let whole = ms >> 16;
    let up = u64::from(ms & 0xffff != 0);
    u32::try_from(whole.saturating_add(up)).unwrap_or(u32::MAX)
}

/// Unix milliseconds of an NTP timestamp, choosing the era so that the
/// result is at or after `floor_unix_s` (RFC 5905 §6: the era is not on the
/// wire; a pivot is needed). `None` if out of range.
pub fn to_unix_ms(ts: u64, floor_unix_s: i64) -> Option<i64> {
    let secs = i64::try_from(ts >> 32).ok()?;
    let frac_ms = i64::try_from(((ts & 0xffff_ffff).wrapping_mul(1000)) >> 32).ok()?;
    let mut unix = secs.checked_sub(NTP_UNIX_OFFSET)?;
    let era = 1i64 << 32;
    // Smallest era shift putting `unix` at or after the floor.
    if unix < floor_unix_s {
        let behind = floor_unix_s.checked_sub(unix)?;
        let eras = behind.checked_add(era.checked_sub(1)?)?.checked_div(era)?;
        unix = unix.checked_add(eras.checked_mul(era)?)?;
    }
    unix.checked_mul(1000)?.checked_add(frac_ms)
}
