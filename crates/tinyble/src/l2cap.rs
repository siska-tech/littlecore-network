//! L2CAP basic frames on LE-U: parsing, bounded reassembly into a
//! caller-owned buffer, and fragmentation plans for transmission.

use crate::bytes::{le16, put, put_le16};
use crate::hci::{Acl, Boundary};

/// L2CAP header length.
pub const HEADER_LEN: usize = 4;
/// Attribute protocol fixed channel.
pub const CID_ATT: u16 = 0x0004;
/// LE signaling channel.
pub const CID_LE_SIGNALING: u16 = 0x0005;
/// Security Manager channel.
pub const CID_SMP: u16 = 0x0006;

/// A complete B-frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    /// Channel id.
    pub cid: u16,
    /// Payload.
    pub payload: &'a [u8],
}

/// Reassembly results.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rx<'a> {
    /// The fragment was complete on its own (zero-copy: borrowed from the
    /// ACL packet).
    Frame(Frame<'a>),
    /// Fragment stored; more expected.
    Partial,
    /// The frame in progress is complete (borrowed from the reassembly
    /// buffer; call [`Reassembly::clear`] when done).
    Assembled,
    /// Dropped: larger than the buffer, a continuation without a start, or
    /// a malformed header. The connection stays usable.
    Dropped,
}

/// Per-connection reassembly state over a caller buffer.
#[derive(Debug)]
pub struct Reassembly<'b> {
    buf: &'b mut [u8],
    have: usize,
    want: usize,
    /// Frames dropped.
    pub dropped: u32,
}

impl<'b> Reassembly<'b> {
    /// Uses `buf` (its size bounds the largest frame, e.g. ATT MTU + 4).
    pub fn new(buf: &'b mut [u8]) -> Self {
        Self { buf, have: 0, want: 0, dropped: 0 }
    }

    /// Feeds one ACL fragment.
    pub fn push<'a>(&mut self, acl: &Acl<'a>) -> Rx<'a> {
        match acl.boundary {
            Boundary::First => {
                if self.want != 0 {
                    // A new start abandons the unfinished frame.
                    self.dropped = self.dropped.saturating_add(1);
                }
                self.have = 0;
                self.want = 0;
                let (Some(len), Some(cid)) = (le16(acl.data, 0), le16(acl.data, 2)) else {
                    return self.drop_frame();
                };
                let total = HEADER_LEN + len as usize;
                if acl.data.len() == total {
                    return match acl.data.get(HEADER_LEN..) {
                        Some(payload) => Rx::Frame(Frame { cid, payload }),
                        None => self.drop_frame(),
                    };
                }
                if acl.data.len() > total || total > self.buf.len() || !put(self.buf, 0, acl.data) {
                    return self.drop_frame();
                }
                self.have = acl.data.len();
                self.want = total;
                Rx::Partial
            }
            Boundary::Continuation => {
                if self.want == 0
                    || self.have == self.want
                    || acl.data.is_empty()
                    || self.have.checked_add(acl.data.len()).is_none_or(|n| n > self.want)
                    || !put(self.buf, self.have, acl.data)
                {
                    return self.drop_frame();
                }
                self.have += acl.data.len();
                if self.have == self.want { Rx::Assembled } else { Rx::Partial }
            }
        }
    }

    fn drop_frame(&mut self) -> Rx<'static> {
        self.have = 0;
        self.want = 0;
        self.dropped = self.dropped.saturating_add(1);
        Rx::Dropped
    }

    /// The assembled frame (after [`Rx::Assembled`]).
    pub fn frame(&self) -> Option<Frame<'_>> {
        if self.want == 0 || self.have != self.want {
            return None;
        }
        Some(Frame { cid: le16(self.buf, 2)?, payload: self.buf.get(HEADER_LEN..self.want)? })
    }

    /// Releases the assembled frame.
    pub fn clear(&mut self) {
        self.have = 0;
        self.want = 0;
    }
}

/// Writes ACL + L2CAP headers in front of a payload already placed at
/// `buf[8..8 + len]` (the single-fragment, zero-copy case). Returns the ACL
/// packet length, or `None` if it needs fragmentation or does not fit.
pub fn seal_single(buf: &mut [u8], handle: u16, cid: u16, len: usize, acl_max: u16) -> Option<usize> {
    let l2 = HEADER_LEN.checked_add(len)?;
    let total = 4usize.checked_add(l2)?;
    if l2 > acl_max as usize || total > buf.len() {
        return None;
    }
    let ok = crate::hci::acl_header(buf, handle, Boundary::First, l2 as u16) && put_le16(buf, 4, len as u16) && put_le16(buf, 6, cid);
    ok.then_some(total)
}

/// One fragment of a fragmented transmission: an ACL header and the range
/// of the L2CAP frame (header included) it carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fragment {
    /// ACL header.
    pub header: [u8; 4],
    /// Bytes of the L2CAP frame.
    pub range: core::ops::Range<usize>,
}

/// Fragmentation plan for an L2CAP frame of `l2_len` bytes (header
/// included) into ACL payloads of at most `acl_max` bytes.
pub fn fragments(handle: u16, l2_len: usize, acl_max: u16) -> impl Iterator<Item = Fragment> {
    let step = (acl_max as usize).max(1);
    (0..l2_len.div_ceil(step)).map(move |i| {
        let start = i.saturating_mul(step);
        let end = start.saturating_add(step).min(l2_len);
        let mut header = [0u8; 4];
        let b = if i == 0 { Boundary::First } else { Boundary::Continuation };
        let _ = crate::hci::acl_header(&mut header, handle, b, (end - start) as u16);
        Fragment { header, range: start..end }
    })
}
