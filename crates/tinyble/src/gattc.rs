//! GATT client: ATT request encoders, response decoders (borrowed
//! iterators, no storage) and a bounded discovery walk.
//!
//! Discovery visits all primary services (Read By Group Type 0x2800), then
//! all characteristic declarations (Read By Type 0x2803) over the whole
//! handle range, and reports each item to a callback; the caller keeps what
//! it needs. Every response must advance the handle cursor, so a server
//! that repeats or rewinds handles cannot make the walk loop.

/// ATT opcodes used by the client.
pub mod att {
    /// Error Response.
    pub const ERROR_RSP: u8 = 0x01;
    /// Exchange MTU Request.
    pub const EXCHANGE_MTU_REQ: u8 = 0x02;
    /// Exchange MTU Response.
    pub const EXCHANGE_MTU_RSP: u8 = 0x03;
    /// Find Information Request.
    pub const FIND_INFORMATION_REQ: u8 = 0x04;
    /// Find Information Response.
    pub const FIND_INFORMATION_RSP: u8 = 0x05;
    /// Read By Type Request.
    pub const READ_BY_TYPE_REQ: u8 = 0x08;
    /// Read By Type Response.
    pub const READ_BY_TYPE_RSP: u8 = 0x09;
    /// Read Request.
    pub const READ_REQ: u8 = 0x0A;
    /// Read Response.
    pub const READ_RSP: u8 = 0x0B;
    /// Read Blob Request.
    pub const READ_BLOB_REQ: u8 = 0x0C;
    /// Read By Group Type Request.
    pub const READ_BY_GROUP_TYPE_REQ: u8 = 0x10;
    /// Read By Group Type Response.
    pub const READ_BY_GROUP_TYPE_RSP: u8 = 0x11;
    /// Write Request.
    pub const WRITE_REQ: u8 = 0x12;
    /// Write Response.
    pub const WRITE_RSP: u8 = 0x13;
    /// Handle Value Notification.
    pub const NOTIFICATION: u8 = 0x1B;
    /// Handle Value Indication.
    pub const INDICATION: u8 = 0x1D;
    /// Handle Value Confirmation.
    pub const CONFIRMATION: u8 = 0x1E;
    /// Write Command.
    pub const WRITE_CMD: u8 = 0x52;
    /// Error: Attribute Not Found.
    pub const E_ATTRIBUTE_NOT_FOUND: u8 = 0x0A;
}

/// A UUID as found in a response (16-bit or 128-bit, little-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Uuid<'a> {
    /// 16-bit.
    U16(u16),
    /// 128-bit, little-endian bytes.
    U128(&'a [u8]),
}

fn uuid(b: &[u8]) -> Option<Uuid<'_>> {
    match b.len() {
        2 => Some(Uuid::U16(u16::from_le_bytes([*b.first()?, *b.get(1)?]))),
        16 => Some(Uuid::U128(b)),
        _ => None,
    }
}

fn le16(p: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*p.get(at)?, *p.get(at + 1)?]))
}

fn put(out: &mut [u8], b: &[u8]) -> Option<usize> {
    out.get_mut(..b.len())?.copy_from_slice(b);
    Some(b.len())
}

/// Request encoders (ATT PDU into `out`; returns its length).
pub mod req {
    use super::{att, put};

    /// Exchange MTU Request.
    pub fn exchange_mtu(out: &mut [u8], mtu: u16) -> Option<usize> {
        let [a, b] = mtu.to_le_bytes();
        put(out, &[att::EXCHANGE_MTU_REQ, a, b])
    }

    fn range(out: &mut [u8], op: u8, start: u16, end: u16, ty: Option<u16>) -> Option<usize> {
        let [s0, s1] = start.to_le_bytes();
        let [e0, e1] = end.to_le_bytes();
        match ty {
            Some(t) => {
                let [t0, t1] = t.to_le_bytes();
                put(out, &[op, s0, s1, e0, e1, t0, t1])
            }
            None => put(out, &[op, s0, s1, e0, e1]),
        }
    }

    /// Read By Group Type Request (primary services: 0x2800).
    pub fn read_by_group_type(out: &mut [u8], start: u16, end: u16, ty: u16) -> Option<usize> {
        range(out, att::READ_BY_GROUP_TYPE_REQ, start, end, Some(ty))
    }

    /// Read By Type Request (characteristics: 0x2803).
    pub fn read_by_type(out: &mut [u8], start: u16, end: u16, ty: u16) -> Option<usize> {
        range(out, att::READ_BY_TYPE_REQ, start, end, Some(ty))
    }

    /// Find Information Request.
    pub fn find_information(out: &mut [u8], start: u16, end: u16) -> Option<usize> {
        range(out, att::FIND_INFORMATION_REQ, start, end, None)
    }

    /// Read Request.
    pub fn read(out: &mut [u8], handle: u16) -> Option<usize> {
        let [a, b] = handle.to_le_bytes();
        put(out, &[att::READ_REQ, a, b])
    }

    /// Read Blob Request.
    pub fn read_blob(out: &mut [u8], handle: u16, offset: u16) -> Option<usize> {
        let [a, b] = handle.to_le_bytes();
        let [c, d] = offset.to_le_bytes();
        put(out, &[att::READ_BLOB_REQ, a, b, c, d])
    }

    fn write(out: &mut [u8], op: u8, handle: u16, value: &[u8]) -> Option<usize> {
        let [a, b] = handle.to_le_bytes();
        put(out, &[op, a, b])?;
        out.get_mut(3..3 + value.len())?.copy_from_slice(value);
        Some(3 + value.len())
    }

    /// Write Request.
    pub fn write_req(out: &mut [u8], handle: u16, value: &[u8]) -> Option<usize> {
        write(out, att::WRITE_REQ, handle, value)
    }

    /// Write Command (no response).
    pub fn write_cmd(out: &mut [u8], handle: u16, value: &[u8]) -> Option<usize> {
        write(out, att::WRITE_CMD, handle, value)
    }

    /// Enable notifications (1) / indications (2) through a CCCD.
    pub fn subscribe(out: &mut [u8], cccd_handle: u16, bits: u16) -> Option<usize> {
        write_req(out, cccd_handle, &bits.to_le_bytes())
    }

    /// Handle Value Confirmation.
    pub fn confirmation(out: &mut [u8]) -> Option<usize> {
        put(out, &[att::CONFIRMATION])
    }
}

/// A discovered primary service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Service<'a> {
    /// First handle.
    pub start: u16,
    /// Last handle.
    pub end: u16,
    /// Type.
    pub uuid: Uuid<'a>,
}

/// A discovered characteristic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Characteristic<'a> {
    /// Declaration handle.
    pub decl: u16,
    /// Properties.
    pub props: u8,
    /// Value handle.
    pub value: u16,
    /// Type.
    pub uuid: Uuid<'a>,
}

/// Decoding failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RspError {
    /// Not the expected response, or malformed.
    Malformed,
    /// An ATT Error Response: (request opcode, handle, error code).
    Att(u8, u16, u8),
}

/// Checks a response's opcode, mapping Error Responses.
fn expect(rsp: &[u8], op: u8) -> Result<&[u8], RspError> {
    match rsp.first() {
        Some(&o) if o == op => rsp.get(1..).ok_or(RspError::Malformed),
        Some(&att::ERROR_RSP) if rsp.len() == 5 => Err(RspError::Att(*rsp.get(1).unwrap_or(&0), le16(rsp, 2).unwrap_or(0), *rsp.get(4).unwrap_or(&0))),
        _ => Err(RspError::Malformed),
    }
}

/// Iterates the fixed-size records of a list response.
fn records(body: &[u8], min: usize) -> Result<core::slice::ChunksExact<'_, u8>, RspError> {
    let (&len, data) = body.split_first().ok_or(RspError::Malformed)?;
    let len = len as usize;
    if len < min || data.is_empty() || data.len() % len != 0 {
        return Err(RspError::Malformed);
    }
    Ok(data.chunks_exact(len))
}

/// Decodes a Read By Group Type Response.
pub fn services(rsp: &[u8]) -> Result<impl Iterator<Item = Option<Service<'_>>>, RspError> {
    let r = records(expect(rsp, att::READ_BY_GROUP_TYPE_RSP)?, 6)?;
    Ok(r.map(|c| Some(Service { start: le16(c, 0)?, end: le16(c, 2)?, uuid: uuid(c.get(4..)?)? })))
}

/// Decodes a Read By Type Response for characteristic declarations.
pub fn characteristics(rsp: &[u8]) -> Result<impl Iterator<Item = Option<Characteristic<'_>>>, RspError> {
    let r = records(expect(rsp, att::READ_BY_TYPE_RSP)?, 7)?;
    Ok(r.map(|c| Some(Characteristic { decl: le16(c, 0)?, props: *c.get(2)?, value: le16(c, 3)?, uuid: uuid(c.get(5..)?)? })))
}

/// Decodes a Find Information Response: `(handle, type)` pairs.
pub fn descriptors(rsp: &[u8]) -> Result<impl Iterator<Item = Option<(u16, Uuid<'_>)>>, RspError> {
    let body = expect(rsp, att::FIND_INFORMATION_RSP)?;
    let (&fmt, data) = body.split_first().ok_or(RspError::Malformed)?;
    let len = match fmt {
        1 => 4,
        2 => 18,
        _ => return Err(RspError::Malformed),
    };
    if data.is_empty() || data.len() % len != 0 {
        return Err(RspError::Malformed);
    }
    Ok(data.chunks_exact(len).map(|c| Some((le16(c, 0)?, uuid(c.get(2..)?)?))))
}

/// Decodes a Read Response.
pub fn read_value(rsp: &[u8]) -> Result<&[u8], RspError> {
    expect(rsp, att::READ_RSP)
}

/// Decodes a Write Response.
pub fn write_done(rsp: &[u8]) -> Result<(), RspError> {
    expect(rsp, att::WRITE_RSP).map(|_| ())
}

/// Decodes an Exchange MTU Response; returns the agreed MTU.
pub fn mtu(rsp: &[u8], ours: u16) -> Result<u16, RspError> {
    let b = expect(rsp, att::EXCHANGE_MTU_RSP)?;
    let theirs = le16(b, 0).filter(|_| b.len() == 2).ok_or(RspError::Malformed)?;
    Ok(ours.min(theirs).max(23))
}

/// A server-initiated value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleValue<'a> {
    /// Attribute handle.
    pub handle: u16,
    /// Value.
    pub value: &'a [u8],
    /// An indication (answer with [`req::confirmation`]).
    pub indication: bool,
}

/// Decodes a notification or indication.
pub fn handle_value(pdu: &[u8]) -> Option<HandleValue<'_>> {
    let indication = match *pdu.first()? {
        att::NOTIFICATION => false,
        att::INDICATION => true,
        _ => return None,
    };
    Some(HandleValue { handle: le16(pdu, 1).filter(|&h| h != 0)?, value: pdu.get(3..)?, indication })
}

/// An item found by [`Discovery`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found<'a> {
    /// A primary service.
    Service(Service<'a>),
    /// A characteristic.
    Characteristic(Characteristic<'a>),
}

/// Discovery progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// Send the next request ([`Discovery::request`]).
    More,
    /// Walk complete.
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Services,
    Characteristics,
    Done,
}

/// The discovery walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Discovery {
    phase: Phase,
    cursor: u16,
    /// Requests issued.
    pub requests: u16,
}

impl Default for Discovery {
    fn default() -> Self {
        Self::new()
    }
}

impl Discovery {
    /// A walk from handle 1.
    pub const fn new() -> Self {
        Self { phase: Phase::Services, cursor: 1, requests: 0 }
    }

    /// The next request.
    pub fn request(&mut self, out: &mut [u8]) -> Option<usize> {
        let n = match self.phase {
            Phase::Services => req::read_by_group_type(out, self.cursor, 0xFFFF, 0x2800),
            Phase::Characteristics => req::read_by_type(out, self.cursor, 0xFFFF, 0x2803),
            Phase::Done => None,
        }?;
        self.requests = self.requests.saturating_add(1);
        Some(n)
    }

    fn next_phase(&mut self) -> Progress {
        match self.phase {
            Phase::Services => {
                self.phase = Phase::Characteristics;
                self.cursor = 1;
                Progress::More
            }
            _ => {
                self.phase = Phase::Done;
                Progress::Done
            }
        }
    }

    /// Consumes the response to the last request.
    pub fn on_response<'a>(&mut self, rsp: &'a [u8], mut found: impl FnMut(Found<'a>)) -> Result<Progress, RspError> {
        let last = match self.phase {
            Phase::Services => match services(rsp) {
                Ok(it) => {
                    let mut last = None;
                    for s in it {
                        let s = s.ok_or(RspError::Malformed)?;
                        if s.start < self.cursor || s.end < s.start || last.is_some_and(|l| s.start <= l) {
                            return Err(RspError::Malformed);
                        }
                        last = Some(s.end);
                        found(Found::Service(s));
                    }
                    last
                }
                Err(RspError::Att(att::READ_BY_GROUP_TYPE_REQ, _, att::E_ATTRIBUTE_NOT_FOUND)) => return Ok(self.next_phase()),
                Err(e) => return Err(e),
            },
            Phase::Characteristics => match characteristics(rsp) {
                Ok(it) => {
                    let mut last = None;
                    for c in it {
                        let c = c.ok_or(RspError::Malformed)?;
                        if c.decl < self.cursor || c.value <= c.decl || last.is_some_and(|l| c.decl <= l) {
                            return Err(RspError::Malformed);
                        }
                        last = Some(c.decl);
                        found(Found::Characteristic(c));
                    }
                    last
                }
                Err(RspError::Att(att::READ_BY_TYPE_REQ, _, att::E_ATTRIBUTE_NOT_FOUND)) => return Ok(self.next_phase()),
                Err(e) => return Err(e),
            },
            Phase::Done => return Ok(Progress::Done),
        };
        match last {
            Some(0xFFFF) | None => Ok(self.next_phase()),
            Some(l) => {
                self.cursor = l + 1;
                Ok(Progress::More)
            }
        }
    }
}
