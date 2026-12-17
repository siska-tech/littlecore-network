//! Flash-resident GATT attribute table and an in-place ATT server.
//!
//! The table is a `static` slice of [`Attr`] in Flash (XIP). Handles are
//! implicit (`index + 1`), declaration values (service UUIDs,
//! characteristic properties / value handle / UUID) are *encoded on
//! demand* from the table entry, and constant values are `&'static [u8]`
//! in Flash, so a GATT database costs no RAM. Per connection the server
//! keeps a [`Conn`] (MTU, security level, CCCD bits: 8 bytes). Dynamic
//! values are served by the application through [`Store`].
//!
//! Requests are answered *in place*: the request PDU is borrowed from the
//! received L2CAP frame and the response is written into a buffer lent by
//! the transport (normally the TX slot the ACL packet will be sent from).

use crate::bytes::{le16, put, put_le16, u8_at};

/// Attribute types (16-bit UUIDs).
pub mod uuid {
    /// Primary Service declaration.
    pub const PRIMARY_SERVICE: u16 = 0x2800;
    /// Secondary Service declaration.
    pub const SECONDARY_SERVICE: u16 = 0x2801;
    /// Characteristic declaration.
    pub const CHARACTERISTIC: u16 = 0x2803;
    /// Client Characteristic Configuration descriptor.
    pub const CCCD: u16 = 0x2902;
}

/// Characteristic properties.
pub mod props {
    /// Read.
    pub const READ: u8 = 0x02;
    /// Write Without Response.
    pub const WRITE_CMD: u8 = 0x04;
    /// Write.
    pub const WRITE: u8 = 0x08;
    /// Notify.
    pub const NOTIFY: u8 = 0x10;
    /// Indicate.
    pub const INDICATE: u8 = 0x20;
}

/// Attribute permissions.
pub mod perm {
    /// Readable.
    pub const READ: u8 = 0x01;
    /// Writable.
    pub const WRITE: u8 = 0x02;
    /// Reading requires an encrypted link.
    pub const READ_ENC: u8 = 0x04;
    /// Writing requires an encrypted link.
    pub const WRITE_ENC: u8 = 0x08;
    /// Reading requires an authenticated (MITM-protected) encrypted link.
    pub const READ_AUTHEN: u8 = 0x10;
    /// Writing requires an authenticated (MITM-protected) encrypted link.
    pub const WRITE_AUTHEN: u8 = 0x20;
}

/// ATT error codes.
pub mod err {
    /// Invalid Handle.
    pub const INVALID_HANDLE: u8 = 0x01;
    /// Read Not Permitted.
    pub const READ_NOT_PERMITTED: u8 = 0x02;
    /// Write Not Permitted.
    pub const WRITE_NOT_PERMITTED: u8 = 0x03;
    /// Invalid PDU.
    pub const INVALID_PDU: u8 = 0x04;
    /// Insufficient Authentication.
    pub const INSUFFICIENT_AUTHENTICATION: u8 = 0x05;
    /// Request Not Supported.
    pub const REQUEST_NOT_SUPPORTED: u8 = 0x06;
    /// Invalid Offset.
    pub const INVALID_OFFSET: u8 = 0x07;
    /// Attribute Not Found.
    pub const ATTRIBUTE_NOT_FOUND: u8 = 0x0A;
    /// Invalid Attribute Value Length.
    pub const INVALID_LENGTH: u8 = 0x0D;
    /// Insufficient Encryption.
    pub const INSUFFICIENT_ENCRYPTION: u8 = 0x0F;
    /// Unsupported Group Type.
    pub const UNSUPPORTED_GROUP_TYPE: u8 = 0x10;
}

/// A UUID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Uuid {
    /// 16-bit Bluetooth SIG UUID.
    U16(u16),
    /// 128-bit UUID, little-endian as on the air.
    U128([u8; 16]),
}

impl Uuid {
    fn len(&self) -> usize {
        match self {
            Uuid::U16(_) => 2,
            Uuid::U128(_) => 16,
        }
    }

    fn write(&self, out: &mut [u8], at: usize) -> bool {
        match self {
            Uuid::U16(u) => put_le16(out, at, *u),
            Uuid::U128(b) => put(out, at, b),
        }
    }

    fn from_le(b: &[u8]) -> Option<Self> {
        match b.len() {
            2 => Some(Uuid::U16(le16(b, 0)?)),
            16 => {
                let mut u = [0u8; 16];
                u.copy_from_slice(b);
                Some(Uuid::U128(u))
            }
            _ => None,
        }
    }

    /// Compares, mapping 16-bit UUIDs onto the Bluetooth base UUID.
    fn matches(&self, other: &Uuid) -> bool {
        const BASE: [u8; 16] = [0xFB, 0x34, 0x9B, 0x5F, 0x80, 0x00, 0x00, 0x80, 0x00, 0x10, 0x00, 0x00, 0, 0, 0, 0];
        let wide = |u: &Uuid| match *u {
            Uuid::U128(b) => b,
            Uuid::U16(v) => {
                let mut b = BASE;
                let le = v.to_le_bytes();
                b[12] = le[0];
                b[13] = le[1];
                b
            }
        };
        wide(self) == wide(other)
    }
}

/// Where an attribute value comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value {
    /// Constant, in Flash.
    Const(&'static [u8]),
    /// Served by the application ([`Store`]) under this id.
    Dynamic(u16),
}

/// One attribute. Handle = index in the table + 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attr {
    /// Primary Service declaration.
    Primary(Uuid),
    /// Secondary Service declaration.
    Secondary(Uuid),
    /// Characteristic declaration; its value attribute is the next handle.
    Characteristic {
        /// Properties.
        props: u8,
        /// Characteristic UUID.
        uuid: Uuid,
    },
    /// Characteristic value or descriptor.
    Value {
        /// Attribute type.
        uuid: Uuid,
        /// Permissions.
        perm: u8,
        /// Value source.
        value: Value,
    },
    /// Client Characteristic Configuration (per connection, CCCD slot `id`
    /// < 16) of the value attribute just before it.
    Cccd(u8),
}

impl Attr {
    fn ty(&self) -> Uuid {
        match self {
            Attr::Primary(_) => Uuid::U16(uuid::PRIMARY_SERVICE),
            Attr::Secondary(_) => Uuid::U16(uuid::SECONDARY_SERVICE),
            Attr::Characteristic { .. } => Uuid::U16(uuid::CHARACTERISTIC),
            Attr::Value { uuid, .. } => *uuid,
            Attr::Cccd(_) => Uuid::U16(uuid::CCCD),
        }
    }

    fn is_service(&self) -> bool {
        matches!(self, Attr::Primary(_) | Attr::Secondary(_))
    }
}

/// Security level of a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Security {
    /// Not encrypted.
    Open,
    /// Encrypted (unauthenticated, e.g. Just Works).
    Encrypted,
    /// Encrypted with MITM protection (Numeric Comparison / Passkey).
    Authenticated,
}

/// Per-connection ATT state (8 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Conn {
    /// Negotiated ATT_MTU.
    pub mtu: u16,
    /// Link security.
    pub security: Security,
    /// CCCD bits: 2 per slot (notify, indicate).
    cccd: u32,
}

impl Default for Conn {
    fn default() -> Self {
        Self { mtu: 23, security: Security::Open, cccd: 0 }
    }
}

impl Conn {
    /// CCCD value of slot `id`.
    pub fn cccd(&self, id: u8) -> u16 {
        if id >= 16 { 0 } else { ((self.cccd >> (2 * id as u32)) & 0x3) as u16 }
    }

    fn set_cccd(&mut self, id: u8, v: u16) {
        if id < 16 {
            let s = 2 * id as u32;
            self.cccd = (self.cccd & !(0x3 << s)) | (((v & 0x3) as u32) << s);
        }
    }

    /// Bonded clients keep their CCCDs: restore / save these bits through
    /// the bonding store.
    pub fn cccd_bits(&self) -> u32 {
        self.cccd
    }

    /// Restores CCCD bits for a bonded client.
    pub fn restore_cccd_bits(&mut self, bits: u32) {
        self.cccd = bits;
    }
}

/// Dynamic values (application side).
pub trait Store {
    /// Reads value `id` from `offset` into `out`; returns the bytes written
    /// or an ATT error code.
    fn read(&mut self, id: u16, offset: usize, out: &mut [u8]) -> Result<usize, u8>;
    /// Writes value `id`.
    fn write(&mut self, id: u16, offset: usize, data: &[u8]) -> Result<(), u8>;
}

/// What the server produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// A response PDU of this length is in the response buffer.
    Send(usize),
    /// Nothing to send (command, confirmation, notification).
    None,
}

/// The ATT server over a table.
#[derive(Clone, Copy, Debug)]
pub struct Server {
    table: &'static [Attr],
    /// Largest ATT_MTU this server accepts (bounded by the response buffer).
    pub mtu_max: u16,
}

fn error(rsp: &mut [u8], req: u8, handle: u16, code: u8) -> Reply {
    if put(rsp, 0, &[0x01, req]) && put_le16(rsp, 2, handle) && put(rsp, 4, &[code]) { Reply::Send(5) } else { Reply::None }
}

impl Server {
    /// A server for `table`.
    pub const fn new(table: &'static [Attr], mtu_max: u16) -> Self {
        Self { table, mtu_max }
    }

    fn attr(&self, handle: u16) -> Option<&'static Attr> {
        self.table.get((handle as usize).checked_sub(1)?)
    }

    fn last_handle(&self) -> u16 {
        self.table.len().min(0xFFFF) as u16
    }

    /// End handle of the group starting at service declaration `handle`.
    fn group_end(&self, handle: u16) -> u16 {
        let mut h = handle;
        while h < self.last_handle() {
            match self.attr(h + 1) {
                Some(a) if a.is_service() => break,
                _ => h += 1,
            }
        }
        h
    }

    /// Encodes the value of `handle` from `offset` into `out`.
    fn read_value(&self, handle: u16, conn: &Conn, store: &mut impl Store, offset: usize, out: &mut [u8], check: bool) -> Result<usize, u8> {
        let a = self.attr(handle).ok_or(err::INVALID_HANDLE)?;
        let mut tmp = [0u8; 19];
        let decl: &[u8] = match a {
            Attr::Primary(u) | Attr::Secondary(u) => {
                u.write(&mut tmp, 0);
                tmp.get(..u.len()).ok_or(err::INVALID_PDU)?
            }
            Attr::Characteristic { props, uuid } => {
                put(&mut tmp, 0, &[*props]);
                put_le16(&mut tmp, 1, handle.saturating_add(1));
                uuid.write(&mut tmp, 3);
                tmp.get(..3 + uuid.len()).ok_or(err::INVALID_PDU)?
            }
            Attr::Cccd(id) => {
                put_le16(&mut tmp, 0, conn.cccd(*id));
                tmp.get(..2).ok_or(err::INVALID_PDU)?
            }
            Attr::Value { perm, value, .. } => {
                if check {
                    if perm & perm::READ == 0 {
                        return Err(err::READ_NOT_PERMITTED);
                    }
                    if perm & perm::READ_AUTHEN != 0 && conn.security < Security::Authenticated {
                        return Err(err::INSUFFICIENT_AUTHENTICATION);
                    }
                    if perm & perm::READ_ENC != 0 && conn.security < Security::Encrypted {
                        return Err(err::INSUFFICIENT_ENCRYPTION);
                    }
                }
                match value {
                    Value::Const(v) => v,
                    Value::Dynamic(id) => return store.read(*id, offset, out).map(|k| k.min(out.len())),
                }
            }
        };
        let src = decl.get(offset..).ok_or(err::INVALID_OFFSET)?;
        let n = src.len().min(out.len());
        out.get_mut(..n).ok_or(err::INVALID_PDU)?.copy_from_slice(src.get(..n).ok_or(err::INVALID_PDU)?);
        Ok(n)
    }

    /// Handles one ATT PDU from the client. `rsp` is the response buffer
    /// (at least 23 bytes; only `conn.mtu` bytes are used).
    pub fn handle(&self, conn: &mut Conn, req: &[u8], rsp: &mut [u8], store: &mut impl Store) -> Reply {
        let Some((&op, p)) = req.split_first() else {
            return Reply::None;
        };
        let mtu = (conn.mtu as usize).min(rsp.len());
        let Some(rsp) = rsp.get_mut(..mtu) else {
            return Reply::None;
        };
        let range = |p: &[u8]| -> Option<(u16, u16)> {
            let (s, e) = (le16(p, 0)?, le16(p, 2)?);
            Some((s, e))
        };
        match op {
            // Exchange MTU.
            0x02 => {
                let Some(client) = le16(p, 0) else { return error(rsp, op, 0, err::INVALID_PDU) };
                conn.mtu = client.min(self.mtu_max).max(23);
                if put(rsp, 0, &[0x03]) && put_le16(rsp, 1, self.mtu_max) { Reply::Send(3) } else { Reply::None }
            }
            // Find Information.
            0x04 => {
                let Some((s, e)) = range(p) else { return error(rsp, op, 0, err::INVALID_PDU) };
                if s == 0 || s > e {
                    return error(rsp, op, s, err::INVALID_HANDLE);
                }
                let mut n = 2;
                let mut fmt = 0u8;
                for h in s..=e.min(self.last_handle()) {
                    let Some(a) = self.attr(h) else { break };
                    let ty = a.ty();
                    let f = if ty.len() == 2 { 1 } else { 2 };
                    if fmt == 0 {
                        fmt = f;
                    } else if f != fmt {
                        break;
                    }
                    if n + 2 + ty.len() > rsp.len() || !put_le16(rsp, n, h) || !ty.write(rsp, n + 2) {
                        break;
                    }
                    n += 2 + ty.len();
                }
                if fmt == 0 {
                    return error(rsp, op, s, err::ATTRIBUTE_NOT_FOUND);
                }
                if put(rsp, 0, &[0x05, fmt]) { Reply::Send(n) } else { Reply::None }
            }
            // Find By Type Value (service discovery by UUID).
            0x06 => {
                let (Some((s, e)), Some(ty)) = (range(p), le16(p, 4)) else { return error(rsp, op, 0, err::INVALID_PDU) };
                let want = p.get(6..).unwrap_or(&[]);
                if s == 0 || s > e {
                    return error(rsp, op, s, err::INVALID_HANDLE);
                }
                let mut n = 1;
                let mut buf = [0u8; 16];
                let mut h = s;
                while h <= e.min(self.last_handle()) {
                    let Some(a) = self.attr(h) else { break };
                    let end = if a.is_service() { self.group_end(h) } else { h };
                    if a.ty().matches(&Uuid::U16(ty)) {
                        let got = self.read_value(h, conn, store, 0, &mut buf, true).ok().and_then(|k| {
                            // Reject attributes longer than `buf` so prefixes cannot falsely match.
                            let more = self.read_value(h, conn, store, k, &mut [0u8; 1], true) == Ok(1);
                            (!more).then(|| buf.get(..k)).flatten()
                        });
                        if got == Some(want) {
                            if n + 4 > rsp.len() || !put_le16(rsp, n, h) || !put_le16(rsp, n + 2, end) {
                                break;
                            }
                            n += 4;
                        }
                    }
                    h = match h.checked_add(1) {
                        Some(x) => x,
                        None => break,
                    };
                }
                if n == 1 {
                    return error(rsp, op, s, err::ATTRIBUTE_NOT_FOUND);
                }
                if put(rsp, 0, &[0x07]) { Reply::Send(n) } else { Reply::None }
            }
            // Read By Type / Read By Group Type.
            0x08 | 0x10 => {
                let (Some((s, e)), Some(ty)) = (range(p), p.get(4..).and_then(Uuid::from_le)) else {
                    return error(rsp, op, 0, err::INVALID_PDU);
                };
                if s == 0 || s > e {
                    return error(rsp, op, s, err::INVALID_HANDLE);
                }
                let group = op == 0x10;
                if group && !ty.matches(&Uuid::U16(uuid::PRIMARY_SERVICE)) && !ty.matches(&Uuid::U16(uuid::SECONDARY_SERVICE)) {
                    return error(rsp, op, s, err::UNSUPPORTED_GROUP_TYPE);
                }
                let head = if group { 4 } else { 2 };
                let mut n = 2;
                let mut entry_len = 0usize;
                let mut h = s;
                while h <= e.min(self.last_handle()) {
                    let Some(a) = self.attr(h) else { break };
                    if a.ty().matches(&ty) {
                        let cap = rsp.len().saturating_sub(n + head).min(253 - head);
                        let Some(dst) = rsp.get_mut(n + head..n + head + cap) else { break };
                        match self.read_value(h, conn, store, 0, dst, true) {
                            Ok(k) => {
                                let len = head + k;
                                if entry_len == 0 {
                                    entry_len = len;
                                } else if len != entry_len || self.read_value(h, conn, store, k, &mut [0u8; 1], true) == Ok(1) {
                                    // Later entries must have the first
                                    // entry's length and must not be cut by
                                    // the space left (Core Vol 3 Part F
                                    // §3.4.4.2: only the first may be
                                    // truncated).
                                    break;
                                }
                                put_le16(rsp, n, h);
                                if group {
                                    put_le16(rsp, n + 2, self.group_end(h));
                                }
                                n += len;
                                if n + entry_len > rsp.len() {
                                    break;
                                }
                            }
                            Err(code) if entry_len == 0 => return error(rsp, op, h, code),
                            Err(_) => break,
                        }
                    }
                    h = match h.checked_add(1) {
                        Some(x) => x,
                        None => break,
                    };
                }
                if entry_len == 0 {
                    return error(rsp, op, s, err::ATTRIBUTE_NOT_FOUND);
                }
                if put(rsp, 0, &[op + 1, entry_len as u8]) { Reply::Send(n) } else { Reply::None }
            }
            // Read / Read Blob.
            0x0A | 0x0C => {
                let (Some(h), off) = (le16(p, 0), if op == 0x0C { le16(p, 2) } else { Some(0) }) else {
                    return error(rsp, op, 0, err::INVALID_PDU);
                };
                let Some(off) = off else { return error(rsp, op, h, err::INVALID_PDU) };
                let Some(dst) = rsp.get_mut(1..) else { return Reply::None };
                match self.read_value(h, conn, store, off as usize, dst, true) {
                    Ok(k) => {
                        if put(rsp, 0, &[op + 1]) { Reply::Send(1 + k) } else { Reply::None }
                    }
                    Err(code) => error(rsp, op, h, code),
                }
            }
            // Write Request / Write Command.
            0x12 | 0x52 => {
                let Some(h) = le16(p, 0) else {
                    return if op == 0x12 { error(rsp, op, 0, err::INVALID_PDU) } else { Reply::None };
                };
                let data = p.get(2..).unwrap_or(&[]);
                let r = self.write(conn, h, data, store);
                match (op, r) {
                    (0x12, Ok(())) => {
                        if put(rsp, 0, &[0x13]) { Reply::Send(1) } else { Reply::None }
                    }
                    (0x12, Err(code)) => error(rsp, op, h, code),
                    _ => Reply::None,
                }
            }
            // Handle Value Confirmation.
            0x1E => Reply::None,
            // Unknown commands (bit 6) are ignored; requests are refused.
            _ if op & 0x40 != 0 => Reply::None,
            _ => error(rsp, op, 0, err::REQUEST_NOT_SUPPORTED),
        }
    }

    fn write(&self, conn: &mut Conn, h: u16, data: &[u8], store: &mut impl Store) -> Result<(), u8> {
        match self.attr(h).ok_or(err::INVALID_HANDLE)? {
            Attr::Cccd(id) => {
                // Enforce the preceding value attribute's read security on CCCD writes.
                if let Some(prev) = h.checked_sub(1).and_then(|vh| self.attr(vh))
                    && let Attr::Value { perm, .. } = prev
                {
                    if perm & perm::READ_AUTHEN != 0 && conn.security < Security::Authenticated {
                        return Err(err::INSUFFICIENT_AUTHENTICATION);
                    }
                    if perm & perm::READ_ENC != 0 && conn.security < Security::Encrypted {
                        return Err(err::INSUFFICIENT_ENCRYPTION);
                    }
                }
                let v = le16(data, 0).filter(|_| data.len() == 2).ok_or(err::INVALID_LENGTH)?;
                conn.set_cccd(*id, v);
                Ok(())
            }
            Attr::Value { perm, value, .. } => {
                if perm & perm::WRITE == 0 {
                    return Err(err::WRITE_NOT_PERMITTED);
                }
                if perm & perm::WRITE_AUTHEN != 0 && conn.security < Security::Authenticated {
                    return Err(err::INSUFFICIENT_AUTHENTICATION);
                }
                if perm & perm::WRITE_ENC != 0 && conn.security < Security::Encrypted {
                    return Err(err::INSUFFICIENT_ENCRYPTION);
                }
                match value {
                    Value::Dynamic(id) => store.write(*id, 0, data),
                    Value::Const(_) => Err(err::WRITE_NOT_PERMITTED),
                }
            }
            _ => Err(err::WRITE_NOT_PERMITTED),
        }
    }

    /// Builds a Handle Value Notification for `value_handle` in `out` if the
    /// client enabled notifications in the CCCD following it and the link
    /// satisfies the value attribute's read security. `data` is truncated to
    /// `ATT_MTU - 3`.
    pub fn notify(&self, conn: &Conn, value_handle: u16, data: &[u8], out: &mut [u8]) -> Option<usize> {
        if let Some(Attr::Value { perm, .. }) = self.attr(value_handle) {
            if perm & perm::READ_AUTHEN != 0 && conn.security < Security::Authenticated {
                return None;
            }
            if perm & perm::READ_ENC != 0 && conn.security < Security::Encrypted {
                return None;
            }
        }
        let Some(Attr::Cccd(id)) = self.attr(value_handle.checked_add(1)?) else {
            return None;
        };
        if conn.cccd(*id) & 1 == 0 {
            return None;
        }
        let n = data.len().min((conn.mtu as usize).saturating_sub(3));
        (put(out, 0, &[0x1B]) && put_le16(out, 1, value_handle) && put(out, 3, data.get(..n)?)).then_some(3 + n)
    }

    /// Number of attributes.
    pub fn len(&self) -> usize {
        self.table.len()
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }
}

/// `u8` helper re-exported for table builders.
pub fn opcode(pdu: &[u8]) -> Option<u8> {
    u8_at(pdu, 0)
}
