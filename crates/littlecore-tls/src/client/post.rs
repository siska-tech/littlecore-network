//! Post-handshake messages without a reassembly buffer (LN5).
//!
//! After [`super::Client::release_handshake`] the client no longer owns a
//! handshake buffer. The only handshake messages a server may then send to
//! this client are NewSessionTicket (§4.6.1, checked for syntax and
//! discarded: no resumption) and KeyUpdate (§4.6.3, one body byte). Both
//! are checked here byte by byte as records arrive, with the same rules as
//! the buffered path (`msg::new_session_ticket`, `msg::key_update`), in a
//! few bytes of state regardless of the message size.

use crate::Error;
use crate::msg;

/// Where the scanner is inside the current handshake message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    /// Collecting the 4-byte handshake header (`got` bytes so far).
    Header,
    /// NewSessionTicket: ticket_lifetime and ticket_age_add (8 bytes).
    Fixed,
    /// NewSessionTicket: ticket_nonce length (1 byte).
    NonceLen,
    /// NewSessionTicket: ticket_nonce.
    Nonce,
    /// NewSessionTicket: ticket length (2 bytes).
    TicketLen,
    /// NewSessionTicket: ticket (at least 1 byte).
    Ticket,
    /// NewSessionTicket: extensions length (2 bytes).
    ExtLen,
    /// NewSessionTicket: extensions (skipped; not interpreted).
    Ext,
    /// NewSessionTicket complete; no body bytes may remain.
    Done,
    /// KeyUpdate: the request_update byte.
    KeyUpdate,
}

/// Outcome of feeding one record's handshake bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Fed {
    /// Every byte was consumed; no KeyUpdate completed.
    Continue,
    /// A KeyUpdate completed as the last byte of the input; the value is
    /// `update_requested`.
    KeyUpdate(bool),
}

/// Streaming checker for post-handshake messages.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PostHandshake {
    phase: Phase,
    /// Header bytes collected, or bytes of a 2-byte length collected.
    got: u8,
    header: [u8; 4],
    /// Body bytes of the current message not yet seen.
    body_left: u32,
    /// Bytes left in the current field.
    field_left: u32,
    /// High byte of a 2-byte length being read.
    len_hi: u8,
}

impl PostHandshake {
    pub(crate) const fn new() -> Self {
        Self { phase: Phase::Header, got: 0, header: [0; 4], body_left: 0, field_left: 0, len_hi: 0 }
    }

    /// True between messages (no partial message pending).
    pub(crate) const fn is_idle(&self) -> bool {
        matches!(self.phase, Phase::Header) && self.got == 0
    }

    /// Feed handshake bytes from one record. A KeyUpdate must be the last
    /// message of its record (§4.6.3, §5.1): bytes after it are an error.
    pub(crate) fn feed(&mut self, mut data: &[u8]) -> Result<Fed, Error> {
        while let Some((&b, rest)) = data.split_first() {
            match self.phase {
                Phase::Header => {
                    if let Some(slot) = self.header.get_mut(usize::from(self.got)) {
                        *slot = b;
                    }
                    self.got = self.got.saturating_add(1);
                    data = rest;
                    if usize::from(self.got) == self.header.len() {
                        self.got = 0;
                        self.begin()?;
                        if self.phase == Phase::Done {
                            // A NewSessionTicket cannot be empty.
                            return Err(Error::Decode);
                        }
                    }
                    continue;
                }
                Phase::Fixed | Phase::Nonce | Phase::Ticket | Phase::Ext => {
                    // Skip a run of field bytes at once.
                    let avail = u32::try_from(data.len()).unwrap_or(u32::MAX);
                    let n = avail.min(self.field_left).min(self.body_left);
                    let skip = usize::try_from(n).map_err(|_| Error::Internal)?;
                    data = data.get(skip..).ok_or(Error::Internal)?;
                    self.field_left = self.field_left.saturating_sub(n);
                    self.body_left = self.body_left.saturating_sub(n);
                    if self.field_left == 0 {
                        self.phase = match self.phase {
                            Phase::Fixed => Phase::NonceLen,
                            Phase::Nonce => Phase::TicketLen,
                            Phase::Ticket => Phase::ExtLen,
                            _ => Phase::Done,
                        };
                    }
                }
                Phase::NonceLen => {
                    self.field_left = u32::from(b);
                    self.phase = if b == 0 { Phase::TicketLen } else { Phase::Nonce };
                    self.consume_one()?;
                    data = rest;
                }
                Phase::TicketLen | Phase::ExtLen => {
                    self.consume_one()?;
                    data = rest;
                    if self.got == 0 {
                        self.got = 1;
                        self.len_hi = b;
                        continue;
                    }
                    self.got = 0;
                    let len = u32::from(u16::from_be_bytes([self.len_hi, b]));
                    self.field_left = len;
                    self.phase = match (self.phase, len) {
                        (Phase::TicketLen, 0) => return Err(Error::Decode),
                        (Phase::TicketLen, _) => Phase::Ticket,
                        (_, 0) => Phase::Done,
                        _ => Phase::Ext,
                    };
                }
                Phase::KeyUpdate => {
                    self.consume_one()?;
                    data = rest;
                    let requested = match b {
                        0 => false,
                        1 => true,
                        _ => return Err(Error::IllegalParameter),
                    };
                    self.phase = Phase::Header;
                    if !data.is_empty() {
                        return Err(Error::UnexpectedMessage);
                    }
                    return Ok(Fed::KeyUpdate(requested));
                }
                Phase::Done => return Err(Error::Decode),
            }
            // A field longer than the message body: the buffered reader
            // fails the same message with `Decode`.
            if self.field_left > self.body_left {
                return Err(Error::Decode);
            }
            self.end_of_message()?;
        }
        self.end_of_message()?;
        Ok(Fed::Continue)
    }

    /// Start a message from its header.
    fn begin(&mut self) -> Result<(), Error> {
        let [msg_type, l0, l1, l2] = self.header;
        self.body_left = u32::from_be_bytes([0, l0, l1, l2]);
        match msg_type {
            msg::NEW_SESSION_TICKET => {
                self.phase = if self.body_left == 0 { Phase::Done } else { Phase::Fixed };
                self.field_left = 8;
                if self.field_left > self.body_left && self.body_left != 0 {
                    return Err(Error::Decode);
                }
                Ok(())
            }
            msg::KEY_UPDATE => {
                if self.body_left != 1 {
                    return Err(Error::Decode);
                }
                self.phase = Phase::KeyUpdate;
                Ok(())
            }
            _ => Err(Error::UnexpectedMessage),
        }
    }

    fn consume_one(&mut self) -> Result<(), Error> {
        self.body_left = self.body_left.checked_sub(1).ok_or(Error::Decode)?;
        Ok(())
    }

    /// A NewSessionTicket whose body is exhausted must be complete, and a
    /// complete one must have no body bytes left.
    fn end_of_message(&mut self) -> Result<(), Error> {
        if matches!(self.phase, Phase::Header | Phase::KeyUpdate) {
            return Ok(());
        }
        match (self.phase == Phase::Done, self.body_left == 0) {
            (true, true) => {
                self.phase = Phase::Header;
                Ok(())
            }
            (false, false) => Ok(()),
            _ => Err(Error::Decode),
        }
    }
}
