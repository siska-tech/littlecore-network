//! Non-blocking byte-stream and datagram boundaries (LN3/LN4 contract).
//!
//! A TLS or application protocol is written against these traits and never
//! sees sockets, timers or the network stack. Neither trait waits: when no
//! progress is possible the call returns [`IoError::WouldBlock`] and the
//! caller polls the stack and retries.

use crate::Endpoint;

/// Stream/datagram I/O failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IoError {
    /// No data / no buffer space right now.
    WouldBlock,
    /// The peer closed its sending direction and all data was read (EOF).
    Finished,
    /// Not connected / already closed locally.
    InvalidState,
    /// The connection was reset by the peer.
    Reset,
    /// The connection timed out (retransmission limit).
    TimedOut,
    /// The datagram does not fit the buffer.
    TooLarge,
}

/// Non-blocking ordered byte stream (TinyTCP socket, later TinyTLS session).
pub trait NbStream {
    /// Copy up to `buf.len()` received bytes into `buf`.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError>;
    /// Queue up to `data.len()` bytes; returns how many were accepted
    /// (at least 1, else `WouldBlock`).
    fn write(&mut self, data: &[u8]) -> Result<usize, IoError>;
    /// Half-close the sending direction after queued data.
    fn close(&mut self);
}

/// Non-blocking datagram endpoint.
pub trait NbDatagram {
    /// Receive one datagram into `buf`; returns its length and source.
    fn recv_from(&mut self, buf: &mut [u8]) -> Result<(usize, Endpoint), IoError>;
    /// Queue one datagram for `dst`.
    fn send_to(&mut self, data: &[u8], dst: Endpoint) -> Result<(), IoError>;
}
