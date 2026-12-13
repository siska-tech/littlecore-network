//! Single-slot UDP socket over caller-owned buffers.

use littlecore_net::Endpoint;
use littlecore_net::io::{IoError, NbDatagram};

/// UDP socket holding at most one received and one queued datagram.
#[derive(Debug)]
pub struct UdpSocket<'a> {
    port: u16,
    rx: &'a mut [u8],
    tx: &'a mut [u8],
    rx_len: u16,
    tx_len: u16,
    rx_src: Endpoint,
    tx_dst: Endpoint,
    flags: u8,
}

const RX_FULL: u8 = 1;
const TX_FULL: u8 = 2;

impl<'a> UdpSocket<'a> {
    /// Unbound socket; datagrams longer than a buffer are dropped (rx) or
    /// refused (tx).
    pub fn new(rx: &'a mut [u8], tx: &'a mut [u8]) -> Self {
        Self {
            port: 0,
            rx,
            tx,
            rx_len: 0,
            tx_len: 0,
            rx_src: Endpoint::default(),
            tx_dst: Endpoint::default(),
            flags: 0,
        }
    }

    /// Bind to `port` (0 unbinds).
    pub fn bind(&mut self, port: u16) {
        self.port = port;
        self.flags = 0;
    }

    /// Bound port.
    pub const fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn deliver(&mut self, src: Endpoint, data: &[u8]) -> bool {
        if self.flags & RX_FULL != 0 || data.len() > self.rx.len() {
            return false;
        }
        let Some(d) = self.rx.get_mut(..data.len()) else {
            return false;
        };
        littlecore_wire::copy(d, data);
        self.rx_len = data.len() as u16;
        self.rx_src = src;
        self.flags |= RX_FULL;
        true
    }

    pub(crate) fn pending_tx(&self) -> Option<(Endpoint, &[u8])> {
        (self.flags & TX_FULL != 0).then(|| {
            (
                self.tx_dst,
                self.tx.get(..usize::from(self.tx_len)).unwrap_or(&[]),
            )
        })
    }

    pub(crate) fn sent(&mut self) {
        self.flags &= !TX_FULL;
    }
}

impl NbDatagram for UdpSocket<'_> {
    fn recv_from(&mut self, buf: &mut [u8]) -> Result<(usize, Endpoint), IoError> {
        if self.flags & RX_FULL == 0 {
            return Err(IoError::WouldBlock);
        }
        let n = usize::from(self.rx_len);
        let d = buf.get_mut(..n).ok_or(IoError::TooLarge)?;
        littlecore_wire::copy(d, self.rx.get(..n).unwrap_or(&[]));
        self.flags &= !RX_FULL;
        Ok((n, self.rx_src))
    }

    fn send_to(&mut self, data: &[u8], dst: Endpoint) -> Result<(), IoError> {
        if self.port == 0 || dst.port == 0 {
            return Err(IoError::InvalidState);
        }
        if self.flags & TX_FULL != 0 {
            return Err(IoError::WouldBlock);
        }
        let d = self.tx.get_mut(..data.len()).ok_or(IoError::TooLarge)?;
        littlecore_wire::copy(d, data);
        self.tx_len = u16::try_from(data.len()).map_err(|_| IoError::TooLarge)?;
        self.tx_dst = dst;
        self.flags |= TX_FULL;
        Ok(())
    }
}
