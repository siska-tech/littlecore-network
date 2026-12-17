//! The borrowed HCI interface between the host and a controller transport.
//!
//! The only contract between TinyBLE and a controller is standard HCI
//! packets (H4 packet types). Ownership is *lent*, never transferred, so
//! neither side needs its own packet queue:
//!
//! ```text
//!  host (TinyBLE)                       transport (TinyCYW43, H4 UART, ...)
//!  ─────────────                        ───────────────────────────────────
//!  send(kind, |buf| build in place) ──▶ buf = its TX slot (after the H4
//!                                       byte); queued for the controller
//!  receive(|kind, packet| handle)  ◀── packet = its RX slot, valid only
//!                                       during the call; slot freed after
//!  exchange(|kind, packet, tx| reply) ◀▶ both at once: a reply is built
//!                                       from the borrowed request
//! ```
//!
//! For TinyCYW43 `buf` and `packet` are frame-pool slots of the Bluetooth
//! classes (`BtTx` / `BtRx`), so a packet crosses the boundary without a
//! copy, and the Bluetooth reserve of the pool guarantees the host can
//! always send a command (e.g. HCI_Reset) even while Wi-Fi traffic is
//! saturating the shared bus. Any other HCI transport (UART H4, USB, a
//! simulator) implements the same trait, which is why TinyBLE stays
//! controller-independent, and why TinyCYW43 can equally serve an existing
//! host such as TrouBLE through `bt-hci` adapters.

use crate::hci::Kind;

/// Transport-side failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoError {
    /// No TX buffer free now (back-pressure: retry after the next receive
    /// or completion). Never an error of the packet itself.
    Busy,
    /// The packet built does not fit the lent buffer.
    TooLong,
    /// The controller is down or being reset.
    Down,
}

/// A controller transport, from the host's side.
pub trait Hci {
    /// Lends a TX buffer for one packet of `kind`; `build` writes the packet
    /// (without the H4 indicator) and returns its length, or `None` to
    /// abandon the send (nothing is transmitted).
    fn send(&mut self, kind: Kind, build: impl FnOnce(&mut [u8]) -> Option<usize>) -> Result<bool, IoError>;

    /// Lends the next received packet to `handle` if one is ready. The
    /// packet is valid only during the call.
    fn receive<R>(&mut self, handle: impl FnOnce(Kind, &[u8]) -> R) -> Option<R>;

    /// Lends the next received packet *and* a TX buffer at the same time,
    /// so a reply (an ATT response, an SMP answer) is built from the borrowed
    /// request without copying it. `handle` returns `Some((kind, len))` to
    /// send the TX buffer. Returns `None` if nothing was received; a
    /// received packet is still delivered when no TX buffer is free (the
    /// TX buffer is then empty and the reply must be retried later).
    fn exchange(&mut self, handle: impl FnOnce(Kind, &[u8], &mut [u8]) -> Option<(Kind, usize)>) -> Option<Result<bool, IoError>>;
}

/// A trivial loop-back transport with one TX and one RX buffer of `N`
/// bytes (tests, host simulation and the ARM probe).
#[derive(Debug)]
pub struct Loopback<const N: usize> {
    /// Last packet sent.
    pub tx: [u8; N],
    /// Length / kind of the last packet sent.
    pub tx_len: Option<(Kind, usize)>,
    /// Packet waiting to be received.
    pub rx: [u8; N],
    /// Length / kind of the waiting packet.
    pub rx_len: Option<(Kind, usize)>,
}

impl<const N: usize> Default for Loopback<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Loopback<N> {
    /// Empty.
    pub const fn new() -> Self {
        Self { tx: [0; N], tx_len: None, rx: [0; N], rx_len: None }
    }

    /// Queues `packet` for [`Hci::receive`].
    pub fn inject(&mut self, kind: Kind, packet: &[u8]) -> bool {
        match self.rx.get_mut(..packet.len()) {
            Some(d) if self.rx_len.is_none() => {
                d.copy_from_slice(packet);
                self.rx_len = Some((kind, packet.len()));
                true
            }
            _ => false,
        }
    }

    /// Takes the last sent packet.
    pub fn take_sent(&mut self) -> Option<(Kind, &[u8])> {
        let (k, n) = self.tx_len.take()?;
        Some((k, self.tx.get(..n)?))
    }
}

impl<const N: usize> Hci for Loopback<N> {
    fn send(&mut self, kind: Kind, build: impl FnOnce(&mut [u8]) -> Option<usize>) -> Result<bool, IoError> {
        if self.tx_len.is_some() {
            return Err(IoError::Busy);
        }
        match build(&mut self.tx) {
            Some(n) if n <= N => {
                self.tx_len = Some((kind, n));
                Ok(true)
            }
            Some(_) => Err(IoError::TooLong),
            None => Ok(false),
        }
    }

    fn receive<R>(&mut self, handle: impl FnOnce(Kind, &[u8]) -> R) -> Option<R> {
        let (k, n) = self.rx_len.take()?;
        Some(handle(k, self.rx.get(..n)?))
    }

    fn exchange(&mut self, handle: impl FnOnce(Kind, &[u8], &mut [u8]) -> Option<(Kind, usize)>) -> Option<Result<bool, IoError>> {
        let (k, n) = self.rx_len.take()?;
        let rx = self.rx.get(..n)?;
        let busy = self.tx_len.is_some();
        let tx: &mut [u8] = if busy { &mut [] } else { &mut self.tx };
        Some(match handle(k, rx, tx) {
            Some((kind, len)) if !busy && len <= N => {
                self.tx_len = Some((kind, len));
                Ok(true)
            }
            Some(_) if busy => Err(IoError::Busy),
            Some(_) => Err(IoError::TooLong),
            None => Ok(false),
        })
    }
}
