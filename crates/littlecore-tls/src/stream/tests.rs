//! Adapter behaviour without a server: deadline, truncation, transport
//! failures, partial writes. The full path (TinyTCP + TLS against
//! smoltcp + rustls over an impaired link) is covered by an independent suite
//! (`tls-tcp`).

extern crate std;

use std::collections::VecDeque;
use std::vec::Vec;

use super::*;
use crate::{Buffers, Config, MAX_RECORD, Trust};

#[derive(Default)]
struct Pipe {
    inbound: VecDeque<u8>,
    outbound: Vec<u8>,
    max_write: usize,
    eof: bool,
    fail: Option<IoError>,
    write_fail: Option<IoError>,
    writes: usize,
    closed: bool,
}

impl NbStream for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
        if let Some(e) = self.fail {
            return Err(e);
        }
        let n = buf.len().min(self.inbound.len());
        for b in buf.iter_mut().take(n) {
            *b = self.inbound.pop_front().unwrap();
        }
        match n {
            0 if self.eof => Err(IoError::Finished),
            0 => Err(IoError::WouldBlock),
            n => Ok(n),
        }
    }
    fn write(&mut self, data: &[u8]) -> Result<usize, IoError> {
        self.writes += 1;
        if let Some(e) = self.write_fail {
            return Err(e);
        }
        if self.closed {
            return Err(IoError::InvalidState);
        }
        let n = data.len().min(self.max_write.max(1));
        self.outbound.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn close(&mut self) {
        self.closed = true;
    }
}

struct Bufs {
    rx: Vec<u8>,
    tx: Vec<u8>,
    hs: Vec<u8>,
}

fn bufs() -> Bufs {
    Bufs {
        rx: std::vec![0; MAX_RECORD],
        tx: std::vec![0; 1024],
        hs: std::vec![0; 2048],
    }
}

const PINS: [[u8; 32]; 1] = [[1; 32]];

fn stream(b: &mut Bufs, pipe: Pipe) -> TlsStream<'_, Pipe> {
    let (s, r) = started(b, pipe);
    r.unwrap();
    s
}

fn started(b: &mut Bufs, pipe: Pipe) -> (TlsStream<'_, Pipe>, Result<(), StreamError>) {
    let cfg = Config {
        server_name: Some("device.local"),
        trust: Trust::Pinned(&PINS),
        #[cfg(feature = "record-limit")]
        record_size_limit: None,
    };
    let c = Client::new(
        cfg,
        Buffers {
            rx: &mut b.rx,
            tx: &mut b.tx,
            handshake: &mut b.hs,
        },
    )
    .unwrap();
    let mut s = TlsStream::new(c, pipe, 5_000);
    let r = s.start_with_test_rng(
        Instant(1_000),
        &mut littlecore_rng::test::DeterministicRng::from_seed(4),
    );
    (s, r)
}

#[test]
fn client_hello_is_flushed_through_partial_writes() {
    let mut b = bufs();
    let mut s = stream(
        &mut b,
        Pipe {
            max_write: 7,
            ..Pipe::default()
        },
    );
    let total = s.pending_output() + s.transport().outbound.len();
    for t in 0..200 {
        s.poll(Instant(1_000 + t)).unwrap();
    }
    assert_eq!(s.pending_output(), 0);
    assert_eq!(s.transport().outbound.len(), total);
    assert_eq!(s.transport().outbound[0], crate::record::HANDSHAKE);
    // Application writes wait for the handshake.
    assert_eq!(NbStream::write(&mut s, b"x"), Err(IoError::WouldBlock));
    assert_eq!(
        NbStream::read(&mut s, &mut [0; 4]),
        Err(IoError::WouldBlock)
    );
}

#[test]
fn handshake_deadline() {
    let mut b = bufs();
    let mut s = stream(
        &mut b,
        Pipe {
            max_write: 4096,
            ..Pipe::default()
        },
    );
    assert_eq!(s.poll(Instant(5_999)), Ok(()));
    assert_eq!(s.poll(Instant(6_000)), Err(StreamError::HandshakeTimeout));
    assert!(s.transport().closed);
    assert_eq!(NbStream::read(&mut s, &mut [0; 4]), Err(IoError::TimedOut));
    // Sticky.
    assert_eq!(s.poll(Instant(6_001)), Err(StreamError::HandshakeTimeout));
}

#[test]
fn eof_during_handshake_is_truncation() {
    let mut b = bufs();
    let mut s = stream(
        &mut b,
        Pipe {
            max_write: 4096,
            eof: true,
            ..Pipe::default()
        },
    );
    assert_eq!(s.poll(Instant(1_001)), Err(StreamError::Truncated));
    assert_eq!(NbStream::read(&mut s, &mut [0; 4]), Err(IoError::Reset));
}

#[test]
fn transport_errors_are_reported() {
    let mut b = bufs();
    let mut s = stream(
        &mut b,
        Pipe {
            max_write: 4096,
            fail: Some(IoError::Reset),
            ..Pipe::default()
        },
    );
    assert_eq!(s.poll(Instant(1_001)), Err(StreamError::Io(IoError::Reset)));
    assert_eq!(s.error(), Some(StreamError::Io(IoError::Reset)));
}

/// A hard write error ends the connection at once: one write attempt (no
/// retry on the broken transport), the error is sticky, the transport is
/// closed once.
#[test]
fn write_error_is_final_without_retry() {
    let mut b = bufs();
    let (mut s, r) = started(
        &mut b,
        Pipe {
            max_write: 4096,
            write_fail: Some(IoError::Reset),
            ..Pipe::default()
        },
    );
    assert_eq!(r, Err(StreamError::Io(IoError::Reset)));
    assert_eq!(s.transport().writes, 1);
    assert!(s.transport().closed);
    assert_eq!(s.error(), Some(StreamError::Io(IoError::Reset)));
    assert_eq!(s.poll(Instant(1_001)), Err(StreamError::Io(IoError::Reset)));
    assert_eq!(NbStream::write(&mut s, b"x"), Err(IoError::Reset));
    assert_eq!(s.transport().writes, 1);
}

#[test]
fn tls_failure_sends_alert_then_closes() {
    let mut b = bufs();
    // A plaintext handshake_failure alert from the "server".
    let pipe = Pipe {
        max_write: 4096,
        inbound: [21u8, 3, 3, 0, 2, 2, 40].into_iter().collect(),
        ..Pipe::default()
    };
    let mut s = stream(&mut b, pipe);
    assert_eq!(
        s.poll(Instant(1_001)),
        Err(StreamError::Tls(Error::PeerAlert(40)))
    );
    assert!(s.transport().closed);
    // An unexpected handshake message: our alert goes out before close.
    let mut b = bufs();
    let pipe = Pipe {
        max_write: 4096,
        inbound: [22u8, 3, 3, 0, 4, 99, 0, 0, 0].into_iter().collect(),
        ..Pipe::default()
    };
    let mut s = stream(&mut b, pipe);
    assert_eq!(
        s.poll(Instant(1_001)),
        Err(StreamError::Tls(Error::UnexpectedMessage))
    );
    let out = &s.transport().outbound;
    assert_eq!(&out[out.len() - 7..], &[21, 3, 3, 0, 2, 2, 10]);
    assert!(s.transport().closed);
}
