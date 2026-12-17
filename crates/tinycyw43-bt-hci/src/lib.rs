//! [`bt_hci::transport::Transport`] (bt-hci 0.8) over TinyCYW43's
//! [`HciPort`], so an existing host such as TrouBLE 0.6 runs on the
//! TinyCYW43 driver core instead of Embassy cyw43.
//!
//! # Shape
//!
//! [`Bridge`] owns the runner, the frame pool and the port inside one
//! `embassy_sync` blocking mutex (a `RefCell`; the lock is never held
//! across an `.await`). The driver loop calls [`Bridge::step`] — one
//! synchronous runner round including the bus transfer — and sleeps until
//! the returned deadline or until [`Bridge::work`] resolves (a packet was
//! queued). The host side uses `&Bridge` as its transport.
//!
//! Use `NoopRawMutex` / `ThreadModeRawMutex` when the driver loop and the
//! host run on the same executor (the normal case). A
//! `CriticalSectionRawMutex` is correct too, but masks interrupts for the
//! length of one bus transfer.
//!
//! # Copies
//!
//! bt-hci's API fixes one copy per direction: `read` fills a buffer the host
//! owns, `write` serialises a typed packet through `embedded_io::Write`.
//! The bridge serialises straight into the `BtTx` pool slot and copies a
//! received packet once from its `BtRx` slot; there is no intermediate
//! queue. TinyBLE uses the port directly ([`tinycyw43_hci::Bound`]) and has
//! no copy at all.
//!
//! # Compatibility
//!
//! trouble-host 0.6.0 depends on bt-hci 0.8.x; trouble-host ≥ 0.7 uses bt-hci
//! 0.10, whose `Transport` trait has the same shape. A 0.10 build is a
//! second copy of this file against the other version, not a feature flag
//! (the two crates cannot be unified in one build).

#![no_std]
#![forbid(unsafe_code)]

use core::cell::RefCell;
use core::future::{Future, poll_fn};
use core::task::Poll;

use bt_hci::transport::Transport;
use bt_hci::{ControllerToHostPacket, FromHciBytesError, HostToControllerPacket, PacketKind};
use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::RawMutex;
use embassy_sync::waitqueue::WakerRegistration;
use tinycyw43::bt::Kind;
use tinycyw43::gspi::Op;
use tinycyw43::pool::FramePool;
use tinycyw43::runner::{Action, Output, Runner};
use tinycyw43::time::Instant;
use tinycyw43_hci::{HciPort, PortError};

/// Transport errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeError {
    /// The packet does not fit (a pool slot on write, the host's buffer on
    /// read; the received packet is dropped).
    TooLong,
    /// The controller sent bytes bt-hci cannot parse (dropped).
    Malformed,
}

impl core::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl core::error::Error for BridgeError {}

impl From<FromHciBytesError> for BridgeError {
    fn from(_: FromHciBytesError) -> Self {
        Self::Malformed
    }
}

impl embedded_io::Error for BridgeError {
    fn kind(&self) -> embedded_io::ErrorKind {
        match self {
            Self::TooLong => embedded_io::ErrorKind::OutOfMemory,
            Self::Malformed => embedded_io::ErrorKind::InvalidData,
        }
    }
}

/// What the driver loop does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// More work: call [`Bridge::step`] again.
    Again,
    /// Sleep until this time, or until [`Bridge::work`] resolves.
    Idle(Instant),
    /// The transport failed; [`Runner::transport_failed`] was called.
    Failed,
}

/// Two-slot writer waker queue so concurrent command + ACL writers do not
/// overwrite each other's waker.
struct Writers {
    slots: [WakerRegistration; 2],
    next: usize,
}

impl Writers {
    const fn new() -> Self {
        Self { slots: [WakerRegistration::new(), WakerRegistration::new()], next: 0 }
    }
    fn register(&mut self, w: &core::task::Waker) {
        let i = self.next & 1;
        self.next = self.next.wrapping_add(1);
        if let Some(s) = self.slots.get_mut(i) {
            s.register(w);
        }
    }
    fn wake(&mut self) {
        for s in &mut self.slots {
            s.wake();
        }
    }
}

/// The parts the bridge shares between the driver loop and the host.
pub struct Parts<'a, 'm, const Q: usize, const N: usize> {
    /// The runner.
    pub runner: Runner<'a>,
    /// The frame pool.
    pub pool: FramePool<'m, N>,
    /// The HCI port.
    pub port: HciPort<Q>,
    reader: WakerRegistration,
    writer: Writers,
    driver: WakerRegistration,
    work: bool,
}

/// The bridge.
pub struct Bridge<'a, 'm, M: RawMutex, const Q: usize, const N: usize> {
    inner: Mutex<M, RefCell<Parts<'a, 'm, Q, N>>>,
}

fn kind_of(k: PacketKind) -> Kind {
    match k {
        PacketKind::Cmd => Kind::Command,
        PacketKind::AclData => Kind::Acl,
        PacketKind::SyncData => Kind::Sco,
        PacketKind::Event => Kind::Event,
        PacketKind::IsoData => Kind::Iso,
    }
}

fn packet_kind(k: Kind) -> PacketKind {
    match k {
        Kind::Command => PacketKind::Cmd,
        Kind::Acl => PacketKind::AclData,
        Kind::Sco => PacketKind::SyncData,
        Kind::Event => PacketKind::Event,
        Kind::Iso => PacketKind::IsoData,
    }
}

impl<'a, 'm, M: RawMutex, const Q: usize, const N: usize> Bridge<'a, 'm, M, Q, N> {
    /// Wraps a runner and its pool.
    pub fn new(runner: Runner<'a>, pool: FramePool<'m, N>) -> Self {
        let parts = Parts { runner, pool, port: HciPort::new(), reader: WakerRegistration::new(), writer: Writers::new(), driver: WakerRegistration::new(), work: false };
        Self { inner: Mutex::new(RefCell::new(parts)) }
    }

    /// Runs `f` on the parts (Wi-Fi control, statistics). Must not be
    /// called from inside another `with` / `step` closure.
    pub fn with<R>(&self, f: impl FnOnce(&mut Parts<'a, 'm, Q, N>) -> R) -> R {
        self.inner.lock(|c| f(&mut c.borrow_mut()))
    }

    /// One driver round at `now`: `exec` carries out a bus operation
    /// (returning its result word, or `Err` on transport failure); outputs
    /// that are not HCI go to `other` (Wi-Fi frames, events, ioctl replies).
    pub fn step(&self, now: Instant, exec: impl FnOnce(Op, &mut FramePool<'m, N>) -> Result<u32, ()>, other: impl FnOnce(&Output, &mut FramePool<'m, N>)) -> Step {
        self.with(|p| {
            p.work = false;
            match p.runner.poll(now, &mut p.pool) {
                Action::Op(op) => {
                    let r = match exec(op, &mut p.pool) {
                        Ok(v) => {
                            p.runner.resume(v, &mut p.pool);
                            Step::Again
                        }
                        Err(()) => {
                            p.runner.transport_failed();
                            Step::Failed
                        }
                    };
                    // A transfer may have freed a TX slot.
                    p.writer.wake();
                    r
                }
                Action::Out(o) => {
                    if p.port.on_output(&o, &mut p.pool) {
                        p.reader.wake();
                        p.writer.wake();
                    } else {
                        other(&o, &mut p.pool);
                    }
                    Step::Again
                }
                Action::Idle(t) => Step::Idle(t),
            }
        })
    }

    /// Resolves once the host queued a packet since the last [`Self::step`].
    pub fn work(&self) -> impl Future<Output = ()> + '_ {
        poll_fn(|cx| {
            self.with(|p| {
                if p.work {
                    Poll::Ready(())
                } else {
                    p.driver.register(cx.waker());
                    Poll::Pending
                }
            })
        })
    }
}

impl<M: RawMutex, const Q: usize, const N: usize> embedded_io::ErrorType for Bridge<'_, '_, M, Q, N> {
    type Error = BridgeError;
}

impl<M: RawMutex, const Q: usize, const N: usize> Transport for Bridge<'_, '_, M, Q, N> {
    #[allow(clippy::manual_async_fn)] // the trait declares `impl Future`
    fn read<'b>(&self, rx: &'b mut [u8]) -> impl Future<Output = Result<ControllerToHostPacket<'b>, Self::Error>> {
        async move {
            let got = poll_fn(|cx| {
                self.with(|p| {
                    let Parts { port, pool, reader, .. } = p;
                    match port.receive(pool, |kind, pkt| {
                        let d = rx.get_mut(..pkt.len()).ok_or(BridgeError::TooLong)?;
                        d.copy_from_slice(pkt);
                        Ok::<_, BridgeError>((kind, pkt.len()))
                    }) {
                        Some(r) => Poll::Ready(r),
                        None => {
                            reader.register(cx.waker());
                            Poll::Pending
                        }
                    }
                })
            })
            .await;
            let (kind, n) = got?;
            let bytes = rx.get(..n).ok_or(BridgeError::TooLong)?;
            ControllerToHostPacket::from_hci_bytes_with_kind(packet_kind(kind), bytes).map(|(pkt, _)| pkt).map_err(|_| BridgeError::Malformed)
        }
    }

    fn write<T: HostToControllerPacket>(&self, val: &T) -> impl Future<Output = Result<(), Self::Error>> {
        poll_fn(move |cx| {
            self.with(|p| {
                let Parts { runner, pool, port, writer, driver, work, .. } = p;
                let size = val.size();
                let r = port.send(runner, pool, kind_of(T::KIND), |buf| {
                    let mut w = buf.get_mut(..size)?;
                    val.write_hci(&mut w).ok()?;
                    Some(size)
                });
                match r {
                    Ok(true) => {
                        *work = true;
                        driver.wake();
                        Poll::Ready(Ok(()))
                    }
                    Ok(false) | Err(PortError::TooLong) => Poll::Ready(Err(BridgeError::TooLong)),
                    // Not up yet, no slot or queue full: wait for the driver.
                    Err(PortError::Busy | PortError::Down) => {
                        writer.register(cx.waker());
                        Poll::Pending
                    }
                }
            })
        })
    }
}

impl<M: RawMutex, const Q: usize, const N: usize> embedded_io::ErrorType for &Bridge<'_, '_, M, Q, N> {
    type Error = BridgeError;
}

/// By reference, so the driver loop keeps using the bridge while the
/// controller (e.g. `ExternalController`) holds it.
impl<M: RawMutex, const Q: usize, const N: usize> Transport for &Bridge<'_, '_, M, Q, N> {
    fn read<'b>(&self, rx: &'b mut [u8]) -> impl Future<Output = Result<ControllerToHostPacket<'b>, Self::Error>> {
        Transport::read(*self, rx)
    }

    fn write<T: HostToControllerPacket>(&self, val: &T) -> impl Future<Output = Result<(), Self::Error>> {
        Transport::write(*self, val)
    }
}
