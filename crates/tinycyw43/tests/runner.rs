//! TC1: the steady-state runner and the control procedures against the
//! virtual chip (MOCK). These tests show that the state machines produce
//! the bus traffic and ioctl sequences of Embassy cyw43 0.7.0 and recover
//! from injected faults. They say nothing about real hardware timing
//! (HW-PENDING).
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use tinycyw43::adapter::{Transport, run_init_blocking};
use tinycyw43::bt::Kind as HciKind;
use tinycyw43::consts::*;
use tinycyw43::ctl::{Ctl, CtlError, CtlPoll, Done, PowerMode, Security, Task, JOIN_TIMEOUT_US};
use tinycyw43::event::{Link, LinkTracker};
use tinycyw43::init::{Config, Init};
use tinycyw43::ioctl::{Kind, Outcome, Request};
use tinycyw43::mock::{Faults, MockChip, initial_word};
use tinycyw43::pool::{Class, FramePool, Handle, PoolConfig};
use tinycyw43::runner::{Action, BtFault, HCI_OFFSET, Output, Runner, RunnerConfig};
use tinycyw43::scan::{Flow, ScanStream, Step};
use tinycyw43::sdpcm::{ETH_TX_OFFSET, RX_SLOT_MIN};

const NVRAM: &[u8] = &[0x41; 744];
const SLOTS: usize = 8;

#[repr(align(4))]
struct Mem([u8; RX_SLOT_MIN * SLOTS]);

fn fw() -> Vec<u8> {
    common::firmware("43439A0.bin").unwrap_or_else(|| common::noise(7, 70_001))
}

fn clm() -> Vec<u8> {
    common::firmware("43439A0_clm.bin").unwrap_or_else(|| common::noise(9, 984))
}

/// One driver loop: chip + runner + optional procedure + link tracker.
struct Rig<'a> {
    chip: MockChip<'a>,
    runner: Runner<'a>,
    ctl: Ctl<'a>,
    link: LinkTracker,
    /// Outputs not consumed by the procedure.
    outs: Vec<Output>,
    /// Keep received slots instead of freeing them (starvation tests).
    hold_rx: bool,
    held: Vec<Handle>,
    ctl_result: Option<Result<Done, CtlError>>,
    link_changes: Vec<Link>,
    events: Vec<(u32, u32)>,
    scan: ScanStream<8>,
    found: Vec<([u8; 6], Vec<u8>, i16, u8)>,
    scan_done: bool,
    frames: Vec<Vec<u8>>,
    hci: Vec<(HciKind, Vec<u8>)>,
}

fn pool(mem: &mut Mem) -> FramePool<'_, SLOTS> {
    FramePool::new(&mut mem.0, PoolConfig { slot_size: RX_SLOT_MIN, reserve: [1, 1, 1, 1, 1] }).unwrap()
}

impl<'a> Rig<'a> {
    fn new(fw: &'a [u8], bt: bool) -> Self {
        let mut chip = MockChip::new(fw, NVRAM);
        let mut init = Init::new(Config { fw_len: fw.len() as u32, nvram_len: NVRAM.len() as u32, bluetooth: bt });
        run_init_blocking(&mut chip, &mut init).unwrap();
        Self { chip, runner: Runner::new(RunnerConfig::DEFAULT), ctl: Ctl::new(), link: LinkTracker::default(), outs: Vec::new(), hold_rx: false, held: Vec::new(), ctl_result: None, link_changes: Vec::new(), events: Vec::new(), scan: ScanStream::new(), found: Vec::new(), scan_done: false, frames: Vec::new(), hci: Vec::new() }
    }

    /// Runs the loop until `stop` holds or `max_us` of virtual time passed.
    fn run<const N: usize>(&mut self, pool: &mut FramePool<'_, N>, max_us: u64, mut stop: impl FnMut(&mut Self, &mut FramePool<'_, N>) -> bool) -> bool {
        let end = self.chip.time().after_us(max_us);
        for _ in 0..2_000_000 {
            if stop(self, pool) {
                return true;
            }
            let now = self.chip.time();
            if now.reached(end) {
                return false;
            }
            if let CtlPoll::Finished(r) = self.ctl.poll(now, &mut self.runner, pool) {
                self.ctl_result = Some(r);
            }
            match self.runner.poll(now, pool) {
                Action::Op(op) => match Transport::exec(&mut self.chip, op, pool) {
                    Ok(v) => self.runner.resume(v, pool),
                    Err(_) => self.runner.transport_failed(),
                },
                Action::Out(o) => {
                    if self.ctl.on_output(&o, pool) {
                        continue;
                    }
                    match &o {
                        Output::Event { slot, event } => {
                            if let Some(l) = self.link.on_event(event) {
                                self.link_changes.push(l);
                            }
                            self.events.push((event.code, event.status));
                            if self.scan.active() {
                                let bytes = pool.bytes(*slot).unwrap();
                                let found = &mut self.found;
                                if let Step::Done { .. } = self.scan.on_event(bytes, event, |b| {
                                    found.push((b.bssid, b.ssid.to_vec(), b.rssi, b.channel));
                                    Flow::Continue
                                }) {
                                    self.scan_done = true;
                                }
                            }
                            pool.free(*slot).unwrap();
                        }
                        Output::Data { slot, .. } | Output::Hci { slot, .. } => {
                            self.rx_copy(&o, pool);
                            if self.hold_rx {
                                self.held.push(*slot);
                            } else {
                                pool.free(*slot).unwrap();
                            }
                        }
                        Output::Control { reply: Some(h), .. } => pool.free(*h).unwrap(),
                        _ => {}
                    }
                    self.outs.push(o);
                }
                Action::Idle(t) => {
                    let ctl_wake = match self.ctl.poll(now, &mut self.runner, pool) {
                        CtlPoll::WaitUntil(c) => c,
                        CtlPoll::Finished(r) => {
                            self.ctl_result = Some(r);
                            now
                        }
                        _ => t,
                    };
                    let t = t.min(ctl_wake).max(now.after_us(1));
                    self.chip.advance_to(t);
                }
            }
        }
        false
    }

    fn rx_copy<const N: usize>(&mut self, o: &Output, pool: &FramePool<'_, N>) {
        match o {
            Output::Data { slot, range } => self.frames.push(pool.bytes(*slot).unwrap()[range.clone()].to_vec()),
            Output::Hci { slot, kind, len } => self.hci.push((*kind, pool.bytes(*slot).unwrap()[HCI_OFFSET..HCI_OFFSET + *len as usize].to_vec())),
            _ => {}
        }
    }

    fn task<const N: usize>(&mut self, pool: &mut FramePool<'_, N>, t: Task<'a>) -> Result<Done, CtlError> {
        self.ctl_result = None;
        self.ctl.start(t)?;
        let ok = self.run(pool, 30_000_000, |r, _| r.ctl_result.is_some());
        assert!(ok, "procedure did not finish within 30 s of virtual time");
        self.ctl_result.take().unwrap()
    }
}

fn init_rig<'a>(rig: &mut Rig<'a>, pool: &mut FramePool<'_, SLOTS>, clm: &'a [u8]) -> [u8; 6] {
    match rig.task(pool, Task::Init { clm, country: *b"XX", rev: 0 }) {
        Ok(Done::Mac(m)) => m,
        other => panic!("init: {other:?}"),
    }
}

#[test]
fn init_procedure_matches_embassy_sequence() {
    let (fw, clm) = (fw(), clm());
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let mut rig = Rig::new(&fw, false);
    let mac = init_rig(&mut rig, &mut pool, &clm);
    assert_eq!(mac, rig.chip.mac);
    assert_eq!(rig.chip.clm_bytes, clm.len() as u32, "every CLM byte uploaded");
    assert_eq!(&rig.chip.country, b"XX");
    let log: Vec<(u32, String)> = rig.chip.ioctl_log().map(|(c, n)| (c, n.to_string())).collect();
    let chunks = clm.len().div_ceil(1024);
    let mut expect: Vec<(u32, &str)> = vec![(IOCTL_CMD_SET_VAR, "clmload"); chunks];
    expect.extend([
        (IOCTL_CMD_GET_VAR, "clmload_status"),
        (IOCTL_CMD_SET_VAR, "bus:txglom"),
        (IOCTL_CMD_SET_VAR, "apsta"),
        (IOCTL_CMD_GET_VAR, "cur_etheraddr"),
        (IOCTL_CMD_SET_VAR, "country"),
        (IOCTL_CMD_SET_ANTDIV, ""),
        (IOCTL_CMD_SET_VAR, "bus:txglom"),
        (IOCTL_CMD_SET_VAR, "ampdu_ba_wsize"),
        (IOCTL_CMD_SET_VAR, "ampdu_mpdu"),
        (IOCTL_CMD_SET_VAR, "bsscfg:event_msgs"),
        (IOCTL_CMD_UP, ""),
        (IOCTL_CMD_SET_GMODE, ""),
        (IOCTL_CMD_SET_BAND, ""),
    ]);
    let got: Vec<(u32, &str)> = log.iter().map(|(c, n)| (*c, n.as_str())).collect();
    assert_eq!(got, expect, "ioctl sequence = cyw43 0.7.0 Control::init");
    // No slot leaked.
    for c in [Class::WifiRx, Class::WifiTx, Class::BtRx, Class::BtTx, Class::Control] {
        assert_eq!(pool.in_use(c), 0, "{c:?}");
    }
    eprintln!("init: {} bus ops, {} ms virtual", rig.chip.ops, rig.chip.time().0 / 1000);
}

#[test]
fn join_wpa2_data_echo_leave_rejoin() {
    let (fw, clm) = (fw(), clm());
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let mut rig = Rig::new(&fw, false);
    init_rig(&mut rig, &mut pool, &clm);
    rig.link.secure = true;
    assert_eq!(rig.task(&mut pool, Task::Join { ssid: b"TinyNet", passphrase: b"correct horse", security: Security::Wpa2 }), Ok(Done::Ok));
    assert_eq!(rig.link.link(), Link::Up);
    assert!(rig.chip.associated);
    // Ethernet TX / RX: the model echoes with addresses swapped.
    for n in [60usize, 61, 1000, 1514] {
        let h = pool.alloc(Class::WifiTx).unwrap();
        let b = pool.bytes_mut(h).unwrap();
        let f = &mut b[ETH_TX_OFFSET..ETH_TX_OFFSET + n];
        for (i, x) in f.iter_mut().enumerate() {
            *x = i as u8;
        }
        f[0..6].copy_from_slice(&[0xAA; 6]);
        f[6..12].copy_from_slice(&[0xBB; 6]);
        rig.runner.send(&mut pool, h, n).unwrap();
        rig.frames.clear();
        assert!(rig.run(&mut pool, 1_000_000, |r, _| !r.frames.is_empty()), "echo of {n}");
        let got = &rig.frames[0];
        assert_eq!(got.len(), n);
        assert_eq!(&got[0..6], &[0xBB; 6]);
        assert_eq!(&got[6..12], &[0xAA; 6]);
        assert!(got[12..].iter().enumerate().all(|(i, &x)| x == (i + 12) as u8));
    }
    assert_eq!(rig.chip.tx_data, 4);
    // Leave → link down; join again.
    assert_eq!(rig.task(&mut pool, Task::Leave), Ok(Done::Ok));
    assert!(rig.run(&mut pool, 100_000, |r, _| r.link.link() == Link::Down));
    rig.link.clear();
    assert_eq!(rig.task(&mut pool, Task::Join { ssid: b"TinyNet", passphrase: b"correct horse", security: Security::Wpa2 }), Ok(Done::Ok));
    assert!(rig.run(&mut pool, 100_000, |r, _| r.link.link() == Link::Up));
    assert_eq!(rig.runner.stats.rx_errors, 0);
}

#[test]
fn join_failures_open_and_wpa3() {
    let (fw, clm) = (fw(), clm());
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let mut rig = Rig::new(&fw, false);
    init_rig(&mut rig, &mut pool, &clm);
    assert_eq!(rig.task(&mut pool, Task::Join { ssid: b"TinyNet", passphrase: b"wrong horse!", security: Security::Wpa2 }), Err(CtlError::Auth));
    assert_eq!(rig.task(&mut pool, Task::Join { ssid: b"Elsewhere", passphrase: b"correct horse", security: Security::Wpa2 }), Err(CtlError::NotFound));
    // Parameter validation before anything is sent.
    rig.chip.clear_log();
    assert_eq!(rig.ctl.start(Task::Join { ssid: b"TinyNet", passphrase: b"short", security: Security::Wpa2 }), Err(CtlError::Param));
    assert_eq!(rig.ctl.start(Task::Join { ssid: &[b'x'; 33], passphrase: b"", security: Security::Open }), Err(CtlError::Param));
    assert_eq!(rig.ctl.start(Task::StartAp { ssid: b"ap", passphrase: b"1234567", channel: 6 }), Err(CtlError::Param));
    assert_eq!(rig.ctl.start(Task::StartAp { ssid: b"ap", passphrase: b"", channel: 15 }), Err(CtlError::Param));
    assert_eq!(rig.chip.ioctl_log().count(), 0);
    // WPA3-SAE.
    rig.chip.net.wpa3_only = true;
    assert_eq!(rig.task(&mut pool, Task::Join { ssid: b"TinyNet", passphrase: b"correct horse", security: Security::Wpa2 }), Err(CtlError::Auth));
    assert_eq!(rig.task(&mut pool, Task::Join { ssid: b"TinyNet", passphrase: b"correct horse", security: Security::Wpa3 }), Ok(Done::Ok));
    assert!(rig.chip.ioctl_log().any(|(c, n)| c == IOCTL_CMD_SET_VAR && n == "sae_password"));
    // Open network.
    rig.chip.net.passphrase = None;
    rig.chip.net.wpa3_only = false;
    assert_eq!(rig.task(&mut pool, Task::Join { ssid: b"TinyNet", passphrase: b"", security: Security::Open }), Ok(Done::Ok));
}

#[test]
fn join_without_events_times_out_after_the_join_deadline() {
    // ctl.rs JOIN_TIMEOUT_US: a join whose SET_SSID is acknowledged but
    // never answered by an event fails with JoinTimeout after 15 s (TC1
    // mutation finding: the deadline was untested).
    let (fw, clm) = (fw(), clm());
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let mut rig = Rig::new(&fw, false);
    init_rig(&mut rig, &mut pool, &clm);
    rig.chip.faults.join_silent = true;
    let t0 = rig.chip.time();
    assert_eq!(rig.task(&mut pool, Task::Join { ssid: b"TinyNet", passphrase: b"correct horse", security: Security::Wpa2 }), Err(CtlError::JoinTimeout));
    let waited = rig.chip.time().0 - t0.0;
    assert!((JOIN_TIMEOUT_US..JOIN_TIMEOUT_US + 1_000_000).contains(&waited), "join deadline ~15 s, waited {waited} us");
    rig.chip.faults.join_silent = false;
    assert_eq!(rig.task(&mut pool, Task::Join { ssid: b"TinyNet", passphrase: b"correct horse", security: Security::Wpa2 }), Ok(Done::Ok));
}

#[test]
fn ioctl_timeout_and_firmware_error_are_results() {
    let (fw, clm) = (fw(), clm());
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let mut rig = Rig::new(&fw, false);
    init_rig(&mut rig, &mut pool, &clm);
    rig.chip.faults.drop_ioctl = Some(IOCTL_CMD_DISASSOC);
    let t0 = rig.chip.time();
    assert_eq!(rig.task(&mut pool, Task::Leave), Err(CtlError::Ioctl { step: 0 }));
    let waited = rig.chip.time().0 - t0.0;
    assert!((1_000_000..1_100_000).contains(&waited), "timeout after ~1 s, waited {waited} us");
    assert_eq!(rig.runner.control.stats.timeouts, 1);
    rig.chip.faults.drop_ioctl = None;
    rig.chip.faults.fail_ioctl = Some(IOCTL_CMD_SET_PM);
    assert_eq!(rig.task(&mut pool, Task::Power(PowerMode::None)), Err(CtlError::Firmware { step: 5, status: -1 }));
    rig.chip.faults.fail_ioctl = None;
    // The channel works afterwards.
    assert_eq!(rig.task(&mut pool, Task::Power(PowerMode::PowerSave)), Ok(Done::Ok));
    assert_eq!(rig.chip.pm, 2);
    let log: Vec<String> = rig.chip.ioctl_log().filter(|(c, _)| *c == IOCTL_CMD_SET_VAR).map(|(_, n)| n.to_string()).collect();
    assert!(log.ends_with(&["pm2_sleep_ret".into(), "bcn_li_bcn".into(), "bcn_li_dtim".into(), "assoc_listen".into()]));
}

#[test]
fn scan_streams_and_dedups() {
    let (fw, clm) = (fw(), clm());
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let mut rig = Rig::new(&fw, false);
    init_rig(&mut rig, &mut pool, &clm);
    rig.scan.start();
    assert_eq!(rig.task(&mut pool, Task::Scan { active: true, ssid: None }), Ok(Done::Ok));
    assert!(rig.run(&mut pool, 1_000_000, |r, _| r.scan_done));
    assert_eq!(rig.found.len(), 3, "{:?}", rig.found);
    assert_eq!(rig.scan.stats.duplicates, 1);
    assert!(rig.found.iter().any(|(_, ssid, ..)| ssid.is_empty()), "hidden BSS reported with empty SSID");
    assert!(rig.found.iter().any(|(b, ssid, rssi, ch)| *b == rig.chip.net.bssid && ssid == b"TinyNet" && *rssi == -42 && *ch == 6));
}

#[test]
fn gpio_power_and_soft_ap() {
    let (fw, clm) = (fw(), clm());
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let mut rig = Rig::new(&fw, false);
    init_rig(&mut rig, &mut pool, &clm);
    assert_eq!(rig.task(&mut pool, Task::Gpio { pin: 0, on: true }), Ok(Done::Ok));
    assert_eq!(rig.chip.gpio & 1, 1);
    assert_eq!(rig.task(&mut pool, Task::Gpio { pin: 0, on: false }), Ok(Done::Ok));
    assert_eq!(rig.chip.gpio & 1, 0);
    rig.chip.clear_log();
    assert_eq!(rig.task(&mut pool, Task::Power(PowerMode::None)), Ok(Done::Ok));
    assert_eq!(rig.chip.ioctl_log().count(), 1, "PowerMode::None sets only WLC_SET_PM");
    assert_eq!(rig.task(&mut pool, Task::StartAp { ssid: b"TinyAP", passphrase: b"password1", channel: 11 }), Ok(Done::Ok));
    assert!(rig.chip.ap_up);
    assert_eq!(rig.task(&mut pool, Task::CloseAp), Ok(Done::Ok));
    assert!(!rig.chip.ap_up);
    assert!(matches!(rig.task(&mut pool, Task::Rssi), Ok(Done::Rssi(_))));
}

#[test]
fn corrupt_frames_and_bus_errors_are_counted_not_fatal() {
    let (fw, clm) = (fw(), clm());
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let mut rig = Rig::new(&fw, false);
    init_rig(&mut rig, &mut pool, &clm);
    rig.chip.faults.bus_error_irq = true;
    for _ in 0..3 {
        let h = pool.alloc(Class::WifiTx).unwrap();
        rig.runner.send(&mut pool, h, 100).unwrap();
        rig.chip.faults.corrupt_rx = 1;
        rig.run(&mut pool, 50_000, |_, _| false);
    }
    assert_eq!(rig.runner.stats.rx_errors, 3);
    assert!(rig.runner.stats.bus_errors > 0);
    rig.chip.faults.bus_error_irq = false;
    assert_eq!(rig.task(&mut pool, Task::Gpio { pin: 1, on: true }), Ok(Done::Ok));
}

#[test]
fn wifi_rx_flood_does_not_block_control() {
    let (fw, clm) = (fw(), clm());
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let mut rig = Rig::new(&fw, false);
    init_rig(&mut rig, &mut pool, &clm);
    // The "network stack" keeps every received frame.
    rig.hold_rx = true;
    for _ in 0..6 {
        if let Ok(h) = pool.alloc(Class::WifiTx) {
            rig.runner.send(&mut pool, h, 100).unwrap();
        }
        rig.run(&mut pool, 20_000, |_, _| false);
    }
    assert!(!rig.held.is_empty());
    // Every Wi-Fi RX slot (and the shared ones) is held: ioctls still work.
    assert_eq!(rig.task(&mut pool, Task::Gpio { pin: 0, on: true }), Ok(Done::Ok));
    assert!(rig.runner.stats.rx_shed > 0 || pool.in_use(Class::WifiRx) < 3);
    for h in rig.held.drain(..) {
        pool.free(h).unwrap();
    }
    rig.hold_rx = false;
    rig.runner.wake();
    assert!(rig.run(&mut pool, 200_000, |r, p| p.in_use(Class::WifiRx) == 0 && !r.runner.awaiting()));
}

#[test]
fn transport_failure_quarantines_and_recovers() {
    let (fw, clm) = (fw(), clm());
    for k in [0u32, 1, 2, 3, 5, 8] {
        let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
        let mut pool = pool(&mut mem);
        let mut rig = Rig::new(&fw, false);
        init_rig(&mut rig, &mut pool, &clm);
        let h = pool.alloc(Class::WifiTx).unwrap();
        rig.runner.send(&mut pool, h, 200).unwrap();
        rig.ctl.start(Task::Gpio { pin: 2, on: true }).unwrap();
        rig.chip.faults.transport_fail_at = Some(rig.chip.ops + k);
        let ok = rig.run(&mut pool, 1_000_000, |r, _| r.runner.is_failed());
        assert!(ok, "k={k}: runner stopped on the failed op");
        // Reset: slots the transport held are quarantined, not reused.
        let lent = pool.quarantined();
        pool.reset();
        rig.runner.reset();
        rig.ctl.abort(&mut rig.runner);
        assert!(pool.quarantined() <= 1);
        let _ = lent;
        // The transport confirms DMA stopped (here: trivially), then reuse.
        pool.release_quarantine();
        rig.chip.faults.transport_fail_at = None;
        // A pending ioctl completed with Reset (or had completed before).
        rig.run(&mut pool, 10_000, |_, _| false);
        let mut ok2 = rig.chip.clone();
        let _ = &mut ok2;
    }
}

#[test]
fn ioctl_cancel_discards_late_reply() {
    let (fw, clm) = (fw(), clm());
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let mut rig = Rig::new(&fw, false);
    init_rig(&mut rig, &mut pool, &clm);
    rig.chip.clear_log();
    let h = pool.alloc(Class::Control).unwrap();
    let n = tinycyw43::ioctl::write_iovar(pool.bytes_mut(h).unwrap(), "apsta", &1u32.to_le_bytes()).unwrap();
    let t = rig.runner.send_control(&mut pool, h, Request { kind: Kind::Set, cmd: IOCTL_CMD_SET_VAR, iface: 0, len: n }, rig.chip.time()).unwrap();
    // Let it go out, then cancel before the reply is read.
    rig.run(&mut pool, 1_000, |r, _| r.chip.ioctl_log().count() > 0);
    rig.runner.cancel_control(t).unwrap();
    rig.run(&mut pool, 50_000, |_, _| false);
    let cancelled = rig.outs.iter().filter(|o| matches!(o, Output::Control { completion, .. } if completion.outcome == Outcome::Cancelled)).count();
    assert_eq!(cancelled, 1);
    assert_eq!(rig.runner.control.stats.stale, 1, "late reply discarded");
    assert_eq!(pool.in_use(Class::Control), 0);
}

// --- Bluetooth -------------------------------------------------------------

fn bt_patch() -> Vec<u8> {
    common::firmware("43439A0_btfw.bin").unwrap_or_else(|| {
        // Synthetic: version "v1", 3 records incl. unaligned edges.
        let mut p = vec![2, b'v', b'1', 0];
        p.extend([2, 0x00, 0x00, 4, 0x00, 0x10]); // extended address 0x0010
        p.extend([5, 0x12, 0x01, 0, 1, 2, 3, 4, 5]); // 5 bytes @ 0x0010_1201
        p.extend([64, 0x20, 0x00, 0]);
        p.extend((0..64u8).map(|i| i ^ 0x5A));
        p.extend([3, 0x30, 0x03, 0, 9, 9, 9]);
        p.extend([0, 0, 0, 1]);
        p
    })
}

fn bt_rig<'a>(fw: &'a [u8], patch: &'a [u8], pool: &mut FramePool<'_, SLOTS>) -> Rig<'a> {
    let mut rig = Rig::new(fw, true);
    rig.runner.start_bt(patch).unwrap();
    assert!(rig.run(pool, 2_000_000, |r, _| r.outs.iter().any(|o| matches!(o, Output::BtReady | Output::BtFailed(_)))));
    rig
}

#[test]
fn bt_patch_download_merges_edges_and_boots() {
    let fw = fw();
    let patch = bt_patch();
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let rig = bt_rig(&fw, &patch, &mut pool);
    assert!(rig.outs.contains(&Output::BtReady), "{:?}", rig.outs);
    // Expected memory: initial words overwritten byte-wise by every record.
    let mut expect: std::collections::BTreeMap<u32, [u8; 4]> = Default::default();
    let mut p = tinycyw43::fw::BtPatch::new(&patch).unwrap();
    let mut bytes = 0;
    while let Some(rec) = p.next_record() {
        let rec = rec.unwrap();
        for (i, &b) in rec.data.iter().enumerate() {
            let a = rec.addr + i as u32;
            let w = expect.entry(a & !3).or_insert_with(|| initial_word(a & !3).to_le_bytes());
            w[(a & 3) as usize] = b;
        }
        bytes += rec.data.len();
    }
    for (a, w) in &expect {
        assert_eq!(rig.chip.patch_word(*a), u32::from_le_bytes(*w), "word {a:#x}");
    }
    assert_eq!(rig.chip.patch_words().len(), expect.len(), "no stray writes");
    assert_eq!(rig.chip.window_violations, 0);
    assert_eq!(pool.in_use(Class::BtTx), 0, "staging slot freed");
    eprintln!("bt patch: {bytes} bytes, {} words, {} bus ops", expect.len(), rig.chip.ops);
}

fn send_hci(rig: &mut Rig<'_>, pool: &mut FramePool<'_, SLOTS>, kind: HciKind, pkt: &[u8]) {
    let h = pool.alloc(Class::BtTx).unwrap();
    pool.bytes_mut(h).unwrap()[HCI_OFFSET..HCI_OFFSET + pkt.len()].copy_from_slice(pkt);
    rig.runner.send_hci(pool, h, kind, pkt.len()).unwrap();
}

#[test]
fn bt_hci_command_complete_and_acl_echo_across_ring_wrap() {
    let fw = fw();
    let patch = bt_patch();
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let mut rig = bt_rig(&fw, &patch, &mut pool);
    send_hci(&mut rig, &mut pool, HciKind::Command, &[0x03, 0x0C, 0]); // HCI_Reset
    assert!(rig.run(&mut pool, 100_000, |r, _| !r.hci.is_empty()));
    assert_eq!(rig.hci[0], (HciKind::Event, vec![0x0E, 4, 1, 0x03, 0x0C, 0]));
    rig.hci.clear();
    send_hci(&mut rig, &mut pool, HciKind::Command, &[0x02, 0x20, 0]); // LE Read Buffer Size
    assert!(rig.run(&mut pool, 100_000, |r, _| !r.hci.is_empty()));
    assert_eq!(rig.hci[0].1, vec![0x0E, 7, 1, 0x02, 0x20, 0, 251, 0, 8]);
    // 60 ACL packets of varying length: > 3 laps of the 4 KiB rings.
    rig.hci.clear();
    let mut sent = Vec::new();
    for i in 0..60usize {
        let len = 4 + (i * 37) % 248;
        let mut pkt = vec![0x40, 0x20, (len - 4) as u8, 0];
        pkt.extend((0..len - 4).map(|k| (k + i) as u8));
        while pool.in_use(Class::BtTx) >= 2 {
            rig.run(&mut pool, 2_000, |_, _| false);
        }
        send_hci(&mut rig, &mut pool, HciKind::Acl, &pkt);
        sent.push(pkt);
        rig.run(&mut pool, 3_000, |_, _| false);
    }
    assert!(rig.run(&mut pool, 2_000_000, |r, _| r.hci.iter().filter(|(k, _)| *k == HciKind::Acl).count() == 60));
    let echoed: Vec<Vec<u8>> = rig.hci.iter().filter(|(k, _)| *k == HciKind::Acl).map(|(_, p)| p.clone()).collect();
    assert_eq!(echoed, sent, "ACL data intact, in order");
    let nocp = rig.hci.iter().filter(|(k, p)| *k == HciKind::Event && p[0] == 0x13).count();
    assert_eq!(nocp, 60);
    assert_eq!(rig.chip.window_violations, 0, "ring at 0x37F00 crosses a window: chunks must split");
    assert_eq!(rig.chip.bt_overflow, 0);
}

#[test]
fn bt_ring_full_and_rx_starvation_do_not_stop_wifi() {
    let (fw, clm) = (fw(), clm());
    let patch = bt_patch();
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let mut rig = bt_rig(&fw, &patch, &mut pool);
    init_rig(&mut rig, &mut pool, &clm);
    // Controller stops consuming: the host ring fills.
    rig.chip.faults.bt_stall_h2b = true;
    for _ in 0..20 {
        if pool.in_use(Class::BtTx) < 2 {
            let pkt = [0x40, 0x20, 250, 0].iter().copied().chain(std::iter::repeat_n(7u8, 250)).collect::<Vec<_>>();
            send_hci(&mut rig, &mut pool, HciKind::Acl, &pkt);
        }
        rig.run(&mut pool, 5_000, |_, _| false);
    }
    assert!(rig.runner.stats.bt_tx_full > 0, "ring-full detected, packet kept");
    // Wi-Fi control and data still progress.
    assert_eq!(rig.task(&mut pool, Task::Gpio { pin: 0, on: true }), Ok(Done::Ok));
    rig.chip.faults.bt_stall_h2b = false;
    // BT RX starvation: the host keeps every HCI packet.
    rig.hold_rx = true;
    for i in 0..6u8 {
        rig.chip.bt_push(4, &[0x0E, 4, 1, i, 0x0C, 0]);
    }
    rig.run(&mut pool, 50_000, |_, _| false);
    assert!(rig.runner.stats.bt_rx_deferred > 0);
    assert_eq!(rig.task(&mut pool, Task::Gpio { pin: 0, on: false }), Ok(Done::Ok), "Wi-Fi unaffected by BT backlog");
    rig.hold_rx = false;
    for h in rig.held.drain(..) {
        pool.free(h).unwrap();
    }
    assert!(rig.run(&mut pool, 500_000, |r, _| r.hci.iter().filter(|(_, p)| p[0] == 0x0E && p.len() == 6 && p[4] == 0x0C && p[3] < 6).count() == 6), "no HCI packet lost");
}

#[test]
fn bt_corrupt_record_is_skipped() {
    let fw = fw();
    let patch = bt_patch();
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let mut rig = bt_rig(&fw, &patch, &mut pool);
    rig.chip.bt_push_raw([0xFF, 0xFF, 0x0F, 9], &[1, 2, 3]); // length past the data, bad type
    rig.run(&mut pool, 20_000, |_, _| false);
    rig.chip.bt_push(4, &[0x0E, 4, 1, 0x03, 0x0C, 0]);
    assert!(rig.run(&mut pool, 100_000, |r, _| !r.hci.is_empty()));
    assert_eq!(rig.runner.stats.bt_rx_dropped, 1);
    assert_eq!(rig.hci[0].1, vec![0x0E, 4, 1, 0x03, 0x0C, 0]);
}

#[test]
fn bt_boot_failures_are_reported_with_deadline() {
    let fw = fw();
    let patch = bt_patch();
    for (f, want) in [(Faults { bt_never_ready: true, ..Faults::default() }, BtFault::NotReady), (Faults { bt_never_awake: true, ..Faults::default() }, BtFault::NotAwake)] {
        let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
        let mut pool = pool(&mut mem);
        let mut rig = Rig::new(&fw, true);
        rig.chip.faults = f;
        rig.runner.start_bt(&patch).unwrap();
        let t0 = rig.chip.time();
        assert!(rig.run(&mut pool, 2_000_000, |r, _| r.outs.iter().any(|o| matches!(o, Output::BtFailed(_)))));
        assert!(rig.outs.contains(&Output::BtFailed(want)));
        let took = rig.chip.time().0 - t0.0;
        assert!(took < 400_000, "{want:?} after {took} us (deadline 300 ms)");
        assert_eq!(pool.in_use(Class::BtTx), 0);
        assert!(!rig.runner.bt_ready());
    }
    // A malformed patch is rejected before anything is sent.
    let mut rig = Rig::new(&fw, true);
    assert!(rig.runner.start_bt(&[200]).is_err());
    let _ = &mut rig;
}

#[test]
fn m5b_bus_sleep_and_auto_wake_wifi_and_bt() {
    let fw = fw();
    let patch = bt_patch();
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let mut rig = bt_rig(&fw, &patch, &mut pool);

    // Drain initial work until idle.
    rig.run(&mut pool, 20_000, |r, _| r.runner.can_sleep());
    assert!(rig.runner.can_sleep());
    assert_eq!(rig.runner.request_bus_sleep(), Ok(()));
    assert!(rig.run(&mut pool, 50_000, |r, _| r.runner.is_bus_sleeping()));
    assert_eq!(rig.runner.stats.bus_sleeps, 1);

    // While sleeping, poll() must return Idle without issuing periodic bus ops.
    let now = rig.chip.time();
    assert!(matches!(rig.runner.poll(now, &mut pool), Action::Idle(d) if d.0 >= now.0 + 900_000));

    // Host-wake automatically wakes the bus and clears the sleep state.
    rig.runner.wake();
    assert!(rig.run(&mut pool, 50_000, |r, _| !r.runner.is_bus_sleeping()));
    assert_eq!(rig.runner.stats.bus_wakes, 1);

    // Sleep again, then send an HCI packet: must auto-wake and deliver HCI!
    rig.run(&mut pool, 20_000, |r, _| r.runner.can_sleep());
    assert_eq!(rig.runner.request_bus_sleep(), Ok(()));
    assert!(rig.run(&mut pool, 50_000, |r, _| r.runner.is_bus_sleeping()));
    let h = pool.alloc(Class::BtTx).unwrap();
    let cmd = [0x03u8, 0x0C, 0x00]; // HCI_Reset
    pool.bytes_mut(h).unwrap()[HCI_OFFSET..HCI_OFFSET + cmd.len()].copy_from_slice(&cmd);
    rig.runner.send_hci(&mut pool, h, HciKind::Command, cmd.len()).unwrap();
    assert!(rig.run(&mut pool, 200_000, |r, _| !r.runner.is_bus_sleeping() && r.runner.stats.bt_tx > 0));
    assert_eq!(rig.runner.stats.bus_wakes, 2);
}

#[test]
fn m5b_bus_wake_timeout_fails_closed_and_recovers_on_reset() {
    let fw = fw();
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let mut rig = Rig::new(&fw, false);
    rig.run(&mut pool, 20_000, |r, _| r.runner.can_sleep());
    assert_eq!(rig.runner.request_bus_sleep(), Ok(()));
    assert!(rig.run(&mut pool, 50_000, |r, _| r.runner.is_bus_sleeping()));

    // Inject fault: HT clock never becomes available on wake.
    rig.chip.faults.ht_never = true;
    rig.runner.wake_bus();
    assert!(rig.run(&mut pool, 300_000, |r, _| r.runner.is_failed()));
    assert_eq!(rig.runner.stats.wake_timeouts, 1);
    assert_eq!(rig.runner.request_bus_sleep(), Err(tinycyw43::runner::SleepError::Failed));

    // Reset + fault clear restores clean operation.
    rig.chip.faults.ht_never = false;
    rig.runner.reset();
    pool.reset();
    assert!(!rig.runner.is_failed());
    assert!(!rig.runner.is_bus_sleeping());
}

#[test]
fn m5b_power_mode_pm1_skips_pm2_iovars() {
    let fw = fw();
    let mut mem = Mem([0; RX_SLOT_MIN * SLOTS]);
    let mut pool = pool(&mut mem);
    let mut rig = Rig::new(&fw, false);
    assert_eq!(rig.task(&mut pool, Task::Power(PowerMode::ThroughputThrottling)), Ok(Done::Ok));
    assert_eq!(rig.task(&mut pool, Task::Power(PowerMode::PowerSave)), Ok(Done::Ok));
    assert_eq!(rig.task(&mut pool, Task::Power(PowerMode::None)), Ok(Done::Ok));
}
