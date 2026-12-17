//! Wi-Fi control procedures (TC1): chip configuration, CLM, country, MAC,
//! scan, join (open / WPA2 / WPA3), leave, power save, GPIO and soft AP, as
//! table-driven sequences of ioctls over [`Runner`].
//!
//! The ioctl / iovar sequences, parameter layouts (`repr(C)` sizes) and
//! delays are those of Embassy `cyw43` 0.7.0 `control.rs` (MIT OR
//! Apache-2.0). Differences: every procedure validates its parameters and
//! returns an error instead of panicking (0.7.0 panics on a bad AP
//! passphrase and asserts on `clmload_status` and the MAC length), every
//! wait has a deadline (0.7.0 waits for the join result forever), and
//! request payloads are written straight into a control slot (0.7.0 builds
//! them in buffers inside its futures: 1,044 B for CLM, 256 B for scans).
//!
//! Protocol: [`Ctl::start`] a [`Task`], then call [`Ctl::poll`] in the
//! driver loop and pass it every [`Output::Control`] and [`Output::Event`]
//! through [`Ctl::on_output`] (which reports whether it consumed the
//! output; events are only observed, never consumed).

use crate::consts::*;
use crate::event::{Event, code, status};
use crate::fw::ClmLoad;
use crate::ioctl::{Kind, Outcome, Request, Ticket, write_iovar, write_iovar_get};
use crate::pool::{Class, FramePool, Handle};
use crate::runner::{Output, Runner, SendError};
use crate::sdpcm::CTRL_DATA_OFFSET;
use crate::time::Instant;

/// Network security for [`Task::Join`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Security {
    /// No security.
    Open,
    /// WPA2-PSK (AES).
    Wpa2,
    /// WPA3-SAE only.
    Wpa3,
    /// WPA2/WPA3 transition (SAE preferred).
    Wpa2Wpa3,
}

/// Power-save modes (Embassy `PowerManagementMode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerMode {
    /// Always on.
    None,
    /// Fast power save.
    Performance,
    /// Default power save.
    PowerSave,
    /// More aggressive.
    Aggressive,
    /// Maximum savings.
    SuperSave,
    /// PM1 throughput throttling.
    ThroughputThrottling,
}

impl PowerMode {
    /// (pm2_sleep_ret ms, bcn_li_bcn, bcn_li_dtim, assoc_listen, WLC_SET_PM).
    pub const fn params(self) -> (u32, u32, u32, u32, u32) {
        match self {
            PowerMode::SuperSave => (2000, 255, 255, 255, 2),
            PowerMode::Aggressive => (2000, 1, 1, 10, 2),
            PowerMode::PowerSave => (200, 1, 1, 10, 2),
            PowerMode::Performance => (20, 1, 1, 1, 2),
            PowerMode::ThroughputThrottling => (0, 0, 0, 0, 1),
            PowerMode::None => (0, 0, 0, 0, 0),
        }
    }
}

/// A control procedure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Task<'a> {
    /// Post-boot configuration: CLM upload, country, MAC, event mask, up.
    Init {
        /// The CLM blob (read in place).
        clm: &'a [u8],
        /// ISO country code (`XX` = worldwide).
        country: [u8; 2],
        /// Country revision (0 = default).
        rev: i32,
    },
    /// Associate to a network.
    Join {
        /// SSID (1..=32 bytes).
        ssid: &'a [u8],
        /// Passphrase (ignored for open networks): 8..=63 characters or 64
        /// hex digits for WPA2; 1..=128 bytes for SAE.
        passphrase: &'a [u8],
        /// Security.
        security: Security,
    },
    /// Disassociate.
    Leave,
    /// Start an escan; results arrive as ESCAN_RESULT events (see
    /// [`crate::scan::ScanStream`]).
    Scan {
        /// Active (probe requests) or passive.
        active: bool,
        /// Directed scan for this SSID (finds hidden networks).
        ssid: Option<&'a [u8]>,
    },
    /// Set the power-save mode.
    Power(PowerMode),
    /// Drive a chip GPIO (GPIO 0 is the Pico W LED).
    Gpio {
        /// GPIO number (0..=31).
        pin: u8,
        /// Level.
        on: bool,
    },
    /// Start a soft AP (open or WPA2).
    StartAp {
        /// SSID (1..=32 bytes).
        ssid: &'a [u8],
        /// Passphrase (8..=64) or empty for an open AP.
        passphrase: &'a [u8],
        /// Channel (1..=14).
        channel: u8,
    },
    /// Stop the soft AP.
    CloseAp,
    /// Read the RSSI of the current association.
    Rssi,
}

/// A procedure's result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Done {
    /// Finished.
    Ok,
    /// Init finished; the MAC address.
    Mac([u8; 6]),
    /// RSSI in dBm.
    Rssi(i32),
}

/// Why a procedure failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CtlError {
    /// Parameters out of range (checked before anything is sent).
    Param,
    /// Another procedure is running.
    Busy,
    /// An ioctl failed with this firmware status (index of the step).
    Firmware {
        /// Step index.
        step: u8,
        /// Firmware status.
        status: i32,
    },
    /// An ioctl timed out, was cancelled or the runner was reset.
    Ioctl {
        /// Step index.
        step: u8,
    },
    /// The CLM upload was rejected (`clmload_status` ≠ 0).
    Clm(u32),
    /// A reply was shorter than expected.
    Reply,
    /// Join: no network with this SSID.
    NotFound,
    /// Join: authentication / key exchange failed.
    Auth,
    /// Join failed with this SET_SSID status.
    JoinFailed(u32),
    /// Join: no result within the deadline.
    JoinTimeout,
}

/// What [`Ctl::poll`] reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CtlPoll {
    /// Nothing to do now (waiting for a reply or an event).
    Pending,
    /// Call again at this time.
    WaitUntil(Instant),
    /// No slot or the control channel is busy; call again later.
    Blocked,
    /// The procedure finished.
    Finished(Result<Done, CtlError>),
    /// No procedure running.
    Idle,
}

/// A value written as an ioctl / iovar payload.
#[derive(Clone, Copy, Debug)]
enum V {
    None,
    U32(u32),
    Pair(u32, u32),
    Country,
    EventMask,

    ApSsid,
    Pmk,
    Sae,
    Scan,
    PowerSleepRet,
    PowerBcn,
    PowerDtim,
    PowerAssoc,
    PowerPm,
    Gpio,
    JoinWsec,
    JoinAuth,
    JoinMfp,
    JoinWpaAuth,
}

#[derive(Clone, Copy, Debug)]
enum S {
    /// WLC_SET_* with a value (or none).
    Set(u32, V),
    /// WLC_GET_* returning `len` bytes.
    Get(u32, usize),
    /// Set iovar.
    Var(&'static str, V),
    /// Get iovar returning `len` bytes.
    GetVar(&'static str, usize),
    /// Wait.
    Delay(u16),
    /// Upload the CLM (several `clmload` requests).
    Clm,
    /// Issue SET_SSID and wait for the join result.
    Join,
    /// Skip the next `n` steps unless the security uses WPA/WPA2 PSK.
    IfWpa12(u8),
    /// Skip the next `n` steps unless the security uses SAE.
    IfWpa3(u8),
    /// Skip the next `n` steps unless the security is open.
    IfOpen(u8),
    /// Skip the next `n` steps for an open network / AP.
    IfSecure(u8),
    /// Skip the next `n` steps if the power mode is `None`.
    IfPowerSave(u8),
}

const INIT: &[S] = &[
    S::Clm,
    S::GetVar("clmload_status", 4),
    S::Var("bus:txglom", V::U32(0)),
    S::Var("apsta", V::U32(1)),
    S::GetVar("cur_etheraddr", 6),
    S::Var("country", V::Country),
    S::Delay(100),
    S::Set(IOCTL_CMD_SET_ANTDIV, V::U32(0)),
    S::Var("bus:txglom", V::U32(0)),
    S::Delay(100),
    S::Var("ampdu_ba_wsize", V::U32(8)),
    S::Delay(100),
    S::Var("ampdu_mpdu", V::U32(4)),
    S::Delay(100),
    S::Var("bsscfg:event_msgs", V::EventMask),
    S::Delay(100),
    S::Set(IOCTL_CMD_UP, V::None),
    S::Delay(100),
    S::Set(IOCTL_CMD_SET_GMODE, V::U32(1)),
    S::Set(IOCTL_CMD_SET_BAND, V::U32(0)),
    S::Delay(100),
];

const JOIN: &[S] = &[
    S::Var("ampdu_ba_wsize", V::U32(8)),
    S::IfOpen(5),
    S::Set(IOCTL_CMD_SET_WSEC, V::U32(0)),
    S::Var("bsscfg:sup_wpa", V::Pair(0, 0)),
    S::Set(IOCTL_CMD_SET_INFRA, V::U32(1)),
    S::Set(IOCTL_CMD_SET_AUTH, V::U32(AUTH_OPEN)),
    S::Set(IOCTL_CMD_SET_WPA_AUTH, V::U32(WPA_AUTH_DISABLED)),
    S::IfSecure(15),
    S::Set(IOCTL_CMD_SET_WSEC, V::JoinWsec),
    S::Var("bsscfg:sup_wpa", V::Pair(0, 1)),
    S::Var("bsscfg:sup_wpa2_eapver", V::Pair(0, 0xFFFF_FFFF)),
    S::Var("bsscfg:sup_wpa_tmo", V::Pair(0, 2500)),
    S::Delay(100),
    S::IfWpa12(2),
    S::Delay(3),
    S::Set(IOCTL_CMD_SET_WSEC_PMK, V::Pmk),
    S::IfWpa3(2),
    S::Delay(3),
    S::Var("sae_password", V::Sae),
    S::Set(IOCTL_CMD_SET_INFRA, V::U32(1)),
    S::Set(IOCTL_CMD_SET_AUTH, V::JoinAuth),
    S::Var("mfp", V::JoinMfp),
    S::Set(IOCTL_CMD_SET_WPA_AUTH, V::JoinWpaAuth),
    S::Join,
];

const LEAVE: &[S] = &[S::Set(IOCTL_CMD_DISASSOC, V::None)];
const SCAN: &[S] = &[S::Var("escan", V::Scan)];
const POWER: &[S] = &[
    S::IfPowerSave(4),
    S::Var("pm2_sleep_ret", V::PowerSleepRet),
    S::Var("bcn_li_bcn", V::PowerBcn),
    S::Var("bcn_li_dtim", V::PowerDtim),
    S::Var("assoc_listen", V::PowerAssoc),
    S::Set(IOCTL_CMD_SET_PM, V::PowerPm),
];
const GPIO: &[S] = &[S::Var("gpioout", V::Gpio)];
const START_AP: &[S] = &[
    S::Set(IOCTL_CMD_DOWN, V::None),
    S::Var("apsta", V::U32(0)),
    S::Set(IOCTL_CMD_UP, V::None),
    S::Set(IOCTL_CMD_SET_AUTH, V::U32(AUTH_OPEN)),
    S::Set(IOCTL_CMD_SET_AP, V::U32(1)),
    S::Var("bsscfg:ssid", V::ApSsid),
    S::Set(IOCTL_CMD_SET_CHANNEL, V::JoinWsec), // channel, see `value`
    S::Var("bsscfg:wsec", V::JoinAuth),         // (0, security), see `value`
    S::IfSecure(3),
    S::Var("bsscfg:wpa_auth", V::Pair(0, 0x0084)),
    S::Delay(100),
    S::Set(IOCTL_CMD_SET_WSEC_PMK, V::Pmk),
    S::Var("2g_mrate", V::U32(11_000_000 / 500_000)),
    S::Var("bss", V::Pair(0, 1)),
];
const CLOSE_AP: &[S] = &[
    S::Var("bss", V::Pair(0, 0)),
    S::Set(IOCTL_CMD_SET_AP, V::U32(0)),
    S::Set(IOCTL_CMD_DOWN, V::None),
    S::Var("apsta", V::U32(1)),
    S::Set(IOCTL_CMD_UP, V::None),
];
const RSSI: &[S] = &[S::Get(IOCTL_CMD_GET_RSSI, 4)];

/// Event codes disabled in the event mask (Embassy: RADIO, IF,
/// PROBREQ_MSG, PROBREQ_MSG_RX, PROBRESP_MSG, ROAM).
const MASKED_EVENTS: [u8; 6] = [40, 54, 44, 137, 71, 19];

/// Join result deadline (cyw43 0.7.0 has none).
pub const JOIN_TIMEOUT_US: u64 = 15_000_000;

/// CLM chunk size: fits a 1,564-byte slot (cyw43 0.7.0: 1,024).
pub const CLM_CHUNK: usize = 1024;

#[derive(Clone, Copy, Debug)]
enum Wait {
    None,
    Reply(Ticket),
    Until(Instant),
    Join(Instant),
}

/// The procedure engine (≈ 80 B; holds no buffers).
#[derive(Clone, Copy, Debug)]
pub struct Ctl<'a> {
    task: Option<Task<'a>>,
    pc: u8,
    wait: Wait,
    clm: Option<ClmLoad>,
    mac: [u8; 6],
    rssi: i32,
    join: Option<Result<(), CtlError>>,
    result: Option<Result<Done, CtlError>>,
}

impl Default for Ctl<'_> {
    fn default() -> Self {
        Self::new()
    }
}

fn steps(t: &Task<'_>) -> &'static [S] {
    match t {
        Task::Init { .. } => INIT,
        Task::Join { .. } => JOIN,
        Task::Leave => LEAVE,
        Task::Scan { .. } => SCAN,
        Task::Power(_) => POWER,
        Task::Gpio { .. } => GPIO,
        Task::StartAp { .. } => START_AP,
        Task::CloseAp => CLOSE_AP,
        Task::Rssi => RSSI,
    }
}

fn valid(t: &Task<'_>) -> bool {
    match *t {
        Task::Init { clm, country, .. } => !clm.is_empty() && country.iter().all(|c| c.is_ascii_uppercase()),
        Task::Join { ssid, passphrase, security } => {
            let ssid_ok = !ssid.is_empty() && ssid.len() <= 32;
            let pass_ok = match security {
                Security::Open => true,
                Security::Wpa2 | Security::Wpa2Wpa3 => {
                    (MIN_PSK_LEN..MAX_PSK_LEN).contains(&passphrase.len())
                        || (passphrase.len() == MAX_PSK_LEN && passphrase.iter().all(u8::is_ascii_hexdigit))
                }
                Security::Wpa3 => !passphrase.is_empty() && passphrase.len() <= 128,
            };
            ssid_ok && pass_ok
        }
        Task::Scan { ssid, .. } => ssid.is_none_or(|s| s.len() <= 32),
        Task::Gpio { pin, .. } => pin < 32,
        Task::StartAp { ssid, passphrase, channel } => {
            let pass_ok = passphrase.is_empty()
                || (MIN_PSK_LEN..MAX_PSK_LEN).contains(&passphrase.len())
                || (passphrase.len() == MAX_PSK_LEN && passphrase.iter().all(u8::is_ascii_hexdigit));
            !ssid.is_empty() && ssid.len() <= 32 && (1..=14).contains(&channel) && pass_ok
        }
        Task::Leave | Task::Power(_) | Task::CloseAp | Task::Rssi => true,
    }
}

fn put(dst: &mut [u8], off: usize, src: &[u8]) -> Option<()> {
    dst.get_mut(off..off.checked_add(src.len())?)?.copy_from_slice(src);
    Some(())
}

impl<'a> Ctl<'a> {
    /// An idle engine.
    pub const fn new() -> Self {
        Self { task: None, pc: 0, wait: Wait::None, clm: None, mac: [0; 6], rssi: 0, join: None, result: None }
    }

    /// Whether a procedure is running.
    pub fn busy(&self) -> bool {
        self.task.is_some()
    }

    /// The MAC address read by [`Task::Init`].
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Starts a procedure after validating its parameters.
    pub fn start(&mut self, task: Task<'a>) -> Result<(), CtlError> {
        if self.task.is_some() {
            return Err(CtlError::Busy);
        }
        if !valid(&task) {
            return Err(CtlError::Param);
        }
        *self = Self { mac: self.mac, ..Self::new() };
        self.task = Some(task);
        Ok(())
    }

    /// Abandons the running procedure (its pending ioctl is cancelled).
    pub fn abort(&mut self, runner: &mut Runner<'_>) {
        if let Wait::Reply(t) = self.wait {
            let _ = runner.cancel_control(t);
        }
        self.task = None;
        self.wait = Wait::None;
    }

    fn finish(&mut self, r: Result<Done, CtlError>) -> CtlPoll {
        self.task = None;
        self.wait = Wait::None;
        CtlPoll::Finished(r)
    }

    /// Advances the procedure: submits the next ioctl or reports a result.
    pub fn poll<const N: usize>(&mut self, now: Instant, runner: &mut Runner<'_>, pool: &mut FramePool<'_, N>) -> CtlPoll {
        let Some(task) = self.task else {
            return CtlPoll::Idle;
        };
        if let Some(r) = self.result.take() {
            return self.finish(r);
        }
        for _ in 0..32 {
            match self.wait {
                Wait::Reply(_) => return CtlPoll::Pending,
                Wait::Until(t) => {
                    if !now.reached(t) {
                        return CtlPoll::WaitUntil(t);
                    }
                    self.wait = Wait::None;
                }
                Wait::Join(mut t) => {
                    if t.0 == u64::MAX {
                        // Armed by the SET_SSID acknowledgement.
                        t = now.after_us(JOIN_TIMEOUT_US);
                        self.wait = Wait::Join(t);
                    }
                    if let Some(r) = self.join.take() {
                        self.wait = Wait::None;
                        return self.finish(r.map(|()| Done::Ok));
                    }
                    if now.reached(t) {
                        return self.finish(Err(CtlError::JoinTimeout));
                    }
                    return CtlPoll::WaitUntil(t);
                }
                Wait::None => {}
            }
            let list = steps(&task);
            let Some(&step) = list.get(self.pc as usize) else {
                let done = match task {
                    Task::Init { .. } => Done::Mac(self.mac),
                    Task::Rssi => Done::Rssi(self.rssi),
                    _ => Done::Ok,
                };
                return self.finish(Ok(done));
            };
            let skip = |n: u8, cond: bool| if cond { 1 } else { 1 + n };
            let sec = match task {
                Task::Join { security, .. } => security,
                Task::StartAp { passphrase, .. } if !passphrase.is_empty() => Security::Wpa2,
                _ => Security::Open,
            };
            let adv = match step {
                S::Delay(ms) => {
                    self.wait = Wait::Until(now.after_ms(ms as u64));
                    1
                }
                S::IfOpen(n) => skip(n, sec == Security::Open),
                S::IfSecure(n) => skip(n, sec != Security::Open),
                S::IfWpa12(n) => skip(n, matches!(sec, Security::Wpa2 | Security::Wpa2Wpa3)),
                S::IfWpa3(n) => skip(n, matches!(sec, Security::Wpa3 | Security::Wpa2Wpa3)),
                S::IfPowerSave(n) => skip(n, matches!(task, Task::Power(m) if m.params().4 == 2)),
                _ => match self.submit(step, &task, now, runner, pool) {
                    Ok(Some(t)) => {
                        self.wait = Wait::Reply(t);
                        // `pc` advances when the reply arrives.
                        return CtlPoll::Pending;
                    }
                    Ok(None) => 1,
                    Err(SendError::TooLong) => {
                        let r = self.result.take().unwrap_or(Err(CtlError::Param));
                        return self.finish(r);
                    }
                    Err(SendError::Full | SendError::Control(_)) => return CtlPoll::Blocked,
                    Err(_) => return CtlPoll::Blocked,
                },
            };
            self.pc = self.pc.saturating_add(adv);
        }
        CtlPoll::Pending
    }

    /// Writes and queues one ioctl. `Ok(None)`: nothing to send (CLM done).
    fn submit<const N: usize>(&mut self, step: S, task: &Task<'a>, now: Instant, runner: &mut Runner<'_>, pool: &mut FramePool<'_, N>) -> Result<Option<Ticket>, SendError> {
        let slot = pool.alloc(Class::Control).map_err(|_| SendError::Full)?;
        let saved_clm = self.clm;
        let written = pool.bytes_mut(slot).ok().and_then(|b| self.write(step, task, b));
        let (req, more) = match written {
            Some(Some(x)) => x,
            Some(None) => {
                let _ = pool.free(slot);
                return Ok(None);
            }
            None => {
                self.clm = saved_clm;
                let _ = pool.free(slot);
                self.result = Some(Err(CtlError::Param));
                return Err(SendError::TooLong);
            }
        };
        let _ = more;
        match runner.send_control(pool, slot, req, now) {
            Ok(t) => Ok(Some(t)),
            Err(e) => {
                self.clm = saved_clm;
                let _ = pool.free(slot);
                Err(e)
            }
        }
    }

    /// Encodes a step into a control slot. `Some(None)`: step has nothing
    /// to send. `None`: does not fit.
    fn write(&mut self, step: S, task: &Task<'a>, b: &mut [u8]) -> Option<Option<(Request, bool)>> {
        let set = |cmd: u32, len: usize| Request { kind: Kind::Set, cmd, iface: 0, len };
        let get = |cmd: u32, len: usize| Request { kind: Kind::Get, cmd, iface: 0, len };
        Some(Some(match step {
            S::Set(cmd, v) => {
                let mut tmp = [0u8; 132];
                let n = self.value(v, task, &mut tmp)?;
                put(b, CTRL_DATA_OFFSET, tmp.get(..n)?)?;
                (set(cmd, n), false)
            }
            S::Get(cmd, len) => {
                b.get_mut(CTRL_DATA_OFFSET..CTRL_DATA_OFFSET + len)?.fill(0);
                (get(cmd, len), false)
            }
            S::Var(name, v) => {
                let mut tmp = [0u8; 132];
                let n = self.value(v, task, &mut tmp)?;
                let len = write_iovar(b, name, tmp.get(..n)?)?;
                (set(IOCTL_CMD_SET_VAR, len), false)
            }
            S::GetVar(name, len) => {
                let n = write_iovar_get(b, name, len)?;
                (get(IOCTL_CMD_GET_VAR, n), false)
            }
            S::Clm => {
                let Task::Init { clm, .. } = *task else { return Some(None) };
                let loader = self.clm.get_or_insert_with(|| ClmLoad::new(CLM_CHUNK));
                match loader.next_request(b, clm) {
                    Some(len) => (set(IOCTL_CMD_SET_VAR, len), !loader.done(clm)),
                    None if loader.done(clm) => return Some(None),
                    None => return None,
                }
            }
            S::Join => {
                let Task::Join { ssid, .. } = *task else { return Some(None) };
                let d = b.get_mut(CTRL_DATA_OFFSET..CTRL_DATA_OFFSET + 36)?;
                d.fill(0);
                put(d, 0, &(ssid.len() as u32).to_le_bytes())?;
                put(d, 4, ssid)?;
                (set(IOCTL_CMD_SET_SSID, 36), false)
            }
            S::Delay(_) | S::IfOpen(_) | S::IfSecure(_) | S::IfWpa12(_) | S::IfWpa3(_) | S::IfPowerSave(_) => return Some(None),
        }))
    }

    /// Encodes a value; returns its length.
    fn value(&self, v: V, task: &Task<'a>, d: &mut [u8]) -> Option<usize> {
        let u = |d: &mut [u8], x: u32| put(d, 0, &x.to_le_bytes()).map(|()| 4);
        let pair = |d: &mut [u8], a: u32, x: u32| {
            put(d, 0, &a.to_le_bytes())?;
            put(d, 4, &x.to_le_bytes())?;
            Some(8)
        };
        let power = match *task {
            Task::Power(m) => m.params(),
            _ => (0, 0, 0, 0, 0),
        };
        let (sec, pass) = match *task {
            Task::Join { security, passphrase, .. } => (security, passphrase),
            Task::StartAp { passphrase, .. } if !passphrase.is_empty() => (Security::Wpa2, passphrase),
            _ => (Security::Open, &[][..]),
        };
        // (wpa12, wpa3, auth, mfp, wpa_auth) as in cyw43 0.7.0 `join`.
        let (auth, mfp, wpa_auth) = match sec {
            Security::Open => (AUTH_OPEN, MFP_NONE, WPA_AUTH_DISABLED),
            Security::Wpa2 => (AUTH_OPEN, MFP_CAPABLE, WPA_AUTH_WPA2_PSK),
            Security::Wpa3 => (AUTH_SAE, MFP_REQUIRED, WPA_AUTH_WPA3_SAE_PSK),
            Security::Wpa2Wpa3 => (AUTH_SAE, MFP_CAPABLE, WPA_AUTH_WPA3_SAE_PSK),
        };
        match v {
            V::None => Some(0),
            V::U32(x) => u(d, x),
            V::Pair(a, x) => pair(d, a, x),
            V::Country => {
                let Task::Init { country, rev, .. } = *task else { return None };
                d.get_mut(..12)?.fill(0);
                put(d, 0, &country)?;
                put(d, 4, &(if rev == 0 { -1i32 } else { rev }).to_le_bytes())?;
                put(d, 8, &country)?;
                Some(12)
            }
            V::EventMask => {
                d.get_mut(..28)?.fill(0xFF);
                put(d, 0, &0u32.to_le_bytes())?;
                for e in MASKED_EVENTS {
                    let byte = d.get_mut(4 + e as usize / 8)?;
                    *byte &= !(1 << (e % 8));
                }
                Some(28)
            }
            V::ApSsid => {
                let (ssid, off) = match *task {
                    Task::Join { ssid, .. } => (ssid, 0),
                    Task::StartAp { ssid, .. } => (ssid, 4),
                    _ => return None,
                };
                d.get_mut(..36 + off)?.fill(0);
                put(d, off, &(ssid.len() as u32).to_le_bytes())?;
                put(d, off + 4, ssid)?;
                Some(36 + off)
            }
            V::Pmk => {
                // PassphraseInfo { len: u16, flags: u16 (1 = passphrase), [u8; 64] }.
                d.get_mut(..68)?.fill(0);
                put(d, 0, &(pass.len() as u16).to_le_bytes())?;
                let flags: u16 = if pass.len() < MAX_PSK_LEN { 1 } else { 0 };
                put(d, 2, &flags.to_le_bytes())?;
                put(d, 4, pass.get(..pass.len().min(64))?)?;
                Some(68)
            }
            V::Sae => {
                // SaePassphraseInfo { len: u16, [u8; 128] }.
                d.get_mut(..130)?.fill(0);
                put(d, 0, &(pass.len() as u16).to_le_bytes())?;
                put(d, 2, pass.get(..pass.len().min(128))?)?;
                Some(130)
            }
            V::Scan => {
                // ScanParams (repr(C), 76 bytes).
                let Task::Scan { active, ssid } = *task else { return None };
                d.get_mut(..76)?.fill(0);
                put(d, 0, &1u32.to_le_bytes())?; // version
                put(d, 4, &1u16.to_le_bytes())?; // action: start
                put(d, 6, &1u16.to_le_bytes())?; // sync_id
                let s = ssid.unwrap_or(&[]);
                put(d, 8, &(s.len() as u32).to_le_bytes())?;
                put(d, 12, s)?;
                put(d, 44, &[0xFF; 6])?; // any BSSID
                *d.get_mut(50)? = 2; // bss_type: any
                *d.get_mut(51)? = if active { 0 } else { 1 };
                put(d, 52, &u32::MAX.to_le_bytes())?; // nprobes: default
                put(d, 56, &u32::MAX.to_le_bytes())?; // active_time
                put(d, 60, &u32::MAX.to_le_bytes())?; // passive_time
                put(d, 64, &u32::MAX.to_le_bytes())?; // home_time
                Some(76)
            }
            V::PowerSleepRet => u(d, power.0),
            V::PowerBcn => u(d, power.1),
            V::PowerDtim => u(d, power.2),
            V::PowerAssoc => u(d, power.3),
            V::PowerPm => u(d, power.4),
            V::Gpio => {
                let Task::Gpio { pin, on } = *task else { return None };
                let m = 1u32 << (pin & 31);
                pair(d, m, if on { m } else { 0 })
            }
            V::JoinWsec => match *task {
                Task::StartAp { channel, .. } => u(d, channel as u32),
                _ => u(d, if sec == Security::Open { 0 } else { WSEC_AES }),
            },
            V::JoinAuth => match *task {
                // bsscfg:wsec (0, security): WPA2_AES_PSK = 0x0040_0004 & 0xFF.
                Task::StartAp { passphrase, .. } => pair(d, 0, if passphrase.is_empty() { 0 } else { WSEC_AES }),
                _ => u(d, auth),
            },
            V::JoinMfp => u(d, mfp),
            V::JoinWpaAuth => u(d, wpa_auth),
        }
    }

    /// Feeds a runner output. Returns `true` if the output was this
    /// procedure's ioctl completion (the reply slot has been freed). Events
    /// are observed (join result) but never consumed.
    pub fn on_output<const N: usize>(&mut self, out: &Output, pool: &mut FramePool<'_, N>) -> bool {
        match out {
            Output::Control { completion, reply } => {
                let Wait::Reply(t) = self.wait else { return false };
                if completion.ticket != t {
                    return false;
                }
                let step = self.pc;
                self.wait = Wait::None;
                let data = |h: &Option<Handle>, r: &core::ops::Range<usize>, pool: &FramePool<'_, N>| -> Option<[u8; 8]> {
                    let b = pool.bytes((*h)?).ok()?.get(r.clone())?;
                    let mut x = [0u8; 8];
                    let n = b.len().min(8);
                    x.get_mut(..n)?.copy_from_slice(b.get(..n)?);
                    Some(x)
                };
                let res = match &completion.outcome {
                    Outcome::Ok(r) => {
                        let d = data(reply, r, pool);
                        let len = r.len();
                        self.on_reply(d, len)
                    }
                    Outcome::Firmware(s) => Err(CtlError::Firmware { step, status: *s }),
                    _ => Err(CtlError::Ioctl { step }),
                };
                if let Some(h) = reply {
                    let _ = pool.free(*h);
                }
                if let Err(e) = res {
                    self.result = Some(Err(e));
                }
                true
            }
            Output::Event { event, .. } => {
                self.on_event(event);
                false
            }
            _ => false,
        }
    }

    fn on_reply(&mut self, d: Option<[u8; 8]>, len: usize) -> Result<(), CtlError> {
        let Some(task) = self.task else { return Ok(()) };
        let step = steps(&task).get(self.pc as usize).copied();
        match step {
            Some(S::GetVar("clmload_status", _)) => {
                if len < 4 {
                    return Err(CtlError::Reply);
                }
                let v = d.map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])).ok_or(CtlError::Reply)?;
                if v != 0 {
                    return Err(CtlError::Clm(v));
                }
            }
            Some(S::GetVar("cur_etheraddr", _)) => {
                if len < 6 {
                    return Err(CtlError::Reply);
                }
                let x = d.ok_or(CtlError::Reply)?;
                self.mac.copy_from_slice(&x[..6]);
            }
            Some(S::Get(IOCTL_CMD_GET_RSSI, _)) => {
                if len < 4 {
                    return Err(CtlError::Reply);
                }
                let x = d.ok_or(CtlError::Reply)?;
                self.rssi = i32::from_le_bytes([x[0], x[1], x[2], x[3]]);
            }
            Some(S::Clm) => {
                // Stay on the CLM step until every chunk is acknowledged.
                if let (Task::Init { clm, .. }, Some(l)) = (task, self.clm)
                    && !l.done(clm) {
                        return Ok(());
                    }
            }
            Some(S::Join) => {
                // SET_SSID acknowledged: wait for the join events.
                self.pc = self.pc.saturating_add(1);
                self.wait = Wait::Join(Instant(u64::MAX));
                self.join = None;
                return Ok(());
            }
            _ => {}
        }
        self.pc = self.pc.saturating_add(1);
        Ok(())
    }

    /// Join progress, as in cyw43 0.7.0 `wait_for_join`.
    fn on_event(&mut self, ev: &Event) {
        let Some(Task::Join { security, .. }) = self.task else { return };
        if !matches!(self.wait, Wait::Join(_)) || self.join.is_some() {
            return;
        }
        let secure = security != Security::Open;
        let r = match (ev.code, ev.status, secure) {
            (code::SET_SSID, status::SUCCESS, false) => Some(Ok(())),
            (code::SET_SSID, status::NO_NETWORKS, _) => Some(Err(CtlError::NotFound)),
            (code::SET_SSID, s, _) if s != status::SUCCESS => Some(Err(CtlError::JoinFailed(s))),
            (code::PSK_SUP, status::ABORT, true) => None,
            (code::PSK_SUP, status::UNSOLICITED, true) if ev.flags == 0 && ev.reason == 0 => Some(Ok(())),
            (code::PSK_SUP, status::UNSOLICITED, true) if ev.reason == 14 => None,
            (code::PSK_SUP, _, true) | (code::AUTH, status::FAIL, true) => Some(Err(CtlError::Auth)),
            _ => None,
        };
        if r.is_some() {
            self.join = r;
        }
    }

}
