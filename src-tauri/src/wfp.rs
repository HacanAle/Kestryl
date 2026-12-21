//! The Windows Filtering Platform (WFP), the layer Windows Firewall itself is built on, for
//! the two modes plain firewall rules cannot express:
//!
//! - **Only one program online** (Blocking tab, Advanced view): every other program is cut off
//!   for a while. A Windows Firewall block rule always wins over an allow rule, so "block
//!   everything except X" is impossible with rules; in WFP it is a block filter plus a few
//!   permit filters of a higher weight in Kestryl's own sublayer.
//! - **Ask before connecting** (Settings): programs Kestryl has not seen online before are
//!   held back until you allow them.
//! - **Cut off** (top bar): every program is cut off until you restore it. Earlier versions
//!   set Windows Firewall's default outbound action to Block instead, which outlived Kestryl
//!   and every restart, leaving PCs offline with nothing on screen saying why.
//!
//! Kestryl opens a *dynamic* WFP session: Windows deletes every filter of it the moment
//! Kestryl exits or crashes, so the PC can never be left offline by Kestryl. A block in any
//! sublayer wins over a permit in another one (Windows Firewall's allow rules included);
//! Windows Firewall's own block rules still apply to the programs Kestryl lets through.
//!
//! Blocked attempts are reported by WFP's own "net events" (classify drop), so Kestryl knows
//! which program was held back without a driver.

use crate::util::*;
use std::sync::mpsc::Sender;
use std::sync::Mutex;

/// What the filters should do.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum Plan {
    #[default]
    Off,
    /// Only these programs (and the folders in `dirs`, with everything under them) may use the
    /// network; Windows' name lookups, DHCP, its internet check and the PC talking to itself
    /// keep working.
    Only { apps: Vec<String>, dirs: Vec<String> },
    /// Programs in `apps`, everything in the Windows folder and Windows itself may connect;
    /// any other program is held back (and reported, so Kestryl can ask).
    Allow { apps: Vec<String> },
    /// "Cut off": no program may use the network (Kestryl itself, name lookups, DHCP, the
    /// PC talking to itself and Windows' internet check aside). Like every plan it ends when
    /// Kestryl exits, crashes or the PC restarts, so it can never leave the PC offline.
    Cut,
}

/// A connection attempt one of Kestryl's block filters stopped.
#[derive(Clone, Debug)]
pub struct Blocked {
    /// Program path as WFP reports it ("\device\harddiskvolume3\...\app.exe"), lower case.
    pub app: String,
    pub remote: String,
    pub port: u16,
    pub inbound: bool,
}

/// Where blocked attempts go (set by `subscribe`).
static DROPS: Mutex<Option<Sender<Blocked>>> = Mutex::new(None);
/// Ids of Kestryl's block filters (net events for other filters are ignored).
static BLOCK_IDS: Mutex<Vec<u64>> = Mutex::new(Vec::new());

#[cfg(windows)]
mod imp {
    use super::*;
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

    /// Kestryl's sublayer (fixed, so a second copy of Kestryl finds the same one).
    const SUBLAYER: GUID = GUID::from_u128(0x6b1f3c52_8a8e_4f53_9d3a_4b6f0e5a2c71);
    const RPC_C_AUTHN_WINNT: u32 = 10;
    const PERMIT_W: u8 = 12;
    const BLOCK_W: u8 = 2;

    struct H(HANDLE);
    // The engine handle is only used under the GUARD lock.
    unsafe impl Send for H {}

    pub struct Wfp {
        engine: H,
        filters: Vec<u64>,
        events: Option<H>,
        pub plan: Plan,
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn err(what: &str, code: u32) -> String {
        match code {
            0x8007_0005 | 5 => format!("{what}: access denied (needs administrator rights)"),
            _ => format!("{what} failed (0x{code:08X})"),
        }
    }

    /// The app id WFP uses for a program file: its device path in UTF-16, lower case, with the
    /// terminating zero ("\device\harddiskvolume3\windows\explorer.exe").
    pub(super) fn app_id(path: &str) -> Result<Vec<u8>, String> {
        let w = wide(path);
        let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let rc = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(w.as_ptr()), &mut blob) };
        if rc != 0 || blob.is_null() {
            return Err(err(&format!("Reading {path}"), rc));
        }
        let v = unsafe { std::slice::from_raw_parts((*blob).data, (*blob).size as usize).to_vec() };
        unsafe { FwpmFreeMemory0(&mut blob as *mut _ as *mut *mut core::ffi::c_void) };
        Ok(v)
    }

    /// Programs in a folder, one by one (WFP has no folder match: its "prefix" match type
    /// tests the end of a value): .exe files, `depth` folders deep, at most `max`.
    fn exes_in(dir: &std::path::Path, depth: u8, max: usize, out: &mut Vec<String>) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            if out.len() >= max {
                return;
            }
            let p = e.path();
            match e.file_type() {
                Ok(t) if t.is_dir() && depth > 0 => exes_in(&p, depth - 1, max, out),
                Ok(t) if t.is_file() && p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe")) => out.push(p.display().to_string()),
                _ => {}
            }
        }
    }

    /// The app id Windows gives traffic of the kernel itself (file sharing, ...).
    fn system_id() -> Vec<u8> {
        "System\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    /// Service SIDs (the same on every PC: derived from the service name) of the services that
    /// run Windows' "is there internet?" check (NCSI): the Network List Service, and on older
    /// Windows Network Location Awareness. If they cannot reach www.msftconnecttest.com while
    /// one program is online, Windows marks the network "No internet" and keeps saying so for
    /// a while after it ends, and apps that ask Windows wait to reconnect.
    const NCSI_SIDS: [&str; 2] = [
        "S-1-5-80-3635958274-2059881490-2225992882-984577281-633327304",  // NT SERVICE\netprofm
        "S-1-5-80-3141615172-2057878085-1754447212-2405740020-3916490453", // NT SERVICE\NlaSvc
    ];

    /// A self-relative security descriptor allowing `sids`: the value of an ALE user id
    /// condition, which matches traffic whose process token holds one of them (as Windows
    /// Firewall's per-service rules do).
    pub(super) fn sids_sd(sids: &[&str]) -> Result<Vec<u8>, String> {
        use windows::Win32::Foundation::{LocalFree, HLOCAL};
        use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
        use windows::Win32::Security::PSECURITY_DESCRIPTOR;
        let sddl = format!("O:LSD:{}", sids.iter().map(|s| format!("(A;;CC;;;{s})")).collect::<String>());
        let w = wide(&sddl);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let mut n = 0u32;
        unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(w.as_ptr()), SDDL_REVISION_1, &mut sd, Some(&mut n)) }
            .map_err(|e| format!("Building the service condition: {e}"))?;
        let v = unsafe { std::slice::from_raw_parts(sd.0 as *const u8, n as usize).to_vec() };
        unsafe { LocalFree(Some(HLOCAL(sd.0))) };
        Ok(v)
    }

    enum Cond {
        App(Vec<u8>),
        /// Programs whose token holds one of the SIDs in this security descriptor (services).
        User(Vec<u8>),
        Loopback,
        Port(u16),
        Proto(u8),
    }

    pub(super) struct Spec {
        layer: GUID,
        permit: bool,
        conds: Vec<Cond>,
        name: &'static str,
    }

    impl Wfp {
        pub fn open() -> Result<Wfp, String> {
            let mut name = wide("Kestryl");
            let mut desc = wide("Kestryl's temporary filters (removed when Kestryl exits)");
            let session = FWPM_SESSION0 {
                displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR(desc.as_mut_ptr()) },
                flags: FWPM_SESSION_FLAG_DYNAMIC,
                ..Default::default()
            };
            let mut h = HANDLE::default();
            let rc = unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, Some(&session), &mut h) };
            if rc != 0 {
                return Err(err("Opening the Windows Filtering Platform", rc));
            }
            let mut sl_name = wide("Kestryl");
            let mut sl_desc = wide("Only one program online / ask before connecting");
            let sub = FWPM_SUBLAYER0 {
                subLayerKey: SUBLAYER,
                displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(sl_name.as_mut_ptr()), description: PWSTR(sl_desc.as_mut_ptr()) },
                weight: 0xFFFF,
                ..Default::default()
            };
            let rc = unsafe { FwpmSubLayerAdd0(h, &sub, None) };
            // FWP_E_ALREADY_EXISTS: added by another (dynamic) session of a second copy.
            if rc != 0 && rc != 0x8032_0009 {
                unsafe { FwpmEngineClose0(h) };
                return Err(err("Adding Kestryl's filter layer", rc));
            }
            Ok(Wfp { engine: H(h), filters: Vec::new(), events: None, plan: Plan::Off })
        }

        fn add(&self, s: &Spec) -> Result<u64, String> {
            // Values the conditions point to; they must live until FwpmFilterAdd0 returns.
            let mut blobs: Vec<Box<FWP_BYTE_BLOB>> = Vec::new();
            let mut datas: Vec<Vec<u8>> = Vec::new();
            for c in &s.conds {
                if let Cond::App(b) | Cond::User(b) = c {
                    datas.push(b.clone());
                }
            }
            for d in datas.iter_mut() {
                blobs.push(Box::new(FWP_BYTE_BLOB { size: d.len() as u32, data: d.as_mut_ptr() }));
            }
            let mut bi = 0;
            let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
            for c in &s.conds {
                let mut fc = FWPM_FILTER_CONDITION0::default();
                match c {
                    Cond::App(_) => {
                        fc.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                        fc.matchType = FWP_MATCH_EQUAL;
                        fc.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                        fc.conditionValue.Anonymous.byteBlob = &mut *blobs[bi] as *mut FWP_BYTE_BLOB;
                        bi += 1;
                    }
                    Cond::User(_) => {
                        fc.fieldKey = FWPM_CONDITION_ALE_USER_ID;
                        fc.matchType = FWP_MATCH_EQUAL;
                        fc.conditionValue.r#type = FWP_SECURITY_DESCRIPTOR_TYPE;
                        fc.conditionValue.Anonymous.sd = &mut *blobs[bi] as *mut FWP_BYTE_BLOB;
                        bi += 1;
                    }
                    Cond::Loopback => {
                        fc.fieldKey = FWPM_CONDITION_FLAGS;
                        fc.matchType = FWP_MATCH_FLAGS_ANY_SET;
                        fc.conditionValue.r#type = FWP_UINT32;
                        fc.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                    }
                    Cond::Port(p) => {
                        fc.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                        fc.matchType = FWP_MATCH_EQUAL;
                        fc.conditionValue.r#type = FWP_UINT16;
                        fc.conditionValue.Anonymous.uint16 = *p;
                    }
                    Cond::Proto(p) => {
                        fc.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                        fc.matchType = FWP_MATCH_EQUAL;
                        fc.conditionValue.r#type = FWP_UINT8;
                        fc.conditionValue.Anonymous.uint8 = *p;
                    }
                }
                conds.push(fc);
            }
            let mut name = wide(&format!("Kestryl: {}", s.name));
            let mut f = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR::null() },
                layerKey: s.layer,
                subLayerKey: SUBLAYER,
                numFilterConditions: conds.len() as u32,
                filterCondition: if conds.is_empty() { std::ptr::null_mut() } else { conds.as_mut_ptr() },
                ..Default::default()
            };
            f.weight.r#type = FWP_UINT8;
            f.weight.Anonymous.uint8 = if s.permit { PERMIT_W } else { BLOCK_W };
            f.action.r#type = if s.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
            let mut id = 0u64;
            let rc = unsafe { FwpmFilterAdd0(self.engine.0, &f, None, Some(&mut id)) };
            drop(blobs);
            if rc != 0 {
                return Err(err(&format!("Adding the filter \"{}\"", s.name), rc));
            }
            Ok(id)
        }

        pub(super) fn specs(plan: &Plan) -> Result<Vec<Spec>, String> {
            let all = [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6];
            let svchost = app_id(&system_exe("svchost.exe").display().to_string())?;
            let mut v = Vec::new();
            // Always: the PC talking to itself, ICMP (IPv6 needs it to find the router),
            // Windows' DNS client and DHCP (they run in svchost.exe), and Kestryl itself.
            let me = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
            let me_id = if me.is_empty() { None } else { app_id(&me).ok() };
            for l in all {
                v.push(Spec { layer: l, permit: true, conds: vec![Cond::Loopback], name: "this PC to itself" });
                v.push(Spec { layer: l, permit: true, conds: vec![Cond::Proto(1)], name: "ICMP" });
                v.push(Spec { layer: l, permit: true, conds: vec![Cond::Proto(58)], name: "ICMPv6" });
                if let Some(id) = &me_id {
                    v.push(Spec { layer: l, permit: true, conds: vec![Cond::App(id.clone())], name: "Kestryl" });
                }
            }
            for l in all {
                for port in [53u16, 67, 547] {
                    v.push(Spec { layer: l, permit: true, conds: vec![Cond::App(svchost.clone()), Cond::Port(port)], name: "name lookups and DHCP" });
                }
            }
            // Windows' internet check: plain HTTP to www.msftconnecttest.com, only from the
            // services that run it, so Windows does not mark the network "No internet".
            let ncsi = sids_sd(&NCSI_SIDS)?;
            for l in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                v.push(Spec { layer: l, permit: true, conds: vec![Cond::App(svchost.clone()), Cond::User(ncsi.clone()), Cond::Proto(6), Cond::Port(80)], name: "Windows' internet check" });
            }
            let (apps, dirs, windows): (&[String], &[String], bool) = match plan {
                Plan::Off => return Ok(Vec::new()),
                Plan::Cut => (&[], &[], false),
                Plan::Only { apps, dirs } => (apps, dirs, false),
                Plan::Allow { apps } => (apps, &[], true),
            };
            let mut ids: Vec<Vec<u8>> = Vec::new();
            let mut skipped = false;
            for a in apps {
                match app_id(a) {
                    Ok(id) => ids.push(id),
                    // "Only one program online" with that one missing would cut everything off.
                    Err(e) if apps.len() == 1 && matches!(plan, Plan::Only { .. }) => return Err(e),
                    // An allowed program that is not there now (being updated, on a drive that
                    // is not open yet) must not stop the ask filters for every other one.
                    Err(e) => {
                        skipped = true;
                        log(&format!("wfp: skipped {a}: {e}"));
                    }
                }
            }
            super::SKIPPED.store(skipped, std::sync::atomic::Ordering::SeqCst);
            let mut folders: Vec<(std::path::PathBuf, u8, usize)> = dirs.iter().map(|d| (std::path::PathBuf::from(d), 3u8, 400usize)).collect();
            if windows {
                let w = windows_dir();
                folders.push((w.clone(), 0, 400));
                folders.push((w.join("System32"), 1, 2500));
                folders.push((w.join("SysWOW64"), 1, 2500));
                folders.push((w.join("SystemApps"), 2, 300));
            }
            // Every program in those folders, one by one. One that is not listed (made later,
            // or deeper down) is let through from its next try (Engine::on_held).
            for (f, depth, max) in &folders {
                let mut v = Vec::new();
                exes_in(f, *depth, *max, &mut v);
                ids.extend(v.iter().filter_map(|p| app_id(p).ok()));
            }
            ids.sort();
            ids.dedup();
            for l in all {
                for id in &ids {
                    v.push(Spec { layer: l, permit: true, conds: vec![Cond::App(id.clone())], name: "allowed program" });
                }
                if windows {
                    v.push(Spec { layer: l, permit: true, conds: vec![Cond::App(system_id())], name: "Windows itself" });
                }
                v.push(Spec { layer: l, permit: false, conds: vec![], name: "everything else" });
            }
            Ok(v)
        }

        /// Replaces every filter with the ones for `plan`, in one transaction (all or nothing).
        pub fn apply(&mut self, plan: &Plan) -> Result<(), String> {
            let specs = Self::specs(plan)?;
            let h = self.engine.0;
            let rc = unsafe { FwpmTransactionBegin0(h, 0) };
            if rc != 0 {
                return Err(err("Starting a filter change", rc));
            }
            let mut fail = None;
            for id in &self.filters {
                let rc = unsafe { FwpmFilterDeleteById0(h, *id) };
                if rc != 0 && rc != 0x8032_0003 {
                    fail = Some(err("Removing an old filter", rc));
                    break;
                }
            }
            let mut new_ids = Vec::new();
            let mut blocks = Vec::new();
            if fail.is_none() {
                for s in &specs {
                    match self.add(s) {
                        Ok(id) => {
                            if !s.permit {
                                blocks.push(id);
                            }
                            new_ids.push(id);
                        }
                        Err(e) => {
                            fail = Some(e);
                            break;
                        }
                    }
                }
            }
            if let Some(e) = fail {
                unsafe { FwpmTransactionAbort0(h) };
                return Err(e);
            }
            let rc = unsafe { FwpmTransactionCommit0(h) };
            if rc != 0 {
                return Err(err("Saving the filter change", rc));
            }
            self.filters = new_ids;
            *BLOCK_IDS.lock().unwrap_or_else(|p| p.into_inner()) = blocks;
            self.plan = plan.clone();
            Ok(())
        }

        /// Reports attempts Kestryl's block filters stopped to `tx`.
        pub fn subscribe(&mut self, tx: Sender<Blocked>) -> Result<(), String> {
            *DROPS.lock().unwrap_or_else(|p| p.into_inner()) = Some(tx);
            if self.events.is_some() {
                return Ok(());
            }
            let h = self.engine.0;
            // Windows collects net events by default; make sure (a no-op when it already does).
            let on = FWP_VALUE0 { r#type: FWP_UINT32, Anonymous: FWP_VALUE0_0 { uint32: 1 } };
            let _ = unsafe { FwpmEngineSetOption0(h, FWPM_ENGINE_COLLECT_NET_EVENTS, &on) };
            let mut tmpl = FWPM_NET_EVENT_ENUM_TEMPLATE0::default();
            let sub = FWPM_NET_EVENT_SUBSCRIPTION0 { enumTemplate: &mut tmpl, flags: 0, sessionKey: GUID::zeroed() };
            let mut eh = HANDLE::default();
            let rc = unsafe { FwpmNetEventSubscribe0(h, &sub, Some(on_event), None, &mut eh) };
            if rc != 0 {
                return Err(err("Watching blocked connections", rc));
            }
            self.events = Some(H(eh));
            Ok(())
        }
    }

    impl Drop for Wfp {
        fn drop(&mut self) {
            unsafe {
                if let Some(e) = self.events.take() {
                    FwpmNetEventUnsubscribe0(self.engine.0, e.0);
                }
                // Closing a dynamic session deletes its filters.
                FwpmEngineClose0(self.engine.0);
            }
        }
    }

    unsafe extern "system" fn on_event(_ctx: *mut core::ffi::c_void, ev: *const FWPM_NET_EVENT1) {
        let Some(ev) = (unsafe { ev.as_ref() }) else { return };
        if ev.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
            return;
        }
        let Some(cd) = (unsafe { ev.Anonymous.classifyDrop.as_ref() }) else { return };
        if !BLOCK_IDS.lock().map(|b| b.contains(&cd.filterId)).unwrap_or(false) {
            return;
        }
        let hd = &ev.header;
        if hd.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET == 0 || hd.appId.data.is_null() || hd.appId.size < 2 {
            return;
        }
        let bytes = unsafe { std::slice::from_raw_parts(hd.appId.data, hd.appId.size as usize) };
        let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).collect();
        let app = String::from_utf16_lossy(&units).to_lowercase();
        let remote = if hd.ipVersion == FWP_IP_VERSION_V6 {
            std::net::Ipv6Addr::from(unsafe { hd.Anonymous2.remoteAddrV6.byteArray16 }).to_string()
        } else {
            std::net::Ipv4Addr::from(unsafe { hd.Anonymous2.remoteAddrV4 }).to_string()
        };
        // FWP_DIRECTION_IN = 0x3900
        let d = super::Blocked { app, remote, port: hd.remotePort, inbound: cd.msFwpDirection == 0x3900 };
        if let Some(tx) = DROPS.lock().ok().and_then(|g| g.clone()) {
            let _ = tx.send(d);
        }
    }
}

#[cfg(windows)]
pub use imp::Wfp;

/// The one WFP session of this Kestryl (opened on first use, administrator only).
#[cfg(windows)]
pub static GUARD: Mutex<Option<Wfp>> = Mutex::new(None);

/// The newest request (`Engine::wfp_request`) whose plan is in force. Requests are applied
/// on their own threads; one that was overtaken by a newer one must not put its older plan
/// back (an ended "only one program online" coming back, say).
static APPLIED_SEQ: Mutex<u64> = Mutex::new(0);

/// The filters in force left out an allowed program whose file was missing: the same plan is
/// set again when asked (`Engine::on_held`), instead of being taken as already in force.
static SKIPPED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Applies `plan`, opening the session if needed. `Plan::Off` closes it (all filters gone).
/// Tests only: the app goes through `set_seq`.
#[cfg(all(windows, test))]
pub fn set(plan: &Plan, drops: Option<Sender<Blocked>>) -> Result<(), String> {
    set_seq(0, plan, drops)
}

/// `set` for request `seq` (from `Engine::wfp_request`): skipped when a newer request was
/// applied already. 0 always applies (tests).
#[cfg(windows)]
pub fn set_seq(seq: u64, plan: &Plan, drops: Option<Sender<Blocked>>) -> Result<(), String> {
    let mut g = GUARD.lock().unwrap_or_else(|p| p.into_inner());
    let mut last = APPLIED_SEQ.lock().unwrap_or_else(|p| p.into_inner());
    if seq != 0 && seq < *last {
        return Ok(());
    }
    let r = apply_locked(&mut g, plan, drops);
    if r.is_ok() && seq > *last {
        *last = seq;
    }
    r
}

#[cfg(windows)]
fn apply_locked(g: &mut Option<Wfp>, plan: &Plan, drops: Option<Sender<Blocked>>) -> Result<(), String> {
    if *plan == Plan::Off {
        *g = None;
        BLOCK_IDS.lock().unwrap_or_else(|p| p.into_inner()).clear();
        return Ok(());
    }
    if g.is_none() {
        *g = Some(Wfp::open()?);
    }
    let w = g.as_mut().expect("just opened");
    if let Some(tx) = drops {
        if let Err(e) = w.subscribe(tx) {
            log(&format!("wfp: {e}"));
        }
    }
    if w.plan == *plan && !SKIPPED.load(std::sync::atomic::Ordering::SeqCst) {
        return Ok(());
    }
    let r = w.apply(plan);
    if r.is_err() && w.plan == Plan::Off {
        *g = None;
    }
    r
}

#[cfg(not(windows))]
pub fn set(_plan: &Plan, _drops: Option<Sender<Blocked>>) -> Result<(), String> {
    Err("Needs Windows".into())
}

#[cfg(not(windows))]
pub fn set_seq(_seq: u64, _plan: &Plan, _drops: Option<Sender<Blocked>>) -> Result<(), String> {
    Err("Needs Windows".into())
}

/// The plan in force right now.
#[cfg(windows)]
pub fn current() -> Plan {
    GUARD.lock().ok().and_then(|g| g.as_ref().map(|w| w.plan.clone())).unwrap_or_default()
}

#[cfg(not(windows))]
pub fn current() -> Plan {
    Plan::Off
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Program ids (no administrator needed), and the filters for both modes.
    #[cfg(windows)]
    #[test]
    fn program_ids_and_filters() {
        let np = imp::app_id(&system_exe("notepad.exe").display().to_string()).unwrap();
        let text: String = String::from_utf16_lossy(&np.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>());
        assert!(text.starts_with("\\device\\") && text.trim_end_matches('\0').ends_with("\\windows\\system32\\notepad.exe"), "{text}");
        // Ask mode lists Windows' programs one by one (System32 and SysWOW64 included).
        let plan = Plan::Allow { apps: vec![system_exe("notepad.exe").display().to_string()] };
        let n = imp::Wfp::specs(&plan).unwrap().len();
        println!("ask mode: {n} filters");
        assert!(n > 2000, "the Windows programs are listed");
        let only = Plan::Only { apps: vec![system_exe("notepad.exe").display().to_string()], dirs: vec![program_files().join("Windows Defender").display().to_string()] };
        let n = imp::Wfp::specs(&only).unwrap().len();
        assert!(n > 40 && n < 2000, "{n}");
        // Cut off: the always-allowed basics and one block per layer, no program.
        let cut = imp::Wfp::specs(&Plan::Cut).unwrap().len();
        assert!(cut > 20 && cut < 60, "{cut}");
        // The internet-check condition: a self-relative descriptor (revision 1).
        let sd = imp::sids_sd(&["S-1-5-80-3635958274-2059881490-2225992882-984577281-633327304"]).unwrap();
        assert!(sd.len() > 40 && sd[0] == 1, "{sd:?}");
        assert!(imp::sids_sd(&["not-a-sid"]).is_err());
    }

    /// Run by hand as administrator: only notepad.exe may connect for a moment, then
    /// everything is back. Checks that WFP accepts every filter.
    #[test]
    #[ignore]
    fn live_only_one_program() {
        assert!(is_elevated(), "run this test as administrator");
        // curl.exe is not the test program (which is let through like Kestryl itself).
        let curl = || {
            let mut c = std::process::Command::new(system_exe("curl.exe"));
            c.args(["-s", "-o", "NUL", "-m", "6", "-w", "%{http_code}", "https://1.1.1.1/"]);
            own_output(&mut c).map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default()
        };
        let np = system_exe("notepad.exe").display().to_string();
        let common = program_files().join("Common Files").display().to_string();
        set(&Plan::Only { apps: vec![np.clone()], dirs: vec![common] }, None).unwrap();
        assert!(matches!(current(), Plan::Only { .. }));
        let during = curl();
        println!("curl while only notepad may connect: {during:?}");
        assert!(during.is_empty() || during == "000", "curl got through: {during}");
        // Ask mode: everything in the Windows folder (curl.exe too) may connect.
        set(&Plan::Allow { apps: vec![np] }, None).unwrap();
        let ask = curl();
        println!("curl in ask mode: {ask:?}");
        assert!(!ask.is_empty() && ask != "000", "Windows' own curl.exe was held back");
        // Cut off: nothing but Kestryl (the test program here) gets through, curl.exe neither.
        set(&Plan::Cut, None).unwrap();
        let cut = curl();
        println!("curl while cut off: {cut:?}");
        assert!(cut.is_empty() || cut == "000", "curl got through a cut off: {cut}");
        set(&Plan::Off, None).unwrap();
        let after = curl();
        println!("curl after: {after:?}");
        assert!(!after.is_empty() && after != "000");
    }
}
