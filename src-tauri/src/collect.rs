//! Data sources: ETW (kernel network + DNS client, and kernel file opens), socket-table
//! polling, process details, Windows services, Authenticode checks, and the --simulate feed.

use crate::detect;
use crate::engine::{lock, Listener, ProcInfo, Proto, Shared, SigInfo};
#[cfg(demo)]
use crate::history::Day;
use crate::util::*;
use ferrisetw::parser::{Parser, Pointer};
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::trace::{LoggingMode, TraceProperties};
use ferrisetw::{EventRecord, SchemaLocator, UserTrace};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::OnceLock;
use std::time::Duration;

pub const SESSION: &str = "Kestryl-Monitor";
pub const FILE_SESSION: &str = "Kestryl-Files";
const KERNEL_NETWORK: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";
const DNS_CLIENT: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";
const KERNEL_FILE: &str = "edd08927-9cc4-4e65-b970-c2560fb5c289";
const KERNEL_PROCESS: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";

/// File-open events seen (all of them, before filtering).
pub static FILE_EVENTS: AtomicU64 = AtomicU64::new(0);

/// Starts one real-time ETW session (needs admin). Events arrive on ferrisetw's thread.
/// Process starts are an extra; if Windows refuses them, monitoring starts without.
pub fn start_etw(eng: &Shared) -> Result<(), String> {
    match start_session(eng, true) {
        Ok(()) => Ok(()),
        Err(first) => {
            log(&format!("ETW session with process starts failed ({first}); starting without them"));
            start_session(eng, false)
        }
    }
}

fn start_session(eng: &Shared, with_procs: bool) -> Result<(), String> {
    let _ = ferrisetw::trace::stop_trace_by_name(SESSION); // left over from a crash
    let e1 = eng.clone();
    let net = Provider::by_guid(KERNEL_NETWORK)
        .any(0x30) // IPv4 | IPv6
        .level(5)
        .add_filter(EventFilter::ByEventIds(vec![10, 11, 12, 15, 26, 27, 28, 31, 42, 43, 58, 59]))
        .add_callback(move |r: &EventRecord, s: &SchemaLocator| on_net(&e1, r, s))
        .build();
    let e2 = eng.clone();
    let dns = Provider::by_guid(DNS_CLIENT)
        .any(u64::MAX)
        .level(5)
        .add_filter(EventFilter::ByEventIds(vec![3008]))
        .add_callback(move |r: &EventRecord, s: &SchemaLocator| on_dns(&e2, r, s))
        .build();
    let mut builder = UserTrace::new().named(SESSION.to_string()).enable(net).enable(dns);
    if with_procs {
        // Process starts: the path of every program as it starts, so even ones that exit
        // within a second (a stealer, Docker's helpers) have a name and a parent.
        let e3 = eng.clone();
        let procs = Provider::by_guid(KERNEL_PROCESS)
            .any(0x10) // WINEVENT_KEYWORD_PROCESS
            .level(4)
            .add_filter(EventFilter::ByEventIds(vec![1, 2]))
            .add_callback(move |r: &EventRecord, s: &SchemaLocator| on_proc_event(&e3, r, s))
            .build();
        builder = builder.enable(procs);
    }
    let trace = builder.start_and_process().map_err(|e| format!("{e:?}"))?;
    // Dropping the handle would stop the session; it lives until stop_etw().
    Box::leak(Box::new(trace));
    Ok(())
}

pub fn stop_etw() {
    let _ = ferrisetw::trace::stop_trace_by_name(SESSION);
}

/// Second session for file opens (busy: kept apart so it can never crowd out network events).
pub fn start_files(eng: &Shared) -> Result<(), String> {
    let _ = ferrisetw::trace::stop_trace_by_name(FILE_SESSION);
    let e = eng.clone();
    // Create (12) is logged when a program asks for a file, before Windows knows whether
    // it exists; OperationEnd (24) carries the result. Only opens that worked are reported.
    let prov = Provider::by_guid(KERNEL_FILE)
        .any(0x80 | 0x40) // KERNEL_FILE_KEYWORD_CREATE | KERNEL_FILE_KEYWORD_OP_END
        .level(4)
        .add_filter(EventFilter::ByEventIds(vec![12, 24]))
        .add_callback(move |r: &EventRecord, s: &SchemaLocator| on_file(&e, r, s))
        .build();
    let props = TraceProperties {
        buffer_size: 64,
        min_buffer: 16,
        max_buffer: 128,
        flush_timer: Duration::from_secs(1),
        log_file_mode: LoggingMode::EVENT_TRACE_REAL_TIME_MODE,
    };
    let trace = UserTrace::new()
        .named(FILE_SESSION.to_string())
        .set_trace_properties(props)
        .enable(prov)
        .start_and_process()
        .map_err(|e| format!("{e:?}"))?;
    Box::leak(Box::new(trace));
    Ok(())
}

pub fn stop_files() {
    let _ = ferrisetw::trace::stop_trace_by_name(FILE_SESSION);
}

/// Is an ETW session still running? Ok((events lost, real-time buffers lost)) or the
/// Windows error (4201 = no such session: someone stopped it).
#[cfg(windows)]
pub fn session_query(name: &str) -> Result<(u32, u32), u32> {
    use windows::Win32::System::Diagnostics::Etw::{ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_PROPERTIES};
    #[repr(C)]
    struct Props {
        p: EVENT_TRACE_PROPERTIES,
        names: [u16; 1024],
    }
    let mut props: Props = unsafe { std::mem::zeroed() };
    props.p.Wnode.BufferSize = std::mem::size_of::<Props>() as u32;
    props.p.LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    props.p.LogFileNameOffset = props.p.LoggerNameOffset + 1024;
    let w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let r = unsafe { ControlTraceW(CONTROLTRACE_HANDLE { Value: 0 }, windows::core::PCWSTR(w.as_ptr()), &mut props.p, EVENT_TRACE_CONTROL_QUERY) };
    if r.0 == 0 {
        Ok((props.p.EventsLost, props.p.RealTimeBuffersLost))
    } else {
        Err(r.0)
    }
}
#[cfg(not(windows))]
pub fn session_query(_name: &str) -> Result<(u32, u32), u32> {
    Err(1)
}

fn parse_ip(p: &Parser, name: &str) -> Result<IpAddr, String> {
    if let Ok(ip) = p.try_parse::<IpAddr>(name) {
        return Ok(ip);
    }
    if let Ok(raw) = p.try_parse::<u32>(name) {
        return Ok(IpAddr::V4(Ipv4Addr::from(raw.to_le_bytes())));
    }
    match p.try_parse::<Vec<u8>>(name) {
        Ok(b) if b.len() == 16 => {
            let a: [u8; 16] = b.try_into().unwrap_or([0; 16]);
            Ok(IpAddr::V6(Ipv6Addr::from(a)))
        }
        Ok(b) => Err(format!("{name}: {} bytes", b.len())),
        Err(e) => Err(format!("{name}: {e:?}")),
    }
}

fn on_net(eng: &Shared, r: &EventRecord, s: &SchemaLocator) {
    let id = r.event_id();
    let (proto, kind) = match id {
        10 | 26 => (Proto::Tcp, 0u8),
        11 | 27 => (Proto::Tcp, 1),
        12 | 28 => (Proto::Tcp, 2),
        15 | 31 => (Proto::Tcp, 3), // accepted: another device connected to us
        42 | 58 => (Proto::Udp, 0),
        43 | 59 => (Proto::Udp, 1),
        _ => return,
    };
    let parsed = (|| -> Result<(u32, u32, IpAddr, u16, IpAddr, u16), String> {
        let schema = s.event_schema(r).map_err(|e| format!("schema: {e:?}"))?;
        let p = Parser::create(r, &schema);
        let pid: u32 = p.try_parse("PID").unwrap_or_else(|_| r.process_id());
        let size: u32 = p.try_parse("size").map_err(|e| format!("size: {e:?}"))?;
        let daddr = parse_ip(&p, "daddr")?;
        let saddr = parse_ip(&p, "saddr")?;
        let dport: u16 = p.try_parse("dport").map_err(|e| format!("dport: {e:?}"))?;
        let sport: u16 = p.try_parse("sport").map_err(|e| format!("sport: {e:?}"))?;
        // Ports are logged in network byte order.
        Ok((pid, size, daddr, u16::from_be(dport), saddr, u16::from_be(sport)))
    })();
    let now = now_ms();
    let mut e = lock(eng);
    e.stats.events += 1;
    match parsed {
        Ok((pid, size, daddr, dport, saddr, sport)) => {
            // daddr is normally the remote end; if it is one of our own addresses, flip.
            let (ip, port, lport) =
                if e.is_local(&daddr) && !e.is_local(&saddr) { (saddr, sport, dport) } else { (daddr, dport, sport) };
            // During HTTPS decryption Kestryl's proxy makes the connections for a program:
            // its bytes are that program's, not Kestryl's.
            let pid = if pid == e.own_pid { crate::decrypt::client_of(lport).unwrap_or(pid) } else { pid };
            match kind {
                0 => e.on_packet(now, pid, proto, ip, port, lport, size as u64, true),
                1 => e.on_packet(now, pid, proto, ip, port, lport, size as u64, false),
                2 => e.on_connect(now, pid, proto, ip, port),
                _ => e.on_accept(now, pid, ip, port, lport),
            }
        }
        Err(m) => {
            e.stats.parse_errors += 1;
            if e.stats.last_error.is_empty() {
                e.stats.last_error = format!("event {id}: {m}");
                log(&format!("ETW parse error, event {id}: {m}"));
            }
        }
    }
}

pub fn parse_dns_results(s: &str) -> Vec<IpAddr> {
    s.split(';')
        .filter_map(|x| {
            let x = x.trim();
            x.strip_prefix("::ffff:").unwrap_or(x).parse::<IpAddr>().ok()
        })
        .collect()
}

fn on_dns(eng: &Shared, r: &EventRecord, s: &SchemaLocator) {
    if r.event_id() != 3008 {
        return;
    }
    let Ok(schema) = s.event_schema(r) else { return };
    let p = Parser::create(r, &schema);
    let name: String = p.try_parse("QueryName").unwrap_or_default();
    let status: u32 = p.try_parse("QueryStatus").unwrap_or(0);
    let results: String = p.try_parse("QueryResults").unwrap_or_default();
    let ips = parse_dns_results(&results);
    lock(eng).on_dns(now_ms(), r.process_id(), &name, ips, status);
}

/// Process starts (event 1) and exits (event 2) from the kernel process trace.
fn on_proc_event(eng: &Shared, r: &EventRecord, s: &SchemaLocator) {
    let Ok(schema) = s.event_schema(r) else { return };
    let p = Parser::create(r, &schema);
    if r.event_id() == 2 {
        if let Ok(pid) = p.try_parse::<u32>("ProcessID") {
            lock(eng).on_proc_stop(now_ms(), pid);
        }
        return;
    }
    if r.event_id() != 1 {
        return;
    }
    let (Ok(pid), Ok(image)) = (p.try_parse::<u32>("ProcessID"), p.try_parse::<String>("ImageName")) else { return };
    let ppid: u32 = p.try_parse("ParentProcessID").unwrap_or(0);
    let exe = display_path(&image);
    lock(eng).on_proc_start(now_ms(), pid, ppid, exe);
}

fn on_file(eng: &Shared, r: &EventRecord, s: &SchemaLocator) {
    match r.event_id() {
        12 => on_file_create(eng, r, s),
        24 => on_file_end(eng, r, s),
        _ => {}
    }
}

/// Every file open on the PC passes through here; only the few that match a password,
/// cookie, wallet, key or document pattern wait for their result (see [`OpenWaits`]).
fn on_file_create(eng: &Shared, r: &EventRecord, s: &SchemaLocator) {
    FILE_EVENTS.fetch_add(1, Ordering::Relaxed);
    let Ok(schema) = s.event_schema(r) else { return };
    let p = Parser::create(r, &schema);
    let Ok(name) = p.try_parse::<String>("FileName") else { return };
    let lower = name.to_ascii_lowercase();
    let secret = detect::secret_file(&lower);
    let doc = secret.is_none() && detect::user_doc(&lower);
    if secret.is_none() && !doc {
        sweep_open_waits(eng);
        return;
    }
    let w = OpenWait { t: now_ms(), pid: r.process_id(), path: display_path(&name), secret, doc };
    let left = match p.try_parse::<Pointer>("Irp") {
        Ok(irp) => open_waits().start(*irp as u64, w),
        Err(_) => Some(w),
    };
    if let Some(w) = left {
        hand_late(eng, w);
    }
    sweep_open_waits(eng);
}

/// The result of a file operation. Nearly all are for files nobody waits on: one atomic
/// load and out.
fn on_file_end(eng: &Shared, r: &EventRecord, s: &SchemaLocator) {
    if OPEN_WAITING.load(Ordering::Relaxed) == 0 {
        return;
    }
    let Ok(schema) = s.event_schema(r) else { return };
    let p = Parser::create(r, &schema);
    let Ok(irp) = p.try_parse::<Pointer>("Irp") else { return };
    let Some(w) = open_waits().end(*irp as u64) else { return };
    match p.try_parse::<u32>("Status") {
        Ok(status) if open_worked(status) => {
            OPEN_STATS[0].fetch_add(1, Ordering::Relaxed);
            hand_file(eng, w)
        }
        Ok(_) => {
            OPEN_STATS[1].fetch_add(1, Ordering::Relaxed); // not found, access denied, ...: nothing was opened
        }
        Err(_) => hand_late(eng, w),
    }
    sweep_open_waits(eng);
}

fn hand_file(eng: &Shared, w: OpenWait) {
    lock(eng).on_file(w.t, w.pid, w.path, w.secret, w.doc);
}

/// Fallback when the result never came (or could not be read): at least the file must exist.
fn hand_late(eng: &Shared, w: OpenWait) {
    if std::path::Path::new(&w.path).exists() {
        OPEN_STATS[2].fetch_add(1, Ordering::Relaxed);
        hand_file(eng, w);
    } else {
        OPEN_STATS[3].fetch_add(1, Ordering::Relaxed);
    }
}

/// Matched file opens by how they ended: [worked, failed, no result but the file exists,
/// no result and no file]. Shown in Diagnostics.
static OPEN_STATS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

pub fn open_stats() -> [u64; 4] {
    OPEN_STATS.each_ref().map(|a| a.load(Ordering::Relaxed))
}

/// Opens whose result is overdue. The two events can arrive out of order (ETW buffers
/// per CPU), so a late one is checked against the disk instead of being dropped.
fn sweep_open_waits(eng: &Shared) {
    if OPEN_WAITING.load(Ordering::Relaxed) == 0 {
        return;
    }
    let now = now_ms();
    if now.saturating_sub(OPEN_SWEPT.load(Ordering::Relaxed)) < 500 {
        return;
    }
    OPEN_SWEPT.store(now, Ordering::Relaxed);
    let late = open_waits().expired(now);
    for w in late {
        hand_late(eng, w);
    }
}

/// A file open that matched a pattern, waiting for Windows to say whether it worked.
#[derive(Debug)]
struct OpenWait {
    t: u64,
    pid: u32,
    path: String,
    secret: Option<detect::Secret>,
    doc: bool,
}

/// How long an open waits for its result before the disk is asked instead.
const OPEN_WAIT_MS: u64 = 3000;
const OPEN_WAIT_MAX: usize = 4096;
const STATUS_REPARSE: u32 = 0x104;

/// Number of opens waiting (read without the lock on every OperationEnd).
static OPEN_WAITING: AtomicUsize = AtomicUsize::new(0);
static OPEN_SWEPT: AtomicU64 = AtomicU64::new(0);

/// Waiting opens by IRP address, the id a Create and its OperationEnd share.
#[derive(Default)]
struct OpenWaits {
    m: HashMap<u64, OpenWait>,
}

impl OpenWaits {
    /// Starts waiting; gives the open back when too many already wait.
    fn start(&mut self, irp: u64, w: OpenWait) -> Option<OpenWait> {
        if self.m.len() >= OPEN_WAIT_MAX && !self.m.contains_key(&irp) {
            return Some(w);
        }
        self.m.insert(irp, w);
        OPEN_WAITING.store(self.m.len(), Ordering::Relaxed);
        None
    }

    fn end(&mut self, irp: u64) -> Option<OpenWait> {
        let w = self.m.remove(&irp);
        OPEN_WAITING.store(self.m.len(), Ordering::Relaxed);
        w
    }

    fn expired(&mut self, now: u64) -> Vec<OpenWait> {
        let old: Vec<u64> = self.m.iter().filter(|(_, w)| now.saturating_sub(w.t) >= OPEN_WAIT_MS).map(|(k, _)| *k).collect();
        let v = old.iter().filter_map(|k| self.m.remove(k)).collect();
        OPEN_WAITING.store(self.m.len(), Ordering::Relaxed);
        v
    }
}

fn open_waits() -> std::sync::MutexGuard<'static, OpenWaits> {
    static W: OnceLock<std::sync::Mutex<OpenWaits>> = OnceLock::new();
    W.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner())
}

/// NTSTATUS of a create -> was the file opened? Success codes count, except STATUS_REPARSE:
/// Windows then opens the link's target, which comes as a Create of its own.
fn open_worked(status: u32) -> bool {
    (status as i32) >= 0 && status != STATUS_REPARSE
}

/// "\Device\HarddiskVolume3" -> "C:" for every drive letter. Read again after a minute: a USB
/// stick or an unlocked encrypted drive gets its letter after Kestryl started.
fn device_map() -> std::sync::Arc<Vec<(String, String)>> {
    device_map_fresh(60_000)
}

/// The drive map, read again when it is older than `max_age` ms.
fn device_map_fresh(max_age: u64) -> std::sync::Arc<Vec<(String, String)>> {
    type Map = (u64, std::sync::Arc<Vec<(String, String)>>);
    static M: std::sync::Mutex<Option<Map>> = std::sync::Mutex::new(None);
    let now = now_ms();
    let mut m = M.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((t, v)) = m.as_ref() {
        if *t + max_age > now && *t <= now {
            return v.clone();
        }
    }
    let v = std::sync::Arc::new(read_device_map());
    *m = Some((now, v.clone()));
    v
}

fn read_device_map() -> Vec<(String, String)> {
    {
        #[allow(unused_mut)]
        let mut v = Vec::new();
        #[cfg(windows)]
        for l in b'A'..=b'Z' {
            let drive = format!("{}:", l as char);
            let w: Vec<u16> = drive.encode_utf16().chain(Some(0)).collect();
            let mut buf = [0u16; 512];
            let n = unsafe { windows::Win32::Storage::FileSystem::QueryDosDeviceW(windows::core::PCWSTR(w.as_ptr()), Some(&mut buf)) };
            if n > 0 {
                let end = buf.iter().position(|&c| c == 0).unwrap_or(n as usize);
                v.push((String::from_utf16_lossy(&buf[..end]).to_ascii_lowercase(), drive));
            }
        }
        v
    }
}

/// Kernel file path -> normal path with a drive letter.
pub fn display_path(p: &str) -> String {
    let l = p.to_ascii_lowercase();
    let find = |map: &[(String, String)]| {
        map.iter()
            .find(|(dev, _)| l.starts_with(dev.as_str()) && l.as_bytes().get(dev.len()) == Some(&b'\\'))
            .map(|(dev, drive)| format!("{drive}{}", &p[dev.len()..]))
    };
    if let Some(s) = find(&device_map()) {
        return s;
    }
    // A volume not in the map may have just got its letter: looked up again, at most every 5 s.
    if l.starts_with(r"\device\harddiskvolume") {
        if let Some(s) = find(&device_map_fresh(5_000)) {
            return s;
        }
    }
    p.to_string()
}

/// Running Windows services per process id ("svchost.exe" -> which services it hosts).
#[cfg(windows)]
pub fn service_map() -> HashMap<u32, Vec<String>> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Services::{
        CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW, SC_ENUM_PROCESS_INFO,
        SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
    };
    let mut map: HashMap<u32, Vec<String>> = HashMap::new();
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) else { return map };
        let (mut need, mut count, mut resume) = (0u32, 0u32, 0u32);
        let _ = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, None, &mut need, &mut count, Some(&mut resume), PCWSTR::null());
        if need > 0 {
            // u64 storage: the records hold pointers and must be 8-byte aligned.
            let mut store = vec![0u64; (need as usize + 8192) / 8];
            let buf = std::slice::from_raw_parts_mut(store.as_mut_ptr() as *mut u8, store.len() * 8);
            resume = 0;
            if EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, Some(buf), &mut need, &mut count, Some(&mut resume), PCWSTR::null()).is_ok() {
                let items = std::slice::from_raw_parts(store.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW, count as usize);
                for it in items {
                    let pid = it.ServiceStatusProcess.dwProcessId;
                    if pid == 0 {
                        continue;
                    }
                    let disp = it.lpDisplayName.to_string().unwrap_or_default();
                    let name = it.lpServiceName.to_string().unwrap_or_default();
                    map.entry(pid).or_default().push(if disp.is_empty() { name } else { disp });
                }
            }
        }
        let _ = CloseServiceHandle(scm);
    }
    map
}
#[cfg(not(windows))]
pub fn service_map() -> HashMap<u32, Vec<String>> {
    HashMap::new()
}

/// Socket tables every 2 s: open TCP connections and listening ports.
pub fn poll_loop(eng: Shared, count_new: bool) {
    use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
    loop {
        let af = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
        let pf = ProtocolFlags::TCP | ProtocolFlags::UDP;
        if let Ok(socks) = get_sockets_info(af, pf) {
            let mut open = HashSet::new();
            let mut listen = Vec::new();
            for s in socks {
                let pid = s.associated_pids.first().copied().unwrap_or(0);
                match s.protocol_socket_info {
                    ProtocolSocketInfo::Tcp(t) => match t.state {
                        TcpState::Established => {
                            open.insert((pid, norm_ip(t.remote_addr), t.remote_port, t.local_port));
                        }
                        TcpState::Listen => listen.push(Listener {
                            pid,
                            proto: Proto::Tcp,
                            addr: t.local_addr.to_string(),
                            port: t.local_port,
                            exposed: !t.local_addr.is_loopback(),
                        }),
                        _ => {}
                    },
                    ProtocolSocketInfo::Udp(u) => {
                        if u.local_port < 49152 {
                            listen.push(Listener {
                                pid,
                                proto: Proto::Udp,
                                addr: u.local_addr.to_string(),
                                port: u.local_port,
                                exposed: !u.local_addr.is_loopback(),
                            });
                        }
                    }
                }
            }
            let mut e = lock(&eng);
            let mut ports: HashSet<u16> = listen.iter().filter(|l| l.proto == Proto::Tcp && l.exposed).map(|l| l.port).collect();
            if e.sim {
                ports.insert(3389); // the demo's fake Remote Desktop server
            }
            e.listen_ports = ports;
            e.sync_open(now_ms(), open, count_new);
            e.listeners = listen;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn make_info(sys: &sysinfo::System, pid: u32) -> ProcInfo {
    use sysinfo::Pid;
    match pid {
        0 => return ProcInfo { pid, name: "System Idle".into(), ..Default::default() },
        4 => return ProcInfo { pid, name: "System".into(), ..Default::default() },
        _ => {}
    }
    match sys.process(Pid::from_u32(pid)) {
        Some(p) => {
            let parent = p.parent().map(|x| x.as_u32()).unwrap_or(0);
            ProcInfo {
                pid,
                name: p.name().to_string_lossy().into_owned(),
                exe: p.exe().map(|x| x.display().to_string()).unwrap_or_default(),
                cmd: p.cmd().iter().map(|s| s.to_string_lossy()).collect::<Vec<_>>().join(" "),
                parent,
                parent_name: sys
                    .process(Pid::from_u32(parent))
                    .map(|pp| pp.name().to_string_lossy().into_owned())
                    .unwrap_or_default(),
                started: p.start_time(),
                exited: false,
                gone: 0,
                sim: false,
            }
        }
        None => ProcInfo { pid, name: format!("pid {pid}"), exited: true, ..Default::default() },
    }
}

/// Resolves process details for new PIDs, notices exits / PID reuse, and keeps the
/// lists of running remote-control tools and Windows services current.
pub fn proc_loop(eng: Shared, sig_tx: Sender<String>) {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let mut sys = System::new();
    let kind = ProcessRefreshKind::nothing()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_cmd(UpdateKind::OnlyIfNotSet);
    let mut last_full = 0u64;
    let mut last_svc = 0u64;
    loop {
        let (want, queued) = {
            let mut e = lock(&eng);
            (e.unknown_pids(), std::mem::take(&mut e.sig_queue))
        };
        for p in queued {
            let _ = sig_tx.send(p);
        }
        let now = now_ms();
        if now >= last_svc + 30_000 {
            last_svc = now;
            let svc = service_map();
            let mut e = lock(&eng);
            let keep: Vec<(u32, Vec<String>)> = if e.sim { e.services.iter().filter(|(p, _)| **p >= 90000).map(|(p, v)| (*p, v.clone())).collect() } else { vec![] };
            e.services = svc;
            e.services.extend(keep);
        }
        if !want.is_empty() || now >= last_full + 5000 {
            sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
            last_full = now;
            let infos: Vec<ProcInfo> = want.iter().map(|&pid| make_info(&sys, pid)).collect();
            let alive: HashMap<u32, u64> = sys.processes().iter().map(|(pid, p)| (pid.as_u32(), p.start_time())).collect();
            let remote: Vec<(u32, String, &'static str)> = sys
                .processes()
                .iter()
                .filter_map(|(pid, p)| {
                    let n = p.name().to_string_lossy().into_owned();
                    detect::remote_tool(&n.to_lowercase()).map(|l| (pid.as_u32(), n, l))
                })
                .collect();
            // What each program file is now (size, date), read before the lock: a file that is
            // not the one checked before (an update, a replaced file) is checked again.
            let stamps: Vec<(u64, u64)> = infos.iter().map(|i| if i.exe.is_empty() { (0, 0) } else { crate::scan::stamp(&i.exe) }).collect();
            let mut e = lock(&eng);
            for (mut i, stamp) in infos.into_iter().zip(stamps) {
                if i.exited && i.exe.is_empty() {
                    // Only a start whose program had not long exited: the id may be reused.
                    if let Some(s) = e.info_from_start_at(i.pid, now.saturating_sub(10_000)) {
                        i = ProcInfo { exited: true, ..s }; // gone already, but its start was seen
                    }
                }
                if i.exited {
                    i.gone = now;
                }
                if !i.exe.is_empty() && e.want_sig(&i.exe, stamp) {
                    let _ = sig_tx.send(i.exe.clone());
                }
                e.procs.insert(i.pid, i);
            }
            let mut reused = Vec::new();
            for (pid, p) in e.procs.iter_mut() {
                if p.sim || *pid == 0 || *pid == 4 {
                    continue;
                }
                match alive.get(pid) {
                    None if !p.exited => {
                        p.exited = true;
                        p.gone = now;
                    }
                    None => {}
                    Some(st) if p.started != 0 && *st != p.started => reused.push(*pid),
                    _ => {}
                }
            }
            for pid in reused {
                e.procs.remove(&pid);
            }
            let sim_remote: Vec<(u32, String, &'static str)> = e.remote_running.iter().filter(|r| r.0 >= 90000 && e.sim).cloned().collect();
            e.remote_running = remote;
            e.remote_running.extend(sim_remote);
        }
        std::thread::sleep(Duration::from_millis(700));
    }
}

/// Authenticode checks in batches through PowerShell (also covers catalog-signed Windows files).
pub fn sig_loop(eng: Shared, rx: Receiver<String>) {
    while let Ok(first) = rx.recv() {
        std::thread::sleep(Duration::from_millis(300));
        let mut batch = vec![first];
        while let Ok(p) = rx.try_recv() {
            batch.push(p);
            if batch.len() >= 60 {
                break;
            }
        }
        let list = batch.iter().map(|p| ps_quote(p)).collect::<Vec<_>>().join(",");
        let script = format!(
            r#"$o = foreach ($f in @({list})) {{
  try {{
    $s = Get-AuthenticodeSignature -LiteralPath $f; $n = ''
    if ($s.SignerCertificate) {{ $n = $s.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) }}
    [pscustomobject]@{{ p = $f; s = [string]$s.Status; n = $n }}
  }} catch {{ [pscustomobject]@{{ p = $f; s = 'Error'; n = '' }} }}
}}
ConvertTo-Json -InputObject @($o) -Compress"#
        );
        // The files as they are checked: a result is only kept for the file it was read from.
        let stamps: Vec<(u64, u64)> = batch.iter().map(|p| crate::scan::stamp(p)).collect();
        // With a time limit: one hung check must not stop every later one.
        let (res, worked): (Vec<serde_json::Value>, bool) = match run_ps_timeout(&script, 120) {
            Ok(s) => match serde_json::from_str(&s) {
                Ok(v) => (v, true),
                Err(_) => (vec![], false),
            },
            Err(e) => {
                log(&format!("signature check failed: {e}"));
                (vec![], false)
            }
        };
        let mut e = lock(&eng);
        for (p, stamp) in batch.iter().zip(stamps) {
            let hit = res.iter().find(|v| v["p"].as_str().is_some_and(|x| x.eq_ignore_ascii_case(p)));
            let (status, signer) = match hit {
                Some(v) => {
                    let st = match v["s"].as_str().unwrap_or("") {
                        "Valid" => "signed",
                        "NotSigned" => "unsigned",
                        "HashMismatch" => "invalid",
                        "NotTrusted" => "untrusted",
                        _ => "unknown",
                    };
                    (st.to_string(), v["n"].as_str().unwrap_or("").to_string())
                }
                None => ("unknown".to_string(), String::new()),
            };
            // Unsigned programs and anything in temp or download folders also get a Defender scan.
            let class = detect::classify(&p.to_lowercase());
            let scan = class != detect::Class::System && (class == detect::Class::Risky || matches!(status.as_str(), "unsigned" | "invalid" | "untrusted"));
            // A check that did not run leaves no stamp, so the next start of the program
            // checks it again (`want_sig`).
            e.on_sig(p, if worked { stamp } else { (0, 0) }, SigInfo { status, signer });
            if worked && scan && std::path::Path::new(p).is_file() {
                e.queue_scan(p);
            }
        }
    }
}

/// The demo's Data use page: a year of made-up monthly totals for a few common programs, and
/// a limit that is nearly reached.
#[cfg(demo)]
fn simulate_usage(eng: &Shared) {
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".into());
    let (today, _) = local_day_hour();
    let (Ok(y), Ok(m)) = (today[..4].parse::<i64>(), today[5..7].parse::<i64>()) else { return };
    let apps: [(String, &str, u64, u64); 6] = [
        (r"c:\program files\google\chrome\application\chrome.exe".into(), "chrome.exe", 900 * MB, 14_000 * MB),
        (r"c:\program files (x86)\steam\steam.exe".into(), "steam.exe", 60 * MB, 9_000 * MB),
        (format!(r"c:\users\{user}\appdata\local\discord\app-1.0.9\discord.exe").to_lowercase(), "Discord.exe", 300 * MB, 1_800 * MB),
        (r"c:\program files\microsoft onedrive\onedrive.exe".into(), "OneDrive.exe", 2_400 * MB, 700 * MB),
        (r"c:\windows\system32\svchost.exe".into(), "svchost.exe", 150 * MB, 3_200 * MB),
        (format!(r"c:\users\{user}\appdata\roaming\spotify\spotify.exe").to_lowercase(), "Spotify.exe", 40 * MB, 1_100 * MB),
    ];
    let mut e = lock(eng);
    e.simulate_adblock(now_ms());
    for k in (0..=11i64).rev() {
        // The 15th of each of the last 11 months, and today; this month only so far.
        let mm = y * 12 + (m - 1) - k;
        let day = if k == 0 { today.clone() } else { format!("{:04}-{:02}-15", mm / 12, mm % 12 + 1) };
        let f = if k == 0 { 6 } else { 8 + ((k * 7) % 5) as u64 };
        for (key, name, o, i) in &apps {
            e.usage.add(&day, 1, key, name, o * f / 10, i * f / 10);
        }
    }
    let chrome = apps[0].0.clone();
    e.cfg.limits.push(crate::usage::Limit { key: chrome, name: "chrome.exe".into(), bytes: 10 * 1024 * MB, block: false });
    e.cfg.limits.push(crate::usage::Limit { key: String::new(), name: String::new(), bytes: 50 * 1024 * MB, block: false });
}

/// `--simulate` without the demo built in (the published exe): nothing to show.
#[cfg(not(demo))]
pub fn simulate(_eng: Shared) {}

/// `--simulate`: fake programs doing bad things, to see alerts and pop-ups without real malware.
/// Only in debug builds and `--features demo` (build.rs).
#[cfg(demo)]
pub fn simulate(eng: Shared) {
    std::thread::sleep(Duration::from_secs(2));
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".into());
    let home = format!(r"C:\Users\{user}");
    // The hidden, encoded PowerShell line comes from rules.json: as plain text in the exe it
    // is what antivirus matches as a Meterpreter stager.
    let ps_cmd = match crate::detect::rules().demo_ps_cmd.as_str() {
        "" => "powershell.exe",
        c => c,
    };
    let procs: [(u32, &str, String, &str, &str, &str); 8] = [
        (90001, "invoice_viewer.exe", format!(r"{home}\Downloads\invoice_viewer.exe"), "unsigned", "", "invoice_viewer.exe --silent"),
        (90002, "powershell.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(), "signed", "Microsoft Windows", ps_cmd),
        (90003, "updater.exe", format!(r"{home}\AppData\Roaming\updater.exe"), "unsigned", "", "updater.exe"),
        (90004, "svc_helper.exe", format!(r"{home}\AppData\Local\Temp\svc_helper.exe"), "unsigned", "", "svc_helper.exe -q"),
        (90005, "chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe".into(), "signed", "Google LLC", "chrome.exe"),
        (90006, "syncsvc.exe", format!(r"{home}\AppData\Roaming\SyncSvc\syncsvc.exe"), "unsigned", "", "syncsvc.exe /background"),
        (90007, "AnyDesk.exe", r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe".into(), "signed", "philandro Software GmbH", "\"C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe\" --control"),
        (90008, "svchost.exe", r"C:\Windows\System32\svchost.exe".into(), "signed", "Microsoft Windows", "svchost.exe -k NetworkService -s TermService"),
    ];
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let now = now_ms();
    {
        let mut e = lock(&eng);
        e.set_intel(std::sync::Arc::new(crate::intel::demo()));
        for (pid, name, exe, sig, signer, cmd) in &procs {
            e.procs.insert(
                *pid,
                ProcInfo {
                    pid: *pid,
                    name: name.to_string(),
                    exe: exe.clone(),
                    cmd: cmd.to_string(),
                    parent: if *pid == 90008 { 90009 } else { 90000 },
                    parent_name: if *pid == 90008 { "services.exe".into() } else { "explorer.exe".into() },
                    started: 1,
                    exited: false,
                    gone: 0,
                    sim: true,
                },
            );
            e.sigs.insert(exe.to_lowercase(), SigInfo { status: sig.to_string(), signer: signer.to_string() });
            e.known.insert(exe.to_lowercase());
        }
        e.services.insert(90008, vec!["Remote Desktop Services".into()]);
        // Defender scans of the unsigned demo programs (made-up results), and camera / microphone use.
        for p in [format!(r"{home}\Downloads\invoice_viewer.exe"), format!(r"{home}\AppData\Roaming\SyncSvc\syncsvc.exe")] {
            e.queue_scan(&p);
        }
        let hr = 3_600_000;
        e.on_sensors(now, vec![
            crate::sensors::Use { kind: "microphone", app: format!(r"{home}\AppData\Roaming\updater.exe"), packaged: false, start: now - 90_000, stop: 0 },
            crate::sensors::Use { kind: "camera", app: r"C:\Program Files\Google\Chrome\Application\chrome.exe".into(), packaged: false, start: now - 26 * hr, stop: now - 25 * hr },
            crate::sensors::Use { kind: "camera", app: "Microsoft.WindowsCamera_8wekyb3d8bbwe".into(), packaged: true, start: now - 72 * hr, stop: now - 71 * hr },
        ]);
        e.remote_running.push((90007, "AnyDesk.exe".into(), "AnyDesk"));
        e.listen_ports.insert(3389);
        for i in 0..9 {
            e.on_connect(now - (8 - i) * 30_000, 90003, Proto::Tcp, ip("198.51.100.7"), 4444);
        }
        e.on_packet(now, 90003, Proto::Tcp, ip("198.51.100.7"), 4444, 50100, 2400, true);
        e.on_dns(now, 90002, "api.ipify.org", vec![ip("203.0.113.20")], 0);
        e.on_connect(now, 90002, Proto::Tcp, ip("203.0.113.20"), 443);
        e.on_dns(now, 90002, "api.telegram.org", vec![ip("203.0.113.21")], 0);
        e.on_connect(now, 90002, Proto::Tcp, ip("203.0.113.21"), 443);
        e.on_packet(now, 90002, Proto::Tcp, ip("203.0.113.21"), 443, 50101, 350 * KB, true);
        for i in 0..45u64 {
            let q = format!("{:016x}{:08x}.d.exfil-example.net", fnv(&i.to_string()), i * 7919);
            e.on_dns(now + i, 90004, &q, vec![], 9003);
        }
        e.on_dns(now, 90001, "transfer.sh", vec![ip("203.0.113.5")], 0);
        e.on_connect(now, 90001, Proto::Tcp, ip("203.0.113.5"), 443);
        e.on_dns(now, 90001, "smtp.mail-relay.example", vec![ip("203.0.113.80")], 0);
        e.on_connect(now, 90001, Proto::Tcp, ip("203.0.113.80"), 587);
        e.on_packet(now, 90001, Proto::Tcp, ip("203.0.113.80"), 587, 50102, 60 * KB, true);
        e.on_dns(now, 90005, "www.google.com", vec![ip("203.0.113.50")], 0);
        e.on_connect(now, 90005, Proto::Tcp, ip("203.0.113.50"), 443);
        // A stealer in a vendor-looking AppData folder reads browser passwords, then uploads.
        for kind in ["passwords", "browser_key", "cookies", "telegram"] {
            if let Some((_, p)) = detect::rules().samples.iter().find(|(k, _)| k == kind) {
                let f = p.replace(r"\Device\HarddiskVolume3", "C:").replace(r"C:\Users\a", &home);
                let s = detect::secret_file(&f.to_lowercase());
                e.on_file(now, 90006, f, s, false);
            }
        }
        // A program in Temp collects documents and photos.
        for i in 0..30 {
            let f = if i % 2 == 0 { format!(r"{home}\Documents\Scans\passport_{i}.pdf") } else { format!(r"{home}\Pictures\IMG_{:04}.jpg", 2000 + i) };
            e.on_file(now, 90004, f, None, true);
        }
        // Someone on the internet opens Remote Desktop to this PC.
        e.on_accept(now, 90008, ip("198.51.100.23"), 51514, 3389);
        // A demo-only change found by the security check.
        e.raise_sys(
            now,
            detect::Finding {
                rule: "startup_new",
                sev: 3,
                title: "New program set to start with Windows: updater".into(),
                why: format!(r"HKCU Run: {home}\AppData\Roaming\updater.exe --hidden. Starting with Windows is how most malware survives a restart. This one runs from a bare AppData folder and is unsigned. If you didn't just install something, check it in Task Manager → Startup apps, Task Scheduler, or Autoruns."),
                group: "sim-startup".into(),
            },
            "Windows",
        );
        // A made-up yesterday for the History tab, with something sent at night.
        let (today, _) = local_day_hour();
        if let Some(n) = day_number(&today) {
            let mut d = Day::new(day_string(n - 1));
            let t0 = now - 24 * 3600 * 1000;
            let up = format!(r"{home}\AppData\Roaming\updater.exe").to_lowercase();
            d.add(&up, "updater.exe", "198.51.100.7", "198.51.100.7", 4444, false, false, 46 * MB, 300 * KB, 3, t0);
            d.add(r"c:\program files\google\chrome\application\chrome.exe", "chrome.exe", "googlevideo.com", "203.0.113.51", 443, false, false, 12 * MB, 900 * MB, 20, t0);
            d.add(r"c:\program files\google\chrome\application\chrome.exe", "chrome.exe", "google.com", "203.0.113.50", 443, false, false, 3 * MB, 40 * MB, 10, t0);
            d.add("system", "System", "192.168.1.20", "192.168.1.20", 445, true, true, 120 * MB, 2 * MB, 14, t0);
            d.add(r"c:\program files\microsoft onedrive\onedrive.exe", "OneDrive.exe", "live.com", "203.0.113.50", 443, false, false, 260 * MB, 5 * MB, 2, t0);
            e.sim_days.push(d);
        }
        // Last night while the PC was locked: OneDrive synced, and the unsigned updater sent data.
        let t1 = now - 9 * 3_600_000;
        let r = crate::away::Report {
            id: t1 + 2 * 3_600_000,
            start: t1,
            end: t1 + 2 * 3_600_000 + 25 * 60_000,
            why: "locked".into(),
            out: 214 * MB,
            inn: 31 * MB,
            flagged: true,
            sim: true,
            progs: vec![
                crate::away::ProgReport {
                    key: format!(r"{home}\AppData\Roaming\updater.exe").to_lowercase(),
                    name: "updater.exe".into(),
                    out: 46 * MB,
                    inn: 300 * KB,
                    flagged: true,
                    dests: vec![crate::away::DestReport { dest: "198.51.100.7".into(), cc: "RU".into(), org: "Bulletproof Networks".into(), out: 46 * MB }],
                    ..Default::default()
                },
                crate::away::ProgReport {
                    key: r"c:\program files\microsoft onedrive\onedrive.exe".into(),
                    name: "OneDrive.exe".into(),
                    out: 168 * MB,
                    inn: 30 * MB,
                    dests: vec![crate::away::DestReport { dest: "live.com".into(), cc: "NL".into(), org: "Microsoft".into(), out: 168 * MB }],
                    ..Default::default()
                },
            ],
        };
        e.away_reports.push_front(r);
        // A clipper swapping a copied Bitcoin address.
        let user_copy = crate::clip::Seen {
            t: now,
            kind: "btc",
            hash: 1,
            masked: "bc1qxy…0wlh".into(),
            owner: 90005,
            owner_exe: r"C:\Program Files\Google\Chrome\Application\chrome.exe".into(),
            fg: 90005,
        };
        e.on_clipboard(user_copy);
        e.on_clipboard(crate::clip::Seen {
            t: now + 420,
            kind: "btc",
            hash: 2,
            masked: "bc1qxy…9wlh".into(),
            owner: 90006,
            owner_exe: format!(r"{home}\AppData\Roaming\SyncSvc\syncsvc.exe"),
            fg: 90005,
        });
    }
    simulate_usage(&eng);
    crate::devices::simulate(now_ms());
    let mut i = 0u64;
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let t = now_ms();
        let mut e = lock(&eng);
        if i < 25 {
            e.on_packet(t, 90001, Proto::Tcp, ip("203.0.113.5"), 443, 50103, 1_400_000, true);
            e.on_packet(t, 90001, Proto::Tcp, ip("203.0.113.5"), 443, 50103, 9_000, false);
        }
        if i == 4 {
            e.on_dns(t, 90006, "api.storage-sync.net", vec![ip("203.0.113.60")], 0);
            e.on_connect(t, 90006, Proto::Tcp, ip("203.0.113.60"), 443);
            e.on_packet(t, 90006, Proto::Tcp, ip("203.0.113.60"), 443, 50104, 184 * KB, true);
            e.on_packet(t, 90006, Proto::Tcp, ip("203.0.113.60"), 443, 50104, 3 * KB, false);
        }
        if (6..12).contains(&i) {
            e.on_packet(t, 90004, Proto::Tcp, ip("203.0.113.90"), 443, 50105, 600 * KB, true);
        }
        if i < 45 {
            e.on_dns(t, 90007, "relay-7f3a.net.anydesk.com", vec![ip("203.0.113.70")], 0);
            e.on_packet(t, 90007, Proto::Tcp, ip("203.0.113.70"), 443, 50106, 150 * KB, true);
            e.on_packet(t, 90007, Proto::Tcp, ip("203.0.113.70"), 443, 50106, 4 * KB, false);
            e.on_packet(t, 90008, Proto::Tcp, ip("198.51.100.23"), 51514, 3389, 90 * KB, true);
            e.on_packet(t, 90008, Proto::Tcp, ip("198.51.100.23"), 51514, 3389, 6 * KB, false);
        }
        e.on_packet(t, 90005, Proto::Tcp, ip("203.0.113.50"), 443, 50107, 3_000 + (i % 7) * 1500, true);
        e.on_packet(t, 90005, Proto::Tcp, ip("203.0.113.50"), 443, 50107, 40_000 + (i % 5) * 30_000, false);
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::{open_worked, OpenWait, OpenWaits, OPEN_WAIT_MAX, OPEN_WAIT_MS};

    fn wait(t: u64, path: &str) -> OpenWait {
        OpenWait { t, pid: 42, path: path.into(), secret: None, doc: true }
    }

    #[test]
    fn open_status() {
        assert!(open_worked(0)); // STATUS_SUCCESS
        assert!(open_worked(0x108)); // STATUS_OPLOCK_BREAK_IN_PROGRESS: opened
        assert!(!open_worked(0x104)); // STATUS_REPARSE: the target comes as its own Create
        assert!(!open_worked(0xC000_0034)); // STATUS_OBJECT_NAME_NOT_FOUND
        assert!(!open_worked(0xC000_003A)); // STATUS_OBJECT_PATH_NOT_FOUND (a user folder that isn't there)
        assert!(!open_worked(0xC000_0022)); // STATUS_ACCESS_DENIED
        assert!(!open_worked(0xC000_0043)); // STATUS_SHARING_VIOLATION
    }

    #[test]
    fn open_waits_match_by_irp() {
        let mut w = OpenWaits::default();
        assert!(w.start(0x1000, wait(5, r"C:\Users\Rober\Pictures\a.jpg")).is_none());
        assert!(w.start(0x2000, wait(6, r"C:\Users\me\Documents\b.pdf")).is_none());
        assert!(w.end(0x3000).is_none(), "an IRP nobody waits on");
        assert_eq!(w.end(0x1000).unwrap().path, r"C:\Users\Rober\Pictures\a.jpg");
        assert!(w.end(0x1000).is_none(), "each result is used once");
        assert_eq!(w.m.len(), 1);
    }

    #[test]
    fn open_waits_expire_and_cap() {
        let mut w = OpenWaits::default();
        w.start(1, wait(1_000, "old"));
        w.start(2, wait(1_000 + OPEN_WAIT_MS, "new"));
        let late = w.expired(1_000 + OPEN_WAIT_MS);
        assert_eq!(late.len(), 1);
        assert_eq!(late[0].path, "old");
        assert!(w.end(2).is_some());

        for i in 0..OPEN_WAIT_MAX as u64 {
            assert!(w.start(i, wait(0, "x")).is_none());
        }
        assert!(w.start(u64::MAX, wait(0, "full")).is_some(), "full: given back to check the disk");
        assert!(w.start(7, wait(0, "same irp")).is_none(), "a reused IRP replaces its entry");
    }

    #[test]
    fn dns_results() {
        let v = super::parse_dns_results("type:  5 edge.example.net;::ffff:93.184.216.34;2606:2800:220:1::248;");
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].to_string(), "93.184.216.34");
    }

    #[test]
    fn device_paths_and_services() {
        let p = super::display_path(r"\Device\HarddiskVolume999\x.txt");
        assert_eq!(p, r"\Device\HarddiskVolume999\x.txt", "unknown device stays as is");
        let sys = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let mapped = super::device_map().iter().find(|(_, d)| d.eq_ignore_ascii_case(&sys)).cloned();
        if let Some((dev, drive)) = mapped {
            let k = format!("{dev}\\Users\\a\\x.txt");
            assert_eq!(super::display_path(&k), format!("{drive}\\Users\\a\\x.txt"));
        }
        let svc = super::service_map();
        assert!(svc.values().flatten().count() > 10, "running services: {}", svc.len());
    }
}
