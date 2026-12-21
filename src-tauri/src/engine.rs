//! In-memory model of who talks to whom, fed by ETW / socket polling / file events,
//! plus alerting, the daily history and the security-check results.

use crate::config::Config;
use crate::detect::{self, Class, Finding, FlowFacts, ProcView, Script, Secret};
use crate::{away, clip};
use crate::history::{self, Day};
use crate::intel::{self, Intel};
use crate::scan::Scan;
use crate::sensors::{self, Use};
use crate::util::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};

pub type Shared = Arc<Mutex<Engine>>;

pub fn lock(e: &Shared) -> MutexGuard<'_, Engine> {
    e.lock().unwrap_or_else(|p| p.into_inner())
}

const MIN: u64 = 60_000;
const HOUR: u64 = 60 * MIN;
const MAX_FLOWS: usize = 8000;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FlowKey {
    pub pid: u32,
    pub proto: Proto,
    pub ip: IpAddr,
    /// Remote port; for incoming connections the local port the other device connected to.
    pub port: u16,
    /// Another device opened this connection to this PC.
    pub inb: bool,
}

#[derive(Debug)]
pub struct Flow {
    pub out: u64,
    pub inb: u64,
    pub first: u64,
    pub last: u64,
    pub connects: VecDeque<u64>,
    pub open: bool,
    pub rate_out: u64,
    pub rate_in: u64,
    tick_out: u64,
    tick_in: u64,
    pub new_connect: bool,
    pub new_bytes: bool,
    /// Destination is a trusted IP/domain (never alerted).
    pub trusted: bool,
    /// Trusted and its "show traffic" switch is off: left out of every view and total.
    pub hidden: bool,
    /// A known-safe service (index into `safe::SERVICES`), when that feature is on.
    pub safe: Option<u8>,
    /// Bytes [out, in] already written to the daily history.
    hist: [u64; 2],
}

impl Flow {
    fn new(now: u64) -> Self {
        Flow {
            out: 0,
            inb: 0,
            first: now,
            last: now,
            connects: VecDeque::new(),
            open: false,
            rate_out: 0,
            rate_in: 0,
            tick_out: 0,
            tick_in: 0,
            new_connect: true, // first sighting is evaluated like a connect
            new_bytes: false,
            trusted: false,
            hidden: false,
            safe: None,
            hist: [0, 0],
        }
    }
}

/// The folder every Kestryl build of this copy lives in: for a dev build the project's
/// `target\` folder (debug and release builds side by side), otherwise the exe's folder.
fn own_root(own_exe: &str) -> String {
    if let Some(i) = own_exe.find("\\target\\") {
        return own_exe[..i + 8].to_string();
    }
    match own_exe.rfind('\\') {
        Some(i) => own_exe[..=i].to_string(),
        None => String::new(),
    }
}

/// Parsed form of `Config::trusted_dests`.
#[derive(Clone, Debug)]
pub enum TrustRule {
    Net((IpAddr, u8), bool),
    Domain(String, bool),
}

/// The known-safe service an address belongs to, if that feature and service are switched on.
fn safe_pick(s: &crate::safe::Safe, cfg: &Config, dns: &HashMap<IpAddr, String>, ip: &IpAddr) -> Option<u8> {
    if !cfg.safe_on {
        return None;
    }
    let i = s.lookup(ip, dns.get(ip).map(String::as_str))?;
    (!cfg.safe_off.iter().any(|o| o == crate::safe::SERVICES[i as usize].id)).then_some(i)
}

/// (trusted, hidden) for an address, using the IP rules and the name DNS gave it.
fn trust_for(rules: &[TrustRule], dns: &HashMap<IpAddr, String>, ip: &IpAddr) -> (bool, bool) {
    if rules.is_empty() {
        return (false, false);
    }
    let name = dns.get(ip);
    for r in rules {
        let (hit, show) = match r {
            TrustRule::Net(n, show) => (net_contains(n, ip), *show),
            TrustRule::Domain(d, show) => (name.is_some_and(|x| domain_is(x, d)), *show),
        };
        if hit {
            return (true, !show);
        }
    }
    (false, false)
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub exe: String,
    pub cmd: String,
    pub parent: u32,
    pub parent_name: String,
    pub started: u64,
    pub exited: bool,
    /// When Kestryl saw the process gone (ms, 0 = running or not known). Windows reuses
    /// process ids, so a file open that arrives well after this came from a newer process.
    #[serde(skip)]
    pub gone: u64,
    pub sim: bool,
}

impl ProcInfo {
    pub fn exe_key(&self) -> String {
        if self.exe.is_empty() {
            self.name.to_lowercase()
        } else {
            self.exe.to_lowercase()
        }
    }
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct SigInfo {
    pub status: String,
    pub signer: String,
}

#[derive(Default, Debug)]
pub struct PStat {
    pub out: u64,
    pub inb: u64,
    pub rate_out: u64,
    pub rate_in: u64,
    tick_out: u64,
    tick_in: u64,
    inet_out: u64,
    inet_in: u64,
    tick_iout: u64,
    tick_iin: u64,
    /// Internet bytes (out, in) per second, last 60 s.
    win: VecDeque<(u64, u64)>,
    pub last: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DnsEntry {
    pub t: u64,
    pub pid: u32,
    pub name: String,
    pub answers: Vec<String>,
    pub status: u32,
    pub flag: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Alert {
    pub id: u64,
    pub t: u64,
    pub last: u64,
    pub count: u32,
    pub sev: u8,
    pub rule: String,
    pub title: String,
    pub why: String,
    pub pid: u32,
    pub name: String,
    pub exe: String,
    pub signer: String,
    pub parent: String,
    pub cmd: String,
    pub ip: String,
    pub domain: String,
    pub port: u16,
    pub bytes_out: u64,
    pub read: bool,
    pub key: String,
    pub sim: bool,
    /// Files involved (passwords, cookies, documents...).
    pub files: Vec<String>,
    /// Windows services inside the process (svchost.exe).
    pub service: String,
    /// Not about one program: a Windows setting or Kestryl itself.
    pub system: bool,
    /// Where the program file came from ("downloaded from example.com").
    pub origin: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Listener {
    pub pid: u32,
    pub proto: Proto,
    pub addr: String,
    pub port: u16,
    pub exposed: bool,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct Adapter {
    pub name: String,
    pub mac: String,
    pub ips: Vec<String>,
    pub rx_rate: u64,
    pub tx_rate: u64,
    pub rx_total: u64,
    pub tx_total: u64,
}

#[derive(Default, Debug, Serialize, Clone)]
pub struct Stats {
    pub events: u64,
    pub dns_events: u64,
    pub parse_errors: u64,
    pub last_error: String,
    pub file_events: u64,
    pub file_hits: u64,
}

/// Is monitoring itself intact? Filled by the health check every 10 s.
#[derive(Default, Debug, Serialize, Clone)]
pub struct Health {
    /// ETW sessions alive (None = not checked / not expected).
    pub net: Option<bool>,
    pub files: Option<bool>,
    pub files_error: String,
    /// Events Windows dropped because the PC was too busy (both sessions).
    pub lost: u64,
    pub restarts: u32,
    pub blind: bool,
    pub checked: u64,
}

#[derive(Default, Clone)]
pub struct Dest {
    pub ip: String,
    pub domain: String,
    pub port: u16,
    pub bytes: u64,
}

struct DnsPending {
    t: u64,
    pid: u32,
    q: String,
    burst: bool,
    n: usize,
    /// The name is on a list of known malware servers.
    intel: Option<intel::Hit>,
}

/// A connection to a listed server, waiting for the process details: (pid, incoming, ip, domain, port, bytes out, list entry).
type IntelPending = (u32, bool, IpAddr, String, u16, u64, intel::Hit);

/// Events about a process can arrive this long (ms) after it exited; later ones with the same
/// process id belong to a newer process.
const REUSE_GAP: u64 = 3000;
/// How long a file open by a program not named yet waits for its late process-start event.
const START_WAIT: u64 = 8000;

/// "Only one program online" in force (Blocking tab, Advanced view).
#[derive(Clone, Debug, Serialize)]
pub struct OnlyApp {
    pub name: String,
    pub apps: Vec<String>,
    /// Folders whose programs may connect too (a game and its launcher).
    pub dirs: Vec<String>,
    pub start: u64,
    /// 0 = until you stop it.
    pub until: u64,
}

/// A program "Ask before connecting" held back, waiting for your answer.
#[derive(Clone, Debug, Serialize)]
pub struct AskReq {
    pub exe: String,
    pub name: String,
    pub first: u64,
    pub last: u64,
    pub dest: String,
    pub port: u16,
    pub n: u32,
    /// When it last popped up.
    #[serde(skip)]
    pub popped: u64,
}

/// Why a program over its data limit is blocked (log, and to know the block is a limit's).
pub const LIMIT_WHY: &str = "data limit";

/// Marks a limit whose block is still to be made, among the notices already given.
fn limit_tag(l: &crate::usage::Limit) -> String {
    format!("{}|block|{}", l.key, l.bytes)
}

/// Firewall work the main loop does outside the engine lock.
#[derive(Clone, Debug, PartialEq)]
pub enum FwTask {
    /// Remove a Kestryl rule (a block whose time is up).
    Remove(String),
    /// Block a program until `until` (0 = until removed); `why` goes to the log.
    Block { exe: String, until: u64, why: String },
}

/// A file open from the kernel file trace that matched a pattern; judged once the
/// process is known.
pub struct FileEvt {
    pub t: u64,
    pub pid: u32,
    pub path: String,
    pub secret: Option<Secret>,
    pub doc: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct SecretHit {
    pub t: u64,
    pub kind: &'static str,
    pub label: &'static str,
    pub path: String,
    #[serde(skip)]
    base_out: u64,
    pub uploaded: bool,
}

/// Documents/photos one program opened within a few minutes.
struct DocWin {
    t0: u64,
    seen: HashSet<u64>,
    sample: Vec<String>,
    collected: u64,
    base_out: u64,
    reported: bool,
}

pub struct Engine {
    pub flows: HashMap<FlowKey, Flow>,
    pub procs: HashMap<u32, ProcInfo>,
    pub pstats: HashMap<u32, PStat>,
    pub sigs: HashMap<String, SigInfo>,
    pub dns: HashMap<IpAddr, String>,
    pub dns_log: VecDeque<DnsEntry>,
    dns_pids: HashSet<u32>,
    dns_pending: Vec<DnsPending>,
    burst: HashMap<(u32, String), VecDeque<(u64, String)>>,
    /// Names the hosts file answers. Windows never sends them to a DNS server, so they
    /// cannot carry data out. Reading the DNS cache (Get-DnsClientCache) "looks up" every
    /// one of them at once, which looked like tunnelling with a large hosts blocklist.
    hosts_names: HashSet<String>,
    pub alerts: VecDeque<Alert>,
    seq: u64,
    pub notify: Vec<Alert>,
    pub cfg: Config,
    pub known: HashSet<String>,
    pub history: VecDeque<[u64; 2]>,
    pub up: u64,
    pub down: u64,
    pub adapters: Vec<Adapter>,
    pub local_ips: HashSet<IpAddr>,
    pub listeners: Vec<Listener>,
    /// TCP ports listening on a network-facing address: a connection on one of these is incoming.
    pub listen_ports: HashSet<u16>,
    /// (pid, remote ip, remote port, local port) of connections other devices opened.
    inbound_conns: HashSet<(u32, IpAddr, u16, u16)>,
    prev_open: HashSet<FlowKey>,
    first_poll: bool,
    pub totals: [u64; 2],
    pub stats: Stats,
    pub mode: String,
    pub elevated: bool,
    pub etw_error: String,
    pub sim: bool,
    /// Blocked domains whose IP list grew and needs a firewall refresh.
    pub fw_updates: Vec<String>,
    pub dirty_alerts: bool,
    pub dirty_cfg: bool,
    pub last_toast: Option<Alert>,
    /// Kestryl's own process and exe: their traffic (IP lookups) is shown but never judged,
    /// including a --simulate demo or a second copy of the same exe.
    pub own_pid: u32,
    pub own_exe: String,
    trust_rules: Vec<TrustRule>,
    /// Trusted programs whose file changed since they were trusted.
    pub trust_broken: HashSet<String>,
    pub file_pending: Vec<FileEvt>,
    pub secrets: HashMap<u32, Vec<SecretHit>>,
    docs: HashMap<u32, DocWin>,
    /// Windows services per process id (svchost.exe hosts many).
    pub services: HashMap<u32, Vec<String>>,
    /// Remote-control tools running right now: (pid, process name, product).
    pub remote_running: Vec<(u32, String, &'static str)>,
    pub today: Day,
    /// Finished days waiting to be saved (the date changed).
    pub done_days: Vec<Day>,
    /// Demo only: a made-up earlier day so the History tab has something to switch to.
    pub sim_days: Vec<Day>,
    pub hist_dirty: bool,
    /// Kestryl firewall rule ids last seen (None until the first look).
    fw_known: Option<HashSet<String>>,
    /// Rules Kestryl removed in the last minutes (id prefix, time): a security check that
    /// read the firewall just before must not report them as deleted by someone else.
    fw_forgot: Vec<(String, u64)>,
    /// No new try to block a program over its data limit before this time (the last one failed).
    limit_retry: u64,
    /// Camera and microphone uses waiting for a signature check: when Kestryl first saw them.
    sensor_wait: HashMap<(&'static str, String), u64>,
    pub audit: Value,
    pub audit_t: u64,
    pub audit_error: String,
    pub health: Health,
    ticks: u64,
    /// Process starts from the kernel trace: pid -> (time, parent pid, exe path). Names
    /// programs that exit before they could be looked up (Docker's helpers, one-shot tools).
    pub proc_starts: HashMap<u32, (u64, u32, String)>,
    /// Process exits from the kernel trace: pid -> time. A start record only names the program
    /// behind an event until shortly after its exit; later, Windows may have given the id to
    /// a new program (a closed Kestryl PowerShell check got the blame for a Docker helper).
    pub proc_ends: HashMap<u32, u64>,
    /// Exe paths that still need a signature check (picked up by the process loop).
    pub sig_queue: Vec<String>,
    /// What each checked file was (size, date): a replaced file is checked again.
    sig_stamps: HashMap<String, (u64, u64)>,
    /// The folder every Kestryl build of this copy lives in (dev builds: ...\target\).
    own_root: String,
    /// Pop-up guard: last pop-up per rule+program, and recent pop-up times.
    popped: HashMap<String, u64>,
    pop_log: VecDeque<u64>,
    /// Program blocks in Windows Firewall: exe key (lowercase) -> rule id.
    pub blocked_apps: HashMap<String, String>,
    /// IP / range blocks in Windows Firewall: (rule id, network).
    pub blocked_nets: Vec<(String, (IpAddr, u8))>,
    /// Connections seen moving data despite a block (pid, remote ip): the main loop
    /// closes them. A new firewall rule only stops new connections, and a blocked
    /// domain's new address is added to its rule a moment after the program used it.
    pub drops: Vec<(u32, IpAddr)>,
    dropped: HashMap<(u32, IpAddr), u64>,
    /// Lists of known malware servers (intel.rs), swapped in whole after each download.
    pub intel: Arc<Intel>,
    /// Known-safe services (Google, Microsoft 365, Windows Update, Apple).
    pub safe: Arc<crate::safe::Safe>,
    intel_pending: Vec<IntelPending>,
    /// Defender scans and hashes per exe key; paths waiting for their scan.
    pub scans: HashMap<String, Scan>,
    pub scan_queue: Vec<String>,
    /// Camera / microphone use as Windows records it, and what is on right now.
    pub sensor_uses: Vec<Use>,
    sensor_on: HashSet<(&'static str, String)>,
    /// When each program's camera / microphone pop-up was last shown (so a flickering
    /// on/off doesn't pop up again and again).
    sensor_popped: HashMap<(&'static str, String), u64>,
    /// Country and company of addresses (offline, geo.rs); swapped in whole after a download.
    pub geo: Arc<crate::geo::Geo>,
    /// This PC's country from Windows' region setting ("JP").
    pub home: String,
    /// "While you were away": the period in progress, internet bytes per process per minute
    /// for the last 15 minutes (to count from the last input, not from when it was noticed),
    /// and the finished reports.
    pub away: Option<away::Session>,
    minutes: VecDeque<(u64, HashMap<u32, (u64, u64)>)>,
    presence_t: u64,
    pub away_reports: VecDeque<away::Report>,
    pub away_dirty: bool,
    /// Last payment detail seen on the clipboard (clipboard guard), for 3 s.
    clip_last: Option<clip::Seen>,
    /// Where program files came from (Mark of the Web), per exe key.
    origins: HashMap<String, Value>,
    /// Data use per program per billing period (usage.rs), and bytes per process not yet
    /// put on a program: pid -> (out, in, rounds waited).
    pub usage: crate::usage::Usage,
    pub usage_dirty: bool,
    usage_pend: HashMap<u32, (u64, u64, u8)>,
    /// Windows Firewall blocks new outgoing connections by default: the "Cut off" of
    /// Kestryl 1.9.1 and earlier (which survived restarts), or someone's own setting.
    pub cut_off: bool,
    /// Kestryl's "Cut off" in force (WFP filters: ends with Kestryl or a restart).
    pub cut: bool,
    /// "Only one program online" in force.
    pub only: Option<OnlyApp>,
    /// Programs "Ask before connecting" held back.
    pub ask_pending: Vec<AskReq>,
    /// The WFP filters need to be set again (only-one-program or ask mode changed).
    pub wfp_dirty: bool,
    /// Number of the last filter request (`wfp_request`), so an older one never wins.
    wfp_seq: u64,
    /// An allowed program was held back: when the filters were last set again for that.
    wfp_retry: u64,
    /// Setting the filters failed: when to try again (0 = no need), and how often it failed.
    wfp_again: u64,
    wfp_fails: u32,
    /// Addresses DNS gave for a name no website block covers: ip -> that name. A blocked
    /// site sharing one (a CDN or cloud front door) must not take that name down with it.
    shared_ips: HashMap<IpAddr, String>,
    /// Names in Kestryl's hosts-file section, and how often programs asked for them today.
    pub adblock: Arc<HashSet<String>>,
    pub adblock_names: usize,
    pub adblock_applied: crate::adblock::Applied,
    ab_day: String,
    ab_hits: HashMap<String, u64>,
    ab_apps: HashMap<String, u64>,
    ab_total: u64,
    /// Firewall work for the main loop.
    pub fw_tasks: Vec<FwTask>,
    /// Kestryl rules switched off right now (they belong to a profile that is off).
    pub off_rules: HashSet<String>,
}

impl Engine {
    pub fn new(cfg: Config, alerts: Vec<Alert>) -> Self {
        let seq = alerts.iter().map(|a| a.id).max().unwrap_or(0);
        // "pid 1234" entries came from programs that exited before they could be named.
        let known = cfg.known.iter().filter(|k| !k.starts_with("pid ")).cloned().collect();
        let (day, _) = local_day_hour();
        let own_exe = std::env::current_exe().map(|p| p.display().to_string().to_lowercase()).unwrap_or_default();
        let mut e = Engine {
            flows: HashMap::new(),
            procs: HashMap::new(),
            pstats: HashMap::new(),
            sigs: HashMap::new(),
            dns: HashMap::new(),
            dns_log: VecDeque::new(),
            dns_pids: HashSet::new(),
            dns_pending: Vec::new(),
            burst: HashMap::new(),
            hosts_names: HashSet::new(),
            alerts: alerts.into_iter().filter(|a| !a.sim).collect(),
            seq,
            notify: Vec::new(),
            cfg,
            known,
            history: VecDeque::new(),
            up: 0,
            down: 0,
            adapters: Vec::new(),
            local_ips: HashSet::new(),
            listeners: Vec::new(),
            listen_ports: HashSet::new(),
            inbound_conns: HashSet::new(),
            prev_open: HashSet::new(),
            first_poll: true,
            totals: [0, 0],
            stats: Stats::default(),
            mode: "starting".into(),
            elevated: false,
            etw_error: String::new(),
            sim: false,
            fw_updates: Vec::new(),
            dirty_alerts: false,
            dirty_cfg: false,
            last_toast: None,
            own_pid: std::process::id(),
            own_root: own_root(&own_exe),
            own_exe,
            trust_rules: Vec::new(),
            trust_broken: HashSet::new(),
            file_pending: Vec::new(),
            secrets: HashMap::new(),
            docs: HashMap::new(),
            services: HashMap::new(),
            remote_running: Vec::new(),
            today: Day::new(day),
            done_days: Vec::new(),
            sim_days: Vec::new(),
            hist_dirty: false,
            fw_known: None,
            audit: Value::Null,
            audit_t: 0,
            audit_error: String::new(),
            health: Health::default(),
            ticks: 0,
            proc_starts: HashMap::new(),
            proc_ends: HashMap::new(),
            sig_queue: Vec::new(),
            sig_stamps: HashMap::new(),
            fw_forgot: Vec::new(),
            limit_retry: 0,
            sensor_wait: HashMap::new(),
            wfp_retry: 0,
            wfp_again: 0,
            wfp_fails: 0,
            popped: HashMap::new(),
            pop_log: VecDeque::new(),
            blocked_apps: HashMap::new(),
            blocked_nets: Vec::new(),
            drops: Vec::new(),
            dropped: HashMap::new(),
            intel: Arc::new(Intel::default()),
            safe: Arc::new(crate::safe::from_texts("", "", "", [0, 0], &HashMap::new())),
            intel_pending: Vec::new(),
            scans: HashMap::new(),
            scan_queue: Vec::new(),
            sensor_uses: Vec::new(),
            sensor_on: HashSet::new(),
            sensor_popped: HashMap::new(),
            geo: Arc::new(crate::geo::Geo::default()),
            home: String::new(),
            away: None,
            minutes: VecDeque::new(),
            presence_t: 0,
            away_reports: VecDeque::new(),
            away_dirty: false,
            clip_last: None,
            origins: HashMap::new(),
            usage: crate::usage::Usage::default(),
            usage_dirty: false,
            usage_pend: HashMap::new(),
            cut_off: false,
            cut: false,
            only: None,
            ask_pending: Vec::new(),
            wfp_dirty: false,
            wfp_seq: 0,
            shared_ips: HashMap::new(),
            adblock: Arc::new(HashSet::new()),
            adblock_names: 0,
            adblock_applied: crate::adblock::Applied::default(),
            ab_day: String::new(),
            ab_hits: HashMap::new(),
            ab_apps: HashMap::new(),
            ab_total: 0,
            fw_tasks: Vec::new(),
            off_rules: HashSet::new(),
        };
        e.rebuild_trust();
        // Alerts an older version raised about Kestryl itself.
        let keep: VecDeque<Alert> = e.alerts.iter().filter(|a| a.exe.is_empty() || !e.is_own_exe(&a.exe.to_lowercase())).cloned().collect();
        e.alerts = keep;
        e
    }

    /// Call after `cfg.trusted_dests` changes.
    pub fn rebuild_trust(&mut self) {
        self.trust_rules = self
            .cfg
            .trusted_dests
            .iter()
            .map(|t| match parse_net(&t.target) {
                Some(n) => TrustRule::Net(n, t.show),
                None => TrustRule::Domain(t.target.to_lowercase(), t.show),
            })
            .collect();
    }

    /// Drops addresses that never belong in a domain block (root and .com/.net name
    /// servers that slipped in from DNS referrals). Queues a firewall refresh if any did.
    pub fn clean_domain_blocks(&mut self) {
        for b in self.cfg.domain_blocks.iter_mut() {
            let n = b.ips.len();
            b.ips.retain(|i| i.parse::<IpAddr>().is_ok_and(|ip| !detect::is_dns_infra(&ip)));
            if b.ips.len() != n && !self.fw_updates.contains(&b.domain) {
                self.fw_updates.push(b.domain.clone());
                self.dirty_cfg = true;
            }
        }
    }

    /// Takes the program and IP blocks from a firewall rule list (`firewall::list`).
    pub fn set_blocks(&mut self, v: &Value) {
        let before: HashSet<String> = self.blocked_apps.keys().cloned().collect();
        self.read_blocks(v);
        // Ask mode leaves blocked programs off its allow filters: one whose block ended (time
        // up, a profile switched off) would stay held back without a question.
        if self.cfg.ask.on && (before.len() != self.blocked_apps.len() || before.iter().any(|k| !self.blocked_apps.contains_key(k))) {
            self.wfp_dirty = true;
        }
    }

    fn read_blocks(&mut self, v: &Value) {
        self.blocked_apps.clear();
        self.blocked_nets.clear();
        self.off_rules.clear();
        if let Some(c) = v["cut_off"].as_bool() {
            self.cut_off = c;
        }
        for r in v["rules"].as_array().into_iter().flatten() {
            let (id, target) = (r["id"].as_str().unwrap_or(""), r["target"].as_str().unwrap_or(""));
            if r["enabled"].as_bool() == Some(false) && !id.is_empty() {
                self.off_rules.insert(id.to_string());
            }
            if r["enabled"].as_bool() == Some(false) || id.is_empty() {
                continue;
            }
            match r["kind"].as_str() {
                Some("app") => {
                    self.blocked_apps.insert(target.to_lowercase(), id.to_string());
                }
                Some("ip") => {
                    if let Some(n) = parse_net(target) {
                        self.blocked_nets.push((id.to_string(), n));
                    }
                }
                _ => {}
            }
        }
    }

    /// Running processes of this exe (to close their connections).
    pub fn pids_of(&self, exe: &str) -> Vec<u32> {
        let k = exe.to_lowercase();
        self.procs.values().filter(|p| !p.exited && p.exe_key() == k).map(|p| p.pid).collect()
    }

    /// Queues every connection that moved data in the last 2 s although its program,
    /// IP or domain is blocked. Each one at most every 2 s.
    fn enforce_blocks(&mut self, now: u64) {
        if self.sim || (self.blocked_apps.is_empty() && self.blocked_nets.is_empty() && self.cfg.domain_blocks.is_empty()) {
            return;
        }
        let dom: HashSet<IpAddr> = self
            .cfg
            .domain_blocks
            .iter()
            .filter(|b| !self.off_rules.contains(&b.id))
            .flat_map(|b| b.ips.iter().filter_map(|i| i.parse::<IpAddr>().ok()))
            .map(norm_ip)
            .collect();
        for (k, f) in &self.flows {
            if k.inb || f.last + 2000 < now || k.ip.is_loopback() {
                continue;
            }
            let app = self.procs.get(&k.pid).is_some_and(|p| self.blocked_apps.contains_key(&p.exe_key()));
            if !(app || dom.contains(&k.ip) || self.blocked_nets.iter().any(|(_, n)| net_contains(n, &k.ip))) {
                continue;
            }
            if self.dropped.get(&(k.pid, k.ip)).is_some_and(|t| t + 2000 > now) {
                continue;
            }
            self.dropped.insert((k.pid, k.ip), now);
            self.drops.push((k.pid, k.ip));
        }
        self.dropped.retain(|_, t| *t + 60_000 > now);
    }

    /// (trusted, hidden) for a DNS name (domain rules only).
    pub fn name_trust(&self, name: &str) -> (bool, bool) {
        for r in &self.trust_rules {
            if let TrustRule::Domain(d, show) = r {
                if domain_is(name, d) {
                    return (true, !show);
                }
            }
        }
        (false, false)
    }

    /// A program a trusted destination must not hide or silence: unsigned, in a temp or
    /// download folder, a script host or Windows tool, or not checked yet.
    fn untrusty_pid(&self, pid: u32) -> bool {
        match self.view(pid) {
            None => true,
            Some(v) => v.shady() || v.sig == "pending" || v.script != Script::None,
        }
    }

    fn ensure_flow(&mut self, now: u64, key: FlowKey) -> &mut Flow {
        if !self.flows.contains_key(&key) {
            let (mut trusted, mut hidden) = trust_for(&self.trust_rules, &self.dns, &key.ip);
            if trusted && self.untrusty_pid(key.pid) {
                (trusted, hidden) = (false, false);
            }
            let mut f = Flow::new(now);
            f.trusted = trusted;
            f.hidden = hidden;
            f.safe = safe_pick(&self.safe, &self.cfg, &self.dns, &key.ip);
            self.flows.insert(key, f);
        }
        self.flows.get_mut(&key).expect("just inserted")
    }

    pub fn is_local(&self, ip: &IpAddr) -> bool {
        self.local_ips.contains(&norm_ip(*ip))
    }

    /// Kestryl itself, or another build of this same copy (a debug build or the --simulate
    /// demo next to the release exe). Their IP-info lookups are Kestryl's, not a threat.
    pub fn is_own_exe(&self, k: &str) -> bool {
        if self.own_exe.is_empty() || k.is_empty() {
            return false;
        }
        let file = k.rsplit('\\').next().unwrap_or("");
        k == self.own_exe || (!self.own_root.is_empty() && k.starts_with(&self.own_root) && file.starts_with("kestryl") && file.ends_with(".exe"))
    }

    /// Kestryl's own work, never judged: this process, a program it started itself (its
    /// PowerShell checks, Defender scans, Packet Monitor), or another build of this copy.
    pub fn is_own_pid(&self, pid: u32) -> bool {
        if pid == self.own_pid {
            return true;
        }
        match self.procs.get(&pid) {
            Some(p) if p.sim => false,
            Some(p) => is_own_child(pid) || self.is_own_exe(&p.exe_key()),
            None => is_own_child(pid),
        }
    }

    /// Exe keys of Kestryl builds that are running now.
    fn own_keys(&self) -> HashSet<String> {
        let mut s: HashSet<String> = self.procs.values().map(|p| p.exe_key()).filter(|k| self.is_own_exe(k)).collect();
        if !self.own_exe.is_empty() {
            s.insert(self.own_exe.clone());
        }
        s
    }

    /// What was done about an alert since it was raised, as things are now: its program blocked
    /// (or allowed or trusted), or its site blocked. "" when nothing yet.
    pub fn alert_done(&self, a: &Alert) -> &'static str {
        let k = a.exe.to_lowercase();
        if !k.is_empty() && self.blocked_apps.contains_key(&k) {
            return "blocked";
        }
        if !a.domain.is_empty() && self.cfg.domain_blocks.iter().any(|b| !b.tracker && b.domain.eq_ignore_ascii_case(&a.domain)) {
            return "site_blocked";
        }
        if a.rule == "ask_connect" && !k.is_empty() && self.cfg.ask.allowed.contains(&k) && !self.ask_pending.iter().any(|r| r.exe.eq_ignore_ascii_case(&a.exe)) {
            return "allowed";
        }
        if !k.is_empty() && !a.system && self.cfg.trusted.contains(&k) {
            return "trusted";
        }
        ""
    }

    pub fn is_trusted(&self, exe_key: &str) -> bool {
        self.is_own_exe(exe_key) || (self.cfg.trusted.iter().any(|t| t == exe_key) && !self.trust_broken.contains(exe_key)) || self.av_of(exe_key).is_some()
    }

    fn trusted_set(&self) -> HashSet<String> {
        let mut s: HashSet<String> = self.cfg.trusted.iter().filter(|t| !self.trust_broken.contains(*t)).cloned().collect();
        s.extend(self.own_keys());
        s.extend(self.sigs.keys().filter(|k| self.av_of(k).is_some()).cloned());
        s
    }

    /// The antivirus product this program is (signed by its maker, in its own folder).
    pub fn av_of(&self, exe_key: &str) -> Option<&'static str> {
        let sig = self.sigs.get(exe_key)?;
        let name = exe_key.rsplit('\\').next().unwrap_or(exe_key);
        detect::av_engine(name, exe_key, &sig.status, &sig.signer)
    }

    pub fn view(&self, pid: u32) -> Option<ProcView> {
        let info = self.procs.get(&pid)?;
        let name = info.name.to_lowercase();
        let exe_key = info.exe_key();
        let (sig, class) = if pid == 0 || pid == 4 {
            ("signed".to_string(), Class::System)
        } else {
            let class = detect::classify(&info.exe.to_lowercase());
            let sig = if info.exe.is_empty() {
                "unknown".to_string()
            } else {
                self.sigs.get(&exe_key).map(|s| s.status.clone()).unwrap_or_else(|| "pending".into())
            };
            (sig, class)
        };
        Some(ProcView {
            script: detect::script_kind(&name),
            browser: detect::is_browser_at(&name, &exe_key),
            name,
            exe_key,
            sig,
            class,
        })
    }

    // ---------------------------------------------------------------- ingest

    fn is_inbound(&self, pid: u32, ip: &IpAddr, rport: u16, lport: u16) -> bool {
        lport != 0 && (self.listen_ports.contains(&lport) || self.inbound_conns.contains(&(pid, *ip, rport, lport)))
    }

    /// Bytes of one packet. `port` is the remote port, `lport` the local one (0 = unknown).
    #[allow(clippy::too_many_arguments)]
    pub fn on_packet(&mut self, now: u64, pid: u32, proto: Proto, ip: IpAddr, port: u16, lport: u16, size: u64, outbound: bool) {
        let ip = norm_ip(ip);
        let sc = scope(&ip);
        if sc == Scope::Loopback {
            return;
        }
        let inb = proto == Proto::Tcp && self.is_inbound(pid, &ip, port, lport);
        let key = FlowKey { pid, proto, ip, port: if inb { lport } else { port }, inb };
        let f = self.ensure_flow(now, key);
        if outbound {
            f.out += size;
            f.new_bytes = true;
        } else {
            f.inb += size;
            if inb {
                f.new_bytes = true;
            }
        }
        f.last = now;
        if f.hidden {
            // Trusted and not shown: not counted in any total but Data use, which counts
            // every byte that goes over the data plan.
            if sc == Scope::Internet && !self.sim {
                let u = self.usage_pend.entry(pid).or_default();
                if outbound {
                    u.0 += size;
                } else {
                    u.1 += size;
                }
            }
            return;
        }
        let p = self.pstats.entry(pid).or_default();
        p.last = now;
        if outbound {
            p.out += size;
            self.totals[0] += size;
            if sc == Scope::Internet {
                p.inet_out += size;
            }
        } else {
            p.inb += size;
            self.totals[1] += size;
            if sc == Scope::Internet {
                p.inet_in += size;
            }
        }
        if sc == Scope::Internet {
            if let Some(a) = self.away.as_mut() {
                let x = a.by_pid.entry(pid).or_default();
                if outbound {
                    x.out += size;
                    *x.dests.entry(ip).or_default() += size;
                } else {
                    x.inn += size;
                }
            }
        }
    }

    pub fn on_connect(&mut self, now: u64, pid: u32, proto: Proto, ip: IpAddr, port: u16) {
        let ip = norm_ip(ip);
        if scope(&ip) == Scope::Loopback {
            return;
        }
        let f = self.ensure_flow(now, FlowKey { pid, proto, ip, port, inb: false });
        f.connects.push_back(now);
        if f.connects.len() > 24 {
            f.connects.pop_front();
        }
        f.new_connect = true;
        f.open = true;
        f.last = now;
        if !f.hidden {
            self.pstats.entry(pid).or_default().last = now;
        }
    }

    /// Another device's connection to this PC was accepted (TCP accept event).
    pub fn on_accept(&mut self, now: u64, pid: u32, ip: IpAddr, rport: u16, lport: u16) {
        let ip = norm_ip(ip);
        if scope(&ip) == Scope::Loopback || !self.listen_ports.contains(&lport) {
            return; // only count it when something really listens on that port
        }
        if self.inbound_conns.len() > 20_000 {
            self.inbound_conns.clear();
        }
        self.inbound_conns.insert((pid, ip, rport, lport));
        let f = self.ensure_flow(now, FlowKey { pid, proto: Proto::Tcp, ip, port: lport, inb: true });
        f.connects.push_back(now);
        if f.connects.len() > 24 {
            f.connects.pop_front();
        }
        f.new_connect = true;
        f.open = true;
        f.last = now;
        if !f.hidden {
            self.pstats.entry(pid).or_default().last = now;
        }
    }

    pub fn on_dns(&mut self, now: u64, pid: u32, name: &str, ips: Vec<IpAddr>, status: u32) {
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() {
            return;
        }
        self.stats.dns_events += 1;
        if self.dns.len() > 50_000 {
            self.dns.clear();
        }
        let mut answers = Vec::new();
        for ip in ips {
            let ip = norm_ip(ip);
            // A failed lookup or a referral can list root / TLD name servers: not this name's address.
            if status != 0 || detect::is_dns_infra(&ip) {
                continue;
            }
            self.dns.insert(ip, name.clone());
            answers.push(ip.to_string());
        }
        let mut flag = String::new();
        let name_trusted = self.name_trust(&name).0;
        let blocked = self.adblock.contains(&name);
        if blocked {
            self.count_blocked(&name, pid);
        }
        let local = self.hosts_names.contains(&name) || blocked;
        if let Some(h) = self.intel.domain(&name).filter(|_| !name_trusted && status == 0 && !self.is_own_pid(pid)) {
            self.dns_pending.push(DnsPending { t: now, pid, q: name.clone(), burst: false, n: 0, intel: Some(h) });
            flag = "known malware server".into();
        } else if name_trusted || local {
            // trusted, or answered by the hosts file: no tunnelling checks
        } else if let Some((len, _)) = detect::dns_long_label(&name) {
            self.dns_pending.push(DnsPending { t: now, pid, q: name.clone(), burst: false, n: len, intel: None });
            flag = "unusual name".into();
        }
        let base = base_domain(&name);
        if base != name && !name_trusted && !local {
            let q = self.burst.entry((pid, base.clone())).or_default();
            q.push_back((now, name.clone()));
            while q.front().is_some_and(|(t, _)| *t + MIN < now) || q.len() > 400 {
                q.pop_front();
            }
            let uniq: HashSet<&String> = q.iter().map(|(_, n)| n).collect();
            if uniq.len() >= detect::dns_burst_threshold() {
                let n = uniq.len();
                q.clear();
                self.dns_pending.push(DnsPending { t: now, pid, q: base.clone(), burst: true, n, intel: None });
                flag = "many subdomains".into();
            }
        }
        // An address DNS also gives for a name no website block covers is shared: a CDN or a
        // cloud front door serving many sites. Blocking it takes those sites down with the
        // blocked one (a block of a Microsoft telemetry name grew to 164 addresses and took
        // Windows Search and the Store with it), so it leaves the block, and is never added.
        let covered = self.cfg.domain_blocks.iter().any(|b| domain_is(&name, &b.domain));
        if !covered && !local && !answers.is_empty() {
            let mut freed: Vec<(String, String)> = Vec::new();
            for a in &answers {
                let Ok(ip) = a.parse::<IpAddr>() else { continue };
                if scope(&ip) != Scope::Internet {
                    continue;
                }
                if self.shared_ips.len() > 50_000 {
                    self.shared_ips.clear();
                }
                self.shared_ips.insert(ip, name.clone());
                for b in self.cfg.domain_blocks.iter_mut() {
                    // The last address stays: the block was asked for, and the rule needs one.
                    if b.ips.len() > 1 && b.ips.iter().any(|i| i == a) {
                        b.ips.retain(|i| i != a);
                        freed.push((b.domain.clone(), a.clone()));
                        if !self.fw_updates.contains(&b.domain) {
                            self.fw_updates.push(b.domain.clone());
                        }
                        self.dirty_cfg = true;
                    }
                }
            }
            for (d, ip) in freed {
                log(&format!("block of {d}: {ip} is shared with {name}, no longer blocked"));
                self.raise_sys(
                    now,
                    Finding {
                        rule: "block_shared",
                        sev: 1,
                        title: format!("Kestryl stopped blocking an address that {d} shares with other sites"),
                        why: format!("{ip} serves {d} and also {name}, so blocking it would block {name} too. Kestryl blocks websites by address, and big services share addresses (content delivery networks, cloud front doors). {d} stays blocked on the addresses only it uses. To block it by name instead, add it under Ad blocking → Always block."),
                        group: d.clone(),
                    },
                    "Kestryl",
                );
            }
        }
        for b in self.cfg.domain_blocks.iter_mut() {
            if domain_is(&name, &b.domain) {
                let mut changed = false;
                for a in &answers {
                    // Internet addresses only, as when the block was made (`firewall::domain_ips`):
                    // a hosts-file answer (0.0.0.0 from ad blocking, 127.0.0.1) or a private one
                    // from the company's DNS would block that local address for every program.
                    let Ok(ip) = a.parse::<IpAddr>() else { continue };
                    if scope(&ip) != Scope::Internet {
                        continue;
                    }
                    let shared = self.shared_ips.contains_key(&norm_ip(ip));
                    if !shared && !b.ips.contains(a) {
                        b.ips.push(a.clone());
                        changed = true;
                    }
                }
                if changed && !self.fw_updates.contains(&b.domain) {
                    self.fw_updates.push(b.domain.clone());
                    self.dirty_cfg = true;
                }
            }
        }
        self.dns_pids.insert(pid);
        self.dns_log.push_front(DnsEntry { t: now, pid, name, answers, status, flag });
        self.dns_log.truncate(3000);
    }

    /// Socket-table poll: which TCP connections are open right now, as
    /// (pid, remote ip, remote port, local port). In limited mode (no ETW) this is also
    /// how new connections are noticed.
    pub fn sync_open(&mut self, now: u64, open: HashSet<(u32, IpAddr, u16, u16)>, count_new: bool) {
        let first_poll = self.first_poll;
        let mut keys = HashSet::new();
        for &(pid, ip, rport, lport) in &open {
            let ip = norm_ip(ip);
            if scope(&ip) == Scope::Loopback {
                continue;
            }
            let inb = self.is_inbound(pid, &ip, rport, lport);
            let key = FlowKey { pid, proto: Proto::Tcp, ip, port: if inb { lport } else { rport }, inb };
            keys.insert(key);
            let isnew = !self.prev_open.contains(&key);
            let f = self.ensure_flow(now, key);
            f.open = true;
            if isnew && count_new && !first_poll {
                f.connects.push_back(now);
                if f.connects.len() > 24 {
                    f.connects.pop_front();
                }
                f.new_connect = true;
                f.last = now;
            }
            if f.hidden {
                continue;
            }
            let flast = f.last;
            let p = self.pstats.entry(pid).or_default();
            if isnew {
                p.last = p.last.max(flast);
            }
        }
        for (k, f) in self.flows.iter_mut() {
            if k.proto == Proto::Tcp && !self.procs.get(&k.pid).is_some_and(|p| p.sim) {
                f.open = keys.contains(k);
            }
        }
        self.prev_open = keys;
        self.first_poll = false;
    }

    /// A process started (kernel process trace): remember its path and parent, and drop a
    /// stale entry left by an earlier process with the same id.
    pub fn on_proc_start(&mut self, now: u64, pid: u32, ppid: u32, exe: String) {
        if self.proc_starts.len() > 20_000 {
            self.proc_starts.retain(|_, s| s.0 + 10 * MIN > now);
        }
        if self.procs.get(&pid).is_some_and(|p| !p.sim && (p.exited || !p.exe.eq_ignore_ascii_case(&exe))) {
            self.procs.remove(&pid);
        }
        crate::util::own_child_reused(pid, now);
        self.proc_ends.remove(&pid);
        self.proc_starts.insert(pid, (now, ppid, exe));
    }

    /// A process exited (kernel process trace).
    pub fn on_proc_stop(&mut self, now: u64, pid: u32) {
        if pid <= 4 {
            return;
        }
        if self.proc_ends.len() > 20_000 {
            self.proc_ends.retain(|_, t| *t + 10 * MIN > now);
        }
        self.proc_ends.insert(pid, now);
        if let Some(p) = self.procs.get_mut(&pid).filter(|p| !p.sim) {
            p.exited = true;
            if p.gone == 0 {
                p.gone = now;
            }
        }
    }

    /// Process details from its start event (for programs that are already gone).
    pub fn info_from_start(&self, pid: u32) -> Option<ProcInfo> {
        self.info_from_start_at(pid, 0)
    }

    /// The start record of the program that had process id `pid` at time `at` (0 = any time):
    /// none when that program had already exited well before `at`.
    pub fn info_from_start_at(&self, pid: u32, at: u64) -> Option<ProcInfo> {
        if at != 0 && self.proc_ends.get(&pid).is_some_and(|end| end + REUSE_GAP < at) {
            return None;
        }
        let (_, ppid, exe) = self.proc_starts.get(&pid)?;
        let base = |p: &str| p.rsplit('\\').next().unwrap_or(p).to_string();
        let parent_name = self
            .procs
            .get(ppid)
            .map(|p| p.name.clone())
            .or_else(|| self.proc_starts.get(ppid).map(|s| base(&s.2)))
            .unwrap_or_default();
        Some(ProcInfo { pid, name: base(exe), exe: exe.clone(), parent: *ppid, parent_name, ..Default::default() })
    }

    /// A program was started: does its file need a signature check? Yes the first time, and
    /// when the file is not the one that was checked (an update, or a replaced file: `stamp`
    /// is what it is now, from `scan::stamp`). Marks it as waiting for the result.
    pub fn want_sig(&mut self, exe: &str, stamp: (u64, u64)) -> bool {
        let key = exe.to_lowercase();
        let want = match self.sigs.get(&key).map(|s| s.status.as_str()) {
            None => true,
            Some("pending") => false,
            _ => stamp != (0, 0) && self.sig_stamps.get(&key).is_some_and(|s| *s != stamp),
        };
        if want {
            self.sigs.insert(key, SigInfo { status: "pending".into(), signer: String::new() });
        }
        want
    }

    /// The result of a signature check of the file as it was at `stamp`.
    pub fn on_sig(&mut self, exe: &str, stamp: (u64, u64), sig: SigInfo) {
        let key = exe.to_lowercase();
        self.sig_stamps.insert(key.clone(), stamp);
        self.sigs.insert(key, sig);
    }

    /// Adds process details learnt from a start event, and queues its signature check.
    fn adopt_start(&mut self, pid: u32, at: u64) -> bool {
        let Some(info) = self.info_from_start_at(pid, at) else { return false };
        if self.want_sig(&info.exe, crate::scan::stamp(&info.exe)) {
            self.sig_queue.push(info.exe.clone());
        }
        self.procs.insert(pid, info);
        true
    }

    /// A file open from the kernel file trace that matched a secret or document pattern.
    pub fn on_file(&mut self, now: u64, pid: u32, path: String, secret: Option<Secret>, doc: bool) {
        self.stats.file_hits += 1;
        if self.file_pending.len() < 20_000 {
            self.file_pending.push(FileEvt { t: now, pid, path, secret, doc });
        }
    }

    /// PIDs we have traffic for but no process details yet.
    pub fn unknown_pids(&self) -> Vec<u32> {
        let mut v: HashSet<u32> = HashSet::new();
        let files = self.file_pending.iter().map(|f| &f.pid);
        for pid in self.pstats.keys().chain(self.dns_pids.iter()).chain(self.listeners.iter().map(|l| &l.pid)).chain(files) {
            if !self.procs.contains_key(pid) {
                v.insert(*pid);
            }
        }
        v.into_iter().collect()
    }

    // ---------------------------------------------------------------- analysis

    pub fn tick(&mut self, now: u64) {
        self.ticks += 1;
        // Trusted destinations never hide or silence a shady program.
        let pids: HashSet<u32> = self.flows.keys().map(|k| k.pid).collect();
        let untrusty: HashSet<u32> = pids.into_iter().filter(|p| self.untrusty_pid(*p)).collect();
        let (rules, dns) = (&self.trust_rules, &self.dns);
        for (k, f) in self.flows.iter_mut() {
            let (t, h) = trust_for(rules, dns, &k.ip);
            (f.trusted, f.hidden) = if t && untrusty.contains(&k.pid) { (false, false) } else { (t, h) };
            f.rate_out = f.out - f.tick_out;
            f.rate_in = f.inb - f.tick_in;
            f.tick_out = f.out;
            f.tick_in = f.inb;
        }
        let minute = now / MIN * MIN;
        if self.minutes.back().is_none_or(|(m, _)| *m != minute) {
            self.minutes.push_back((minute, HashMap::new()));
            while self.minutes.len() > 16 {
                self.minutes.pop_front();
            }
        }
        let bucket = &mut self.minutes.back_mut().expect("just pushed").1;
        for (pid, p) in self.pstats.iter_mut() {
            p.rate_out = p.out - p.tick_out;
            p.rate_in = p.inb - p.tick_in;
            p.tick_out = p.out;
            p.tick_in = p.inb;
            let d = (p.inet_out - p.tick_iout, p.inet_in - p.tick_iin);
            p.win.push_back(d);
            if d != (0, 0) {
                let b = bucket.entry(*pid).or_default();
                b.0 += d.0;
                b.1 += d.1;
            }
            p.tick_iout = p.inet_out;
            p.tick_iin = p.inet_in;
            if p.win.len() > 60 {
                p.win.pop_front();
            }
            if d != (0, 0) && !self.sim {
                let u = self.usage_pend.entry(*pid).or_default();
                u.0 += d.0;
                u.1 += d.1;
            }
        }
        if self.ticks % 5 == 0 {
            self.fold_away(false);
        }
        if self.ticks % 10 == 0 {
            self.fold_usage();
        }
        if self.ticks % 30 == 0 {
            self.check_limits(now);
            self.check_expiry(now);
        }
        if self.only.as_ref().is_some_and(|o| o.until != 0 && now >= o.until) {
            let o = self.only.take().expect("checked");
            self.wfp_dirty = true;
            self.raise_sys(now, Finding { rule: "only_app", sev: 1, title: format!("Time is up: every program can go online again ({} only)", o.name), why: "\"Only one program online\" ended by itself, as set. Windows Firewall rules and your blocks apply as before.".into(), group: "only".into() }, "Kestryl");
        }

        self.enforce_blocks(now);
        self.process_files(now);
        if self.ticks % 10 == 0 {
            self.check_trust(now);
        }
        let trusted_keys = self.trusted_set();
        let own_keys = self.own_keys();
        let views: HashMap<u32, ProcView> =
            self.pstats.keys().filter_map(|&pid| self.view(pid).map(|v| (pid, v))).collect();
        let learning = now < self.cfg.learning_until;
        let mut found: Vec<(u32, Finding, Dest)> = Vec::new();
        let own: HashSet<u32> = self.flows.keys().map(|k| k.pid).chain(self.pstats.keys().copied()).filter(|p| self.is_own_pid(*p)).collect();

        for (k, f) in self.flows.iter_mut() {
            if !(f.new_bytes || f.new_connect) {
                continue;
            }
            if f.new_connect && f.safe.is_none() {
                // The DNS answer may have come after the flow was first seen.
                f.safe = safe_pick(&self.safe, &self.cfg, &self.dns, &k.ip);
            }
            if f.new_connect && !own.contains(&k.pid) {
                let dom = self.dns.get(&k.ip).cloned().unwrap_or_default();
                if let Some(h) = self.intel.ip(&k.ip).or_else(|| if dom.is_empty() { None } else { self.intel.domain(&dom) }) {
                    self.intel_pending.push((k.pid, k.inb, k.ip, dom, k.port, f.out, h));
                }
            }
            if own.contains(&k.pid) || f.trusted {
                f.new_bytes = false;
                f.new_connect = false;
                continue;
            }
            let Some(v) = views.get(&k.pid) else {
                if f.first + 30_000 < now {
                    f.new_bytes = false;
                    f.new_connect = false;
                }
                continue;
            };
            if v.sig == "pending" && f.first + 15_000 > now {
                continue; // wait for the signature check
            }
            let internet = scope(&k.ip) == Scope::Internet;
            let domain = self.dns.get(&k.ip).map(String::as_str).unwrap_or("");
            let dest = Dest { ip: k.ip.to_string(), domain: domain.to_string(), port: k.port, bytes: f.out };
            let trusted = trusted_keys.contains(&v.exe_key);
            let facts = FlowFacts {
                ip: k.ip,
                port: k.port,
                udp: k.proto == Proto::Udp,
                domain,
                out: f.out,
                inb: f.inb,
                new_connect: f.new_connect,
                connects: &f.connects,
            };
            if k.inb {
                if !trusted {
                    for fd in detect::inbound_rules(v, &facts) {
                        found.push((k.pid, fd, dest.clone()));
                    }
                }
            } else {
                if internet && !own_keys.contains(&v.exe_key) && !v.exe_key.starts_with("pid ") && !self.known.contains(&v.exe_key) {
                    self.known.insert(v.exe_key.clone());
                    self.dirty_cfg = true;
                    if !learning {
                        found.push((
                            k.pid,
                            Finding {
                                rule: "new_app",
                                sev: 1,
                                title: format!("{} went online for the first time", v.name),
                                why: "Kestryl has not seen this program use the internet before. Usually a new or updated app; worth a look if you don't recognise it.".into(),
                                group: "first".into(),
                            },
                            dest.clone(),
                        ));
                    }
                }
                if internet && !trusted {
                    // A known-safe service only quiets "unusual destination" alerts, and only
                    // for normal programs (never unsigned, Temp/Downloads, scripts, Windows tools).
                    let quiet = f.safe.is_some() && !(v.shady() || v.sig == "pending" || v.script != Script::None);
                    for fd in detect::flow_rules(v, &facts) {
                        if quiet && crate::safe::QUIET.contains(&fd.rule) {
                            continue;
                        }
                        found.push((k.pid, fd, dest.clone()));
                    }
                }
            }
            f.new_bytes = false;
            f.new_connect = false;
        }

        // Per program over the last minute: big uploads, and remote-control tools streaming a screen.
        let threshold = self.cfg.upload_mb.max(1) * MB;
        for (pid, p) in self.pstats.iter() {
            let (wo, wi) = p.win.iter().fold((0u64, 0u64), |a, x| (a.0 + x.0, a.1 + x.1));
            if wo < detect::SESSION_BYTES.min(threshold) || own.contains(pid) {
                continue;
            }
            let Some(v) = views.get(pid) else { continue };
            if trusted_keys.contains(&v.exe_key) {
                continue;
            }
            let (label, d) = self.top_dest(&[*pid], now, wo);
            if let Some(tool) = detect::remote_tool(&v.name) {
                if wo >= detect::SESSION_BYTES {
                    found.push((*pid, detect::remote_session_finding(v, tool, wo, &label), d.clone()));
                }
            }
            if wo >= threshold {
                if let Some(fd) = detect::upload_rule(v, wo, wi, threshold, &label) {
                    found.push((*pid, fd, d));
                }
            }
        }

        let pending = std::mem::take(&mut self.dns_pending);
        for d in pending {
            if self.is_own_pid(d.pid) || self.name_trust(&d.q).0 {
                continue;
            }
            let v = views.get(&d.pid).cloned().or_else(|| self.view(d.pid));
            let v = match v {
                Some(v) => v,
                None if d.t + 5000 > now => {
                    self.dns_pending.push(d); // process details not resolved yet
                    continue;
                }
                None => ProcView {
                    name: format!("pid {}", d.pid),
                    exe_key: format!("pid {}", d.pid),
                    sig: "unknown".into(),
                    class: Class::Unknown,
                    script: Script::None,
                    browser: false,
                },
            };
            if d.intel.is_none() && self.is_trusted(&v.exe_key) {
                continue;
            }
            let fd = if let Some(h) = &d.intel {
                Some(detect::intel_dns_finding(&v, &d.q, h))
            } else if d.burst {
                detect::dns_burst_finding(&v, &d.q, d.n)
            } else {
                Some(detect::dns_long_finding(&v, &d.q, d.n))
            };
            if let Some(fd) = fd {
                found.push((d.pid, fd, Dest { domain: d.q.clone(), ..Default::default() }));
            }
        }

        // Connections to listed servers (also ones found when a new list arrived).
        let pending = std::mem::take(&mut self.intel_pending);
        for (pid, inb, ip, domain, port, out, h) in pending {
            let name = views.get(&pid).map(|v| v.name.clone()).or_else(|| self.procs.get(&pid).map(|p| p.name.clone()));
            let name = match name {
                Some(n) => n,
                None if self.ticks % 600 != 0 => {
                    self.intel_pending.push((pid, inb, ip, domain, port, out, h)); // process details not resolved yet
                    continue;
                }
                None => format!("pid {pid}"),
            };
            let dest = if domain.is_empty() { ip.to_string() } else { format!("{domain} ({ip})") };
            found.push((pid, detect::intel_finding(&name, inb, &dest, port, &h), Dest { ip: ip.to_string(), domain, port, bytes: out }));
        }

        for (pid, fd, d) in found {
            self.raise(now, pid, fd, d);
        }
        self.correlate(now);
        self.flush_history(now);
        self.prune(now);
    }

    /// Where most of these programs' internet upload went in the last minute.
    fn top_dest(&self, pids: &[u32], now: u64, bytes: u64) -> (String, Dest) {
        let top = self
            .flows
            .iter()
            .filter(|(k, f)| pids.contains(&k.pid) && !f.trusted && f.last + MIN >= now && scope(&k.ip) == Scope::Internet)
            .max_by_key(|(_, f)| f.out);
        match top {
            Some((k, _)) => {
                let dom = self.dns.get(&k.ip).cloned().unwrap_or_default();
                let label = if dom.is_empty() { format!("{}:{}", k.ip, k.port) } else { dom.clone() };
                (label, Dest { ip: k.ip.to_string(), domain: dom, port: k.port, bytes })
            }
            None => ("an unknown destination".to_string(), Dest { bytes, ..Default::default() }),
        }
    }

    /// The program and the programs it started.
    fn family(&self, pid: u32) -> Vec<u32> {
        let mut v = vec![pid];
        v.extend(self.procs.values().filter(|p| p.parent == pid && p.pid != pid && !p.exited).map(|p| p.pid));
        v
    }

    /// Internet bytes sent so far by a program and its children.
    fn family_out(&self, pid: u32) -> u64 {
        self.family(pid).iter().filter_map(|p| self.pstats.get(p)).map(|s| s.inet_out).sum()
    }

    fn process_files(&mut self, now: u64) {
        if self.file_pending.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.file_pending);
        for ev in pending {
            if ev.pid == self.own_pid || ev.pid <= 4 {
                continue;
            }
            let stale = self.procs.get(&ev.pid).is_none_or(|p| p.exited && p.exe.is_empty());
            if stale && !self.adopt_start(ev.pid, ev.t) {
                // Not named yet. File opens and process starts come from two ETW sessions, each
                // flushed about once a second, so a helper's start often arrives after its file
                // open, and after the process lookup already left a nameless "gone" entry. Judging
                // then blamed "a program that closed too fast" for Docker's own helpers reading
                // .docker\config.json. Wait for the start event first.
                if ev.t + START_WAIT > now {
                    self.file_pending.push(ev);
                    continue;
                }
                if !self.procs.contains_key(&ev.pid) {
                    continue; // never seen at all
                }
            }
            // Windows reuses process ids. A file open that arrives seconds after the program with
            // this id was seen gone came from a newer program whose start event is late: forget
            // the old one rather than blame it (a closed Kestryl PowerShell check got the blame for
            // a Docker helper reading .docker\config.json).
            if let Some(gone) = self.procs.get(&ev.pid).filter(|p| !p.sim && p.exited && p.gone != 0 && ev.t > p.gone + REUSE_GAP).map(|p| p.gone) {
                self.procs.remove(&ev.pid);
                if self.proc_starts.get(&ev.pid).is_some_and(|s| s.0 <= gone) {
                    self.proc_starts.remove(&ev.pid); // the old program's start
                }
                if ev.t + 5000 > now {
                    self.file_pending.push(ev);
                }
                continue;
            }
            if self.is_own_pid(ev.pid) {
                continue; // Kestryl and its own PowerShell checks
            }
            let Some(info) = self.procs.get(&ev.pid) else { continue };
            let exe = info.exe.to_lowercase();
            let unknown = info.exe.is_empty();
            let Some(v) = self.view(ev.pid) else { continue };
            if v.sig == "pending" && ev.t + 15_000 > now {
                self.file_pending.push(ev);
                continue;
            }
            if detect::file_silent(&v.name, &exe) || (v.class == Class::System && v.script == Script::None) || self.is_trusted(&v.exe_key) {
                continue;
            }
            // A real browser: signed or installed in Program Files, not in Temp or Downloads.
            let genuine = v.class != Class::Risky && v.sig != "invalid" && (v.sig == "signed" || v.class == Class::Installed);
            match ev.secret {
                Some(s) if !detect::secret_owner(s.kind, &v.name, &exe, genuine) => self.on_secret(now, ev.pid, &v, s, ev.path, unknown),
                Some(_) => {}
                None if ev.doc && !detect::is_sync_client(&v.name) => self.on_doc(now, ev.pid, ev.path),
                None => {}
            }
        }
    }

    /// `unknown`: the program could not be identified (it was gone too fast); one quiet note
    /// for all of those instead of an alert per process.
    fn on_secret(&mut self, now: u64, pid: u32, v: &ProcView, s: Secret, path: String, unknown: bool) {
        let base_out = self.family_out(pid);
        let hits = self.secrets.entry(pid).or_default();
        if let Some(h) = hits.iter_mut().find(|h| h.kind == s.kind) {
            // More than 10 minutes after the last read: what it sent in between has nothing to
            // do with this one, so only what it sends from now on counts.
            if h.t + 10 * MIN < now {
                h.base_out = base_out;
            }
            h.t = now;
            return;
        }
        hits.push(SecretHit { t: now, kind: s.kind, label: s.label, path: path.clone(), base_out, uploaded: false });
        let mut fd = detect::secret_read_finding(v, &s, &path);
        if unknown {
            fd.sev = 1;
            fd.title = format!("A program that closed too fast to identify opened {}", s.label);
            fd.why = format!("A short-lived program opened {path}. It exited before Kestryl could see which program it was. Developer tools and their background helpers do this all the time; if this keeps appearing and you use no such tools, run a full virus scan.");
        }
        self.raise_full(now, pid, fd, Dest::default(), vec![path]);
    }

    fn on_doc(&mut self, now: u64, pid: u32, path: String) {
        let base = self.family_out(pid);
        let d = self.docs.entry(pid).or_insert_with(|| DocWin {
            t0: now,
            seen: HashSet::new(),
            sample: Vec::new(),
            collected: 0,
            base_out: 0,
            reported: false,
        });
        if d.collected == 0 && d.t0 + 5 * MIN < now {
            d.t0 = now;
            d.seen.clear();
            d.sample.clear();
        }
        if d.seen.insert(fnv(&path.to_lowercase())) {
            if d.sample.len() < 8 {
                d.sample.push(path);
            }
            if d.seen.len() >= detect::DOCS_COLLECT && d.collected == 0 {
                d.collected = now;
                d.base_out = base;
            }
        }
    }

    /// File reads followed by uploads: "read your passwords, then sent 180 KB out".
    fn correlate(&mut self, now: u64) {
        if self.secrets.is_empty() && self.docs.is_empty() {
            return;
        }
        let trusted = self.trusted_set();
        let mut out: Vec<(u32, Finding, Dest, Vec<String>)> = Vec::new();
        let pids: Vec<u32> = self.secrets.keys().copied().collect();
        for pid in pids {
            let sent_now = self.family_out(pid);
            let mut fire: Option<(&'static str, String, u64)> = None;
            if let Some(hits) = self.secrets.get_mut(&pid) {
                hits.retain(|h| h.t + HOUR > now);
                for h in hits.iter_mut() {
                    if !h.uploaded && h.t + 10 * MIN >= now && sent_now >= h.base_out + 8 * KB {
                        h.uploaded = true;
                        if fire.is_none() {
                            fire = Some((h.label, h.path.clone(), sent_now - h.base_out));
                        }
                    }
                }
            }
            if let Some((label, path, sent)) = fire {
                let Some(v) = self.view(pid) else { continue };
                if trusted.contains(&v.exe_key) {
                    continue;
                }
                let (dl, d) = self.top_dest(&self.family(pid), now, sent);
                out.push((pid, detect::secret_upload_finding(&v, label, &path, sent, &dl), d, vec![path]));
            }
        }
        self.secrets.retain(|_, h| !h.is_empty());

        let pids: Vec<u32> = self.docs.keys().copied().collect();
        for pid in pids {
            let sent_now = self.family_out(pid);
            let mut fire = None;
            if let Some(d) = self.docs.get_mut(&pid) {
                if d.collected > 0 && !d.reported && d.collected + 10 * MIN >= now && sent_now >= d.base_out + 2 * MB {
                    d.reported = true;
                    fire = Some((d.seen.len(), sent_now - d.base_out, d.sample.clone()));
                }
            }
            if let Some((n, sent, files)) = fire {
                let Some(v) = self.view(pid) else { continue };
                if trusted.contains(&v.exe_key) {
                    continue;
                }
                let (dl, d) = self.top_dest(&self.family(pid), now, sent);
                out.push((pid, detect::docs_upload_finding(&v, n, sent, &dl), d, files));
            }
        }
        self.docs.retain(|_, d| if d.collected > 0 { d.collected + 30 * MIN > now } else { d.t0 + 5 * MIN > now });
        for (pid, fd, d, files) in out {
            self.raise_full(now, pid, fd, d, files);
        }
    }

    /// What a trusted program's file is: its publisher, or (unsigned) size and date.
    fn fingerprint(&self, key: &str) -> Option<String> {
        let sig = self.sigs.get(key)?;
        match sig.status.as_str() {
            "pending" | "" => None,
            "signed" => Some(format!("signed:{}", sig.signer)),
            st => {
                let (len, mt) = match std::fs::metadata(key) {
                    Ok(m) => (m.len(), m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs())),
                    Err(_) => (0, 0), // gone or unreadable: also "not the same file"
                };
                Some(format!("{st}:{len}:{mt}"))
            }
        }
    }

    /// Why Kestryl should not ask Microsoft Defender to scan: another antivirus is the active one
    /// and Defender's real-time protection is off. Returns that antivirus' name.
    pub fn defender_skip(&self) -> Option<String> {
        if self.audit["defender"]["rtp"].as_bool() != Some(false) {
            return None;
        }
        self.audit["av"]
            .as_array()?
            .iter()
            .filter(|a| a["on"].as_bool() == Some(true))
            .filter_map(|a| a["name"].as_str())
            .find(|n| !n.to_lowercase().contains("defender"))
            .map(String::from)
    }

    /// What a reviewed program's file was when you marked it as seen: its signature, or for
    /// an unsigned file its size and date. A changed file shows up for review again.
    pub fn review_fp(&self, key: &str) -> String {
        self.fingerprint(key).unwrap_or_else(|| {
            let (len, mt) = match std::fs::metadata(key) {
                Ok(m) => (m.len(), m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs())),
                Err(_) => (0, 0),
            };
            format!("file:{len}:{mt}")
        })
    }

    /// Trust follows the file: a trusted program that was replaced or lost its signature
    /// is watched again (and reported once).
    fn check_trust(&mut self, now: u64) {
        let fp_text = |fp: &str| match fp.strip_prefix("signed:") {
            Some(s) => format!("signed by {s}"),
            None => {
                let mut it = fp.split(':');
                let st = it.next().unwrap_or("");
                let size = it.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                format!("{st}, {}", fmt_bytes(size))
            }
        };
        for key in self.cfg.trusted.clone() {
            let Some(fp) = self.fingerprint(&key) else { continue };
            match self.cfg.trusted_fp.get(&key).cloned() {
                None => {
                    self.cfg.trusted_fp.insert(key, fp);
                    self.dirty_cfg = true;
                }
                Some(old) if old != fp && !self.trust_broken.contains(&key) => {
                    self.trust_broken.insert(key.clone());
                    let name = std::path::Path::new(&key).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or(key.clone());
                    let fd = Finding {
                        rule: "trust_broken",
                        sev: if old.starts_with("signed:") { 3 } else { 2 },
                        title: format!("{name} changed since you trusted it"),
                        why: format!("You trusted {name}, but its file is not the same any more ({} → {}). Kestryl watches it again until you trust it again. Updates do this too; if {name} did not just update, check it.", fp_text(&old), fp_text(&fp)),
                        group: "trust".into(),
                    };
                    let pid = self.procs.values().find(|p| p.exe_key() == key).map(|p| p.pid);
                    match pid {
                        Some(pid) => self.raise(now, pid, fd, Dest::default()),
                        None => self.raise_sys(now, fd, &name),
                    }
                }
                _ => {}
            }
        }
    }

    /// Adds this second's bytes to today's history (and starts a new day at midnight).
    fn flush_history(&mut self, now: u64) {
        let (day, hour) = local_day_hour();
        if day != self.today.day {
            let old = std::mem::replace(&mut self.today, Day::new(day));
            if !old.rows.is_empty() || old.totals() != (0, 0) {
                self.done_days.push(old);
            }
            self.hist_dirty = true;
        }
        for (k, f) in self.flows.iter_mut() {
            let (dout, din) = (f.out - f.hist[0], f.inb - f.hist[1]);
            if dout == 0 && din == 0 {
                continue;
            }
            if f.hidden {
                f.hist = [f.out, f.inb];
                continue;
            }
            let Some(info) = self.procs.get(&k.pid) else { continue }; // wait for the name
            f.hist = [f.out, f.inb];
            let dest = self.dns.get(&k.ip).map(|d| base_domain(d)).unwrap_or_else(|| k.ip.to_string());
            let lan = scope(&k.ip) != Scope::Internet;
            self.today.add(&info.exe_key(), &info.name, &dest, &k.ip.to_string(), k.port, k.inb, lan, dout, din, hour, now);
            self.hist_dirty = true;
        }
    }

    fn prune(&mut self, now: u64) {
        self.flows.retain(|_, f| f.open || f.last + 15 * MIN > now);
        if self.flows.len() > MAX_FLOWS {
            let mut old: Vec<(u64, FlowKey)> =
                self.flows.iter().filter(|(_, f)| !f.open).map(|(k, f)| (f.last, *k)).collect();
            old.sort_by_key(|x| x.0);
            for (_, k) in old.into_iter().take(self.flows.len() - MAX_FLOWS) {
                self.flows.remove(&k);
            }
        }
        let flow_pids: HashSet<u32> = self.flows.keys().map(|k| k.pid).collect();
        self.pstats.retain(|pid, p| flow_pids.contains(pid) || p.last + 15 * MIN > now);
        self.burst.retain(|_, q| q.back().is_some_and(|(t, _)| *t + MIN > now));
        if self.ticks % 60 == 0 {
            self.proc_starts.retain(|_, s| s.0 + 30 * MIN > now);
            self.proc_ends.retain(|_, t| *t + 30 * MIN > now);
            self.popped.retain(|_, t| *t + 10 * MIN > now);
        }
        let listen: HashSet<u32> = self.listeners.iter().map(|l| l.pid).collect();
        let recent_dns: HashSet<u32> = self.dns_log.iter().take(500).map(|d| d.pid).collect();
        self.dns_pids.retain(|p| recent_dns.contains(p));
        // ...and programs with a file open still waiting to be judged (see START_WAIT).
        let files: HashSet<u32> = self.secrets.keys().chain(self.docs.keys()).copied().chain(self.file_pending.iter().map(|f| f.pid)).collect();
        self.procs.retain(|pid, p| {
            p.sim
                || !p.exited
                || self.pstats.contains_key(pid)
                || listen.contains(pid)
                || recent_dns.contains(pid)
                || files.contains(pid)
        });
    }

    // ---------------------------------------------------------------- alerts

    fn raise(&mut self, now: u64, pid: u32, fd: Finding, d: Dest) {
        self.raise_full(now, pid, fd, d, Vec::new());
    }

    /// Folds a repeat into an alert from the last 30 minutes. True when it did.
    fn merge_repeat(&mut self, now: u64, key: &str, fd: &Finding, bytes: u64) -> bool {
        let mut worse = None;
        let Some(a) = self.alerts.iter_mut().find(|a| a.key == key && a.last + 30 * MIN > now) else { return false };
        if a.last + MIN <= now {
            a.count += 1;
            a.read = false;
        }
        a.last = now;
        // Keep the worst / biggest version (a 60 s window shrinks again after an upload).
        if fd.sev > a.sev || (fd.sev == a.sev && bytes >= a.bytes_out) {
            if fd.sev > a.sev {
                a.read = false;
            }
            let rose = fd.sev > a.sev;
            a.sev = fd.sev;
            a.title = fd.title.clone();
            a.why = fd.why.clone();
            if rose {
                worse = Some(a.clone());
            }
        }
        a.bytes_out = a.bytes_out.max(bytes);
        self.dirty_alerts = true;
        // A low note that turns into a warning is news: it pops up like a new alert.
        if let Some(a) = worse {
            self.pop_up(&a, now, true);
        }
        true
    }

    /// Queues the pop-up for an alert, within the pop-up guard: one per rule and program every
    /// 10 minutes (unless it got `worse`), at most 4 a minute.
    fn pop_up(&mut self, a: &Alert, now: u64, worse: bool) {
        if !self.cfg.popups || a.sev < self.cfg.popup_min {
            return;
        }
        let pk = format!("{}|{}", a.rule, if a.exe.is_empty() { a.name.to_lowercase() } else { a.exe.to_lowercase() });
        while self.pop_log.front().is_some_and(|t| *t + MIN <= now) {
            self.pop_log.pop_front();
        }
        let recent = !worse && self.popped.get(&pk).is_some_and(|t| *t + 10 * MIN > now);
        if !recent && self.pop_log.len() < 4 {
            self.popped.insert(pk, now);
            self.pop_log.push_back(now);
            self.notify.retain(|x| x.id != a.id);
            self.notify.push(a.clone());
        }
    }

    fn push_alert(&mut self, a: Alert) {
        self.pop_up(&a, a.t, false);
        self.alerts.push_front(a);
        // Full: drop the oldest read low/medium alerts first, so a flood can't push out a high one.
        while self.alerts.len() > 500 {
            let i = self
                .alerts
                .iter()
                .rposition(|x| x.sev < 3 && x.read)
                .or_else(|| self.alerts.iter().rposition(|x| x.sev < 3))
                .unwrap_or(self.alerts.len() - 1);
            self.alerts.remove(i);
        }
        self.dirty_alerts = true;
    }

    fn raise_full(&mut self, now: u64, pid: u32, fd: Finding, d: Dest, files: Vec<String>) {
        // Kestryl never alerts about itself or the programs it runs for its own checks.
        if self.cfg.muted.iter().any(|m| m == fd.rule) || self.is_own_pid(pid) {
            return;
        }
        let info = self.procs.get(&pid).cloned().unwrap_or_else(|| ProcInfo {
            pid,
            name: format!("pid {pid}"),
            ..Default::default()
        });
        let exe_key = info.exe_key();
        // Programs that could not be identified share one alert instead of one per process id.
        let who = if info.exe.is_empty() && info.name.starts_with("pid ") { "unidentified".to_string() } else { exe_key.clone() };
        let key = format!("{}|{}|{}", fd.rule, who, fd.group);
        if self.merge_repeat(now, &key, &fd, d.bytes) {
            return;
        }
        self.seq += 1;
        let sig = self.sigs.get(&exe_key).cloned().unwrap_or_default();
        let parent = if info.parent_name.is_empty() {
            String::new()
        } else {
            format!("{} (pid {})", info.parent_name, info.parent)
        };
        let service = self.services.get(&pid).map(|s| s.iter().take(4).cloned().collect::<Vec<_>>().join(", ")).unwrap_or_default();
        let origin = if info.exe.is_empty() { String::new() } else { crate::origin::summary(&self.origin_of(&info.exe)) };
        let a = Alert {
            id: self.seq,
            t: now,
            last: now,
            count: 1,
            sev: fd.sev,
            rule: fd.rule.into(),
            title: fd.title,
            why: fd.why,
            pid,
            name: info.name.clone(),
            exe: info.exe.clone(),
            signer: if sig.status == "signed" { sig.signer } else { sig.status },
            parent,
            cmd: info.cmd.chars().take(800).collect(),
            ip: d.ip,
            domain: d.domain,
            port: d.port,
            bytes_out: d.bytes,
            read: false,
            key,
            sim: info.sim,
            files,
            service,
            system: false,
            origin,
        };
        self.push_alert(a);
    }

    /// An alert about Windows itself (settings, firewall, monitoring), not one program.
    pub fn raise_sys(&mut self, now: u64, fd: Finding, who: &str) {
        if self.cfg.muted.iter().any(|m| m == fd.rule) {
            return;
        }
        let key = format!("{}|sys|{}", fd.rule, fd.group);
        if self.merge_repeat(now, &key, &fd, 0) {
            return;
        }
        self.seq += 1;
        let a = Alert {
            id: self.seq,
            t: now,
            last: now,
            count: 1,
            sev: fd.sev,
            rule: fd.rule.into(),
            title: fd.title,
            why: fd.why,
            name: who.to_string(),
            key,
            sim: self.sim,
            system: true,
            ..Default::default()
        };
        self.push_alert(a);
    }

    /// An alert about a program file: tied to its running process when there is one.
    fn raise_exe(&mut self, now: u64, exe: &str, fd: Finding, d: Dest) {
        if let Some(pid) = self.pids_of(exe).first().copied() {
            return self.raise_full(now, pid, fd, d, Vec::new());
        }
        if self.cfg.muted.iter().any(|m| m == fd.rule) || self.is_own_exe(&exe.to_lowercase()) {
            return;
        }
        let key = format!("{}|{}|{}", fd.rule, exe.to_lowercase(), fd.group);
        if self.merge_repeat(now, &key, &fd, d.bytes) {
            return;
        }
        self.seq += 1;
        let sig = self.sigs.get(&exe.to_lowercase()).cloned().unwrap_or_default();
        let origin = crate::origin::summary(&self.origin_of(exe));
        let a = Alert {
            origin,
            id: self.seq,
            t: now,
            last: now,
            count: 1,
            sev: fd.sev,
            rule: fd.rule.into(),
            title: fd.title,
            why: fd.why,
            name: exe.rsplit('\\').next().unwrap_or(exe).to_string(),
            exe: exe.to_string(),
            signer: if sig.status == "signed" { sig.signer } else { sig.status },
            ip: d.ip,
            domain: d.domain,
            port: d.port,
            key,
            sim: self.sim,
            ..Default::default()
        };
        self.push_alert(a);
    }

    // ---------------------------------------------------------------- threat lists, scans, camera

    /// New known-safe lists.
    pub fn set_safe(&mut self, s: Arc<crate::safe::Safe>) {
        self.safe = s;
        self.refresh_safe();
    }

    /// Call after the known-safe switches change.
    pub fn refresh_safe(&mut self) {
        for (k, f) in self.flows.iter_mut() {
            f.safe = safe_pick(&self.safe, &self.cfg, &self.dns, &k.ip);
        }
    }

    /// A new Kestryl release: one alert and pop-up per version.
    pub fn announce_update(&mut self, now: u64, version: &str, notes: &str) {
        if self.cfg.update_seen == version {
            return;
        }
        self.cfg.update_seen = version.to_string();
        self.dirty_cfg = true;
        let first: String = notes
            .lines()
            .map(|l| l.trim().trim_start_matches(['#', '-', '*', ' ']).trim())
            .filter(|l| !l.is_empty())
            .take(4)
            .collect::<Vec<_>>()
            .join(" · ");
        let first: String = first.chars().take(400).collect();
        self.raise_sys(now, Finding {
            rule: "update",
            sev: 1,
            title: format!("Kestryl {version} is available"),
            why: format!("You have Kestryl {}. {}Update from this alert or from Settings → Updates. The update comes from Kestryl's GitHub releases.",
                crate::update::current(), if first.is_empty() { String::new() } else { format!("What's new: {first} ") }),
            group: version.to_string(),
        }, "Kestryl");
        if let Some(a) = self.alerts.iter().find(|a| a.rule == "update" && a.last == now).cloned() {
            if !self.notify.iter().any(|x| x.id == a.id) {
                self.notify.push(a);
            }
        }
    }

    /// New threat lists: also checks every connection and name seen so far.
    pub fn set_intel(&mut self, intel: Arc<Intel>) {
        self.intel = intel;
        let mut hits = Vec::new();
        for (k, f) in &self.flows {
            if self.is_own_pid(k.pid) {
                continue;
            }
            let dom = self.dns.get(&k.ip).cloned().unwrap_or_default();
            if let Some(h) = self.intel.ip(&k.ip).or_else(|| if dom.is_empty() { None } else { self.intel.domain(&dom) }) {
                hits.push((k.pid, k.inb, k.ip, dom, k.port, f.out, h));
            }
        }
        self.intel_pending.extend(hits);
    }

    /// Queues an exe for a hash + Defender scan (once per file version).
    pub fn queue_scan(&mut self, exe: &str) {
        let k = exe.to_lowercase();
        // Scanned already, unless the file changed since (an update, or a replaced file).
        let done = self.scans.get(&k).is_some_and(|s| s.state == "running" || s.stamp == crate::scan::stamp(exe));
        if exe.is_empty() || done || self.scan_queue.iter().any(|q| q.eq_ignore_ascii_case(exe)) {
            return;
        }
        self.scan_queue.push(exe.to_string());
    }

    /// Next file to scan; marks it running.
    pub fn next_scan(&mut self) -> Option<String> {
        if self.scan_queue.is_empty() {
            return None;
        }
        let p = self.scan_queue.remove(0);
        self.scans.insert(p.to_lowercase(), Scan { state: "running".into(), ..Default::default() });
        Some(p)
    }

    /// A finished scan: alerts when Defender found something or the hash is a listed malware file.
    pub fn on_scan(&mut self, now: u64, exe: &str, mut r: Scan) {
        r.t = now;
        let name = exe.rsplit('\\').next().unwrap_or(exe).to_string();
        if !r.sha256.is_empty() {
            if let Some(h) = self.intel.hash(&r.sha256) {
                let what = if h.what.is_empty() { "malware".to_string() } else { h.what.clone() };
                self.raise_exe(now, exe, Finding {
                    rule: "malware_hash",
                    sev: 3,
                    title: format!("{name} is a known malware file ({what})"),
                    why: format!("The SHA-256 fingerprint of {exe} is on the {} list as {what}. This exact file has been seen in attacks. End and block it, then run a Microsoft Defender Offline scan (Windows Security → Virus & threat protection → Scan options).", h.list),
                    group: "hash".into(),
                }, Dest::default());
            }
        }
        if r.state == "threat" {
            self.raise_exe(now, exe, Finding {
                rule: "defender_found",
                sev: 3,
                title: format!("Microsoft Defender: {name} is {}", r.threat),
                why: format!("Kestryl asked Microsoft Defender to scan {exe} and Defender recognised it as {}. Kestryl only reports; it never deletes files. End and block the program, then open Windows Security → Virus & threat protection → Scan options → Microsoft Defender Offline scan, which removes it before Windows starts.", r.threat),
                group: "defender".into(),
            }, Dest::default());
        }
        self.scans.insert(exe.to_lowercase(), r);
    }

    /// The user asked to be told every time this kind of sensor turns on.
    fn sensor_notify(&self, kind: &str) -> bool {
        if kind == "camera" { self.cfg.cam_notify } else { self.cfg.mic_notify }
    }

    /// Shows the camera / microphone alert just raised for `u` as a pop-up, whatever the
    /// pop-up severity setting, when the user wants to hear about every use.
    fn sensor_popup(&mut self, now: u64, u: &Use, name: &str) {
        if !self.sensor_notify(u.kind) {
            return;
        }
        let id = (u.kind, u.key());
        if self.sensor_popped.get(&id).is_some_and(|t| *t + MIN > now) {
            return;
        }
        let Some(a) = self.alerts.iter().find(|a| {
            a.last == now && (a.rule == "cam_mic" || a.rule == "cam_mic_use") && (a.exe.eq_ignore_ascii_case(&u.app) || a.name == name)
        }) else {
            return; // muted
        };
        let a = a.clone();
        self.sensor_popped.insert(id, now);
        if !self.notify.iter().any(|x| x.id == a.id) {
            self.notify.push(a);
        }
    }

    /// Camera and microphone use from the registry (every few seconds).
    pub fn on_sensors(&mut self, now: u64, uses: Vec<Use>) {
        for u in uses.iter().filter(|u| u.active()) {
            let id = (u.kind, u.key());
            if self.sensor_on.contains(&id) {
                continue;
            }
            let key = u.key();
            if self.is_own_exe(&key) {
                self.sensor_on.insert(id);
                continue;
            }
            let name = if u.packaged { sensors::label(u) } else { key.rsplit('\\').next().unwrap_or(&key).to_string() };
            let what = if u.kind == "camera" { "camera" } else { "microphone" };
            let page = if u.kind == "camera" { "Camera" } else { "Microphone" };
            // Store apps, call / browser / recording programs and trusted programs: a notice, not
            // a warning, and only when the user wants to hear about every use. A call program
            // by name only where malware can't put one (Program Files, Windows) or with a valid
            // signature: a spy tool named zoom.exe in Temp is judged like any other program.
            let class_now = detect::classify(&key);
            let sig_now = self.sigs.get(&key).map(|s| s.status.as_str());
            let known_app = sensors::expected(&name)
                && class_now != Class::Risky
                && !matches!(sig_now, Some("unsigned" | "invalid" | "untrusted"))
                && (matches!(class_now, Class::System | Class::Installed) || sig_now == Some("signed"));
            if u.packaged || known_app || self.is_trusted(&key) {
                self.sensor_on.insert(id);
                if !self.sensor_notify(u.kind) {
                    continue;
                }
                let (title, why) = match sensors::browser(&name) {
                    Some(b) => (
                        format!("{b} turned on your {what}"),
                        format!("A website open in {b} is using the {what}. Windows only records the browser, not the tab: look for the {what} icon in the address bar or on the tab to see which site it is, and click it to stop or block it. If you did not just allow a site to use it, close that tab. Settings → Privacy & security → {page} lists every app that used it. You can turn these notices off in Kestryl Settings → Protection."),
                    ),
                    None => (
                        format!("{name} turned on your {what}"),
                        format!("Windows reports that {} started using the {what}. It is {}, so this is a notice rather than a warning. If you did not just start a call, a recording or the app's {what} feature, close it. Settings → Privacy & security → {page} lists every app that used it. You can turn these notices off in Kestryl Settings → Protection.",
                            u.app, if u.packaged { "a Microsoft Store app" } else if self.is_trusted(&key) { "a program you trusted" } else { "a program people use for calls, meetings or recording" }),
                    ),
                };
                let fd = Finding { rule: "cam_mic_use", sev: 1, title, why, group: u.kind.into() };
                if u.packaged {
                    let mut fd = fd;
                    fd.group = format!("{}|{}", u.kind, u.key());
                    self.raise_sys(now, fd, &name);
                } else {
                    self.raise_exe(now, &u.app, fd, Dest::default());
                }
                self.sensor_popup(now, u, &name);
                continue;
            }
            let sig = self.sigs.get(&key).map(|s| s.status.clone());
            // From when Kestryl first saw it, not from when the use began: a call that was
            // already running when Kestryl started was judged before its signature was read.
            let since = *self.sensor_wait.entry(id.clone()).or_insert(now);
            if sig.as_deref().map_or(true, |s| s == "pending") && since + 20_000 > now {
                if sig.is_none() {
                    self.sigs.insert(key.clone(), crate::engine::SigInfo { status: "pending".into(), signer: String::new() });
                    self.sig_queue.push(u.app.clone());
                }
                continue; // judged once the signature check is back
            }
            self.sensor_on.insert(id);
            let sig = sig.unwrap_or_else(|| "unknown".into());
            let class = detect::classify(&key);
            let (mut sev, reason) = match class {
                Class::Risky => (3, "It runs from a temp, download or bare AppData folder."),
                _ if matches!(sig.as_str(), "unsigned" | "invalid" | "untrusted") => (2, "It is not signed by a known publisher."),
                // Signed per-user installs (chat and meeting apps in AppData) are normal callers too.
                Class::System | Class::Installed | Class::User if sig == "signed" => (1, "It is signed by its publisher, so probably a feature you use."),
                _ => (2, "It is not a program Kestryl knows for calls or recording."),
            };
            let sending: u64 = self.pids_of(&key).iter().filter_map(|p| self.pstats.get(p)).map(|p| p.win.iter().map(|x| x.0).sum::<u64>()).sum();
            let busy = sending >= MB;
            if busy {
                sev = (sev + 1).min(3);
            }
            self.raise_exe(now, &u.app, Finding {
                rule: "cam_mic",
                sev,
                title: format!("{name} turned on your {what}"),
                why: format!("Windows reports that {} started using the {what}. {reason}{} Remote-access trojans switch on the camera and microphone to spy. If you are not in a call or recording with it, end it and block it. Settings → Privacy & security → {} shows and controls which apps may use it.",
                    u.app, if busy { format!(" It sent {} in the last minute.", fmt_bytes(sending)) } else { String::new() }, page),
                group: u.kind.into(),
            }, Dest::default());
            self.sensor_popup(now, u, &name);
        }
        self.sensor_popped.retain(|_, t| *t + 10 * MIN > now);
        self.sensor_on.retain(|(k, a)| uses.iter().any(|u| u.active() && u.kind == *k && u.key() == *a));
        self.sensor_wait.retain(|(k, a), _| uses.iter().any(|u| u.active() && u.kind == *k && u.key() == *a));
        self.sensor_uses = uses;
    }

    // ---------------------------------------------------------------- while you were away

    /// Screen lock and keyboard/mouse idle time, every few seconds.
    pub fn on_presence(&mut self, now: u64, locked: bool, idle: u64) {
        self.presence_t = now;
        let away_now = locked || idle >= away::IDLE_MS;
        if self.away.is_none() && away_now {
            // From the last keyboard or mouse input (at most 15 minutes back, the per-minute record).
            let start = now.saturating_sub(idle.min(15 * MIN));
            let mut s = away::Session { start, why: if locked { "locked" } else { "idle" }, ..Default::default() };
            for (m, per) in &self.minutes {
                if *m + MIN > start {
                    for (pid, (o, i)) in per {
                        let a = s.by_pid.entry(*pid).or_default();
                        a.out += o;
                        a.inn += i;
                    }
                }
            }
            self.away = Some(s);
        } else if self.away.is_some() && !locked && idle < 60_000 {
            self.finish_away(now);
        }
    }

    /// Moves per-process counts onto programs while the process is still known (`all`: also
    /// the ones that can no longer be named).
    fn fold_away(&mut self, all: bool) {
        let Some(mut s) = self.away.take() else { return };
        let pids: Vec<u32> = s.by_pid.keys().copied().collect();
        for pid in pids {
            let info = self.procs.get(&pid).cloned().or_else(|| self.info_from_start(pid));
            let Some(info) = info.or_else(|| all.then(|| ProcInfo { pid, name: format!("pid {pid}"), ..Default::default() })) else { continue };
            let Some(acc) = s.by_pid.remove(&pid) else { continue };
            let key = info.exe_key();
            let own = self.is_own_pid(pid);
            let trusted = self.is_trusted(&key);
            // A program that could not be identified counts as one to look at.
            let shady = self.view(pid).map(|v| v.shady() || v.script != Script::None).unwrap_or(!own && pid > 4);
            let p = s.progs.entry(key).or_insert_with(|| away::ProgAcc { name: info.name.clone(), own, trusted, shady, ..Default::default() });
            p.out += acc.out;
            p.inn += acc.inn;
            for (ip, b) in acc.dests {
                let label = self.dns.get(&ip).map(|d| base_domain(d)).unwrap_or_else(|| ip.to_string());
                p.dests.entry(label).or_insert((ip, 0)).1 += b;
            }
        }
        self.away = Some(s);
    }

    /// You are back: the report, and an alert when something was sent meanwhile.
    fn finish_away(&mut self, now: u64) {
        self.fold_away(true);
        let Some(s) = self.away.take() else { return };
        if now < s.start + away::MIN_MS {
            return;
        }
        let mut progs: Vec<away::ProgReport> = s
            .progs
            .into_iter()
            .filter(|(_, p)| p.out + p.inn > 0)
            .map(|(key, p)| {
                let mut dests: Vec<(String, (IpAddr, u64))> = p.dests.into_iter().collect();
                dests.sort_by(|a, b| b.1 .1.cmp(&a.1 .1));
                let dests = dests
                    .into_iter()
                    .take(4)
                    .map(|(dest, (ip, out))| {
                        let (cc, org, _) = self.geo.lookup(&ip);
                        away::DestReport { dest, cc, org, out }
                    })
                    .collect();
                let flagged = !p.own && !p.trusted && p.shady && p.out >= 512 * KB;
                away::ProgReport { key, name: p.name, out: p.out, inn: p.inn, dests, own: p.own, trusted: p.trusted, flagged }
            })
            .collect();
        progs.sort_by(|a, b| b.flagged.cmp(&a.flagged).then(b.out.cmp(&a.out)).then(b.inn.cmp(&a.inn)));
        let (out, inn) = progs.iter().fold((0, 0), |a, p| (a.0 + p.out, a.1 + p.inn));
        let flagged = progs.iter().any(|p| p.flagged);
        // Counted before the list is cut to the biggest 12.
        let others: u64 = progs.iter().filter(|p| !p.own).map(|p| p.out).sum();
        let n = progs.iter().filter(|p| !p.own && p.out > 0).count();
        progs.truncate(12);
        let r = away::Report { id: now, start: s.start, end: now, why: s.why.into(), out, inn, progs, flagged, sim: self.sim };
        if others >= MB || flagged {
            let who: Vec<String> = r
                .progs
                .iter()
                .filter(|p| !p.own && p.out >= 64 * KB)
                .take(4)
                .map(|p| {
                    let to = p.dests.first().map(|d| format!(" to {}{}", d.dest, if d.cc.is_empty() { String::new() } else { format!(" ({})", d.cc) })).unwrap_or_default();
                    format!("{} sent {}{to}", p.name, fmt_bytes(p.out))
                })
                .collect();
            let fd = Finding {
                rule: "away_upload",
                sev: if flagged { 2 } else { 1 },
                title: format!("While you were away ({}), {} sent {}", away::fmt_dur(now - s.start), if n == 1 { "1 program".to_string() } else { format!("{n} programs") }, fmt_bytes(others)),
                why: format!(
                    "Nobody was using this PC (it was {}). Meanwhile: {}. {}",
                    if s.why == "locked" { "locked" } else { "left idle" },
                    who.join("; "),
                    if flagged {
                        "At least one of them is unsigned, a script, or runs from a temp or download folder. Look at it on the Status page (While you were away) and block it unless you know it."
                    } else {
                        "Backups, cloud sync, updates and chat apps do this. Check it if you don't recognise a program."
                    }
                ),
                group: format!("away{}", r.id),
            };
            self.raise_sys(now, fd, "While you were away");
        }
        self.away_reports.push_front(r);
        self.away_reports.truncate(away::KEEP);
        self.away_dirty = true;
    }

    // ---------------------------------------------------------------- clipboard guard

    /// A wallet address or IBAN appeared on the clipboard (clip.rs).
    pub fn on_clipboard(&mut self, s: clip::Seen) {
        if !self.cfg.clip_guard {
            return;
        }
        let now = s.t;
        let prev = self.clip_last.replace(s.clone());
        let name_of = |exe: &str, pid: u32| {
            if !exe.is_empty() {
                exe.rsplit('\\').next().unwrap_or(exe).to_string()
            } else if pid == 0 {
                "a program that hid its name".to_string()
            } else {
                format!("pid {pid}")
            }
        };
        let owner = name_of(&s.owner_exe, s.owner);
        if clip::relay_tool(&owner.to_lowercase()) || (s.owner != 0 && self.is_own_pid(s.owner)) {
            return;
        }
        // 1. Swapped: the same kind of detail, different value, within 3 s, from another program.
        if let Some(p) = prev.filter(|p| p.kind == s.kind && p.hash != s.hash && s.t <= p.t + 3000 && (s.owner == 0 || s.owner != p.owner)) {
            let before = name_of(&p.owner_exe, p.owner);
            let fd = Finding {
                rule: "clipboard_swap",
                sev: 3,
                title: format!("A copied {} was swapped on the clipboard", clip::label(s.kind)),
                why: format!(
                    "You copied {} (in {before}), and {} ms later {owner} replaced it with a different one: {}. This is how \"clipper\" malware steals payments: you paste the attacker's address without noticing. Do not send anything to what you just pasted. Copy the address again and compare every character; end and block {owner}, then run a full virus scan.",
                    p.masked,
                    s.t - p.t,
                    s.masked
                ),
                group: "clip".into(),
            };
            return self.raise_clip(now, s.owner, &s.owner_exe, fd);
        }
        // 2. Put there from the background by an unsigned or risky program.
        if s.owner != 0 && s.owner != s.fg && !s.owner_exe.is_empty() {
            let key = s.owner_exe.to_lowercase();
            let sig = self.sigs.get(&key).map(|x| x.status.clone());
            if sig.is_none() {
                self.sigs.insert(key.clone(), SigInfo { status: "pending".into(), signer: String::new() });
                self.sig_queue.push(s.owner_exe.clone());
            }
            let risky = detect::classify(&key) == Class::Risky || matches!(sig.as_deref(), Some("unsigned" | "invalid"));
            if risky && !self.is_trusted(&key) {
                let fd = Finding {
                    rule: "clipboard_swap",
                    sev: 3,
                    title: format!("{owner} put a {} on your clipboard from the background", clip::label(s.kind)),
                    why: format!(
                        "{owner} is not the window you were using, yet it placed {} on the clipboard. {} Clipper malware does this to make you paste the attacker's address. Compare what you paste with the original before sending anything, and end and block {owner} if you don't know it.",
                        s.masked,
                        if detect::classify(&key) == Class::Risky { "It runs from a temp, download or bare AppData folder." } else { "It is not signed by a publisher." }
                    ),
                    group: "clip-bg".into(),
                };
                self.raise_clip(now, s.owner, &s.owner_exe, fd);
            }
        }
    }

    fn raise_clip(&mut self, now: u64, pid: u32, exe: &str, fd: Finding) {
        if pid == 0 {
            return self.raise_sys(now, fd, "Clipboard");
        }
        if !self.procs.contains_key(&pid) && !exe.is_empty() {
            let name = exe.rsplit('\\').next().unwrap_or(exe).to_string();
            self.procs.insert(pid, ProcInfo { pid, name, exe: exe.to_string(), ..Default::default() });
        }
        self.raise_full(now, pid, fd, Dest::default(), Vec::new());
    }

    // ---------------------------------------------------------------- origins

    /// Where a program file came from (cached; Mark of the Web never changes for a file).
    pub fn origin_of(&mut self, exe: &str) -> Value {
        if exe.is_empty() {
            return json!({ "kind": "windows" });
        }
        let k = exe.to_lowercase();
        if let Some(v) = self.origins.get(&k) {
            return v.clone();
        }
        let v = if self.sim { crate::origin::demo(exe) } else { crate::origin::origin(exe) };
        if self.origins.len() > 2000 {
            self.origins.clear();
        }
        self.origins.insert(k, v.clone());
        v
    }

    // ---------------------------------------------------------------- security checks

    /// Results of the periodic security check: report what changed since last time.
    pub fn apply_audit(&mut self, now: u64, mut v: Value) {
        // Kestryl's own start-up task, its publisher certificate, its temporary decryption
        // certificate and proxy: never findings.
        for it in v["startup"].as_array_mut().into_iter().flatten() {
            let exe = it["exe"].as_str().unwrap_or("").to_lowercase();
            if !exe.is_empty() && self.is_own_exe(&exe) {
                it["own"] = json!(true);
            }
        }
        // The root that signed the running kestryl.exe (matched by thumbprint, so a look-alike
        // certificate named "Kestryl" is still reported).
        let self_tp = v["selfTp"].as_str().unwrap_or("").to_string();
        if !self_tp.is_empty() {
            for r in v["roots"].as_array_mut().into_iter().flatten() {
                if r["tp"].as_str().is_some_and(|t| t.eq_ignore_ascii_case(&self_tp)) {
                    r["own"] = json!(true);
                }
            }
        }
        if let Some(d) = crate::decrypt::current().filter(|d| !d.sim) {
            for r in v["roots"].as_array_mut().into_iter().flatten() {
                if r["tp"].as_str().is_some_and(|t| t.eq_ignore_ascii_case(&d.tp)) || r["subject"].as_str().is_some_and(|s| s.contains(crate::decrypt::SUBJECT)) {
                    r["own"] = json!(true);
                }
            }
            if v["proxy"]["server"].as_str().is_some_and(|s| s.contains(&format!("127.0.0.1:{}", d.port))) {
                v["proxy"]["own"] = json!(true);
            }
        }
        let first = !self.cfg.baseline.set || self.sim;
        let finds = crate::audit::diff(&mut self.cfg.baseline, &mut v, first, now);
        self.hosts_names = v["hosts_list"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|h| h["host"].as_str())
            .map(|h| h.trim_end_matches('.').to_string())
            .collect();
        self.dirty_cfg = true;
        for fd in finds {
            self.raise_sys(now, fd, "Windows");
        }
        if let Some(ids) = v["fwRules"].as_array() {
            let ids: Vec<String> = ids.iter().filter_map(|x| x.as_str().map(String::from)).collect();
            self.fw_check(now, ids);
        }
        self.audit = v;
        self.audit_t = now;
        self.audit_error.clear();
    }

    /// "Mark as mine" on a startup entry: no longer reported as risky.
    pub fn ack_startup(&mut self, key: &str, on: bool) {
        self.cfg.baseline.ack.retain(|k| k != key);
        if on {
            self.cfg.baseline.ack.push(key.to_string());
        }
        self.dirty_cfg = true;
        if let Some(items) = self.audit["startup"].as_array_mut() {
            for it in items.iter_mut().filter(|it| it["key"].as_str() == Some(key)) {
                it["acked"] = json!(on);
                if on {
                    it["risk"] = json!("ok");
                }
            }
        }
    }

    /// Kestryl's firewall rules that disappeared without Kestryl removing them.
    pub fn fw_check(&mut self, now: u64, ids: Vec<String>) {
        let t = now_ms();
        self.fw_forgot.retain(|(_, at)| *at + 5 * MIN > t);
        let cur: HashSet<String> = ids.into_iter().filter(|id| !self.fw_forgot.iter().any(|(p, _)| id.starts_with(p.as_str()))).collect();
        if let Some(known) = &self.fw_known {
            let gone: Vec<&String> = known.iter().filter(|k| !cur.contains(*k)).collect();
            if !gone.is_empty() && !self.sim {
                let n = gone.len();
                self.raise_sys(
                    now,
                    Finding {
                        rule: "fw_rules_removed",
                        sev: 3,
                        title: format!("{n} of Kestryl's firewall block{} {} deleted", if n == 1 { "" } else { "s" }, if n == 1 { "was" } else { "were" }),
                        why: "Blocks that Kestryl created in Windows Firewall were removed, but not from Kestryl. Malware deletes blocks so it can reach the internet again. If you removed them yourself in Windows Firewall, ignore this; otherwise check the Blocking tab and block the program again.".into(),
                        group: "fw".into(),
                    },
                    "Windows Firewall",
                );
            }
        }
        self.fw_known = Some(cur);
    }

    /// Kestryl removed these rules itself (prefix match, e.g. all script-lockdown rules).
    pub fn fw_forget(&mut self, prefix: &str) {
        self.fw_forgot.push((prefix.to_string(), now_ms()));
        if let Some(k) = self.fw_known.as_mut() {
            k.retain(|id| !id.starts_with(prefix));
        }
    }

    // ---------------------------------------------------------------- data use, limits, expiry

    /// Puts the last seconds' internet bytes of each process on its program.
    fn fold_usage(&mut self) {
        if self.usage_pend.is_empty() {
            return;
        }
        let (today, _) = local_day_hour();
        let day = self.cfg.usage_day;
        let pend = std::mem::take(&mut self.usage_pend);
        for (pid, (o, i, waited)) in pend {
            let info = self.procs.get(&pid).cloned().or_else(|| self.info_from_start(pid));
            match info {
                Some(info) => {
                    let key = info.exe_key();
                    self.usage.add(&today, day, &key, &info.name, o, i);
                    self.usage_dirty = true;
                }
                // A process not named yet gets a minute; then its bytes count as unidentified.
                None if waited < 6 => {
                    self.usage_pend.insert(pid, (o, i, waited + 1));
                }
                None => {
                    self.usage.add(&today, day, "(unidentified)", "Programs that closed too fast to identify", o, i);
                    self.usage_dirty = true;
                }
            }
        }
    }

    /// Data limits: a note at 80 %, an alert at 100 % (and a block until the period ends when
    /// that was chosen).
    fn check_limits(&mut self, now: u64) {
        if self.cfg.limits.is_empty() || self.sim {
            return;
        }
        let (today, _) = local_day_hour();
        let hits = self.usage.check(&today, self.cfg.usage_day, &self.cfg.limits);
        let end = self.usage.current(&today, self.cfg.usage_day).end.clone();
        if !hits.is_empty() {
            self.usage_dirty = true;
        }
        for (l, used, step) in hits {
            let who = if l.key.is_empty() { "All programs together".to_string() } else { l.name.clone() };
            let wanted = step == 100 && l.block && l.key.contains('\\');
            let blocking = wanted && self.elevated;
            let title = if step == 100 { format!("{who} reached the data limit ({} of {})", fmt_bytes(used), fmt_bytes(l.bytes)) } else { format!("{who} used 80 % of the data limit ({} of {})", fmt_bytes(used), fmt_bytes(l.bytes)) };
            let why = if blocking {
                format!("You set this limit for {who} and chose to block it when it is reached. It is blocked until {end}, when the next period starts; remove the block on the Blocking tab to let it online sooner, or raise the limit on the Data use page.")
            } else if wanted {
                format!("You set this limit for {who} and chose to block it when it is reached, but blocking needs administrator rights and Kestryl runs without them now, so it is not blocked yet. Use \"Restart as administrator\" at the top: Kestryl then blocks it until {end}, when the next period starts.")
            } else if step == 100 {
                format!("You set a monthly limit of {} for {who}. Nothing was blocked; raise the limit or turn on blocking on the Data use page.", fmt_bytes(l.bytes))
            } else {
                format!("{who} has used {} of its {} limit this period (until {end}).", fmt_bytes(used), fmt_bytes(l.bytes))
            };
            let fd = Finding { rule: "data_limit", sev: if step == 100 { 2 } else { 1 }, title, why, group: format!("{}|{step}", l.key) };
            match self.procs.values().find(|p| !p.exited && p.exe_key() == l.key).map(|p| p.pid) {
                Some(pid) => self.raise(now, pid, fd, Dest::default()),
                None => self.raise_sys(now, fd, &who),
            }
            if wanted {
                self.usage.current(&today, self.cfg.usage_day).told.push(limit_tag(&l));
            }
        }
        self.block_over_limit(now, &today, &end);
    }

    /// Programs over their limit that still have to be blocked: once each, as soon as Kestryl
    /// may change the firewall (after a restart as administrator, or a first try that failed).
    fn block_over_limit(&mut self, now: u64, today: &str, end: &str) {
        if !self.elevated || now < self.limit_retry {
            return;
        }
        let day = self.cfg.usage_day;
        let told = &mut self.usage.current(today, day).told;
        let due: Vec<crate::usage::Limit> = self.cfg.limits.iter().filter(|l| l.block && told.contains(&limit_tag(l))).cloned().collect();
        if due.is_empty() {
            return;
        }
        told.retain(|t| !due.iter().any(|l| *t == limit_tag(l)));
        self.usage_dirty = true;
        let until = local_midnight_ms(end).unwrap_or(now + 30 * 24 * HOUR);
        for l in due {
            // Blocked by the user for good: stays that way (a time limit would end it).
            if self.blocked_apps.contains_key(&l.key) && !self.cfg.expiry.contains_key(&crate::firewall::rule_id("app", &l.key)) {
                continue;
            }
            self.fw_tasks.push(FwTask::Block { exe: l.key, until, why: LIMIT_WHY.into() });
        }
    }

    /// The firewall refused the block of a program over its limit: tried again in 5 minutes.
    pub fn limit_block_failed(&mut self, exe: &str, now: u64) {
        let Some(tag) = self.cfg.limits.iter().find(|l| l.key.eq_ignore_ascii_case(exe)).map(limit_tag) else { return };
        let (today, _) = local_day_hour();
        let p = self.usage.current(&today, self.cfg.usage_day);
        if !p.told.contains(&tag) {
            p.told.push(tag);
        }
        self.usage_dirty = true;
        self.limit_retry = now + 5 * MIN;
    }

    /// Sets (bytes > 0) or removes the limit of a program (key "" = all programs together). A
    /// block made by the old limit ends when the new one is not reached.
    pub fn set_limit(&mut self, key: &str, name: &str, bytes: u64, block: bool, now: u64) -> Result<String, String> {
        if bytes > 0 && bytes < MB {
            return Err("A limit needs to be at least 1 MB.".into());
        }
        let bytes = bytes.min(1 << 50);
        let block = block && !key.is_empty();
        self.cfg.limits.retain(|l| l.key != key);
        if bytes > 0 {
            self.cfg.limits.push(crate::usage::Limit { key: key.to_string(), name: name.to_string(), bytes, block });
        }
        self.dirty_cfg = true;
        let mut msg = if bytes > 0 { "Limit saved.".to_string() } else { "Limit removed.".to_string() };
        if key.is_empty() {
            return Ok(msg);
        }
        let (today, _) = local_day_hour();
        let p = self.usage.current(&today, self.cfg.usage_day);
        let used = p.apps.get(key).map_or(0, |a| a.out + a.inn);
        let end = local_midnight_ms(&p.end).unwrap_or(0);
        // A limit's block ends with the period (an hour apart when the clocks change in between).
        let id = crate::firewall::rule_id("app", key);
        if (bytes == 0 || !block || used < bytes) && self.cfg.expiry.get(&id).is_some_and(|t| t.abs_diff(end) <= HOUR) {
            self.cfg.expiry.insert(id, now);
            msg += " Its block ends within a minute.";
        }
        Ok(msg)
    }

    /// Blocks whose time is up go to the main loop for removal.
    fn check_expiry(&mut self, now: u64) {
        // Only an administrator can remove the rule. The end time is kept until the rule is
        // gone (`rule_removed`), or a block whose removal failed would stay for good.
        if !self.elevated {
            return;
        }
        let due: Vec<String> = self.cfg.expiry.iter().filter(|(_, t)| **t <= now).map(|(id, _)| id.clone()).collect();
        for id in due {
            self.cfg.expiry.insert(id.clone(), now + 5 * MIN); // the next try, if this one fails
            self.dirty_cfg = true;
            if !self.fw_tasks.contains(&FwTask::Remove(id.clone())) {
                self.fw_tasks.push(FwTask::Remove(id));
            }
        }
    }

    /// A rule is gone (removed by Kestryl or by its time running out): forget its expiry,
    /// profile membership and, for a website, its address list.
    pub fn rule_removed(&mut self, id: &str) {
        self.cfg.expiry.remove(id);
        for p in self.cfg.profiles.iter_mut() {
            p.rules.retain(|r| r != id);
        }
        self.cfg.domain_blocks.retain(|b| b.id != id);
        self.blocked_apps.retain(|_, v| v != id);
        self.blocked_nets.retain(|(v, _)| v != id);
        self.off_rules.remove(id);
        self.fw_forget(id);
        self.dirty_cfg = true;
    }

    /// Takes a rule out of the blocks in force (its profile is off) or back in.
    pub fn rule_paused(&mut self, id: &str, off: bool) {
        if off {
            self.off_rules.insert(id.to_string());
            self.blocked_apps.retain(|_, v| v != id);
            self.blocked_nets.retain(|(v, _)| v != id);
        } else {
            self.off_rules.remove(id);
        }
    }

    /// Website blocks and their addresses as they are now, for the firewall rules of `domains`.
    pub fn domain_rules(&self, domains: &[String]) -> Vec<crate::config::DomainBlock> {
        self.cfg.domain_blocks.iter().filter(|b| domains.contains(&b.domain)).cloned().collect()
    }

    /// The filters could not be set: up to five more tries, each a little later.
    pub fn wfp_result(&mut self, ok: bool, now: u64) {
        self.wfp_fails = if ok { 0 } else { self.wfp_fails + 1 };
        self.wfp_again = if ok || self.wfp_fails > 5 { 0 } else { now + 10_000 * self.wfp_fails as u64 };
    }

    /// True once when it is time to try the filters again.
    pub fn wfp_retry_due(&mut self, now: u64) -> bool {
        let due = self.wfp_again != 0 && now >= self.wfp_again;
        if due {
            self.wfp_again = 0;
        }
        due
    }

    /// Rules that must be on and off for the profile in force: (on, off).
    pub fn profile_rules(&self) -> (Vec<String>, Vec<String>) {
        let mut on = Vec::new();
        let mut off = Vec::new();
        for p in &self.cfg.profiles {
            for r in &p.rules {
                if p.name == self.cfg.profile { on.push(r.clone()) } else { off.push(r.clone()) }
            }
        }
        off.retain(|r| !on.contains(r));
        (on, off)
    }

    // ---------------------------------------------------------------- only one program / ask

    /// What the WFP filters should do now.
    pub fn wfp_plan(&self) -> crate::wfp::Plan {
        use crate::wfp::Plan;
        if self.cut {
            return Plan::Cut;
        }
        if let Some(o) = &self.only {
            return Plan::Only { apps: o.apps.clone(), dirs: o.dirs.clone() };
        }
        if self.cfg.ask.on {
            let mut apps: Vec<String> = self.cfg.ask.allowed.clone();
            apps.retain(|a| !self.blocked_apps.contains_key(a));
            apps.sort();
            apps.dedup();
            return Plan::Allow { apps };
        }
        Plan::Off
    }

    /// Addresses DNS gave for names outside `domain` (left out of a new block of it).
    pub fn shared_with_others(&self, domain: &str) -> HashSet<String> {
        self.shared_ips.iter().filter(|(_, n)| !domain_is(n, domain)).map(|(ip, _)| ip.to_string()).collect()
    }

    /// The plan to apply now, numbered: pass both to `wfp::set_seq`, which drops a request
    /// that a newer one overtook (they are applied on their own threads).
    pub fn wfp_request(&mut self) -> (u64, crate::wfp::Plan) {
        self.wfp_seq += 1;
        (self.wfp_seq, self.wfp_plan())
    }

    /// May this program connect to `host` through the HTTPS-decryption proxy? While a session
    /// runs, every program that follows Windows' proxy setting connects through Kestryl, and
    /// Kestryl's own connections pass Windows Firewall's program blocks and every filter plan
    /// (they let Kestryl itself through). So the proxy applies them: a blocked program, or one
    /// that Cut off, "Only one program online" or "Ask before connecting" keeps offline, stays
    /// offline. `exe` "" = the program could not be identified.
    pub fn proxy_may_connect(&mut self, now: u64, exe: &str, host: &str, port: u16) -> bool {
        use crate::wfp::Plan;
        let k = exe.to_lowercase();
        if !k.is_empty() && self.is_own_exe(&k) {
            return true;
        }
        if !k.is_empty() && self.blocked_apps.contains_key(&k) {
            return false;
        }
        match self.wfp_plan() {
            Plan::Off => true,
            Plan::Cut => false,
            Plan::Only { apps, dirs } => {
                !k.is_empty()
                    && (apps.iter().any(|a| a.eq_ignore_ascii_case(&k)) || dirs.iter().any(|d| k.starts_with(&format!("{}\\", d.trim_end_matches('\\').to_lowercase()))))
            }
            Plan::Allow { apps } => {
                if k.is_empty() {
                    return false;
                }
                if apps.contains(&k) || windows_owned(&k) {
                    return true;
                }
                self.on_held(now, exe, host, port); // asked about, as when a filter holds it
                false
            }
        }
    }

    /// A connection one of Kestryl's WFP filters held back (`app` is WFP's device path).
    pub fn on_held(&mut self, now: u64, app: &str, remote: &str, port: u16) {
        let exe = crate::collect::display_path(app);
        let key = exe.to_lowercase();
        if key.is_empty() || self.cut {
            return;
        }
        // Only one program "and its folder": the filters list the folder's programs one by one;
        // one they miss (started later, or deeper down) gets through from its next try.
        if let Some(o) = &mut self.only {
            let inside = o.dirs.iter().any(|d| key.starts_with(&format!("{}\\", d.trim_end_matches('\\').to_lowercase())));
            if inside && !o.apps.iter().any(|a| a.eq_ignore_ascii_case(&exe)) && std::path::Path::new(&exe).is_file() {
                o.apps.push(exe);
                self.wfp_dirty = true;
            }
            return;
        }
        if !self.cfg.ask.on || self.blocked_apps.contains_key(&key) || self.is_own_exe(&key) {
            return;
        }
        if self.cfg.ask.allowed.contains(&key) {
            // Allowed, yet held back: its drive was not there when the filters were set (a USB
            // or encrypted drive opened later). Set again, at most every 10 seconds.
            if now >= self.wfp_retry + 10_000 {
                self.wfp_retry = now;
                self.wfp_dirty = true;
            }
            return;
        }
        // Windows' own programs are never asked about. The filters list the common ones; any
        // other one is allowed from its next try (not one in a folder anyone can write to).
        if windows_owned(&key) && std::path::Path::new(&exe).is_file() {
            self.cfg.ask.allowed.push(key);
            self.dirty_cfg = true;
            self.wfp_dirty = true;
            return;
        }
        // A new version of a program already allowed: Store apps, VS Code, Claude and many
        // more keep each version in its own folder (...\Claude_6.28899.6.0_x64__...\), so every
        // update would look like a new program, held back until answered. After a restart
        // that installed updates, many apps were offline at once. Same program: allowed.
        // Only a validly signed file, by the same publisher when the older one's is known: a
        // look-alike folder name alone (any program can make "...\app-1.0.9999\app.exe" in a
        // folder of the user's) must not get past the question.
        let vk = version_free(&key);
        let prev = (vk != key).then(|| self.cfg.ask.allowed.iter().find(|a| version_free(a) == vk).cloned()).flatten();
        if let Some(prev) = prev.filter(|_| std::path::Path::new(&exe).is_file()) {
            let was = self.sigs.get(&prev).filter(|s| s.status == "signed").map(|s| s.signer.clone());
            match self.sigs.get(&key).map(|s| (s.status.clone(), s.signer.clone())) {
                Some((st, signer)) if st == "signed" && was.as_ref().is_none_or(|w| *w == signer) => {
                    log(&format!("ask: allowed {exe}, an update of a program already allowed (signed by {signer})"));
                    self.cfg.ask.allowed.push(key);
                    self.dirty_cfg = true;
                    self.wfp_dirty = true;
                    return;
                }
                // Not checked yet: decided at its next try, a few seconds from now.
                None => {
                    self.sigs.insert(key.clone(), SigInfo { status: "pending".into(), signer: String::new() });
                    self.sig_queue.push(exe);
                    return;
                }
                Some((st, _)) if st == "pending" => return,
                _ => {} // unsigned, or someone else's signature: asked about like any new program
            }
        }
        let name = exe.rsplit('\\').next().unwrap_or(&exe).to_string();
        let dest = remote.parse::<IpAddr>().ok().and_then(|ip| self.dns.get(&norm_ip(ip)).cloned()).unwrap_or_else(|| remote.to_string());
        let pop = match self.ask_pending.iter_mut().find(|r| r.exe.eq_ignore_ascii_case(&exe)) {
            Some(r) => {
                r.last = now;
                r.n += 1;
                r.dest = dest.clone();
                r.port = port;
                r.popped + 10 * MIN <= now
            }
            None => {
                self.ask_pending.push(AskReq { exe: exe.clone(), name: name.clone(), first: now, last: now, dest: dest.clone(), port, n: 1, popped: 0 });
                true
            }
        };
        if pop {
            if let Some(r) = self.ask_pending.iter_mut().find(|r| r.exe.eq_ignore_ascii_case(&exe)) {
                r.popped = now;
            }
            self.raise_ask(now, &exe, &name, &dest, port);
        }
    }

    /// The "allow or block?" pop-up for a program held back.
    fn raise_ask(&mut self, now: u64, exe: &str, name: &str, dest: &str, port: u16) {
        let key = format!("ask_connect|{}", exe.to_lowercase());
        // One alert per program: an older one comes back to the top as unread.
        if let Some(i) = self.alerts.iter().position(|a| a.key == key) {
            let mut a = self.alerts.remove(i).expect("found");
            a.last = now;
            a.count += 1;
            a.read = false;
            a.domain = dest.to_string();
            a.port = port;
            self.notify.push(a.clone());
            self.alerts.push_front(a);
            self.dirty_alerts = true;
            return;
        }
        let sig = self.sigs.get(&exe.to_lowercase()).cloned().unwrap_or_default();
        self.seq += 1;
        let a = Alert {
            id: self.seq,
            t: now,
            last: now,
            count: 1,
            sev: 2,
            rule: "ask_connect".into(),
            title: format!("{name} wants to go online"),
            why: format!("Ask before connecting is on, and {name} has not been allowed yet, so Kestryl is holding it back. Allow it if you know it; Block keeps it offline with a Windows Firewall rule (also when Kestryl is closed)."),
            pid: 0,
            name: name.to_string(),
            exe: exe.to_string(),
            signer: if sig.status == "signed" { sig.signer } else { sig.status },
            parent: String::new(),
            cmd: String::new(),
            ip: String::new(),
            domain: dest.to_string(),
            port,
            bytes_out: 0,
            read: false,
            key,
            sim: false,
            files: vec![],
            service: String::new(),
            system: false,
            origin: crate::origin::summary(&self.origin_of(exe)),
        };
        // Always shown, whatever the pop-up level: the program waits for this answer.
        self.notify.push(a.clone());
        self.alerts.push_front(a);
        self.dirty_alerts = true;
    }

    /// Your answer for a held-back program. Returns the message for the UI.
    pub fn ask_answer(&mut self, exe: &str, allow: bool) -> String {
        let key = exe.to_lowercase();
        let name = exe.rsplit('\\').next().unwrap_or(exe).to_string();
        self.ask_pending.retain(|r| !r.exe.eq_ignore_ascii_case(exe));
        for a in self.alerts.iter_mut().filter(|a| a.rule == "ask_connect" && a.exe.eq_ignore_ascii_case(exe)) {
            a.read = true;
        }
        self.dirty_alerts = true;
        if allow {
            if !self.cfg.ask.allowed.contains(&key) {
                self.cfg.ask.allowed.push(key.clone());
            }
            // "Block" was the answer before: that rule goes, or it would stay offline.
            if let Some(id) = self.blocked_apps.get(&key) {
                self.fw_tasks.push(FwTask::Remove(id.clone()));
            }
            self.known.insert(key);
            self.dirty_cfg = true;
            self.wfp_dirty = true;
            format!("{name} may go online now.")
        } else {
            self.cfg.ask.allowed.retain(|a| a != &key);
            self.dirty_cfg = true;
            self.wfp_dirty = true;
            self.fw_tasks.push(FwTask::Block { exe: exe.to_string(), until: 0, why: "ask before connecting".into() });
            format!("{name} stays offline (blocked in Windows Firewall).")
        }
    }

    /// Turning ask mode on: every program already seen online, and every program running now,
    /// is allowed; only programs new after this are asked about.
    pub fn ask_start(&mut self) -> usize {
        let mut keys: HashSet<String> = self.known.iter().filter(|k| k.contains('\\')).cloned().collect();
        keys.extend(self.procs.values().filter(|p| !p.exe.is_empty() && !p.sim).map(|p| p.exe_key()));
        keys.retain(|k| !self.blocked_apps.contains_key(k));
        for k in &self.cfg.ask.allowed {
            keys.insert(k.clone());
        }
        let mut v: Vec<String> = keys.into_iter().collect();
        v.sort();
        let n = v.len();
        self.cfg.ask.allowed = v;
        self.cfg.ask.on = true;
        self.dirty_cfg = true;
        self.wfp_dirty = true;
        n
    }

    // ---------------------------------------------------------------- ad blocking

    fn count_blocked(&mut self, name: &str, pid: u32) {
        let (today, _) = local_day_hour();
        if self.ab_day != today {
            self.ab_day = today;
            self.ab_hits.clear();
            self.ab_apps.clear();
            self.ab_total = 0;
        }
        self.ab_total += 1;
        if self.ab_hits.len() < 20_000 || self.ab_hits.contains_key(name) {
            *self.ab_hits.entry(name.to_string()).or_default() += 1;
        }
        let who = self.procs.get(&pid).map(|p| p.name.clone()).unwrap_or_else(|| format!("pid {pid}"));
        *self.ab_apps.entry(who).or_default() += 1;
    }

    /// Today's blocked look-ups: total, top names, top programs.
    /// The --simulate demo's Ad blocking page: on, with the recommended lists and a day of
    /// made-up blocked lookups. Only the numbers: the demo never writes the hosts file.
    #[cfg(demo)]
    pub fn simulate_adblock(&mut self, now: u64) {
        self.cfg.adblock.on = true;
        // Peter Lowe's list plus OISD Small: above the warning level, so the demo shows it.
        self.cfg.adblock.lists = vec!["pgl".into(), "oisd_small".into()];
        let per = vec![("pgl".to_string(), 3_512, now - 3_600_000, String::new()), ("oisd_small".to_string(), 62_874, now - 3_600_000, String::new())];
        let n = 65_911;
        self.adblock_applied = crate::adblock::Applied { t: now - 3_600_000, names: n, err: String::new(), per };
        self.adblock_names = n;
        self.ab_day = local_day_hour().0;
        let names = [
            ("doubleclick.net", 412), ("googlesyndication.com", 288), ("google-analytics.com", 251), ("app-measurement.com", 164), ("scorecardresearch.com", 97),
            ("ads.linkedin.com", 61), ("adnxs.com", 58), ("taboola.com", 44), ("criteo.com", 39), ("hotjar.com", 27),
        ];
        let apps = [("chrome.exe", 1_012), ("msedge.exe", 344), ("Spotify.exe", 121), ("Discord.exe", 64)];
        self.ab_hits = names.iter().map(|(n, c)| (n.to_string(), *c)).collect();
        self.ab_apps = apps.iter().map(|(n, c)| (n.to_string(), *c)).collect();
        self.ab_total = apps.iter().map(|(_, c)| *c).sum();
    }

    pub fn adblock_stats(&self) -> Value {
        let top = |m: &HashMap<String, u64>| {
            let mut v: Vec<(&String, &u64)> = m.iter().collect();
            v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            v.into_iter().take(12).map(|(k, n)| json!({ "name": k, "n": n })).collect::<Vec<_>>()
        };
        json!({ "day": self.ab_day, "total": self.ab_total, "names": top(&self.ab_hits), "apps": top(&self.ab_apps), "in_file": self.adblock_names })
    }

    // ---------------------------------------------------------------- views for the UI

    fn proc_name(&self, pid: u32) -> String {
        self.procs.get(&pid).map(|p| p.name.clone()).unwrap_or_else(|| format!("pid {pid}"))
    }

    pub fn snapshot(&self, now: u64) -> Value {
        // Per process: connections, open ones, any to the internet, open incoming, any on the local network.
        let mut per: HashMap<u32, (usize, usize, bool, usize, bool)> = HashMap::new();
        let mut hidden_flows = 0usize;
        for (k, f) in &self.flows {
            if f.hidden {
                hidden_flows += 1;
                continue;
            }
            let e = per.entry(k.pid).or_default();
            e.0 += 1;
            if f.open {
                e.1 += 1;
            }
            match scope(&k.ip) {
                Scope::Internet => e.2 = true,
                Scope::Lan | Scope::Multicast => e.4 = true,
                Scope::Loopback => {}
            }
            if k.inb && f.open {
                e.3 += 1;
            }
        }
        let mut alert_by: HashMap<String, usize> = HashMap::new();
        for a in self.alerts.iter().filter(|a| !a.read) {
            let k = if a.exe.is_empty() { a.name.to_lowercase() } else { a.exe.to_lowercase() };
            *alert_by.entry(k).or_default() += 1;
        }
        let procs: Vec<Value> = self
            .pstats
            .iter()
            .map(|(pid, p)| {
                let info = self.procs.get(pid);
                let v = self.view(*pid);
                let (n, open, inet, inb, lan) = per.get(pid).copied().unwrap_or_default();
                let key = v.as_ref().map(|v| v.exe_key.clone()).unwrap_or_default();
                let sig = self.sigs.get(&key);
                let name_l = info.map(|i| i.name.to_lowercase()).unwrap_or_default();
                json!({
                    "pid": pid,
                    "name": info.map(|i| i.name.clone()).unwrap_or_else(|| format!("pid {pid}")),
                    "exe": info.map(|i| i.exe.clone()).unwrap_or_default(),
                    "cmd": info.map(|i| i.cmd.clone()).unwrap_or_default(),
                    "parent": info.map(|i| i.parent).unwrap_or(0),
                    "parent_name": info.map(|i| i.parent_name.clone()).unwrap_or_default(),
                    "exited": info.map(|i| i.exited).unwrap_or(false),
                    "sim": info.map(|i| i.sim).unwrap_or(false),
                    "sig": v.as_ref().map(|v| v.sig.clone()).unwrap_or_else(|| "pending".into()),
                    "signer": sig.map(|s| s.signer.clone()).unwrap_or_default(),
                    "class": v.as_ref().map(|v| v.class).unwrap_or(Class::Unknown),
                    "script": v.as_ref().map(|v| v.script).unwrap_or(Script::None),
                    "browser": v.as_ref().map(|v| v.browser).unwrap_or(false),
                    "trusted": self.is_trusted(&key) && self.av_of(&key).is_none(),
                    "av": self.av_of(&key),
                    "own": self.is_own_pid(*pid),
                    "trust_broken": self.trust_broken.contains(&key),
                    "out": p.out, "in": p.inb, "rate_out": p.rate_out, "rate_in": p.rate_in,
                    "flows": n, "open": open, "internet": inet, "lan": lan, "incoming": inb, "last": p.last,
                    "alerts": alert_by.get(&key).copied().unwrap_or(0),
                    "services": self.services.get(pid).cloned().unwrap_or_default(),
                    "remote": detect::remote_tool(&name_l),
                    "secrets": self.secrets.get(pid).map(|h| h.len()).unwrap_or(0),
                })
            })
            .collect();
        let hist: Vec<[u64; 2]> = self.history.iter().rev().take(120).rev().copied().collect();
        json!({
            "now": now,
            "mode": self.mode,
            "elevated": self.elevated,
            "etw_error": self.etw_error,
            "sim": self.sim,
            "stats": self.stats,
            "health": self.health,
            "file_watch": self.cfg.file_watch,
            "up": self.up, "down": self.down,
            "history": hist,
            "totals": self.totals,
            "procs": procs,
            "unread": self.alerts.iter().filter(|a| !a.read).count(),
            "unread_high": self.alerts.iter().filter(|a| !a.read && a.sev >= 3).count(),
            "learning": now < self.cfg.learning_until,
            "popups": self.cfg.popups,
            "hidden_flows": hidden_flows,
            "decrypt": crate::decrypt::current(),
            "only": self.only,
            "cut": self.cut,
            "ask": self.cfg.ask.on,
            "ask_pending": self.ask_pending.len(),
            "adblock": { "on": self.cfg.adblock.on, "paused_until": self.cfg.adblock.paused_until, "names": self.adblock_names, "blocked_today": self.ab_total },
            "profile": self.cfg.profile,
        })
    }

    pub fn flow_rows(&self, pid: Option<u32>) -> Value {
        let mut rows: Vec<(&FlowKey, &Flow)> =
            self.flows.iter().filter(|(k, f)| !f.hidden && pid.is_none_or(|p| k.pid == p)).collect();
        rows.sort_by(|a, b| b.1.last.cmp(&a.1.last));
        let v: Vec<Value> = rows
            .into_iter()
            .take(800)
            .map(|(k, f)| {
                let udp = k.proto == Proto::Udp;
                let domain = self.dns.get(&k.ip).cloned().unwrap_or_default();
                let (cc, org, _) = self.geo.lookup(&k.ip);
                json!({
                    "pid": k.pid, "name": self.proc_name(k.pid), "proto": k.proto,
                    "ip": k.ip.to_string(), "port": k.port, "inb": k.inb,
                    "cc": cc, "org": org, "host": crate::geo::is_host(&org),
                    "analytics": crate::analytics::is_analytics(&domain),
                    "domain": domain,
                    "service": service(k.port, udp), "enc": encryption(k.port, udp),
                    "scope": scope(&k.ip),
                    "out": f.out, "in": f.inb, "rate_out": f.rate_out, "rate_in": f.rate_in,
                    "first": f.first, "last": f.last, "open": f.open, "connects": f.connects.len(),
                    "trusted": f.trusted,
                    "safe": f.safe.map(|i| crate::safe::SERVICES[i as usize].name),
                })
            })
            .collect();
        Value::Array(v)
    }

    pub fn dns_rows(&self) -> Value {
        let v: Vec<Value> = self
            .dns_log
            .iter()
            .filter_map(|d| {
                let (trusted, hidden) = self.name_trust(&d.name);
                (!hidden).then_some((d, trusted))
            })
            .take(1500)
            .map(|(d, trusted)| {
                json!({ "t": d.t, "pid": d.pid, "proc": self.proc_name(d.pid), "name": d.name,
                        "answers": d.answers, "status": d.status, "flag": d.flag, "trusted": trusted })
            })
            .collect();
        Value::Array(v)
    }

    pub fn network_rows(&self) -> Value {
        // One row per program/port (IPv4 and IPv6 sockets merged).
        let mut merged: Vec<(&Listener, Vec<&str>)> = Vec::new();
        for l in &self.listeners {
            match merged.iter_mut().find(|(m, _)| m.pid == l.pid && m.proto == l.proto && m.port == l.port && m.exposed == l.exposed) {
                Some((_, addrs)) => addrs.push(&l.addr),
                None => merged.push((l, vec![&l.addr])),
            }
        }
        let mut ls: Vec<Value> = merged
            .into_iter()
            .map(|(l, addrs)| {
                let exe = self.procs.get(&l.pid).map(|p| p.exe.as_str()).unwrap_or("");
                json!({ "pid": l.pid, "name": self.proc_name(l.pid), "exe": exe, "proto": l.proto,
                        "addr": addrs.join(", "), "port": l.port, "exposed": l.exposed })
            })
            .collect();
        ls.sort_by_key(|v| (!v["exposed"].as_bool().unwrap_or(false), v["port"].as_u64().unwrap_or(0)));
        json!({ "adapters": self.adapters, "listeners": ls })
    }

    /// What this PC did with an address: which programs, ports, bytes, and names that pointed to it.
    pub fn ip_usage(&self, ip: IpAddr) -> Value {
        let ip = norm_ip(ip);
        let ips = ip.to_string();
        let mut flows: Vec<(&FlowKey, &Flow)> = self.flows.iter().filter(|(k, _)| k.ip == ip).collect();
        flows.sort_by(|a, b| b.1.last.cmp(&a.1.last));
        let rows: Vec<Value> = flows
            .iter()
            .map(|(k, f)| {
                json!({ "pid": k.pid, "name": self.proc_name(k.pid), "proto": k.proto, "port": k.port, "inb": k.inb,
                        "service": service(k.port, k.proto == Proto::Udp), "out": f.out, "in": f.inb,
                        "open": f.open, "last": f.last })
            })
            .collect();
        let mut names: Vec<String> = self.dns.get(&ip).cloned().into_iter().collect();
        for d in &self.dns_log {
            if d.answers.iter().any(|a| *a == ips) && !names.contains(&d.name) {
                names.push(d.name.clone());
            }
            if names.len() >= 8 {
                break;
            }
        }
        json!({ "flows": rows, "names": names })
    }

    /// Extra details for the program panel: services, sensitive files, documents.
    pub fn proc_extra(&mut self, pid: u32) -> Value {
        let docs = self.docs.get(&pid).map(|d| json!({ "n": d.seen.len(), "sample": d.sample, "collected": d.collected > 0 }));
        let exe = self.procs.get(&pid).map(|p| p.exe.clone()).unwrap_or_default();
        let origin = self.origin_of(&exe);
        json!({
            "origin": origin,
            "services": self.services.get(&pid).cloned().unwrap_or_default(),
            "secrets": self.secrets.get(&pid).cloned().unwrap_or_default(),
            "docs": docs,
            "scan": self.procs.get(&pid).and_then(|p| self.scans.get(&p.exe_key())),
        })
    }

    /// Everything the Status page needs, in one go.
    pub fn status(&mut self, now: u64) -> Value {
        // Where each program to review came from (read once per file, then cached).
        let review_keys: Vec<String> = self.known.iter().filter(|k| k.contains('\\') && !self.is_own_exe(k)).cloned().collect();
        let from: HashMap<String, Value> = review_keys.iter().map(|k| (k.clone(), self.origin_of(k))).collect();
        let map = crate::geo::data_map(&self.geo, &self.today);
        let mut v = self.status_view(now, &from);
        v["away"] = json!(self.away_reports.iter().take(10).collect::<Vec<_>>());
        v["away_now"] = json!(self.away.as_ref().map(|s| s.start));
        v["decrypt"] = json!(crate::decrypt::current());
        v["clip_guard"] = json!(self.cfg.clip_guard);
        v["analytics_on"] = json!(self.cfg.analytics.values().filter(|a| a.on).count());
        v["home"] = json!(self.home);
        v["geo"] = self.geo.info();
        v["map"] = json!({ "countries": map["countries"].as_array().map(|a| a.iter().take(6).cloned().collect::<Vec<_>>()),
                           "orgs": map["orgs"].as_array().map(|a| a.iter().take(6).cloned().collect::<Vec<_>>()), "out": map["out"] });
        v
    }

    fn status_view(&self, now: u64, from: &HashMap<String, Value>) -> Value {
        let day_ago = now.saturating_sub(24 * HOUR);
        let recent: Vec<&Alert> = self.alerts.iter().filter(|a| a.last >= day_ago).collect();
        let count = |s: u8| recent.iter().filter(|a| a.sev == s).count();
        let mut top: Vec<&&Alert> = recent.iter().filter(|a| !a.read && a.sev >= 2).collect();
        top.sort_by(|a, b| b.sev.cmp(&a.sev).then(b.last.cmp(&a.last)));
        let top: Vec<Value> = top
            .iter()
            .take(6)
            .map(|a| json!({ "id": a.id, "sev": a.sev, "rule": a.rule, "title": a.title, "name": a.name, "last": a.last, "sim": a.sim }))
            .collect();
        let week = now.saturating_sub(7 * 24 * HOUR);
        let file_alerts: Vec<Value> = self
            .alerts
            .iter()
            .filter(|a| a.last >= week && matches!(a.rule.as_str(), "secret_read" | "secret_upload" | "docs_upload"))
            .take(20)
            .map(|a| json!({ "id": a.id, "sev": a.sev, "rule": a.rule, "title": a.title, "name": a.name, "last": a.last, "read": a.read, "files": a.files }))
            .collect();
        let sessions: Vec<Value> = self
            .alerts
            .iter()
            .filter(|a| a.last >= day_ago && matches!(a.rule.as_str(), "remote_session" | "inbound"))
            .take(10)
            .map(|a| json!({ "id": a.id, "sev": a.sev, "title": a.title, "name": a.name, "last": a.last, "ip": a.ip }))
            .collect();
        let remote: Vec<Value> = self
            .remote_running
            .iter()
            .map(|(pid, name, label)| {
                let (wo, open) = match self.pstats.get(pid) {
                    Some(p) => (p.win.iter().map(|x| x.0).sum::<u64>(), self.flows.iter().any(|(k, f)| k.pid == *pid && f.open)),
                    None => (0, false),
                };
                json!({ "pid": pid, "name": name, "label": label, "out_min": wo, "online": open, "active": wo >= detect::SESSION_BYTES })
            })
            .collect();
        let incoming: Vec<Value> = self
            .flows
            .iter()
            .filter(|(k, f)| k.inb && f.open && !f.hidden)
            .take(30)
            .map(|(k, f)| json!({ "pid": k.pid, "name": self.proc_name(k.pid), "ip": k.ip.to_string(), "port": k.port,
                                  "scope": scope(&k.ip), "out": f.out, "in": f.inb, "service": service(k.port, false) }))
            .collect();
        let risky: Vec<Value> = self
            .pstats
            .keys()
            .filter_map(|pid| {
                let v = self.view(*pid)?;
                let online = self.flows.iter().any(|(k, f)| k.pid == *pid && !f.hidden && f.last + 5 * MIN > now && scope(&k.ip) == Scope::Internet);
                (online && v.shady() && !self.is_trusted(&v.exe_key) && !self.is_own_pid(*pid)).then(|| {
                    json!({ "pid": pid, "name": self.proc_name(*pid), "exe": self.procs.get(pid).map(|p| p.exe.clone()).unwrap_or_default(),
                            "sig": v.sig, "class": v.class, "script": v.script })
                })
            })
            .collect();
        let mut review: Vec<Value> = self
            .known
            .iter()
            .filter_map(|k| {
                let class = detect::classify(k);
                let sig = self.sigs.get(k);
                let st = sig.map(|s| s.status.as_str()).unwrap_or("unknown");
                if class == Class::System || (class == Class::Installed && st == "signed") || !k.contains('\\') || self.is_own_exe(k) {
                    return None;
                }
                let risk = if class == Class::Risky || st == "invalid" {
                    "high"
                } else if matches!(st, "unsigned" | "untrusted") {
                    "med"
                } else {
                    "ok"
                };
                let seen = self.cfg.reviewed.get(k).is_some_and(|fp| *fp == self.review_fp(k));
                Some(json!({ "exe": k, "class": class, "sig": st, "signer": sig.map(|s| s.signer.clone()).unwrap_or_default(),
                             "risk": risk, "trusted": self.is_trusted(k), "exists": std::path::Path::new(k).exists(),
                             "blocked": self.blocked_apps.get(&k.to_lowercase()), "from": from.get(k), "seen": seen,
                             "seen_changed": !seen && self.cfg.reviewed.contains_key(k) }))
            })
            .collect();
        let rank = |v: &Value| match v["risk"].as_str() {
            Some("high") => 0,
            Some("med") => 1,
            _ => 2,
        };
        review.sort_by(|a, b| rank(a).cmp(&rank(b)).then(a["exe"].as_str().cmp(&b["exe"].as_str())));
        json!({
            "now": now, "mode": self.mode, "elevated": self.elevated, "sim": self.sim,
            "learning": now < self.cfg.learning_until, "etw_error": self.etw_error,
            "stats": self.stats, "health": self.health, "file_watch": self.cfg.file_watch,
            "alerts": { "high": count(3), "med": count(2), "low": count(1),
                        "unread": self.alerts.iter().filter(|a| !a.read).count(), "top": top },
            "today": history::summary(&self.today),
            "file_alerts": file_alerts,
            "remote": remote, "sessions": sessions, "incoming": incoming,
            "risky": risky,
            "known_total": self.known.len(), "review": review, "status_seen": self.cfg.status_seen,
            "trust_broken": self.trust_broken.iter().collect::<Vec<_>>(),
            "audit": self.audit, "audit_t": self.audit_t, "audit_error": self.audit_error,
            "intel": { "lists": self.intel.lists, "size": self.intel.size(), "demo": self.intel.demo },
            "intel_alerts": self.alerts.iter().filter(|a| a.last >= week && matches!(a.rule.as_str(), "known_bad" | "malware_hash")).take(10)
                .map(|a| json!({ "id": a.id, "sev": a.sev, "title": a.title, "name": a.name, "last": a.last, "ip": a.ip, "domain": a.domain })).collect::<Vec<_>>(),
            "scans": { "done": self.scans.values().filter(|s| s.state != "running").count(), "queued": self.scan_queue.len(),
                       "threats": self.scans.iter().filter(|(_, s)| s.state == "threat").map(|(k, s)| json!({ "exe": k, "threat": s.threat, "t": s.t })).collect::<Vec<_>>() },
            "sensors": self.sensor_uses.iter().filter(|u| u.active() || u.stop + 30 * 24 * HOUR > now)
                .map(|u| json!({ "kind": u.kind, "app": u.app, "name": sensors::label(u), "packaged": u.packaged, "start": u.start, "stop": u.stop, "active": u.active() })).collect::<Vec<_>>(),
            "cam_alerts": self.alerts.iter().filter(|a| a.last >= week && a.rule == "cam_mic").take(10)
                .map(|a| json!({ "id": a.id, "sev": a.sev, "title": a.title, "name": a.name, "last": a.last })).collect::<Vec<_>>(),
        })
    }

    pub fn take_cfg_for_save(&mut self) -> Config {
        let mut c = self.cfg.clone();
        let mut k: Vec<String> = self.known.iter().cloned().collect();
        k.sort();
        c.known = k;
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eng() -> Engine {
        let mut e = Engine::new(Config::default(), vec![]);
        e.procs.insert(
            7,
            ProcInfo { pid: 7, name: "invoice.exe".into(), exe: r"C:\Users\a\Downloads\invoice.exe".into(), ..Default::default() },
        );
        e.sigs.insert(r"c:\users\a\downloads\invoice.exe".into(), SigInfo { status: "unsigned".into(), signer: String::new() });
        e
    }

    fn add_proc(e: &mut Engine, pid: u32, name: &str, exe: &str, sig: &str, signer: &str) {
        e.procs.insert(pid, ProcInfo { pid, name: name.into(), exe: exe.into(), ..Default::default() });
        e.sigs.insert(exe.to_lowercase(), SigInfo { status: sig.into(), signer: signer.into() });
    }

    #[test]
    fn upload_raises_once_and_groups_repeats() {
        let mut e = eng();
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        e.on_dns(1000, 7, "transfer.sh.", vec!["::ffff:203.0.113.5".parse().unwrap()], 0);
        e.on_connect(1000, 7, Proto::Tcp, ip, 443);
        let mut t = 1000;
        for _ in 0..30 {
            t += 1000;
            e.on_packet(t, 7, Proto::Tcp, ip, 443, 50001, MB, true);
            e.tick(t);
        }
        let rules: Vec<&str> = e.alerts.iter().map(|a| a.rule.as_str()).collect();
        assert!(rules.contains(&"exfil_site"), "{rules:?}");
        assert!(rules.contains(&"upload"), "{rules:?}");
        assert!(rules.contains(&"risky_folder"), "{rules:?}");
        assert_eq!(rules.iter().filter(|r| **r == "upload").count(), 1);
        let ex = e.alerts.iter().find(|a| a.rule == "exfil_site").unwrap();
        assert_eq!(ex.domain, "transfer.sh");
        assert_eq!(ex.sev, 3);
        assert!(e.notify.iter().any(|a| a.rule == "exfil_site"));
        // and the day's history has it
        assert!(e.today.rows.iter().any(|r| r.dest == "transfer.sh" && r.out == 30 * MB));
    }

    #[test]
    fn trusted_and_loopback_are_quiet() {
        let mut e = eng();
        e.cfg.trusted.push(r"c:\users\a\downloads\invoice.exe".into());
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        e.on_connect(1000, 7, Proto::Tcp, ip, 4444);
        e.on_packet(1000, 7, Proto::Tcp, "127.0.0.1".parse().unwrap(), 80, 50002, MB, true);
        e.tick(2000);
        assert!(e.alerts.iter().all(|a| a.rule == "new_app"));
        assert_eq!(e.totals[0], 0);
    }

    #[test]
    fn trusted_destinations_are_hidden_and_quiet() {
        let mut e = eng();
        // a signed program in Program Files: trusted destinations apply to it
        add_proc(&mut e, 8, "app.exe", r"C:\Program Files\App\app.exe", "signed", "App Inc");
        e.cfg.trusted_dests.push(crate::config::TrustedDest { target: "transfer.sh".into(), show: false });
        e.cfg.trusted_dests.push(crate::config::TrustedDest { target: "198.51.100.0/24".into(), show: true });
        e.rebuild_trust();
        e.on_dns(1000, 8, "eu.transfer.sh", vec!["203.0.113.5".parse().unwrap()], 0);
        e.on_connect(1000, 8, Proto::Tcp, "203.0.113.5".parse().unwrap(), 443);
        e.on_packet(1500, 8, Proto::Tcp, "203.0.113.5".parse().unwrap(), 443, 50003, 30 * MB, true);
        e.on_connect(1000, 8, Proto::Tcp, "198.51.100.7".parse().unwrap(), 4444);
        e.tick(2000);
        assert!(e.alerts.iter().all(|a| a.rule == "new_app"), "{:?}", e.alerts.iter().map(|a| &a.rule).collect::<Vec<_>>());
        assert_eq!(e.totals[0], 0, "hidden upload must not count");
        let rows = e.flow_rows(None);
        let ips: Vec<&str> = rows.as_array().unwrap().iter().map(|r| r["ip"].as_str().unwrap()).collect();
        assert_eq!(ips, vec!["198.51.100.7"], "shown trusted range stays visible, hidden one does not");
        assert_eq!(rows[0]["trusted"], true);
        assert_eq!(e.dns_rows().as_array().unwrap().len(), 0);
        // switching "show traffic" on brings it back on the next tick
        e.cfg.trusted_dests[0].show = true;
        e.rebuild_trust();
        e.tick(3000);
        assert_eq!(e.flow_rows(None).as_array().unwrap().len(), 2);
    }

    #[test]
    fn trusted_destination_never_hides_a_shady_program() {
        let mut e = eng(); // pid 7: unsigned, in Downloads
        e.cfg.trusted_dests.push(crate::config::TrustedDest { target: "drive.example".into(), show: false });
        e.rebuild_trust();
        let ip: IpAddr = "203.0.113.30".parse().unwrap();
        e.on_dns(1000, 7, "upload.drive.example", vec![ip], 0);
        e.on_connect(1000, 7, Proto::Tcp, ip, 443);
        e.on_packet(1200, 7, Proto::Tcp, ip, 443, 50004, 3 * MB, true);
        e.tick(2000);
        assert_eq!(e.totals[0], 3 * MB, "shady program's upload stays visible");
        assert!(e.alerts.iter().any(|a| a.rule == "risky_folder"), "{:?}", e.alerts.iter().map(|a| &a.rule).collect::<Vec<_>>());
        assert_eq!(e.flow_rows(None).as_array().unwrap().len(), 1);
    }

    #[test]
    fn known_safe_services_quiet_only_unusual_destination_alerts() {
        let goog = r#"{"prefixes":[{"ipv4Prefix":"142.250.0.0/15"},{"ipv4Prefix":"34.0.0.0/15"}]}"#;
        let cloud = r#"{"prefixes":[{"ipv4Prefix":"34.0.0.0/16"}]}"#;
        let run = |on: bool, pid: u32, ip: &str| {
            let mut e = eng(); // pid 7: unsigned, in Downloads
            add_proc(&mut e, 8, "app.exe", r"C:\Program Files\App\app.exe", "signed", "App Inc");
            e.known.insert(r"c:\program files\app\app.exe".into());
            e.known.insert(r"c:\users\a\downloads\invoice.exe".into());
            e.cfg.safe_on = on;
            e.set_safe(Arc::new(crate::safe::from_texts(goog, cloud, "", [0, 0], &HashMap::new())));
            let ip: IpAddr = ip.parse().unwrap();
            e.on_connect(1000, pid, Proto::Tcp, ip, 443);
            e.on_packet(1200, pid, Proto::Tcp, ip, 443, 50005, 2 * MB, true);
            e.tick(2000);
            let rows = e.flow_rows(None);
            (e.alerts.iter().map(|a| a.rule.clone()).collect::<Vec<_>>(), rows[0]["safe"].clone())
        };
        // A signed program sending to a bare Google address: tagged and quiet.
        let (rules, tag) = run(true, 8, "142.250.1.1");
        assert!(!rules.iter().any(|r| r == "bare_ip"), "{rules:?}");
        assert_eq!(tag, "Google");
        // Feature off: the same alert as before.
        let (rules, tag) = run(false, 8, "142.250.1.1");
        assert!(rules.iter().any(|r| r == "bare_ip"), "{rules:?}");
        assert!(tag.is_null());
        // A Google Cloud customer address is not Google's own.
        let (rules, tag) = run(true, 8, "34.0.1.1");
        assert!(rules.iter().any(|r| r == "bare_ip"), "{rules:?}");
        assert!(tag.is_null());
        // An unsigned program in Downloads gets no quiet, even to Google.
        let (rules, _) = run(true, 7, "142.250.1.1");
        assert!(rules.iter().any(|r| r == "bare_ip"), "{rules:?}");
    }

    #[test]
    fn update_is_announced_once_per_version() {
        let mut e = eng();
        e.cfg.popup_min = 3;
        e.announce_update(1000, "9.9.0", "### Fixed\n- Camera pop-ups.\n");
        e.announce_update(5000, "9.9.0", "");
        let a: Vec<&Alert> = e.alerts.iter().filter(|a| a.rule == "update").collect();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].title, "Kestryl 9.9.0 is available");
        assert!(a[0].why.contains("Fixed · Camera pop-ups."), "{}", a[0].why);
        assert_eq!(e.notify.len(), 1, "pops up whatever the pop-up level");
        e.announce_update(9000, "9.9.1", "");
        assert_eq!(e.alerts.iter().filter(|a| a.rule == "update").count(), 2);
    }

    #[test]
    fn own_exe_is_never_judged() {
        let mut e = eng();
        e.own_exe = r"c:\users\a\downloads\invoice.exe".into(); // pretend pid 7 is another Kestryl copy
        e.on_dns(1000, 7, "ipinfo.io", vec!["203.0.113.9".parse().unwrap()], 0);
        e.on_connect(1000, 7, Proto::Tcp, "203.0.113.9".parse().unwrap(), 443);
        e.tick(2000);
        assert!(e.alerts.is_empty(), "{:?}", e.alerts.iter().map(|a| &a.rule).collect::<Vec<_>>());
    }

    #[test]
    fn dns_burst() {
        let mut e = eng();
        for i in 0..45 {
            e.on_dns(1000 + i, 7, &format!("q{i:03}x9f2k.d.exfil-example.net"), vec![], 9003);
        }
        e.tick(2000);
        assert!(e.alerts.iter().any(|a| a.rule == "dns_tunnel" && a.sev == 3));
    }

    #[test]
    fn dns_burst_skips_hosts_file_names() {
        // A hosts blocklist with many names under one domain: reading the DNS cache
        // reports each of them as a lookup, but none of them reaches a DNS server.
        let mut e = eng();
        let names: Vec<String> = (0..45).map(|i| format!("q{i:03}x9f2k.stats-example.io")).collect();
        let hosts: Vec<String> = names.iter().map(|n| format!("0.0.0.0 {n}")).collect();
        e.apply_audit(
            500,
            json!({
                "defender": { "rtp": true, "sigAge": 1 }, "exclOk": true, "exclusions": [], "firewall": [], "roots": [],
                "proxy": { "on": false, "server": "", "pac": "", "winhttp": "" }, "hosts": hosts, "startup": [], "dns": [],
                "rdp": false, "fwRules": [], "selfTp": "",
            }),
        );
        for (i, n) in names.iter().enumerate() {
            e.on_dns(1000 + i as u64, 7, n, vec!["0.0.0.0".parse().unwrap()], 0);
        }
        e.tick(2000);
        assert!(!e.alerts.iter().any(|a| a.rule == "dns_tunnel"), "{:?}", e.alerts.iter().map(|a| &a.rule).collect::<Vec<_>>());
    }

    #[test]
    fn domain_block_learns_new_ips() {
        let mut e = eng();
        e.cfg.domain_blocks.push(crate::config::DomainBlock { domain: "bad.example".into(), id: "x".into(), ips: vec!["1.1.1.1".into()], tracker: false });
        e.on_dns(1, 7, "cdn.bad.example", vec!["2.2.2.2".parse().unwrap()], 0);
        assert_eq!(e.fw_updates, vec!["bad.example".to_string()]);
        assert_eq!(e.cfg.domain_blocks[0].ips.len(), 2);
        // A hosts-file or private answer never joins the block.
        e.fw_updates.clear();
        e.on_dns(2, 7, "bad.example", vec!["0.0.0.0".parse().unwrap(), "127.0.0.1".parse().unwrap(), "10.1.2.3".parse().unwrap()], 0);
        assert!(e.fw_updates.is_empty());
        assert_eq!(e.cfg.domain_blocks[0].ips.len(), 2);
    }

    #[test]
    fn dns_referrals_never_feed_a_domain_block() {
        let mut e = eng();
        e.cfg.domain_blocks.push(crate::config::DomainBlock {
            domain: "msn.com".into(),
            id: "x".into(),
            ips: vec!["13.69.116.110".into(), "198.41.0.4".into(), "192.41.162.30".into()],
            tracker: false,
        });
        e.clean_domain_blocks();
        assert_eq!(e.cfg.domain_blocks[0].ips, vec!["13.69.116.110".to_string()], "root and .com servers removed");
        assert_eq!(e.fw_updates, vec!["msn.com".to_string()], "the firewall rule is rewritten");
        e.fw_updates.clear();
        e.on_dns(1, 7, "browser.events.data.msn.com", vec!["199.7.83.42".parse().unwrap(), "192.48.79.30".parse().unwrap()], 0);
        e.on_dns(2, 7, "browser.events.data.msn.com", vec!["20.184.175.9".parse().unwrap()], 9003);
        assert!(e.fw_updates.is_empty() && e.cfg.domain_blocks[0].ips.len() == 1, "{:?}", e.cfg.domain_blocks[0].ips);
        e.on_dns(3, 7, "browser.events.data.msn.com", vec!["20.184.175.1".parse().unwrap()], 0);
        assert_eq!(e.cfg.domain_blocks[0].ips.len(), 2);
    }

    #[test]
    fn traffic_past_a_block_is_closed() {
        let mut e = eng();
        add_proc(&mut e, 8, "chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe", "signed", "Google LLC");
        e.set_blocks(&json!({ "rules": [
            { "id": "Kestryl-app-1", "kind": "app", "target": r"C:\Users\a\Downloads\invoice.exe", "enabled": true },
            { "id": "Kestryl-ip-2", "kind": "ip", "target": "203.0.113.0/24", "enabled": true },
            { "id": "Kestryl-ip-3", "kind": "ip", "target": "198.51.100.1", "enabled": false },
        ] }));
        e.cfg.domain_blocks.push(crate::config::DomainBlock { domain: "bad.example".into(), id: "d".into(), ips: vec![], tracker: false });
        let (blocked_net, free, off): (IpAddr, IpAddr, IpAddr) =
            ("203.0.113.7".parse().unwrap(), "93.184.216.34".parse().unwrap(), "198.51.100.1".parse().unwrap());
        e.on_packet(1000, 7, Proto::Tcp, free, 443, 50000, 900, true); // blocked program, any address
        e.on_packet(1000, 8, Proto::Tcp, blocked_net, 443, 50001, 900, true); // blocked range
        e.on_packet(1000, 8, Proto::Tcp, free, 443, 50002, 900, true); // nothing blocked
        e.on_packet(1000, 8, Proto::Tcp, off, 443, 50003, 900, true); // rule switched off
        e.tick(1500);
        let mut d = std::mem::take(&mut e.drops);
        d.sort();
        assert_eq!(d, vec![(7, free), (8, blocked_net)]);
        // A blocked domain's new address: closed as soon as it is used, before the rule catches up.
        let fresh: IpAddr = "20.184.175.1".parse().unwrap();
        e.on_dns(1600, 8, "api.bad.example", vec![fresh], 0);
        e.on_packet(1700, 8, Proto::Tcp, fresh, 443, 50004, 2261, true);
        e.on_packet(1700, 7, Proto::Tcp, free, 443, 50000, 900, true);
        e.tick(2000);
        assert_eq!(e.drops, vec![(8, fresh)], "the blocked program was closed under 2 s ago");
        e.drops.clear();
        e.tick(9000);
        assert!(e.drops.is_empty(), "nothing moved since");
        // The review list shows blocked programs as blocked.
        e.known.insert(r"c:\users\a\downloads\invoice.exe".into());
        let st = e.status(9000);
        let r = st["review"].as_array().unwrap().iter().find(|r| r["exe"] == r"c:\users\a\downloads\invoice.exe").unwrap().clone();
        assert_eq!(r["blocked"], "Kestryl-app-1");
    }

    #[test]
    fn incoming_connections_are_marked_and_judged() {
        let mut e = eng();
        add_proc(&mut e, 900, "svchost.exe", r"C:\Windows\System32\svchost.exe", "signed", "Microsoft Windows");
        e.listen_ports.insert(3389);
        let ip: IpAddr = "198.51.100.23".parse().unwrap();
        e.on_accept(1000, 900, ip, 51514, 3389);
        e.on_packet(1100, 900, Proto::Tcp, ip, 51514, 3389, 400 * KB, true);
        e.on_packet(1100, 900, Proto::Tcp, ip, 51515, 3389, 100 * KB, true); // second connection, same row
        e.tick(2000);
        let rows = e.flow_rows(None);
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0]["inb"], true);
        assert_eq!(rows[0]["port"], 3389);
        assert_eq!(rows[0]["out"], 500 * KB);
        let a = e.alerts.iter().find(|a| a.rule == "inbound").expect("inbound alert");
        assert_eq!(a.sev, 3);
        // an accept on a port nobody listens on is ignored (it was an outgoing connection)
        e.on_accept(1000, 900, ip, 443, 50999);
        assert!(!e.flows.keys().any(|k| k.port == 50999));
    }

    #[test]
    fn password_read_then_upload() {
        let mut e = eng();
        add_proc(&mut e, 31, "syncsvc.exe", r"C:\Users\a\AppData\Roaming\SyncSvc\syncsvc.exe", "unsigned", "");
        add_proc(&mut e, 32, "chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe", "signed", "Google LLC");
        let path = detect::rules().samples.iter().find(|(k, _)| k == "passwords").map(|(_, p)| p.clone()).unwrap();
        let s = detect::secret_file(&path.to_lowercase());
        e.on_file(1000, 32, path.clone(), s, false); // the browser itself: fine
        e.on_file(1000, 31, path.clone(), s, false);
        e.tick(1500);
        let read = e.alerts.iter().find(|a| a.rule == "secret_read").expect("secret_read");
        assert_eq!(read.sev, 3);
        assert_eq!(read.pid, 31);
        assert_eq!(read.files, vec![path.clone()]);
        let ip: IpAddr = "203.0.113.60".parse().unwrap();
        e.on_dns(2000, 31, "api.storage-sync.example", vec![ip], 0);
        e.on_connect(2000, 31, Proto::Tcp, ip, 443);
        e.on_packet(2500, 31, Proto::Tcp, ip, 443, 50010, 180 * KB, true);
        e.tick(3000);
        let up = e.alerts.iter().find(|a| a.rule == "secret_upload").expect("secret_upload");
        assert_eq!(up.sev, 3);
        assert_eq!(up.domain, "api.storage-sync.example");
        assert_eq!(e.alerts.iter().filter(|a| a.rule.starts_with("secret")).count(), 2);
    }

    #[test]
    fn documents_collected_then_uploaded() {
        let mut e = eng();
        add_proc(&mut e, 41, "helper.exe", r"C:\Users\a\AppData\Roaming\Helper\helper.exe", "unsigned", "");
        for i in 0..25 {
            e.on_file(1000 + i, 41, format!(r"C:\Users\a\Documents\file{i}.docx"), None, true);
        }
        e.tick(2000);
        assert!(e.alerts.is_empty());
        let ip: IpAddr = "203.0.113.90".parse().unwrap();
        e.on_packet(2500, 41, Proto::Tcp, ip, 443, 50020, 3 * MB, true);
        e.tick(3000);
        let a = e.alerts.iter().find(|a| a.rule == "docs_upload").expect("docs_upload");
        assert_eq!(a.sev, 3);
        assert!(a.title.contains("25"));
    }

    #[test]
    fn remote_tool_streaming_the_screen() {
        let mut e = eng();
        add_proc(&mut e, 51, "AnyDesk.exe", r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe", "signed", "philandro Software GmbH");
        let ip: IpAddr = "203.0.113.70".parse().unwrap();
        e.on_connect(1000, 51, Proto::Tcp, ip, 443);
        for t in 1..=10 {
            e.on_packet(1000 + t * 1000, 51, Proto::Tcp, ip, 443, 50030, 120 * KB, true);
            e.tick(1000 + t * 1000);
        }
        let a = e.alerts.iter().find(|a| a.rule == "remote_session").expect("remote_session");
        assert_eq!(a.sev, 3);
        assert!(a.title.starts_with("AnyDesk"));
    }

    #[test]
    fn replaced_trusted_program_loses_trust() {
        let mut e = eng();
        add_proc(&mut e, 61, "tool.exe", r"C:\Program Files\Tool\tool.exe", "signed", "Tool Ltd");
        let key = r"c:\program files\tool\tool.exe".to_string();
        e.cfg.trusted.push(key.clone());
        for t in 1..=10 {
            e.tick(t * 1000);
        }
        assert_eq!(e.cfg.trusted_fp.get(&key).map(String::as_str), Some("signed:Tool Ltd"));
        assert!(e.is_trusted(&key));
        e.sigs.insert(key.clone(), SigInfo { status: "invalid".into(), signer: String::new() });
        for t in 11..=20 {
            e.tick(t * 1000);
        }
        assert!(!e.is_trusted(&key));
        assert!(e.alerts.iter().any(|a| a.rule == "trust_broken" && a.sev == 3));
    }

    #[test]
    fn ask_mode_lets_an_update_of_an_allowed_program_through() {
        let root = std::env::temp_dir().join(format!("kestryl-ver-{}", std::process::id()));
        let old = root.join("app-1.2.3").join("app.exe");
        let new = root.join("app-1.2.4").join("app.exe");
        let other = root.join("app-1.2.4").join("other.exe");
        for f in [&old, &new, &other] {
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, b"x").unwrap();
        }
        let mut e = eng();
        let (oldk, newk) = (old.display().to_string().to_lowercase(), new.display().to_string().to_lowercase());
        e.known.insert(oldk.clone());
        e.ask_start();
        e.wfp_dirty = false;
        let signed = |who: &str| SigInfo { status: "signed".into(), signer: who.into() };
        e.sigs.insert(oldk.clone(), signed("App Inc"));
        // Its signature is checked first; nothing is asked meanwhile.
        e.on_held(500, &new.display().to_string(), "203.0.113.5", 443);
        assert!(e.ask_pending.is_empty() && !e.wfp_dirty && e.sig_queue.len() == 1);
        // The new version, signed by the same publisher: allowed from its next try, no question.
        e.sigs.insert(newk.clone(), signed("App Inc"));
        e.on_held(1000, &new.display().to_string(), "203.0.113.5", 443);
        assert!(e.ask_pending.is_empty() && e.wfp_dirty);
        assert!(e.cfg.ask.allowed.contains(&newk));
        // Another program in the new folder is still asked about.
        e.on_held(2000, &other.display().to_string(), "203.0.113.5", 443);
        assert_eq!(e.ask_pending.len(), 1);
        // A look-alike folder with an unsigned file, or one signed by someone else, is asked about.
        e.cfg.ask.allowed.retain(|a| *a != newk);
        e.ask_pending.clear();
        e.sigs.insert(newk.clone(), SigInfo { status: "unsigned".into(), signer: String::new() });
        e.on_held(3000, &new.display().to_string(), "203.0.113.5", 443);
        assert_eq!(e.ask_pending.len(), 1, "unsigned look-alike");
        e.ask_pending.clear();
        e.sigs.insert(newk.clone(), signed("Evil Ltd"));
        e.on_held(4000, &new.display().to_string(), "203.0.113.5", 443);
        assert_eq!(e.ask_pending.len(), 1, "another publisher");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_decryption_proxy_keeps_blocked_and_held_programs_offline() {
        let mut e = eng();
        let (good, bad, other) = (r"c:\program files\good\good.exe", r"c:\users\a\bad.exe", r"c:\users\a\new.exe");
        assert!(e.proxy_may_connect(1, other, "example.com", 443), "nothing on: through");
        e.blocked_apps.insert(bad.into(), "Kestryl-app-1".into());
        assert!(!e.proxy_may_connect(1, bad, "example.com", 443), "a blocked program");
        e.cfg.ask.on = true;
        e.cfg.ask.allowed = vec![good.into()];
        assert!(e.proxy_may_connect(1, good, "example.com", 443));
        assert!(!e.proxy_may_connect(1, other, "example.com", 443), "not allowed yet");
        assert_eq!(e.ask_pending.len(), 1, "and asked about");
        assert!(!e.proxy_may_connect(1, "", "example.com", 443), "unknown program");
        e.cfg.ask.on = false;
        e.only = Some(OnlyApp { name: "good.exe".into(), apps: vec![good.into()], dirs: vec![], start: 0, until: 0 });
        assert!(e.proxy_may_connect(1, good, "example.com", 443));
        assert!(!e.proxy_may_connect(1, other, "example.com", 443), "only one program");
        e.only = None;
        e.cut = true;
        assert!(!e.proxy_may_connect(1, good, "example.com", 443), "cut off");
    }

    #[test]
    fn cut_off_wins_over_every_plan_and_asks_nothing() {
        let mut e = eng();
        e.ask_start();
        e.only = Some(OnlyApp { name: "x.exe".into(), apps: vec![r"C:\x.exe".into()], dirs: vec![], start: 0, until: 0 });
        e.cut = true;
        let (a, plan) = e.wfp_request();
        assert_eq!(plan, crate::wfp::Plan::Cut);
        e.on_held(1000, r"C:\Users\a\Downloads\new.exe", "203.0.113.5", 443);
        assert!(e.ask_pending.is_empty(), "cut off: held attempts are expected");
        e.cut = false;
        let (b, plan) = e.wfp_request();
        assert!(b > a, "requests are numbered, so an older one never wins");
        assert!(matches!(plan, crate::wfp::Plan::Only { .. }), "back to what was on before");
    }

    #[test]
    fn a_website_block_leaves_shared_addresses_alone() {
        let mut e = eng();
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        e.cfg.domain_blocks.push(crate::config::DomainBlock {
            domain: "tracker.example".into(),
            id: "Kestryl-domain-1".into(),
            ips: vec!["203.0.113.1".into(), "203.0.113.2".into()],
            tracker: false,
        });
        // A name no block covers gets 203.0.113.2 too: it is shared, so it leaves the block.
        e.on_dns(1000, 7, "search.example.org", vec![ip("203.0.113.2"), ip("198.51.100.9")], 0);
        assert_eq!(e.cfg.domain_blocks[0].ips, vec!["203.0.113.1".to_string()]);
        assert_eq!(e.fw_updates, vec!["tracker.example".to_string()]);
        assert!(e.alerts.iter().any(|a| a.rule == "block_shared"));
        // ...and is never added back; an address only the blocked site uses still is.
        e.on_dns(2000, 7, "cdn.tracker.example", vec![ip("203.0.113.2"), ip("203.0.113.3")], 0);
        assert_eq!(e.cfg.domain_blocks[0].ips, vec!["203.0.113.1".to_string(), "203.0.113.3".to_string()]);
        // The last address stays (the rule needs one, and the block was asked for).
        e.on_dns(3000, 7, "other.example.net", vec![ip("203.0.113.1"), ip("203.0.113.3")], 0);
        assert_eq!(e.cfg.domain_blocks[0].ips.len(), 1);
        // A new block of another site leaves out what others use.
        assert!(e.shared_with_others("tracker.example").contains("198.51.100.9"));
        assert!(!e.shared_with_others("example.org").contains("203.0.113.2"), "search.example.org is under example.org");
        // Private and hosts-file answers are never "shared".
        e.on_dns(4000, 7, "printer.example.net", vec![ip("192.168.1.20")], 0);
        assert!(!e.shared_with_others("x.example").contains("192.168.1.20"));
    }

    #[test]
    fn ask_before_connecting_holds_asks_once_and_remembers_the_answer() {
        let mut e = eng();
        e.known.insert(r"c:\program files\old\old.exe".into());
        let n = e.ask_start();
        assert!(e.cfg.ask.on && n >= 1 && e.cfg.ask.allowed.contains(&r"c:\program files\old\old.exe".to_string()));
        assert!(e.wfp_dirty);
        assert!(matches!(e.wfp_plan(), crate::wfp::Plan::Allow { .. }));
        // A new program tries twice: one pop-up, always shown whatever the pop-up level.
        e.cfg.popup_min = 3;
        e.on_held(1000, r"C:\Users\a\Downloads\new.exe", "203.0.113.5", 443);
        e.on_held(2000, r"C:\Users\a\Downloads\new.exe", "203.0.113.5", 443);
        assert_eq!(e.ask_pending.len(), 1);
        assert_eq!(e.ask_pending[0].n, 2);
        assert_eq!(e.notify.iter().filter(|a| a.rule == "ask_connect").count(), 1);
        // Already allowed or Kestryl itself: never asked.
        e.on_held(3000, r"C:\Program Files\Old\old.exe", "203.0.113.5", 443);
        assert_eq!(e.ask_pending.len(), 1);
        // Allow: on the list, filters to be set again, the alert read.
        let msg = e.ask_answer(r"C:\Users\a\Downloads\new.exe", true);
        assert!(msg.contains("may go online"));
        assert!(e.cfg.ask.allowed.contains(&r"c:\users\a\downloads\new.exe".to_string()) && e.ask_pending.is_empty());
        assert!(e.alerts.iter().filter(|a| a.rule == "ask_connect").all(|a| a.read));
        // Block: a firewall task, not on the list.
        e.on_held(4000, r"C:\Tools\other.exe", "198.51.100.1", 80);
        e.ask_answer(r"C:\Tools\other.exe", false);
        assert!(e.fw_tasks.iter().any(|t| matches!(t, FwTask::Block { exe, until: 0, .. } if exe == r"C:\Tools\other.exe")));
        assert!(!e.cfg.ask.allowed.contains(&r"c:\tools\other.exe".to_string()));
        // A Windows program the filters did not list: allowed from its next try, no question.
        let wv = crate::util::system_exe("curl.exe").display().to_string();
        e.wfp_dirty = false;
        e.on_held(4500, &wv, "198.51.100.1", 443);
        assert!(e.cfg.ask.allowed.contains(&wv.to_lowercase()) && e.wfp_dirty && e.ask_pending.is_empty());
        // ...but not from a Windows folder anyone can write to.
        assert!(!crate::util::windows_owned(&crate::util::windows_dir().join("Temp").join("x.exe").display().to_string()));
        assert!(!crate::util::windows_owned(&crate::util::windows_dir().join("System32").join("Tasks").join("x.exe").display().to_string()));
        assert!(crate::util::windows_owned(&wv));
        // While only one program may be online, held attempts are expected: no questions.
        e.only = Some(OnlyApp { name: "x.exe".into(), apps: vec![r"C:\x.exe".into()], dirs: vec![], start: 0, until: 0 });
        e.on_held(5000, r"C:\Tools\third.exe", "198.51.100.1", 80);
        assert!(e.ask_pending.is_empty());
        assert!(matches!(e.wfp_plan(), crate::wfp::Plan::Only { .. }));
        // "and its folder": a program there that the filters missed gets through from its next try.
        let dir = crate::util::windows_dir().join("System32").display().to_string();
        e.only = Some(OnlyApp { name: "x.exe".into(), apps: vec![r"C:\x.exe".into()], dirs: vec![dir], start: 0, until: 0 });
        e.wfp_dirty = false;
        e.on_held(5500, &wv, "198.51.100.1", 443);
        assert!(e.wfp_dirty && e.only.as_ref().unwrap().apps.len() == 2);
        e.on_held(5600, r"C:\Tools\third.exe", "198.51.100.1", 80);
        assert_eq!(e.only.as_ref().unwrap().apps.len(), 2, "outside the folder: still cut off");
    }

    #[test]
    fn data_limit_warns_then_blocks_until_the_period_ends() {
        let mut e = eng();
        let (today, _) = local_day_hour();
        let key = r"c:\games\steam.exe".to_string();
        e.cfg.limits = vec![crate::usage::Limit { key: key.clone(), name: "steam.exe".into(), bytes: 1000 * MB, block: true }];
        e.usage.add(&today, 1, &key, "steam.exe", 850 * MB, 0);
        e.check_limits(10_000);
        assert!(e.alerts.iter().any(|a| a.rule == "data_limit" && a.sev == 1));
        assert!(e.fw_tasks.is_empty(), "80 %: a note only");
        assert!(!e.elevated);
        e.usage.add(&today, 1, &key, "steam.exe", 200 * MB, 0);
        e.check_limits(20_000);
        let a = e.alerts.iter().find(|a| a.rule == "data_limit" && a.sev == 2).expect("alert");
        assert!(e.fw_tasks.is_empty() && a.why.contains("not blocked yet"), "without administrator rights it says so: {}", a.why);
        // Restarted as administrator: blocked then, without a second alert.
        e.elevated = true;
        e.check_limits(25_000);
        assert_eq!(e.alerts.iter().filter(|a| a.rule == "data_limit").count(), 2);
        let until = e.fw_tasks.iter().find_map(|t| match t { FwTask::Block { exe, until, .. } if *exe == key => Some(*until), _ => None }).expect("blocked");
        assert!(until > now_ms(), "until the next period");
        e.check_limits(30_000);
        assert_eq!(e.fw_tasks.len(), 1, "once");
        // The firewall refused it: tried again later, not at once.
        e.fw_tasks.clear();
        e.limit_block_failed(&key, 30_000);
        e.check_limits(40_000);
        assert!(e.fw_tasks.is_empty());
        e.check_limits(30_000 + 5 * MIN);
        assert_eq!(e.fw_tasks.len(), 1);
        // Blocked now; a higher limit lifts the block, one still reached does not.
        let id = crate::firewall::rule_id("app", &key);
        e.blocked_apps.insert(key.clone(), id.clone());
        e.cfg.expiry.insert(id.clone(), until);
        assert!(e.set_limit(&key, "steam.exe", 10, true, 50_000).is_err());
        assert_eq!(e.cfg.limits.len(), 1, "a refused limit leaves the old one");
        e.set_limit(&key, "steam.exe", 900 * MB, true, 50_000).unwrap();
        assert_eq!(e.cfg.expiry[&id], until);
        e.set_limit(&key, "steam.exe", 5000 * MB, true, 50_000).unwrap();
        e.fw_tasks.clear();
        e.check_expiry(60_000);
        assert_eq!(e.fw_tasks, vec![FwTask::Remove(id.clone())]);
        // A block the user made for good is never turned into one that ends.
        e.cfg.expiry.clear();
        e.fw_tasks.clear();
        e.set_limit(&key, "steam.exe", 1000 * MB, true, 70_000).unwrap();
        e.check_limits(30 * MIN);
        assert!(e.fw_tasks.is_empty());
    }

    #[test]
    fn hidden_trusted_traffic_counts_as_data_use() {
        let mut e = eng();
        add_proc(&mut e, 50, "backup.exe", r"C:\Program Files\Backup\backup.exe", "signed", "Backup Inc");
        e.cfg.trusted_dests.push(crate::config::TrustedDest { target: "203.0.113.0/24".into(), show: false });
        e.rebuild_trust();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        e.on_packet(1000, 50, Proto::Tcp, ip, 443, 50_000, 5 * MB, true);
        e.on_packet(1000, 50, Proto::Tcp, ip, 443, 50_000, MB, false);
        e.on_packet(1000, 50, Proto::Tcp, "192.168.1.9".parse().unwrap(), 445, 50_001, 9 * MB, true);
        assert!(e.flows.values().any(|f| f.hidden), "hidden everywhere else");
        e.tick(2000);
        e.fold_usage();
        let p = e.usage.periods.last().expect("a period");
        assert_eq!(p.totals(), (5 * MB, MB));
    }

    #[test]
    fn a_replaced_program_is_checked_again() {
        let mut e = eng();
        let exe = r"C:\Program Files\App\app.exe";
        assert!(e.want_sig(exe, (10, 1)), "first time");
        assert!(!e.want_sig(exe, (10, 1)), "already waiting");
        e.on_sig(exe, (10, 1), SigInfo { status: "signed".into(), signer: "App Inc".into() });
        assert!(!e.want_sig(exe, (10, 1)), "same file");
        assert!(!e.want_sig(exe, (0, 0)), "gone or not readable");
        assert!(e.want_sig(exe, (12, 2)), "another file now");
        assert_eq!(e.sigs[&exe.to_lowercase()].status, "pending");
    }

    #[test]
    fn a_note_that_turns_into_a_warning_pops_up() {
        let mut e = eng();
        let fd = |sev: u8| Finding { rule: "inbound", sev, title: "t".into(), why: "w".into(), group: "g".into() };
        e.raise_sys(1000, fd(1), "Windows");
        assert!(e.notify.is_empty(), "low: no pop-up");
        e.raise_sys(5000, fd(3), "Windows");
        assert_eq!((e.alerts.len(), e.notify.len(), e.notify[0].sev), (1, 1, 3));
        e.raise_sys(6000, fd(3), "Windows");
        assert_eq!(e.notify.len(), 1, "a plain repeat stays quiet");
    }

    #[test]
    fn a_call_running_before_kestryl_waits_for_its_signature() {
        let mut e = eng();
        let now = 60 * MIN;
        let u = Use { kind: "camera", app: r"C:\Program Files\Cam\camapp.exe".into(), packaged: false, start: now - 30 * MIN, stop: 0 };
        e.on_sensors(now, vec![u.clone()]);
        assert!(e.alerts.is_empty(), "no verdict before the signature check");
        e.sigs.insert(u.key(), SigInfo { status: "signed".into(), signer: "Cam Inc".into() });
        e.on_sensors(now + 3000, vec![u]);
        assert_eq!(e.alerts.iter().map(|a| a.sev).collect::<Vec<_>>(), vec![1]);
    }

    #[test]
    fn ask_mode_follows_blocks_that_end() {
        let mut e = eng();
        let exe = r"c:\tools\a.exe".to_string();
        e.cfg.ask.on = true;
        e.cfg.ask.allowed = vec![exe.clone()];
        e.blocked_apps.insert(exe.clone(), "Kestryl-app-1".into());
        assert_eq!(e.wfp_plan(), crate::wfp::Plan::Allow { apps: vec![] });
        e.wfp_dirty = false;
        e.set_blocks(&json!({ "rules": [], "cut_off": false }));
        assert!(e.wfp_dirty, "the block is gone: allowed again");
        // Allowed but held back all the same: the filters are set again, not every time.
        e.wfp_dirty = false;
        e.on_held(100_000, &exe, "203.0.113.5", 443);
        assert!(e.wfp_dirty && e.ask_pending.is_empty());
        e.wfp_dirty = false;
        e.on_held(101_000, &exe, "203.0.113.5", 443);
        assert!(!e.wfp_dirty);
        // Setting them failed: a few more tries.
        e.wfp_result(false, 200_000);
        assert!(!e.wfp_retry_due(201_000) && e.wfp_retry_due(210_000) && !e.wfp_retry_due(220_000));
        for _ in 0..6 {
            e.wfp_result(false, 300_000);
        }
        assert!(!e.wfp_retry_due(u64::MAX), "gives up after a while");
    }

    #[test]
    fn timed_blocks_end_and_profiles_switch_rules() {
        let mut e = eng();
        e.cfg.expiry.insert("Kestryl-domain-1".into(), 5_000);
        e.cfg.expiry.insert("Kestryl-ip-2".into(), u64::MAX);
        e.cfg.domain_blocks.push(crate::config::DomainBlock { domain: "example.com".into(), id: "Kestryl-domain-1".into(), ips: vec!["203.0.113.1".into()], tracker: false });
        e.cfg.profiles = vec![
            crate::config::Profile { name: "Gaming".into(), rules: vec!["Kestryl-domain-1".into(), "Kestryl-app-3".into()] },
            crate::config::Profile { name: "Work".into(), rules: vec!["Kestryl-app-4".into()] },
        ];
        e.check_expiry(10_000);
        assert!(e.fw_tasks.is_empty() && e.cfg.expiry.contains_key("Kestryl-domain-1"), "without administrator rights: kept for later");
        e.elevated = true;
        e.check_expiry(10_000);
        assert_eq!(e.fw_tasks, vec![FwTask::Remove("Kestryl-domain-1".into())]);
        assert!(e.cfg.expiry.contains_key("Kestryl-ip-2"));
        e.fw_tasks.clear();
        e.check_expiry(20_000);
        assert!(e.fw_tasks.is_empty());
        e.check_expiry(10_000 + 5 * MIN);
        assert_eq!(e.fw_tasks.len(), 1, "not removed yet (it failed): tried again");
        e.rule_removed("Kestryl-domain-1");
        assert!(e.cfg.domain_blocks.is_empty() && !e.cfg.profiles[0].rules.contains(&"Kestryl-domain-1".to_string()));
        e.cfg.profile = "Gaming".into();
        assert_eq!(e.profile_rules(), (vec!["Kestryl-app-3".to_string()], vec!["Kestryl-app-4".to_string()]));
        e.cfg.profile = String::new();
        assert_eq!(e.profile_rules().0.len(), 0);
        assert_eq!(e.profile_rules().1.len(), 2);
        // A rule paused by its profile does not count as a block (no connection closing).
        e.set_blocks(&json!({ "rules": [{ "id": "Kestryl-app-3", "kind": "app", "target": r"C:\g\game.exe", "enabled": false }], "cut_off": false }));
        assert!(e.off_rules.contains("Kestryl-app-3") && e.blocked_apps.is_empty());
    }

    #[test]
    fn antivirus_engines_and_fake_browsers() {
        let mut e = eng();
        let path = detect::rules().samples.iter().find(|(k, _)| k == "passwords").map(|(_, p)| p.clone()).unwrap();
        let s = detect::secret_file(&path.to_lowercase());
        // Kaspersky's engine, signed, in its folder: quiet, and shown as the antivirus.
        let avp = r"C:\Program Files (x86)\Kaspersky Lab\Kaspersky 21.20\avp.exe";
        e.procs.insert(50, ProcInfo { pid: 50, name: "avp.exe".into(), exe: avp.into(), ..Default::default() });
        e.sigs.insert(avp.to_lowercase(), SigInfo { status: "signed".into(), signer: "AO Kaspersky Lab".into() });
        assert_eq!(e.av_of(&avp.to_lowercase()), Some("Kaspersky"));
        assert!(e.is_trusted(&avp.to_lowercase()));
        // A "chrome.exe" in Temp, unsigned, reading Chrome's passwords: a stealer, high.
        let fake = r"C:\Users\a\AppData\Local\Temp\chrome.exe";
        e.procs.insert(51, ProcInfo { pid: 51, name: "chrome.exe".into(), exe: fake.into(), ..Default::default() });
        e.sigs.insert(fake.to_lowercase(), SigInfo { status: "unsigned".into(), signer: String::new() });
        // The real Chrome reading them: its own file.
        let real = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        e.procs.insert(52, ProcInfo { pid: 52, name: "chrome.exe".into(), exe: real.into(), ..Default::default() });
        e.sigs.insert(real.to_lowercase(), SigInfo { status: "signed".into(), signer: "Google LLC".into() });
        for pid in [50, 51, 52] {
            e.on_file(1000, pid, path.clone(), s, false);
        }
        e.tick(1500);
        let reads: Vec<(&str, u8)> = e.alerts.iter().filter(|a| a.rule == "secret_read").map(|a| (a.exe.as_str(), a.sev)).collect();
        assert_eq!(reads, vec![(fake, 3)], "only the fake browser");
    }

    #[test]
    fn only_one_program_ends_by_itself() {
        let mut e = eng();
        e.only = Some(OnlyApp { name: "game.exe".into(), apps: vec![r"C:\g\game.exe".into()], dirs: vec![], start: 0, until: 5_000 });
        e.tick(4_000);
        assert!(e.only.is_some());
        e.tick(6_000);
        assert!(e.only.is_none() && e.wfp_dirty);
        assert!(e.alerts.iter().any(|a| a.rule == "only_app"));
        assert_eq!(e.wfp_plan(), crate::wfp::Plan::Off);
    }

    #[test]
    fn blocked_ad_names_are_counted_and_never_look_like_tunnelling() {
        let mut e = eng();
        e.adblock = Arc::new(["x1q7zr9k2m4v8b3n6c5.tracker.example".to_string()].into_iter().collect());
        e.on_dns(1000, 7, "x1q7zr9k2m4v8b3n6c5.tracker.example", vec!["0.0.0.0".parse().unwrap()], 0);
        let st = e.adblock_stats();
        assert_eq!(st["total"], 1);
        assert_eq!(st["apps"][0]["name"], "invoice.exe");
        assert!(e.dns_log.iter().all(|d| d.flag.is_empty()), "a random-looking blocked name is not flagged");
    }

    #[test]
    fn a_start_record_of_an_exited_program_never_names_a_reused_id() {
        let mut e = eng();
        let path = detect::rules().samples.iter().find(|(k, _)| k == "keys").map(|(_, p)| p.clone()).unwrap();
        let s = detect::secret_file(&path.to_lowercase());
        let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        // A Kestryl PowerShell check ran as pid 13108 and exited minutes ago; its records stay.
        e.on_proc_start(1000, 13108, 27332, ps.into());
        e.on_proc_stop(10_000, 13108);
        // A Docker helper got the same id, opened a key file and exited before its start
        // event or the process poll could name it (2026-11-26 08:58, Kestryl 1.8.6).
        e.on_file(200_000, 13108, path.clone(), s, false);
        e.tick(200_500);
        assert!(!e.procs.get(&13108).is_some_and(|p| p.name == "powershell.exe"), "the old start record is not used");
        assert!(e.info_from_start_at(13108, 190_000).is_none());
        // The poll finds nothing running: one quiet unidentified note.
        e.procs.insert(13108, ProcInfo { pid: 13108, name: "pid 13108".into(), exited: true, gone: 201_000, ..Default::default() });
        e.tick(206_000);
        assert!(!e.alerts.iter().any(|a| a.rule == "secret_read"), "still waiting for a late start event");
        e.tick(200_000 + START_WAIT + 1);
        let reads: Vec<&Alert> = e.alerts.iter().filter(|a| a.rule == "secret_read").collect();
        assert_eq!(reads.len(), 1);
        assert_ne!(reads[0].name, "powershell.exe");
        assert_eq!(reads[0].sev, 1);
        // A program that opens the file and exits at once is still named from its start.
        e.on_proc_start(300_000, 600, 1, r"C:\Users\a\AppData\Local\Temp\steal.exe".into());
        e.on_file(300_100, 600, path.clone(), s, false);
        e.on_proc_stop(300_200, 600);
        e.sigs.insert(r"c:\users\a\appdata\local\temp\steal.exe".into(), SigInfo { status: "unsigned".into(), signer: String::new() });
        e.tick(300_500);
        assert!(e.alerts.iter().any(|a| a.rule == "secret_read" && a.name == "steal.exe" && a.sev == 3));
    }

    #[test]
    fn short_lived_programs_are_named_and_grouped() {
        let mut e = eng();
        let path = detect::rules().samples.iter().find(|(k, _)| k == "keys").map(|(_, p)| p.clone()).unwrap();
        let s = detect::secret_file(&path.to_lowercase());
        // 50 helper runs of a tool in its real install folder: named from the start event, owner -> silent
        for i in 0..50u32 {
            let pid = 5000 + i;
            e.on_proc_start(1000, pid, 4, r"C:\Program Files\Docker\Docker\resources\bin\docker.exe".into());
            e.on_file(1000, pid, path.clone(), s, false);
        }
        // 50 unidentifiable ones (no start event, no process): one quiet grouped note
        for i in 0..50u32 {
            e.on_file(1000, 7000 + i, path.clone(), s, false);
        }
        e.procs.extend((0..50u32).map(|i| (7000 + i, ProcInfo { pid: 7000 + i, name: format!("pid {}", 7000 + i), exited: true, ..Default::default() })));
        e.tick(1500);
        // the helper's signature check comes back: Docker Inc, in Program Files -> its own file, silent
        assert!(e.sig_queue.iter().any(|q| q.ends_with("docker.exe")));
        e.sigs.insert(r"c:\program files\docker\docker\resources\bin\docker.exe".into(), SigInfo { status: "signed".into(), signer: "Docker Inc".into() });
        e.tick(9000);
        let reads: Vec<&Alert> = e.alerts.iter().filter(|a| a.rule == "secret_read").collect();
        assert_eq!(reads.len(), 1, "{:?}", reads.iter().map(|a| (&a.name, a.sev)).collect::<Vec<_>>());
        assert_eq!(reads[0].sev, 1);
        assert!(reads[0].count >= 1);
        assert!(e.notify.is_empty(), "no pop-ups for these");
        assert!(e.procs.get(&5000).is_some_and(|p| p.name == "docker.exe"));
        assert!(e.file_pending.is_empty(), "everything judged");
    }

    #[test]
    fn popup_flood_guard_and_cap_keep_high_alerts() {
        let mut e = eng();
        let fd = |sev: u8, g: &str| Finding { rule: "inbound", sev, title: "t".into(), why: "w".into(), group: g.to_string() };
        e.raise_sys(1000, fd(3, "keep-me"), "Windows");
        for i in 0..700 {
            e.raise_sys(2000 + i, fd(2, &format!("g{i}")), "Windows");
        }
        assert_eq!(e.alerts.len(), 500);
        assert!(e.alerts.iter().any(|a| a.key.ends_with("keep-me")), "the high alert survives the flood");
        assert_eq!(e.notify.len(), 1, "one pop-up per rule and program every 10 minutes");
    }

    #[test]
    fn other_builds_of_kestryl_are_kestryl() {
        let mut e = eng();
        e.own_exe = r"c:\proj\kestryl\src-tauri\target\release\kestryl.exe".into();
        e.own_root = own_root(&e.own_exe);
        assert_eq!(e.own_root, r"c:\proj\kestryl\src-tauri\target\");
        assert!(e.is_own_exe(r"c:\proj\kestryl\src-tauri\target\debug\kestryl.exe"));
        assert!(e.is_own_exe(r"c:\proj\kestryl\src-tauri\target\release\kestryl.v5.exe"));
        assert!(!e.is_own_exe(r"c:\users\a\downloads\kestryl.exe"));
        e.procs.insert(70, ProcInfo { pid: 70, name: "kestryl.exe".into(), exe: r"C:\proj\kestryl\src-tauri\target\debug\kestryl.exe".into(), ..Default::default() });
        e.on_dns(1000, 70, "ipinfo.io", vec!["203.0.113.9".parse().unwrap()], 0);
        e.on_connect(1000, 70, Proto::Tcp, "203.0.113.9".parse().unwrap(), 443);
        e.tick(20_000);
        assert!(e.alerts.is_empty(), "{:?}", e.alerts.iter().map(|a| &a.rule).collect::<Vec<_>>());
        assert_eq!(own_root(r"c:\tools\kestryl\kestryl.exe"), r"c:\tools\kestryl\");
    }

    #[test]
    fn own_publisher_root_is_not_a_finding() {
        let mut e = eng();
        let sample = || {
            json!({
                "defender": { "rtp": true, "sigAge": 1 }, "exclOk": true, "exclusions": [],
                "firewall": [{ "name": "Private", "on": true }],
                "roots": [{ "tp": "AA", "subject": "CN=Good Root", "key": false }],
                "proxy": { "on": false, "server": "", "pac": "", "winhttp": "" }, "hosts": [], "startup": [], "dns": [],
                "rdp": false, "fwRules": [], "selfTp": "",
            })
        };
        e.apply_audit(1000, sample()); // first look: the baseline, silent
        let mut v = sample();
        let roots = v["roots"].as_array_mut().unwrap();
        roots.push(json!({ "tp": "BB", "subject": "CN=Kestryl", "key": false })); // signed kestryl.exe
        roots.push(json!({ "tp": "CC", "subject": "CN=Kestryl", "key": false })); // a look-alike
        v["selfTp"] = json!("bb");
        e.apply_audit(2000, v);
        let found: Vec<&String> = e.alerts.iter().filter(|a| a.rule == "root_cert").map(|a| &a.title).collect();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(e.audit["roots"][1]["own"], true);
        assert!(e.audit["roots"][2]["own"].is_null());
    }

    #[test]
    fn firewall_rules_removed_elsewhere() {
        let mut e = eng();
        e.fw_check(1000, vec!["Kestryl-app-1".into(), "Kestryl-script-2".into(), "Kestryl-ip-3".into()]);
        e.fw_forget("Kestryl-script-");
        e.fw_check(2000, vec!["Kestryl-app-1".into()]);
        let a = e.alerts.iter().find(|a| a.rule == "fw_rules_removed").expect("alert");
        assert!(a.title.starts_with("1 of"), "{}", a.title); // only the ip rule; the script one was ours
        assert!(a.system);
        // Removed by Kestryl while a security check was running: its old list still has the rule.
        let mut e = eng();
        e.fw_check(1000, vec!["Kestryl-app-1".into()]);
        e.fw_forget("Kestryl-app-1");
        e.fw_check(2000, vec!["Kestryl-app-1".into()]);
        e.fw_check(3000, vec![]);
        assert!(e.alerts.is_empty(), "{:?}", e.alerts);
    }

    #[test]
    fn camera_use_by_unexpected_programs() {
        let mut e = eng();
        let now = 10 * MIN;
        e.sigs.insert(r"c:\users\a\appdata\local\temp\x.exe".into(), SigInfo { status: "unsigned".into(), signer: String::new() });
        e.sigs.insert(r"c:\users\a\appdata\local\programs\chat\chat.exe".into(), SigInfo { status: "signed".into(), signer: "Chat Inc".into() });
        let u = |app: &str, stop: u64| Use { kind: "camera", app: app.into(), packaged: false, start: now - 5000, stop };
        e.on_sensors(now, vec![
            u(r"C:\Users\a\AppData\Local\Temp\x.exe", 0),
            u(r"C:\Users\a\AppData\Local\Programs\Chat\chat.exe", 0),
            u(r"C:\Program Files\Zoom\bin\Zoom.exe", 0),
            u(r"C:\Users\a\AppData\Local\Temp\old.exe", now - 1000),
        ]);
        let cam: Vec<&Alert> = e.alerts.iter().filter(|a| a.rule == "cam_mic").collect();
        assert_eq!(cam.len(), 2, "{cam:?}"); // Zoom is expected, old.exe is no longer on
        assert!(cam.iter().any(|a| a.sev == 3 && a.name == "x.exe"));
        assert!(cam.iter().any(|a| a.sev == 1 && a.name == "chat.exe"));
        e.on_sensors(now + 3000, vec![u(r"C:\Users\a\AppData\Local\Temp\x.exe", 0)]);
        assert_eq!(e.alerts.iter().filter(|a| a.rule == "cam_mic").count(), 2); // still on: no repeat
        // A call program's name in Temp is no call program; one in a user folder waits for its
        // signature and is a notice once it is valid.
        e.sigs.insert(r"c:\users\a\appdata\local\temp\zoom.exe".into(), SigInfo { status: "unsigned".into(), signer: String::new() });
        e.on_sensors(now + 6000, vec![u(r"C:\Users\a\AppData\Local\Temp\zoom.exe", 0)]);
        assert!(e.alerts.iter().any(|a| a.rule == "cam_mic" && a.sev == 3 && a.name == "zoom.exe"), "fake zoom.exe");
        let teams = r"C:\Users\a\AppData\Local\Microsoft\Teams\current\Teams.exe";
        e.on_sensors(now + 9000, vec![u(teams, 0)]);
        assert!(!e.alerts.iter().any(|a| a.exe == teams), "waits for the signature");
        e.sigs.insert(teams.to_lowercase(), SigInfo { status: "signed".into(), signer: "Microsoft Corporation".into() });
        e.on_sensors(now + 12_000, vec![u(teams, 0)]);
        assert!(!e.alerts.iter().any(|a| a.rule == "cam_mic" && a.exe == teams), "signed: no warning");
    }

    #[test]
    fn camera_notice_for_browsers_and_call_apps() {
        let mut e = eng();
        e.cfg.popup_min = 3; // the notice pops up whatever the pop-up level
        let now = 10 * MIN;
        let chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        let cam = |app: &str, packaged: bool, start: u64, stop: u64| Use { kind: "camera", app: app.into(), packaged, start, stop };
        e.on_sensors(now, vec![cam(chrome, false, now - 2000, 0), cam("Microsoft.WindowsCamera_8wekyb3d8bbwe", true, now - 2000, 0)]);
        let n: Vec<&Alert> = e.alerts.iter().filter(|a| a.rule == "cam_mic_use").collect();
        assert_eq!(n.len(), 2, "{n:?}");
        assert!(n.iter().any(|a| a.title == "Google Chrome turned on your camera" && a.sev == 1));
        assert!(n.iter().any(|a| a.name == "WindowsCamera"));
        assert_eq!(e.notify.len(), 2);
        // Still on: nothing new. Off, then on again two minutes later: one more pop-up, same alert.
        e.notify.clear();
        e.on_sensors(now + 3000, vec![cam(chrome, false, now - 2000, 0)]);
        assert!(e.notify.is_empty());
        e.on_sensors(now + 6000, vec![cam(chrome, false, now - 2000, now + 5000)]);
        e.on_sensors(now + 2 * MIN, vec![cam(chrome, false, now + 2 * MIN - 1000, 0)]);
        assert_eq!(e.notify.len(), 1);
        assert_eq!(e.alerts.iter().filter(|a| a.rule == "cam_mic_use").count(), 2);
        // Microphone notices are off by default, and the camera ones can be turned off.
        e.notify.clear();
        e.on_sensors(now + 3 * MIN, vec![Use { kind: "microphone", app: chrome.into(), packaged: false, start: now + 3 * MIN - 1000, stop: 0 }]);
        assert!(e.notify.is_empty());
        e.cfg.cam_notify = false;
        e.on_sensors(now + 20 * MIN, vec![]);
        e.on_sensors(now + 21 * MIN, vec![cam(chrome, false, now + 21 * MIN - 1000, 0)]);
        assert!(e.notify.is_empty());
    }

    #[test]
    fn known_malware_server_from_a_list() {
        let mut e = eng();
        add_proc(&mut e, 300, "ok.exe", r"C:\Program Files\Ok\ok.exe", "signed", "Ok Inc");
        e.cfg.trusted.push(r"c:\program files\ok\ok.exe".into()); // even a trusted program is reported
        e.set_intel(Arc::new(crate::intel::demo()));
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        e.on_connect(MIN, 300, Proto::Tcp, ip, 4444);
        e.tick(MIN + 1000);
        let a = e.alerts.iter().find(|a| a.rule == "known_bad").expect("alert");
        assert_eq!(a.sev, 3);
        assert!(a.why.contains("AsyncRAT"), "{}", a.why);
        e.on_dns(2 * MIN, 300, "api.storage-sync.net", vec![], 0);
        e.tick(2 * MIN + 1000);
        assert!(e.alerts.iter().any(|a| a.rule == "known_bad" && a.domain == "api.storage-sync.net"));
    }

    #[test]
    fn programs_kestryl_runs_itself_never_alert() {
        let mut e = eng();
        // A PowerShell that Kestryl started for its own check, going online and opening files.
        add_proc(&mut e, 4242, "powershell.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "signed", "Microsoft Windows");
        crate::util::own_child_started(4242);
        let ip: IpAddr = "203.0.113.44".parse().unwrap();
        e.on_dns(MIN, 4242, "api.ipify.org", vec![ip], 0);
        e.on_connect(MIN, 4242, Proto::Tcp, ip, 4444);
        e.on_packet(MIN, 4242, Proto::Tcp, ip, 4444, 50010, 30 * MB, true);
        e.tick(MIN + 1000);
        crate::util::own_child_exited(4242);
        e.tick(MIN + 2000);
        assert!(e.alerts.is_empty(), "{:?}", e.alerts.iter().map(|a| &a.rule).collect::<Vec<_>>());
        assert!(!e.known.contains(r"c:\windows\system32\windowspowershell\v1.0\powershell.exe"), "not learnt as a program that goes online");
        // The same PowerShell started by someone else is judged as usual.
        add_proc(&mut e, 4343, "powershell.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "signed", "Microsoft Windows");
        e.on_connect(MIN, 4343, Proto::Tcp, ip, 4444);
        e.tick(MIN + 3000);
        assert!(e.alerts.iter().any(|a| a.pid == 4343 && a.rule == "bad_port"));
    }

    #[test]
    fn reused_process_id_does_not_blame_the_old_program() {
        let mut e = eng();
        let cfg = r"C:\Users\a\.docker\config.json".to_string();
        let s = detect::secret_file(&cfg.to_lowercase());
        assert!(s.is_some());
        // A PowerShell check Kestryl ran a while ago: gone, its record kept for its traffic.
        add_proc(&mut e, 4646, "powershell.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "signed", "Microsoft Windows");
        e.procs.get_mut(&4646).unwrap().exited = true;
        e.procs.get_mut(&4646).unwrap().gone = 10_000;
        // A short-lived helper got the same id and read a key file; its start event comes late.
        e.on_file(20_000, 4646, cfg.clone(), s, false);
        e.tick(20_500);
        let docker = r"C:\Program Files\Docker\Docker\resources\bin\docker.exe";
        e.on_proc_start(21_000, 4646, 4, docker.into());
        e.sigs.insert(docker.to_lowercase(), SigInfo { status: "signed".into(), signer: "Docker Inc".into() });
        e.tick(21_500);
        assert!(!e.alerts.iter().any(|a| a.name == "powershell.exe"), "{:?}", e.alerts.iter().map(|a| &a.title).collect::<Vec<_>>());
        // A program that read the file just before it exited is still judged.
        add_proc(&mut e, 4747, "grabber.exe", r"C:\Users\a\Downloads\grabber.exe", "unsigned", "");
        e.procs.get_mut(&4747).unwrap().exited = true;
        e.procs.get_mut(&4747).unwrap().gone = 30_000;
        e.on_file(31_000, 4747, cfg.clone(), s, false);
        e.tick(31_500);
        assert!(e.alerts.iter().any(|a| a.rule == "secret_read" && a.name == "grabber.exe"));
    }

    /// Docker's credential helper reads .docker\config.json and exits; its file open arrives
    /// first, the process lookup finds it gone (a nameless entry), and its start event comes
    /// a second later from the other ETW session. It must be named, not "closed too fast".
    #[test]
    fn late_start_event_names_the_helper() {
        let mut e = eng();
        let cfg = r"C:\Users\a\.docker\config.json".to_string();
        let s = detect::secret_file(&cfg.to_lowercase());
        e.on_file(1000, 47652, cfg.clone(), s, false);
        // What the process lookup leaves for a process that is already gone, start not seen yet.
        e.procs.insert(47652, ProcInfo { pid: 47652, name: "pid 47652".into(), exited: true, gone: 1200, ..Default::default() });
        e.tick(1500);
        e.tick(2000);
        assert!(!e.alerts.iter().any(|a| a.rule == "secret_read"), "judged before its start event: {:?}", e.alerts.iter().map(|a| &a.title).collect::<Vec<_>>());
        let helper = r"C:\Program Files\Docker\Docker\resources\bin\docker-credential-desktop.exe";
        e.on_proc_start(2200, 47652, 4, helper.into());
        e.tick(2500);
        e.sigs.insert(helper.to_lowercase(), SigInfo { status: "signed".into(), signer: "Docker Inc".into() });
        e.tick(3000);
        e.tick(20_000);
        assert!(!e.alerts.iter().any(|a| a.rule == "secret_read"), "{:?}", e.alerts.iter().map(|a| &a.title).collect::<Vec<_>>());
        assert!(e.procs.get(&47652).is_some_and(|p| p.name == "docker-credential-desktop.exe"));
        assert!(e.file_pending.is_empty());
        // A program whose start never comes is still reported, once the wait is over.
        e.on_file(30_000, 48000, cfg.clone(), s, false);
        e.procs.insert(48000, ProcInfo { pid: 48000, name: "pid 48000".into(), exited: true, gone: 30_200, ..Default::default() });
        e.tick(30_500);
        assert!(!e.alerts.iter().any(|a| a.rule == "secret_read"));
        e.tick(40_000);
        assert!(e.alerts.iter().any(|a| a.rule == "secret_read" && a.sev == 1));
    }

    #[test]
    fn reused_id_of_a_kestryl_check_is_not_trusted() {
        crate::util::own_child_started(4848);
        crate::util::own_child_exited(4848);
        let now = crate::util::now_ms();
        let mut e = eng();
        // The quick check's own start event, arriving just after it exited.
        e.on_proc_start(now + 500, 4848, 4, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into());
        assert!(crate::util::is_own_child(4848));
        // A different program that got the same id later is judged like any other.
        e.on_proc_start(now + 10_000, 4848, 4, r"C:\Users\a\Downloads\evil.exe".into());
        assert!(!crate::util::is_own_child(4848));
    }

    #[test]
    fn away_report_counts_what_was_sent() {
        let mut e = eng(); // pid 7: unsigned, in Downloads
        add_proc(&mut e, 8, "OneDrive.exe", r"C:\Program Files\Microsoft OneDrive\OneDrive.exe", "signed", "Microsoft Corporation");
        let t0 = 100 * MIN;
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        e.on_dns(t0, 7, "upload.example.net", vec![ip], 0);
        e.on_presence(t0, true, 0); // locked
        for i in 0..10 {
            e.on_packet(t0 + i * 1000, 7, Proto::Tcp, ip, 443, 50020, 300 * KB, true);
            e.on_packet(t0 + i * 1000, 8, Proto::Tcp, "203.0.113.6".parse().unwrap(), 443, 50021, 5 * MB, true);
            e.tick(t0 + i * 1000);
        }
        e.on_presence(t0 + 30 * MIN, false, 1000); // back
        let r = e.away_reports.front().expect("a report");
        assert_eq!(r.why, "locked");
        assert_eq!(r.out, 10 * 300 * KB + 50 * MB);
        let up = r.progs.iter().find(|p| p.name == "invoice.exe").unwrap();
        assert!(up.flagged, "unsigned program in Downloads sending while away");
        assert_eq!(up.dests[0].dest, "example.net");
        assert!(!r.progs.iter().find(|p| p.name == "OneDrive.exe").unwrap().flagged);
        let a = e.alerts.iter().find(|a| a.rule == "away_upload").expect("alert");
        assert_eq!(a.sev, 2);
        assert!(a.title.contains("30 min"), "{}", a.title);
        // A short absence is not reported.
        e.on_presence(t0 + 40 * MIN, true, 0);
        e.on_presence(t0 + 41 * MIN, false, 0);
        assert_eq!(e.away_reports.len(), 1);
    }

    #[test]
    fn clipboard_swap_is_caught() {
        let mut e = eng();
        let seen = |t, hash, owner: u32, exe: &str, fg| crate::clip::Seen { t, kind: "btc", hash, masked: format!("bc1q…{hash}"), owner, owner_exe: exe.into(), fg };
        // You copy an address in the browser, then copy another one there: fine.
        e.on_clipboard(seen(1000, 1, 50, r"C:\Program Files\Google\Chrome\Application\chrome.exe", 50));
        e.on_clipboard(seen(2000, 2, 50, r"C:\Program Files\Google\Chrome\Application\chrome.exe", 50));
        assert!(e.alerts.is_empty());
        // A background program replaces it 300 ms later.
        e.on_clipboard(seen(9000, 3, 50, r"C:\Program Files\Google\Chrome\Application\chrome.exe", 50));
        e.on_clipboard(seen(9300, 4, 7, r"C:\Users\a\Downloads\invoice.exe", 50));
        let a = e.alerts.iter().find(|a| a.rule == "clipboard_swap").expect("alert");
        assert_eq!((a.sev, a.pid), (3, 7));
        assert!(a.why.contains("bc1q…3") && a.why.contains("bc1q…4"), "{}", a.why);
        // Switched off: nothing.
        let mut e = eng();
        e.cfg.clip_guard = false;
        e.on_clipboard(seen(1000, 1, 50, "", 50));
        e.on_clipboard(seen(1200, 2, 7, "", 50));
        assert!(e.alerts.is_empty());
    }
}
