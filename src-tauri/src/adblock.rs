//! Ad and tracker blocking through the Windows hosts file: names on the lists you pick are
//! answered with 0.0.0.0 by Windows itself, for every program, so ads and trackers never load.
//! Works while Kestryl is closed, and needs no driver and no DNS server of Kestryl's own.
//!
//! Kestryl only ever touches its own section of the file, between the two marker lines; what
//! you or other programs put there stays as it is. Turning blocking off (or uninstalling)
//! removes the section again. A copy of the file as it was before Kestryl first changed it is
//! kept in Kestryl's data folder.
//!
//! The hosts file matches exact names only (no "*.example.com"), so a list entry blocks that
//! name, not every name under it. Names Windows, Microsoft Defender and Kestryl itself need are
//! never written (Defender reports a hosts file that blocks Microsoft's own servers).

use crate::util::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

pub const BEGIN: &str = "# >>> Kestryl ad and tracker blocking (managed by Kestryl, do not edit) >>>";
pub const END: &str = "# <<< Kestryl ad and tracker blocking <<<";
/// Most names Kestryl writes. A Windows hosts file with many more slows name lookups down.
pub const MAX_NAMES: usize = 250_000;
/// Above this the Blocking page warns that lookups may get slower.
pub const BIG: usize = 120_000;

/// Set by the UI: rebuild and rewrite the section now.
pub static APPLY_NOW: AtomicBool = AtomicBool::new(false);
/// Set by the UI: download every list again now.
pub static REFRESH_NOW: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Ads,
    Trackers,
}

pub struct List {
    pub id: &'static str,
    pub name: &'static str,
    pub desc: &'static str,
    pub url: &'static str,
    pub kind: Kind,
    /// Switched on for everyone who turns blocking on.
    pub default_on: bool,
    /// Roughly how many names it has (shown before it is downloaded).
    pub approx: usize,
}

pub const LISTS: &[List] = &[
    List { id: "oisd_small", name: "OISD Small", desc: "Ads, trackers and malware, picked so that nothing normal breaks. The best first choice.", url: "https://small.oisd.nl/domainswild2", kind: Kind::Ads, default_on: true, approx: 63_000 },
    List { id: "pgl", name: "Peter Lowe's list", desc: "A small, long-running list of ad and tracking servers.", url: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext", kind: Kind::Ads, default_on: true, approx: 3_500 },
    List { id: "easyprivacy", name: "EasyPrivacy", desc: "Tracking and analytics servers, from the list ad blockers in browsers use.", url: "https://easylist.to/easylist/easyprivacy.txt", kind: Kind::Trackers, default_on: false, approx: 43_000 },
    List { id: "onehosts_lite", name: "1Hosts Lite", desc: "Ads and trackers, kept small to avoid breaking sites.", url: "https://raw.githubusercontent.com/badmojr/1Hosts/master/Lite/hosts.win", kind: Kind::Trackers, default_on: false, approx: 22_000 },
    List { id: "stevenblack", name: "StevenBlack Unified", desc: "Ads and malware sites, merged from several well-known lists.", url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", kind: Kind::Ads, default_on: false, approx: 81_000 },
    List { id: "hagezi_light", name: "HaGeZi Light", desc: "Ads, trackers, metrics and malware; the light edition.", url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt", kind: Kind::Trackers, default_on: false, approx: 85_000 },
    List { id: "adguard", name: "AdGuard DNS filter", desc: "AdGuard's own DNS list of ads and trackers. Very large: lookups may get slower.", url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", kind: Kind::Ads, default_on: false, approx: 195_000 },
];

/// Never written: Windows, Defender, Microsoft sign-in and updates, and what Kestryl needs.
const PROTECTED: &[&str] = &[
    "microsoft.com", "windows.com", "windows.net", "windowsupdate.com", "update.microsoft", "msftncsi.com", "msftconnecttest.com",
    "live.com", "microsoftonline.com", "office.com", "office.net", "office365.com", "msauth.net", "msftauth.net", "msedge.net",
    "xboxlive.com", "skype.com", "digicert.com", "verisign.com", "globalsign.com", "letsencrypt.org", "lencr.org",
    "github.com", "githubusercontent.com", "abuse.ch", "spamhaus.org", "emergingthreats.net", "db-ip.com", "ipinfo.io", "rdap.org",
    "localhost", "localdomain", "local", "broadcasthost",
];

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Custom {
    pub url: String,
    pub on: bool,
}

/// Saved in config.json.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Cfg {
    pub on: bool,
    /// Lists switched on (ids from LISTS).
    pub lists: Vec<String>,
    /// Your own list addresses.
    pub custom: Vec<Custom>,
    /// Your own names to block, and names never to block.
    pub block: Vec<String>,
    pub allow: Vec<String>,
    /// Blocking paused until this time (ms); 0 = not paused.
    pub paused_until: u64,
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg {
            on: false,
            lists: LISTS.iter().filter(|l| l.default_on).map(|l| l.id.to_string()).collect(),
            custom: Vec::new(),
            block: Vec::new(),
            allow: Vec::new(),
            paused_until: 0,
        }
    }
}

/// What the last apply did (not saved; rebuilt at start).
#[derive(Clone, Debug, Default, Serialize)]
pub struct Applied {
    pub t: u64,
    pub names: usize,
    pub capped: bool,
    pub err: String,
    /// Per list id (or custom URL): names read, download time, last download error.
    pub per: Vec<(String, usize, u64, String)>,
}

pub fn dir() -> PathBuf {
    crate::config::dir().join("adblock")
}

/// The hosts file. Built from parts; it lives in the Windows folder.
pub fn hosts_path() -> PathBuf {
    windows_dir().join("System32").join("drivers").join("etc").join("hosts")
}

fn cache_file(key: &str) -> PathBuf {
    dir().join(format!("{:016x}.txt", fnv(key)))
}

/// A name as the hosts file can hold it, or None.
pub fn clean(name: &str) -> Option<String> {
    let n = name.trim().trim_start_matches("*.").trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
    let ok = n.len() >= 3
        && n.len() <= 253
        && n.contains('.')
        && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-' || c == b'_')
        && !n.starts_with('-')
        && !n.contains("..")
        && n.parse::<std::net::IpAddr>().is_err();
    ok.then_some(n)
}

pub fn protected(name: &str) -> bool {
    PROTECTED.iter().any(|p| name == *p || name.ends_with(&format!(".{p}")))
}

/// Names a list blocks, and names it explicitly allows (adblock "@@||name^" exceptions).
/// Understands hosts files, plain name lists and the DNS subset of adblock lists.
pub fn parse(text: &str) -> (Vec<String>, Vec<String>) {
    let mut block = Vec::new();
    let mut allow = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') || line.starts_with('[') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("@@||") {
            if let Some(n) = adblock_name(rest).and_then(clean) {
                allow.push(n);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("||") {
            if let Some(n) = adblock_name(rest).and_then(clean) {
                block.push(n);
            }
            continue;
        }
        // Cosmetic rules ("example.com##.banner") hide page parts; they block nothing.
        if ["##", "#@#", "#?#", "#$#", "#%#"].iter().any(|m| line.contains(m)) {
            continue;
        }
        if line.contains(['/', '$', '^', '=', '*', '|', '@']) && !line.starts_with("*.") {
            continue; // other adblock rules (paths, page options) mean nothing to DNS
        }
        let line = line.split('#').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        let first = parts.next().unwrap_or("");
        let names: Vec<&str> = if first.parse::<std::net::IpAddr>().is_ok() { parts.collect() } else { vec![first] };
        for n in names {
            if let Some(n) = clean(n) {
                block.push(n);
            }
        }
    }
    (block, allow)
}

/// "name^" or "name^$important" -> name; rules with paths or page options -> None.
fn adblock_name(rest: &str) -> Option<&str> {
    let (name, tail) = rest.split_once('^').unwrap_or((rest, ""));
    let tail = tail.trim_end_matches('|');
    if name.contains(['/', '*', '$', ':']) || !(tail.is_empty() || tail == "$important" || tail.starts_with("$client")) {
        return None;
    }
    Some(name)
}

/// Every name to write, from the cached lists plus your own names, minus allowed and
/// protected ones; sorted, at most MAX_NAMES. Returns (names, capped, per-list counts).
pub fn build(cfg: &Cfg) -> (Vec<String>, bool, Vec<(String, usize, u64, String)>) {
    let mut set: HashSet<String> = HashSet::new();
    let mut allow: HashSet<String> = cfg.allow.iter().filter_map(|a| clean(a)).collect();
    let mut per = Vec::new();
    let keys: Vec<String> = cfg
        .lists
        .iter()
        .filter(|id| LISTS.iter().any(|l| l.id == id.as_str()))
        .cloned()
        .chain(cfg.custom.iter().filter(|c| c.on).map(|c| c.url.clone()))
        .collect();
    for key in keys {
        let f = cache_file(&key);
        let t = mtime(&f);
        match std::fs::read(&f) {
            Ok(b) => {
                let (blk, alw) = parse(&String::from_utf8_lossy(&b));
                per.push((key, blk.len(), t, String::new()));
                set.extend(blk);
                allow.extend(alw);
            }
            Err(_) => per.push((key, 0, 0, "not downloaded yet".into())),
        }
    }
    set.extend(cfg.block.iter().filter_map(|b| clean(b)));
    let mut names: Vec<String> = set.into_iter().filter(|n| !allow.contains(n) && !protected(n)).collect();
    names.sort();
    let capped = names.len() > MAX_NAMES;
    names.truncate(MAX_NAMES);
    (names, capped, per)
}

fn mtime(p: &std::path::Path) -> u64 {
    std::fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Downloads the lists in use that are missing or older than a day (all of them with
/// `force`). Returns the errors per key; true in the second value when anything changed.
pub fn refresh(cfg: &Cfg, force: bool) -> (Vec<(String, String)>, bool) {
    let mut errs = Vec::new();
    let mut changed = false;
    let Ok(agent) = crate::intel::agent() else { return (vec![("*".into(), "TLS is not available".into())], false) };
    let _ = std::fs::create_dir_all(dir());
    let urls: Vec<(String, String)> = cfg
        .lists
        .iter()
        .filter_map(|id| LISTS.iter().find(|l| l.id == id.as_str()).map(|l| (l.id.to_string(), l.url.to_string())))
        .chain(cfg.custom.iter().filter(|c| c.on).map(|c| (c.url.clone(), c.url.clone())))
        .collect();
    for (key, url) in urls {
        let f = cache_file(&key);
        if !force && mtime(&f) + 24 * 3600 * 1000 > now_ms() {
            continue;
        }
        match download(&agent, &url) {
            Ok(text) => {
                let old = std::fs::read(&f).unwrap_or_default();
                if old != text.as_bytes() {
                    crate::config::write_atomic_in(&dir(), &f.file_name().unwrap_or_default().to_string_lossy(), &text);
                    changed = true;
                } else {
                    // Same content: mark it fresh so it is not fetched again for a day.
                    crate::config::write_atomic_in(&dir(), &f.file_name().unwrap_or_default().to_string_lossy(), &text);
                }
            }
            Err(e) => errs.push((key, e)),
        }
    }
    (errs, changed)
}

fn download(agent: &ureq::Agent, url: &str) -> Result<String, String> {
    if !url.starts_with("https://") {
        return Err("only https:// addresses are downloaded".into());
    }
    let r = match agent.get(url).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(code, _)) => return Err(format!("the server answered HTTP {code}")),
        Err(ureq::Error::Transport(t)) => return Err(format!("could not reach it ({})", t.kind())),
    };
    use std::io::Read;
    let mut buf = Vec::new();
    r.into_reader().take(40 * MB + 1).read_to_end(&mut buf).map_err(|e| format!("the download broke off ({e})"))?;
    if buf.len() as u64 > 40 * MB {
        return Err("the list is larger than 40 MB".into());
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    if parse(&text).0.is_empty() {
        return Err("no names found in it (is it a hosts file, a name list or an adblock DNS list?)".into());
    }
    Ok(text)
}

/// The file with Kestryl's section replaced by `names` (removed when empty). Every byte
/// outside the section stays as it was: line ends, text in other encodings, blank lines. A
/// file that never had the section and gets none comes back byte for byte, so the hosts file
/// of someone who never turned ad blocking on is never rewritten. (A missing last line break
/// is added in front of the section and stays.)
pub fn with_section(current: &[u8], names: &[String]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(current.len() + names.len() * 32);
    let mut inside = false;
    for line in current.split_inclusive(|b| *b == b'\n') {
        let t = line.trim_ascii();
        if t.starts_with(b"# >>> Kestryl") {
            inside = true;
            continue;
        }
        if t.starts_with(b"# <<< Kestryl") {
            inside = false;
            continue;
        }
        if !inside {
            out.extend_from_slice(line);
        }
    }
    if !names.is_empty() {
        if !out.is_empty() && !out.ends_with(b"\n") {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(BEGIN.as_bytes());
        out.extend_from_slice(b"\r\n");
        for n in names {
            out.extend_from_slice(b"0.0.0.0 ");
            out.extend_from_slice(n.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(END.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Writes Kestryl's section (or removes it when `names` is empty), then empties Windows'
/// name cache so the change applies at once. Administrator only.
pub fn write(names: &[String]) -> Result<(), String> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let path = hosts_path();
    // Read, changed and written through one handle no other program may open meanwhile, so
    // Windows never reads a half-written file, and the file keeps its permissions.
    // No temporary file next to it: Windows' DNS Client re-reads the whole hosts file whenever
    // that folder changes, holding it for minutes with a long list, and a temporary file made on
    // every retry kept it busy for good (Off and uninstall never got through). While another
    // program holds the file nothing is touched; a few quick tries here, the caller tries later.
    // Nothing to change (the usual case at every start with blocking off): only read, like any
    // program, and never lock it, so Windows can always read it.
    let peek = std::fs::read(&path).map_err(|e| format!("could not read the hosts file ({e})"))?;
    if with_section(&peek, names) == peek {
        return Ok(());
    }
    let mut f = open_locked(&path).map_err(|e| hosts_error(&e))?;
    let mut cur = Vec::new();
    f.read_to_end(&mut cur).map_err(|e| format!("could not read the hosts file ({e})"))?;
    let next = with_section(&cur, names);
    if next == cur {
        return Ok(());
    }
    // The file as it was before Kestryl first changed it, once.
    let backup = crate::config::dir().join("hosts.before-kestryl");
    if !backup.exists() && !cur.windows(13).any(|w| w == b"# >>> Kestryl") {
        let _ = std::fs::create_dir_all(crate::config::dir());
        let _ = std::fs::write(&backup, &cur);
    }
    (|| {
        f.seek(SeekFrom::Start(0))?;
        f.write_all(&next)?;
        f.set_len(next.len() as u64)?;
        f.sync_all()
    })()
    .map_err(|e| hosts_error(&e))?;
    drop(f);
    flush_dns();
    Ok(())
}

/// Opens the hosts file for reading and writing with no sharing (no other program can open it
/// until it is closed). Opening changes nothing, so a busy file is left alone.
fn open_locked(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(0);
    }
    let mut last = o.open(path);
    for _ in 0..3 {
        match &last {
            Err(e) if hosts_busy(e) => std::thread::sleep(std::time::Duration::from_millis(400)),
            _ => break,
        }
        last = o.open(path);
    }
    last
}

/// ERROR_SHARING_VIOLATION or ERROR_LOCK_VIOLATION: another program has the file open.
fn hosts_busy(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(32) | Some(33))
}

fn hosts_error(e: &std::io::Error) -> String {
    if hosts_busy(e) {
        "the hosts file is in use by another program right now (often an antivirus scan, or Windows reading a long list)".to_string()
    } else if e.kind() == std::io::ErrorKind::PermissionDenied {
        "Windows or your antivirus did not allow the hosts file to be changed (some antivirus programs protect it; allow Kestryl there)".to_string()
    } else {
        format!("could not write the hosts file ({e})")
    }
}

/// Empties Windows' DNS cache (names it looked up before the change).
pub fn flush_dns() {
    let mut c = std::process::Command::new(system_exe("ipconfig.exe"));
    c.arg("/flushdns");
    hide_window(&mut c);
    let _ = own_output(&mut c);
}

/// The Blocking page's view of the catalog.
pub fn view(cfg: &Cfg, a: &Applied) -> Value {
    let per = |key: &str| a.per.iter().find(|p| p.0 == key);
    let lists: Vec<Value> = LISTS
        .iter()
        .map(|l| {
            let p = per(l.id);
            json!({ "id": l.id, "name": l.name, "desc": l.desc, "kind": if l.kind == Kind::Ads { "ads" } else { "trackers" },
                    "on": cfg.lists.iter().any(|x| x == l.id), "approx": l.approx, "url": l.url,
                    "n": p.map(|p| p.1).unwrap_or(0), "t": p.map(|p| p.2).unwrap_or_else(|| mtime(&cache_file(l.id))), "err": p.map(|p| p.3.clone()).unwrap_or_default() })
        })
        .collect();
    let custom: Vec<Value> = cfg
        .custom
        .iter()
        .map(|c| {
            let p = per(&c.url);
            json!({ "url": c.url, "on": c.on, "n": p.map(|p| p.1).unwrap_or(0), "t": p.map(|p| p.2).unwrap_or_else(|| mtime(&cache_file(&c.url))), "err": p.map(|p| p.3.clone()).unwrap_or_default() })
        })
        .collect();
    json!({ "on": cfg.on, "paused_until": cfg.paused_until, "lists": lists, "custom": custom, "block": cfg.block, "allow": cfg.allow,
            "applied": a, "max": MAX_NAMES, "big": BIG })
}

/// `kestryl.exe --cleanup` (run by the uninstaller): Kestryl's section out of the hosts file.
pub fn cleanup() {
    // The uninstaller waits for this: up to about 4 minutes while another program holds the
    // file (Windows' DNS Client took up to 3 minutes to read a 65,000-name section).
    for i in 0..80 {
        match write(&[]) {
            Ok(()) => return,
            Err(e) if i == 79 => log(&format!("uninstall cleanup: {e}")),
            Err(_) => std::thread::sleep(std::time::Duration::from_secs(2)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn busy_hosts_file_is_left_alone() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join(format!("kestryl-hosts-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("hosts");
        std::fs::write(&p, b"127.0.0.1 localhost\r\n").unwrap();
        // Another program reading it the way Windows' DNS Client does (others may only read).
        let held = std::fs::OpenOptions::new().read(true).share_mode(1).open(&p).unwrap();
        let e = open_locked(&p).unwrap_err();
        assert!(hosts_busy(&e), "{e:?}");
        assert!(hosts_error(&e).contains("in use"));
        drop(held);
        // Free again: opened; and while Kestryl holds it, nobody else can open it.
        let mine = open_locked(&p).unwrap();
        assert!(std::fs::File::open(&p).is_err());
        drop(mine);
        assert_eq!(std::fs::read(&p).unwrap(), b"127.0.0.1 localhost\r\n");
        let names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["hosts"], "no temporary file next to it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Run by hand: downloads the default lists and builds the section (writes nothing).
    #[test]
    #[ignore]
    fn live_default_lists() {
        let cfg = Cfg { on: true, ..Default::default() };
        let t = std::time::Instant::now();
        let (errs, _) = refresh(&cfg, true);
        println!("errors: {errs:?} ({:?})", t.elapsed());
        let (names, capped, per) = build(&cfg);
        println!("{} names, capped {capped}, per list {:?}", names.len(), per.iter().map(|p| (&p.0, p.1)).collect::<Vec<_>>());
        let text = with_section(b"127.0.0.1 localhost\r\n", &names);
        println!("section size {} KB; protected left out: {}", text.len() / 1024, names.iter().filter(|n| protected(n)).count());
        assert!(errs.is_empty() && names.len() > 30_000);
    }

    #[test]
    fn parses_hosts_domains_and_adblock() {
        let t = "# comment\n0.0.0.0 ads.example.com\n127.0.0.1 localhost\n127.0.0.1 t.example.net t2.example.net # x\n\
                 plain.example.org\n*.wild.example.org\n||tracker.example.com^\n||page.example.com/ad.js\n@@||ok.example.com^|\n\
                 ||imp.example.com^$important\n||x.example.com^$third-party\n! adblock comment\n[Adblock Plus 2.0]\n##.cosmetic\n\
                 example.com##.banner\n0.0.0.0 0.0.0.0\n1.2.3.4\nbad..name.com\n-bad.com\n";
        let (b, a) = parse(t);
        assert_eq!(b, vec!["ads.example.com", "t.example.net", "t2.example.net", "plain.example.org", "wild.example.org", "tracker.example.com", "imp.example.com"]);
        assert_eq!(a, vec!["ok.example.com"]);
    }

    #[test]
    fn protected_names_are_never_written() {
        assert!(protected("vortex.data.microsoft.com"));
        assert!(protected("github.com"));
        assert!(!protected("notmicrosoft.com"));
        assert!(!protected("ads.example.com"));
    }

    #[test]
    fn section_is_replaced_and_removed_cleanly() {
        let user: &[u8] = b"# Copyright (c) Microsoft\r\n127.0.0.1 my.dev.site\r\n";
        let one = with_section(user, &["a.example.com".into(), "b.example.com".into()]);
        assert!(one.starts_with(user));
        let text = String::from_utf8(one.clone()).unwrap();
        assert!(text.contains(&format!("{BEGIN}\r\n0.0.0.0 a.example.com\r\n0.0.0.0 b.example.com\r\n{END}\r\n")));
        let two = with_section(&one, &["c.example.com".into()]);
        let text = String::from_utf8(two.clone()).unwrap();
        assert!(!text.contains("a.example.com") && text.contains("0.0.0.0 c.example.com"));
        assert_eq!(text.matches(BEGIN).count(), 1);
        assert_eq!(with_section(&two, &[]), user, "turning it off gives back the user's file exactly");
        // A file without a final line break gets one in front of the section; it stays.
        assert_eq!(with_section(&with_section(b"127.0.0.1 x.lan", &["z.example.com".into()]), &[]), b"127.0.0.1 x.lan\r\n");
    }

    #[test]
    fn a_hosts_file_is_never_rewritten_when_blocking_was_never_on() {
        // LF line ends, a Shift-JIS comment (not UTF-8), blank lines, no last line break.
        let odd: &[u8] = b"127.0.0.1 a.lan\n# \x83e\x83X\x83g\n\n\n127.0.0.1 b.lan";
        assert_eq!(with_section(odd, &[]), odd, "nothing to add or remove: byte for byte");
        let on = with_section(odd, &["z.example.com".into()]);
        assert!(on.starts_with(odd), "the user's bytes are kept as they are");
        assert_eq!(with_section(&on, &[]), [odd, b"\r\n".as_slice()].concat());
        // Blank lines and spaces around the markers are fine.
        let messy = [b"127.0.0.1 a.lan\r\n  ".as_slice(), BEGIN.as_bytes(), b"  \r\n0.0.0.0 x.example.com\r\n".as_slice(), END.as_bytes(), b"\r\n\r\n# mine\r\n".as_slice()].concat();
        assert_eq!(with_section(&messy, &[]), b"127.0.0.1 a.lan\r\n\r\n# mine\r\n");
    }

    #[test]
    fn build_merges_lists_minus_allowed_and_protected() {
        let cfg = Cfg { on: true, lists: vec![], custom: vec![], block: vec!["Mine.Example.com".into(), "settings-win.data.microsoft.com".into()], allow: vec!["mine.example.com".into()], paused_until: 0 };
        let (names, capped, _) = build(&cfg);
        assert!(names.is_empty() && !capped, "{names:?}");
    }
}
