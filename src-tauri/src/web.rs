//! A read-only dashboard in the browser: one page with what Kestryl sees (traffic, programs
//! online, alerts, data use, devices), on a port you choose. Off until you switch it on.
//!
//! - **Read only.** The server answers GET for three addresses (the page, its data, the logo)
//!   and nothing else: nothing can be blocked, changed or started from it.
//! - **A secret link.** Every request needs the random key in the link Kestryl shows (kept as
//!   a cookie after the first visit), compared in constant time. Without it: 401.
//! - **This PC only** unless you allow other devices on your network; then Windows Firewall gets
//!   an allow rule for the port from your local network only, on Private networks only.
//! - Names in the Host header must be an address or "localhost" (DNS-rebinding guard).

use crate::engine::{lock, Shared};
use crate::util::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The page and logo, from the app's own UI assets (compressed into kestryl.exe by Tauri), set
/// at start by `set_assets`. A second, plain-text copy of the page in the exe only made it
/// bigger and gave antivirus more text to misread.
static PAGE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
static LOGO: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
pub const DEFAULT_PORT: u16 = 8787;

pub fn set_assets(page: Vec<u8>, logo: Vec<u8>) {
    let _ = PAGE.set(page);
    let _ = LOGO.set(logo);
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Cfg {
    pub on: bool,
    pub port: u16,
    /// Other devices on the local network may open it.
    pub lan: bool,
    pub token: String,
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg { on: false, port: DEFAULT_PORT, lan: false, token: String::new() }
    }
}

pub fn new_token() -> String {
    use argon2::password_hash::rand_core::{OsRng, RngCore};
    let mut b = [0u8; 18];
    OsRng.fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Running {
    port: u16,
    lan: bool,
    token: String,
    stop: Arc<AtomicBool>,
}

static RUNNING: Mutex<Option<Running>> = Mutex::new(None);
static CONNS: AtomicUsize = AtomicUsize::new(0);
pub static LAST_ERR: Mutex<String> = Mutex::new(String::new());

/// Is the server up, and on which port.
pub fn running() -> Option<(u16, bool)> {
    RUNNING.lock().ok().and_then(|r| r.as_ref().map(|r| (r.port, r.lan)))
}

/// Starts, restarts or stops the server to match `cfg`.
pub fn apply(cfg: &Cfg, eng: &Shared) -> Result<(), String> {
    let mut g = RUNNING.lock().unwrap_or_else(|p| p.into_inner());
    let same = g.as_ref().is_some_and(|r| cfg.on && r.port == cfg.port && r.lan == cfg.lan && r.token == cfg.token);
    if same {
        return Ok(());
    }
    if let Some(r) = g.take() {
        r.stop.store(true, Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(250)); // the accept loop polls every 150 ms
    }
    if !cfg.on {
        return Ok(());
    }
    if cfg.port < 1024 || cfg.token.len() < 16 {
        return Err("Choose a port from 1024 to 65535.".into());
    }
    let addr = if cfg.lan { format!("0.0.0.0:{}", cfg.port) } else { format!("127.0.0.1:{}", cfg.port) };
    let l = TcpListener::bind(&addr).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AddrInUse {
            format!("Port {} is already used by another program. Choose another one.", cfg.port)
        } else {
            format!("Could not open port {} ({e}).", cfg.port)
        }
    })?;
    l.set_nonblocking(true).map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, token, eng) = (stop.clone(), cfg.token.clone(), eng.clone());
    std::thread::spawn(move || serve(l, s2, token, eng));
    *g = Some(Running { port: cfg.port, lan: cfg.lan, token: cfg.token.clone(), stop });
    Ok(())
}

fn serve(l: TcpListener, stop: Arc<AtomicBool>, token: String, eng: Shared) {
    while !stop.load(Ordering::Relaxed) {
        match l.accept() {
            Ok((s, _)) => {
                if CONNS.load(Ordering::Relaxed) >= 16 {
                    continue; // dropped: closes the connection
                }
                CONNS.fetch_add(1, Ordering::Relaxed);
                let (token, eng) = (token.clone(), eng.clone());
                std::thread::spawn(move || {
                    // Counted down however the thread ends: a panic must not use up a slot
                    // for good (after 16 the dashboard would answer no one).
                    struct Slot;
                    impl Drop for Slot {
                        fn drop(&mut self) {
                            CONNS.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                    let _slot = Slot;
                    let _ = handle(s, &token, &eng);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(150)),
            Err(e) => {
                *LAST_ERR.lock().unwrap_or_else(|p| p.into_inner()) = e.to_string();
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Host header: an IP address or localhost, with or without a port.
pub fn host_ok(host: &str) -> bool {
    let h = host.trim();
    let name = if let Some(rest) = h.strip_prefix('[') { rest.split(']').next().unwrap_or("") } else { h.rsplit_once(':').map(|(a, _)| a).unwrap_or(h) };
    name.eq_ignore_ascii_case("localhost") || name.parse::<std::net::IpAddr>().is_ok()
}

pub struct Req {
    pub method: String,
    pub path: String,
    pub key: Option<String>,
    pub cookie: Option<String>,
    pub host: String,
}

pub fn parse(head: &str) -> Option<Req> {
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let mut key = query.split('&').find_map(|kv| kv.strip_prefix("k=")).map(|s| s.to_string());
    // The same key as a path, /k/<key>: the link the Open button hands to explorer.exe, which
    // cannot take "?k=" (it reads "=" as one of its own separators and opens a folder instead).
    let mut path = path;
    if key.is_none() {
        if let Some(k) = path.strip_prefix("/k/").filter(|k| !k.is_empty() && !k.contains('/')) {
            key = Some(k.to_string());
            path = "/";
        }
    }
    let mut cookie = None;
    let mut host = String::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "cookie" => cookie = v.split(';').find_map(|c| c.trim().strip_prefix("kestryl=")).map(|s| s.to_string()),
                "host" => host = v.trim().to_string(),
                _ => {}
            }
        }
    }
    Some(Req { method, path: path.to_string(), key, cookie, host })
}

fn reply(s: &mut TcpStream, code: &str, ctype: &str, extra: &str, body: &[u8], head_only: bool) -> std::io::Result<()> {
    let h = format!(
        "HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; form-action 'none'\r\n{extra}Connection: close\r\n\r\n",
        body.len()
    );
    s.write_all(h.as_bytes())?;
    if !head_only {
        s.write_all(body)?;
    }
    s.flush()
}

fn handle(mut s: TcpStream, token: &str, eng: &Shared) -> std::io::Result<()> {
    s.set_nonblocking(false)?;
    s.set_read_timeout(Some(Duration::from_secs(4)))?;
    s.set_write_timeout(Some(Duration::from_secs(8)))?;
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    // 10 s for the whole request: one byte every few seconds would otherwise hold one of the
    // 16 slots for hours, and 16 such clients would shut everyone out.
    let start = std::time::Instant::now();
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        if start.elapsed() > Duration::from_secs(10) {
            return Ok(());
        }
        let n = s.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 8192 {
            return reply(&mut s, "431 Request Header Fields Too Large", "text/plain", "", b"Too large", false);
        }
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    let Some(r) = parse(&head) else { return reply(&mut s, "400 Bad Request", "text/plain", "", b"Bad request", false) };
    let head_only = r.method == "HEAD";
    if r.method != "GET" && !head_only {
        return reply(&mut s, "405 Method Not Allowed", "text/plain", "Allow: GET, HEAD\r\n", b"Read only", false);
    }
    if !host_ok(&r.host) {
        return reply(&mut s, "421 Misdirected Request", "text/plain", "", b"Open the dashboard by its address", false);
    }
    let by_key = r.key.as_deref().is_some_and(|k| same(k, token));
    let by_cookie = r.cookie.as_deref().is_some_and(|c| same(c, token));
    if !by_key && !by_cookie {
        let page = "<!doctype html><meta charset=utf-8><title>Kestryl</title><body style=\"font:14px Segoe UI,sans-serif;padding:40px;background:#111;color:#ddd\"><h2>Kestryl dashboard</h2><p>This page needs the link from Kestryl: open Kestryl, Settings, Dashboard in a browser, and use its link or button.</p>";
        return reply(&mut s, "401 Unauthorized", "text/html; charset=utf-8", "", page.as_bytes(), head_only);
    }
    if by_key {
        // Keep the key in a cookie and drop it from the address bar (and the history).
        let cookie = format!("Set-Cookie: kestryl={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=31536000\r\nLocation: {}\r\n", if r.path.is_empty() { "/" } else { &r.path });
        return reply(&mut s, "303 See Other", "text/plain", &cookie, b"", head_only);
    }
    match r.path.as_str() {
        "/" | "/index.html" => match PAGE.get() {
            Some(p) => reply(&mut s, "200 OK", "text/html; charset=utf-8", "", p, head_only),
            None => reply(&mut s, "503 Service Unavailable", "text/plain", "", b"The dashboard page did not load. Restart Kestryl.", head_only),
        },
        "/logo.png" => reply(&mut s, "200 OK", "image/png", "", LOGO.get().map(|l| l.as_slice()).unwrap_or_default(), head_only),
        "/api" => {
            let body = serde_json::to_vec(&data(eng)).unwrap_or_default();
            reply(&mut s, "200 OK", "application/json", "", &body, head_only)
        }
        _ => reply(&mut s, "404 Not Found", "text/plain", "", b"Not found", head_only),
    }
}

/// Everything the page shows, in one answer.
pub fn data(eng: &Shared) -> Value {
    let now = now_ms();
    let devices = crate::devices::view(now);
    let e = lock(eng);
    let snap = e.snapshot(now);
    let mut procs: Vec<Value> = snap["procs"].as_array().cloned().unwrap_or_default().into_iter().filter(|p| p["internet"].as_bool() == Some(true) || p["rate_out"].as_u64().unwrap_or(0) > 0).collect();
    procs.sort_by(|a, b| {
        let k = |p: &Value| p["rate_out"].as_u64().unwrap_or(0) * 4 + p["rate_in"].as_u64().unwrap_or(0) + p["last"].as_u64().unwrap_or(0) / 1_000_000_000;
        k(b).cmp(&k(a))
    });
    let procs: Vec<Value> = procs
        .iter()
        .take(30)
        .map(|p| json!({ "name": p["name"], "rate_out": p["rate_out"], "rate_in": p["rate_in"], "out": p["out"], "in": p["in"], "sig": p["sig"], "signer": p["signer"],
                         "trusted": p["trusted"], "alerts": p["alerts"], "exited": p["exited"], "last": p["last"], "open": p["open"], "flows": p["flows"] }))
        .collect();
    let all = snap["procs"].as_array().cloned().unwrap_or_default();
    let online = all.iter().filter(|p| p["internet"].as_bool() == Some(true) && p["exited"].as_bool() != Some(true)).count();
    let open: u64 = all.iter().map(|p| p["open"].as_u64().unwrap_or(0)).sum();
    let incoming: u64 = all.iter().map(|p| p["incoming"].as_u64().unwrap_or(0)).sum();
    // Windows checks from the last security check (Status page), boiled down.
    let a = &e.audit;
    let checks = if a.get("firewall").is_some() {
        let arr = |k: &str| a[k].as_array().cloned().unwrap_or_default();
        let startup = arr("startup");
        let risk = |r: &str| startup.iter().filter(|x| x["risk"].as_str() == Some(r)).count();
        json!({
            "t": e.audit_t,
            "defender": a["defender"]["rtp"], "sig_age": a["defender"]["sigAge"],
            "av": arr("av").iter().filter(|x| x["on"].as_bool() == Some(true)).map(|x| x["name"].clone()).collect::<Vec<_>>(),
            "threats": arr("threats").len(), "threats_left": arr("threats").iter().filter(|x| x["ok"].as_bool() != Some(true)).count(),
            "firewall": arr("firewall").iter().map(|p| json!({ "name": p["name"], "on": p["on"] })).collect::<Vec<_>>(),
            "startup": { "total": startup.len(), "high": risk("high"), "med": risk("med") },
            "uac": a["uac"], "rdp": a["rdp"], "proxy": a["proxy"]["on"], "last_update": a["lastUpdate"], "shares": arr("shares").len(),
        })
    } else {
        Value::Null
    };
    // Where today's data went: the biggest countries and companies.
    let map = crate::geo::data_map(&e.geo, &e.today);
    let top = |k: &str| -> Vec<Value> {
        map[k].as_array().map(|v| v.iter().take(8).map(|x| json!({ "key": x["key"], "out": x["out"], "in": x["in"], "progs": x["n_progs"], "sites": x["n_sites"], "host": x["host"] })).collect()).unwrap_or_default()
    };
    let mut past: Vec<crate::history::Day> = e.done_days.clone();
    past.extend(e.sim_days.iter().cloned());
    let days: Vec<Value> = crate::history::list(&e.today, &past, !e.sim).into_iter().take(14).collect();
    let intel: Vec<Value> = e.intel.lists.iter().map(|l| json!({ "name": l.name, "n": l.n, "t": l.t, "err": l.err })).collect();
    let day = now.saturating_sub(24 * 3600 * 1000);
    let alerts: Vec<Value> = e
        .alerts
        .iter()
        .take(40)
        .map(|a| json!({ "t": a.last, "sev": a.sev, "title": a.title, "name": a.name, "read": a.read, "count": a.count, "rule": a.rule }))
        .collect();
    let count = |s: u8| e.alerts.iter().filter(|a| a.last >= day && a.sev == s).count();
    let (today, _) = local_day_hour();
    let period = e.usage.periods.iter().rev().find(|p| p.start.as_str() <= today.as_str());
    let usage = period.map(|p| {
        let (o, i) = p.totals();
        let mut apps: Vec<(&String, &crate::usage::App)> = p.apps.iter().collect();
        apps.sort_by(|a, b| (b.1.out + b.1.inn).cmp(&(a.1.out + a.1.inn)));
        json!({ "start": p.start, "end": p.end, "out": o, "in": i,
                "apps": apps.iter().take(10).map(|(_, a)| json!({ "name": a.name, "out": a.out, "in": a.inn })).collect::<Vec<_>>() })
    });
    json!({
        "host": std::env::var("COMPUTERNAME").unwrap_or_default(),
        "version": env!("CARGO_PKG_VERSION"),
        "now": now, "mode": e.mode, "up": e.up, "down": e.down, "history": snap["history"],
        "unread": snap["unread"], "unread_high": snap["unread_high"],
        "day": { "high": count(3), "med": count(2), "low": count(1) },
        "health": e.health, "cut_off": e.cut_off || e.cut, "decrypt": crate::decrypt::current().is_some(),
        "only": e.only.as_ref().map(|o| json!({ "name": o.name, "until": o.until })),
        "ask": e.cfg.ask.on, "adblock": e.cfg.adblock.on && e.cfg.adblock.paused_until <= now, "adblock_names": e.adblock_names,
        "procs": procs, "alerts": alerts, "today": crate::history::summary(&e.today), "usage": usage,
        "devices": devices["devices"], "network": devices["network"],
        "online": online, "open": open, "incoming": incoming, "hours": e.today.hours, "days": days,
        "map": { "countries": top("countries"), "orgs": top("orgs"), "out": map["out"] }, "home": e.home,
        "checks": checks, "intel": intel, "adblock_today": e.adblock_stats()["total"],
        "protect": { "clip_guard": e.cfg.clip_guard, "file_watch": e.cfg.file_watch, "safe": e.cfg.safe_on,
                     "analytics": e.cfg.analytics.values().filter(|a| a.on).count(), "ask": e.cfg.ask.on,
                     "adblock": e.cfg.adblock.on, "update_check": e.cfg.update_check },
    })
}

/// The link the Open button gives explorer.exe: the key as a path, no "?" or "=" (see `parse`).
pub fn open_link(cfg: &Cfg) -> String {
    format!("http://127.0.0.1:{}/k/{}", cfg.port, cfg.token)
}

/// The links to give out: this PC, and each address other devices can use.
pub fn links(cfg: &Cfg, nets: &[(std::net::Ipv4Addr, u8, String)]) -> Value {
    let local = format!("http://127.0.0.1:{}/?k={}", cfg.port, cfg.token);
    let lan: Vec<String> = if cfg.lan { nets.iter().map(|(ip, _, _)| format!("http://{ip}:{}/?k={}", cfg.port, cfg.token)).collect() } else { vec![] };
    json!({ "local": local, "lan": lan })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_and_hosts() {
        let r = parse("GET /api?x=1&k=abc HTTP/1.1\r\nHost: 192.168.1.5:8787\r\nCookie: a=b; kestryl=tok\r\n\r\n").unwrap();
        assert_eq!((r.method.as_str(), r.path.as_str(), r.key.as_deref(), r.cookie.as_deref()), ("GET", "/api", Some("abc"), Some("tok")));
        assert!(host_ok(&r.host));
        let k = parse("GET /k/abc123 HTTP/1.1\r\nHost: 127.0.0.1:8787\r\n\r\n").unwrap();
        assert_eq!((k.path.as_str(), k.key.as_deref()), ("/", Some("abc123")));
        let k = parse("GET /k/ HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!((k.path.as_str(), k.key.as_deref()), ("/k/", None));
        let open = open_link(&Cfg { on: true, port: 8787, lan: false, token: "abc".into() });
        assert!(!open.contains('?') && !open.contains('=') && !open.contains(','), "{open}");
        assert!(host_ok("localhost:8787") && host_ok("[::1]:8787") && host_ok("127.0.0.1"));
        assert!(!host_ok("evil.example.com:8787") && !host_ok("attacker.local"));
        assert!(same("abc", "abc") && !same("abc", "abd") && !same("abc", "ab"));
        assert_eq!(new_token().len(), 36);
        assert_ne!(new_token(), new_token());
    }

    /// Run by hand: the dashboard with sample data on http://127.0.0.1:8799/?k=demo-demo-demo-demo-demo for 40 s.
    #[test]
    #[ignore]
    fn live_demo() {
        let mut e = crate::engine::Engine::new(crate::config::Config::default(), vec![]);
        let (today, _) = local_day_hour();
        for (k, n, o, i) in [(r"c:\program files\google\chrome\application\chrome.exe", "chrome.exe", 820 * MB, 9200 * MB), (r"c:\program files\steam\steam.exe", "steam.exe", 40 * MB, 3100 * MB), (r"c:\users\a\appdata\local\discord\app-1.0\discord.exe", "Discord.exe", 120 * MB, 600 * MB)] {
            e.usage.add(&today, 1, k, n, o, i);
            e.today.add(k, n, "example.com", "203.0.113.1", 443, false, false, o / 30, i / 30, 10, now_ms());
        }
        e.raise_sys(now_ms() - 60_000, crate::detect::Finding { rule: "new_device", sev: 1, title: "New device on your network: Living Room TV (192.168.1.40)".into(), why: String::new(), group: "a".into() }, "net");
        e.raise_sys(now_ms() - 3_600_000, crate::detect::Finding { rule: "root_cert", sev: 3, title: "A new root certificate was installed: Sneaky Proxy CA".into(), why: String::new(), group: "b".into() }, "Windows");
        e.mode = "full".into();
        e.up = 52_000;
        e.down = 1_400_000;
        for i in 0..120u64 { e.history.push_back([20_000 + (i * 997) % 60_000, 300_000 + (i * 7919) % 1_500_000]); }
        let eng: Shared = Arc::new(Mutex::new(e));
        apply(&Cfg { on: true, port: 8799, lan: false, token: "demo-demo-demo-demo-demo".into() }, &eng).unwrap();
        std::thread::sleep(Duration::from_secs(40));
    }

    /// The server end to end on a free port: 401 without the key, the key becomes a cookie,
    /// the data answers, writes are refused.
    #[test]
    fn serves_read_only() {
        let eng: Shared = Arc::new(Mutex::new(crate::engine::Engine::new(crate::config::Config::default(), vec![])));
        let port = { let l = TcpListener::bind("127.0.0.1:0").unwrap(); l.local_addr().unwrap().port() };
        let cfg = Cfg { on: true, port, lan: false, token: new_token() };
        apply(&cfg, &eng).unwrap();
        let get = |req: String| {
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.write_all(req.as_bytes()).unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out
        };
        let host = format!("Host: 127.0.0.1:{port}\r\n");
        assert!(get(format!("GET /api HTTP/1.1\r\n{host}\r\n")).starts_with("HTTP/1.1 401"));
        let r = get(format!("GET /?k={} HTTP/1.1\r\n{host}\r\n", cfg.token));
        assert!(r.starts_with("HTTP/1.1 303") && r.contains("Set-Cookie: kestryl=") && r.contains("HttpOnly"));
        let r = get(format!("GET /k/{} HTTP/1.1\r\n{host}\r\n", cfg.token));
        assert!(r.starts_with("HTTP/1.1 303") && r.contains("Set-Cookie: kestryl=") && r.contains("Location: /\r\n"), "{r}");
        assert!(get(format!("GET /k/wrong-key HTTP/1.1\r\n{host}\r\n")).starts_with("HTTP/1.1 401"));
        let ok = get(format!("GET /api HTTP/1.1\r\n{host}Cookie: kestryl={}\r\n\r\n", cfg.token));
        assert!(ok.starts_with("HTTP/1.1 200") && ok.contains("\"procs\""), "{ok}");
        assert!(get(format!("POST /api HTTP/1.1\r\n{host}Cookie: kestryl={}\r\n\r\n", cfg.token)).starts_with("HTTP/1.1 405"));
        assert!(get(format!("GET /api HTTP/1.1\r\nHost: evil.example:{port}\r\nCookie: kestryl={}\r\n\r\n", cfg.token)).starts_with("HTTP/1.1 421"));
        apply(&Cfg { on: false, ..cfg }, &eng).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err(), "stopped");
    }
}
