//! Devices on your local network: who else is on this Wi-Fi or cable network, with as much
//! detail as the devices give away about themselves.
//!
//! A scan asks every address of this PC's own network for its hardware address (ARP: a device
//! has to answer it to be on the network at all, even if it ignores ping), then collects names
//! and details from what devices announce: names your router knows (reverse DNS), Windows and
//! NAS names (NetBIOS), Bonjour / mDNS names and services (phones, Macs, TVs, speakers,
//! printers, Chromecasts) and UPnP descriptions (routers, TVs, NAS boxes, media servers). The
//! maker comes from the first half of the hardware address (Wireshark's public vendor table,
//! downloaded once a month). Nothing is sent outside your network, and nothing is port-scanned.
//!
//! Devices are remembered per network (by the router's hardware address), so a device that
//! shows up for the first time can raise a note.

use crate::util::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Device {
    /// "aa:bb:cc:dd:ee:ff", lower case.
    pub mac: String,
    pub ip: String,
    /// Every name found, best first ("Living Room TV", "iPhone.local", "NAS-01").
    pub names: Vec<String>,
    pub vendor: String,
    pub model: String,
    /// router | pc | mac | phone | tablet | tv | speaker | printer | nas | camera | console | iot | network | ""
    pub kind: String,
    /// Services it announces ("Chromecast", "AirPlay", "Printer", "File sharing", ...).
    pub services: Vec<String>,
    pub workgroup: String,
    /// A private (randomised) hardware address: phones and tablets use one per Wi-Fi network.
    pub random_mac: bool,
    pub first: u64,
    pub last: u64,
    /// The name you gave it.
    pub custom: String,
    pub me: bool,
    pub gateway: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Network {
    /// The router's hardware address (or the network address when there is no router).
    pub key: String,
    pub subnet: String,
    pub gateway: String,
    pub devices: Vec<Device>,
    /// The first full scan of this network (later new devices raise a note).
    pub first_scan: u64,
    pub last_scan: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Store {
    pub networks: Vec<Network>,
}

#[derive(Default)]
pub struct State {
    pub store: Store,
    pub loaded: bool,
    pub scanning: bool,
    pub stage: String,
    pub err: String,
    /// Key of the network this PC is on now.
    pub current: String,
}

pub static STATE: Mutex<Option<State>> = Mutex::new(None);

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let mut g = STATE.lock().unwrap_or_else(|p| p.into_inner());
    let st = g.get_or_insert_with(State::default);
    if !st.loaded {
        st.store = load();
        st.loaded = true;
    }
    f(st)
}

fn path() -> std::path::PathBuf {
    crate::config::dir().join("devices.json")
}

fn load() -> Store {
    if NO_SAVE.load(Ordering::Relaxed) {
        return Store::default(); // the --simulate demo shows made-up devices, never the real ones
    }
    std::fs::read_to_string(path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// Set by --simulate: the demo shows a real scan but never saves it.
pub static NO_SAVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn save(s: &Store) {
    if NO_SAVE.load(Ordering::Relaxed) {
        return;
    }
    if let Ok(t) = serde_json::to_string(s) {
        crate::config::write_atomic_in(&crate::config::dir(), "devices.json", &t);
    }
}

pub fn mac_str(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")
}

/// Locally administered (randomised) address: bit 1 of the first byte.
pub fn is_random(mac: &str) -> bool {
    u8::from_str_radix(mac.get(0..2).unwrap_or("00"), 16).is_ok_and(|b| b & 0x02 != 0)
}

// ------------------------------------------------------------------ makers (OUI)

struct Oui {
    /// 24-bit prefixes, and longer ones (prefix bits, value, name).
    short: HashMap<u32, String>,
    long: Vec<(u8, u64, String)>,
}

static OUI: OnceLock<Mutex<Option<Arc<Oui>>>> = OnceLock::new();

fn oui_file() -> std::path::PathBuf {
    crate::config::dir().join("oui.txt")
}

fn parse_oui(text: &str) -> Oui {
    let mut short = HashMap::new();
    let mut long = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').map(str::trim).collect();
        if cols.len() < 2 {
            continue;
        }
        let name = cols.get(2).filter(|s| !s.is_empty()).unwrap_or(&cols[1]).to_string();
        let (pfx, bits) = match cols[0].split_once('/') {
            Some((p, b)) => (p, b.parse::<u8>().unwrap_or(24)),
            None => (cols[0], 24),
        };
        let hex: String = pfx.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if bits == 24 && hex.len() >= 6 {
            if let Ok(v) = u32::from_str_radix(&hex[..6], 16) {
                short.insert(v, name);
            }
        } else if !(1..=48).contains(&bits) {
            continue; // a MAC has 48 bits; more would break the lookup's shift
        } else if let Ok(v) = u64::from_str_radix(&format!("{hex:0<12}")[..12], 16) {
            long.push((bits, v, name));
        }
    }
    Oui { short, long }
}

fn oui() -> Option<Arc<Oui>> {
    let cell = OUI.get_or_init(|| Mutex::new(None));
    let mut g = cell.lock().unwrap_or_else(|p| p.into_inner());
    if g.is_none() {
        let text = std::fs::read_to_string(oui_file()).ok()?;
        *g = Some(Arc::new(parse_oui(&text)));
    }
    g.clone()
}

/// Downloads the vendor table when it is missing or older than 30 days.
fn refresh_oui() {
    let f = oui_file();
    let fresh = std::fs::metadata(&f).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|e| e < Duration::from_secs(30 * 86400));
    if fresh {
        return;
    }
    let Ok(agent) = crate::intel::agent() else { return };
    match agent.get("https://www.wireshark.org/download/automated/data/manuf").call() {
        Ok(r) => match crate::intel::read_body(r) {
            Ok(t) if t.lines().count() > 1000 => {
                crate::config::write_atomic_in(&crate::config::dir(), "oui.txt", &t);
                if let Some(c) = OUI.get() {
                    *c.lock().unwrap_or_else(|p| p.into_inner()) = None;
                }
            }
            Ok(_) => log("devices: the vendor table looked wrong"),
            Err(e) => log(&format!("devices: vendor table: {e}")),
        },
        Err(e) => log(&format!("devices: vendor table: {e}")),
    }
}

pub fn vendor(mac: &str) -> String {
    if is_random(mac) {
        return String::new();
    }
    let Some(o) = oui() else { return String::new() };
    let hex: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let Ok(v) = u64::from_str_radix(&format!("{hex:0<12}")[..12], 16) else { return String::new() };
    for (bits, p, name) in &o.long {
        let shift = 48 - *bits as u32;
        if v >> shift == p >> shift {
            return name.clone();
        }
    }
    o.short.get(&((v >> 24) as u32)).cloned().unwrap_or_default()
}

// ------------------------------------------------------------------ this PC's networks

/// This PC's IPv4 networks worth scanning: (own address, prefix, own MAC), from the adapters
/// Kestryl shows (virtual switches and filter layers left out).
pub fn local_nets(adapters: &[crate::engine::Adapter]) -> Vec<(Ipv4Addr, u8, String)> {
    let mut v = Vec::new();
    for a in adapters {
        let lname = a.name.to_lowercase();
        if ["vmware", "virtualbox", "hyper-v", "vethernet", "bluetooth", "tailscale", "zerotier", "wintun", "wireguard", "tap-", "vpn"].iter().any(|s| lname.contains(s)) {
            continue;
        }
        for ip in &a.ips {
            let Some((addr, pfx)) = ip.split_once('/') else { continue };
            let (Ok(addr), Ok(pfx)) = (addr.parse::<Ipv4Addr>(), pfx.parse::<u8>()) else { continue };
            if addr.is_loopback() || addr.is_link_local() || !addr.is_private() || !(8..=30).contains(&pfx) {
                continue;
            }
            v.push((addr, pfx, a.mac.to_lowercase().replace('-', ":")));
        }
    }
    v
}

/// The addresses to ask: the whole network up to a /22 (1022 addresses); on bigger networks
/// only the /24 around this PC's address.
pub fn hosts_of(ip: Ipv4Addr, pfx: u8) -> Vec<Ipv4Addr> {
    let pfx = pfx.max(22);
    let mask: u32 = if pfx >= 32 { u32::MAX } else { !(u32::MAX >> pfx) };
    let base = u32::from(ip) & mask;
    let size = 1u32 << (32 - pfx as u32);
    (1..size.saturating_sub(1)).map(|i| Ipv4Addr::from(base + i)).filter(|a| *a != ip).collect()
}

#[cfg(windows)]
pub fn gateway() -> Option<Ipv4Addr> {
    use windows::Win32::NetworkManagement::IpHelper::{GetBestRoute, MIB_IPFORWARDROW};
    let mut row = MIB_IPFORWARDROW::default();
    let dest = u32::from_ne_bytes([8, 8, 8, 8]);
    if unsafe { GetBestRoute(dest, None, &mut row) } != 0 {
        return None;
    }
    let g = Ipv4Addr::from(row.dwForwardNextHop.to_ne_bytes());
    (!g.is_unspecified()).then_some(g)
}

#[cfg(not(windows))]
pub fn gateway() -> Option<Ipv4Addr> {
    None
}

/// Asks one address for its hardware address (blocks up to a few seconds when nobody answers).
#[cfg(windows)]
pub fn arp(ip: Ipv4Addr) -> Option<String> {
    use windows::Win32::NetworkManagement::IpHelper::SendARP;
    let mut mac = [0u8; 8];
    let mut len = 6u32;
    let rc = unsafe { SendARP(u32::from_ne_bytes(ip.octets()), 0, mac.as_mut_ptr() as *mut _, &mut len) };
    (rc == 0 && len == 6 && mac[..6] != [0; 6]).then(|| mac_str(&mac[..6]))
}

#[cfg(not(windows))]
pub fn arp(_ip: Ipv4Addr) -> Option<String> {
    None
}

/// Windows' neighbour (ARP) table: IPv4 address -> hardware address.
#[cfg(windows)]
pub fn neighbors() -> Vec<(Ipv4Addr, String)> {
    use windows::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIpNetTable2, MIB_IPNET_TABLE2};
    use windows::Win32::Networking::WinSock::AF_INET;
    let mut t: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIpNetTable2(AF_INET, &mut t) }.0 != 0 || t.is_null() {
        return Vec::new();
    }
    let mut v = Vec::new();
    unsafe {
        let n = (*t).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), n);
        for r in rows {
            if r.PhysicalAddressLength != 6 {
                continue;
            }
            let mac = &r.PhysicalAddress[..6];
            if mac == [0; 6] || mac == [0xff; 6] || mac[0] & 0x01 != 0 {
                continue; // empty, broadcast or multicast
            }
            // NlnsUnreachable = 1, NlnsIncomplete = 2: not really there.
            if r.State.0 <= 2 {
                continue;
            }
            let ip = Ipv4Addr::from(r.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            if ip.is_multicast() || ip.is_broadcast() || ip.octets()[3] == 255 || ip.is_unspecified() {
                continue;
            }
            v.push((ip, mac_str(mac)));
        }
        FreeMibTable(t as *const _);
    }
    v
}

#[cfg(not(windows))]
pub fn neighbors() -> Vec<(Ipv4Addr, String)> {
    Vec::new()
}

/// The name DNS has for an address (often the device name your router handed out).
#[cfg(windows)]
pub fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    use windows::Win32::Networking::WinSock::{socklen_t, GetNameInfoW, AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR, SOCKADDR_IN};
    let sa = SOCKADDR_IN { sin_family: AF_INET, sin_port: 0, sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(ip.octets()) } }, sin_zero: [0; 8] };
    let mut buf = [0u16; 1025];
    const NI_NAMEREQD: i32 = 4;
    let rc = unsafe { GetNameInfoW(&sa as *const SOCKADDR_IN as *const SOCKADDR, socklen_t(std::mem::size_of::<SOCKADDR_IN>() as i32), Some(&mut buf), None, NI_NAMEREQD) };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    let n = String::from_utf16_lossy(&buf[..end]);
    (!n.is_empty() && n.parse::<Ipv4Addr>().is_err()).then_some(n)
}

#[cfg(not(windows))]
pub fn reverse_dns(_ip: Ipv4Addr) -> Option<String> {
    None
}

// ------------------------------------------------------------------ NetBIOS names

/// Node-status request ("who are you?") for UDP 137.
fn nbstat_query(id: u16) -> Vec<u8> {
    let mut q = vec![(id >> 8) as u8, id as u8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20];
    q.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    q.extend_from_slice(&[0, 0, 0x21, 0, 1]);
    q
}

/// (computer name, workgroup) from a node-status answer.
pub fn parse_nbstat(b: &[u8]) -> Option<(String, String)> {
    let n = *b.get(56)? as usize;
    let (mut name, mut group) = (String::new(), String::new());
    for i in 0..n {
        let e = b.get(57 + i * 18..57 + i * 18 + 18)?;
        let label = String::from_utf8_lossy(&e[..15]).trim().to_string();
        let suffix = e[15];
        let is_group = e[16] & 0x80 != 0;
        if suffix == 0 && !is_group && name.is_empty() && !label.is_empty() {
            name = label;
        } else if suffix == 0 && is_group && group.is_empty() {
            group = label;
        }
    }
    (!name.is_empty()).then_some((name, group))
}

fn netbios(local: Ipv4Addr, ips: &[Ipv4Addr]) -> HashMap<Ipv4Addr, (String, String)> {
    let mut out = HashMap::new();
    let Ok(s) = UdpSocket::bind(SocketAddrV4::new(local, 0)) else { return out };
    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
    for (i, ip) in ips.iter().enumerate() {
        let _ = s.send_to(&nbstat_query(0x4b00 | (i as u16 & 0xff)), SocketAddrV4::new(*ip, 137));
    }
    let until = Instant::now() + Duration::from_millis(1800);
    let mut buf = [0u8; 1500];
    while Instant::now() < until {
        if let Ok((n, from)) = s.recv_from(&mut buf) {
            if let (std::net::SocketAddr::V4(f), Some(r)) = (from, parse_nbstat(&buf[..n])) {
                out.insert(*f.ip(), r);
            }
        }
    }
    out
}

// ------------------------------------------------------------------ mDNS / Bonjour

/// One DNS message with these questions (unicast answers requested).
fn dns_query(id: u16, qs: &[(&str, u16)]) -> Vec<u8> {
    let mut m = vec![(id >> 8) as u8, id as u8, 0, 0, 0, qs.len() as u8, 0, 0, 0, 0, 0, 0];
    for (name, t) in qs {
        for label in name.trim_end_matches('.').split('.') {
            m.push(label.len().min(63) as u8);
            m.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
        }
        m.push(0);
        m.extend_from_slice(&t.to_be_bytes());
        m.extend_from_slice(&[0x80, 0x01]); // class IN, unicast response wanted
    }
    m
}

#[derive(Debug, Clone)]
pub enum RData {
    A(Ipv4Addr),
    Ptr(String),
    Srv(String),
    Txt(Vec<String>),
    Other,
}

fn read_name(b: &[u8], mut i: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    let mut hops = 0;
    loop {
        let len = *b.get(i)? as usize;
        if len == 0 {
            i += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            let p = ((len & 0x3F) << 8) | *b.get(i + 1)? as usize;
            if end.is_none() {
                end = Some(i + 2);
            }
            hops += 1;
            if hops > 20 {
                return None;
            }
            i = p;
            continue;
        }
        labels.push(String::from_utf8_lossy(b.get(i + 1..i + 1 + len)?).into_owned());
        i += 1 + len;
    }
    Some((labels.join("."), end.unwrap_or(i)))
}

/// Every record in a DNS answer: (name, data).
pub fn parse_dns(b: &[u8]) -> Vec<(String, RData)> {
    let mut out = Vec::new();
    if b.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([b[4], b[5]]) as usize;
    // Added as usize: three u16 counts can overflow a u16 (a made-up packet from the network).
    let rr = u16::from_be_bytes([b[6], b[7]]) as usize + u16::from_be_bytes([b[8], b[9]]) as usize + u16::from_be_bytes([b[10], b[11]]) as usize;
    let mut i = 12;
    for _ in 0..qd {
        let Some((_, j)) = read_name(b, i) else { return out };
        i = j + 4;
    }
    for _ in 0..rr {
        let Some((name, j)) = read_name(b, i) else { return out };
        let Some(h) = b.get(j..j + 10) else { return out };
        let t = u16::from_be_bytes([h[0], h[1]]);
        let len = u16::from_be_bytes([h[8], h[9]]) as usize;
        let start = j + 10;
        let Some(rd) = b.get(start..start + len) else { return out };
        let data = match t {
            1 if len == 4 => RData::A(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3])),
            12 => read_name(b, start).map(|(n, _)| RData::Ptr(n)).unwrap_or(RData::Other),
            33 if len > 6 => read_name(b, start + 6).map(|(n, _)| RData::Srv(n)).unwrap_or(RData::Other),
            16 => {
                let mut v = Vec::new();
                let mut k = 0;
                while k < rd.len() {
                    let l = rd[k] as usize;
                    if let Some(s) = rd.get(k + 1..k + 1 + l) {
                        v.push(String::from_utf8_lossy(s).into_owned());
                    }
                    k += 1 + l;
                }
                RData::Txt(v)
            }
            _ => RData::Other,
        };
        out.push((name, data));
        i = start + len;
    }
    out
}

/// Bonjour service types and what they say about a device.
const SERVICES: &[(&str, &str, &str)] = &[
    ("_googlecast._tcp.local", "Chromecast / Google Cast", "tv"),
    ("_airplay._tcp.local", "AirPlay", "tv"),
    ("_raop._tcp.local", "AirPlay speaker", "speaker"),
    ("_spotify-connect._tcp.local", "Spotify Connect", "speaker"),
    ("_sonos._tcp.local", "Sonos", "speaker"),
    ("_ipp._tcp.local", "Printer", "printer"),
    ("_ipps._tcp.local", "Printer", "printer"),
    ("_printer._tcp.local", "Printer", "printer"),
    ("_pdl-datastream._tcp.local", "Printer", "printer"),
    ("_uscan._tcp.local", "Scanner", "printer"),
    ("_scanner._tcp.local", "Scanner", "printer"),
    ("_smb._tcp.local", "File sharing", "nas"),
    ("_afpovertcp._tcp.local", "File sharing (Apple)", "nas"),
    ("_device-info._tcp.local", "", ""),
    ("_companion-link._tcp.local", "Apple device", "phone"),
    ("_apple-mobdev2._tcp.local", "iPhone / iPad", "phone"),
    ("_hap._tcp.local", "HomeKit", "iot"),
    ("_hap._udp.local", "HomeKit", "iot"),
    ("_matter._tcp.local", "Matter smart home", "iot"),
    ("_amzn-wplay._tcp.local", "Amazon Fire TV", "tv"),
    ("_androidtvremote2._tcp.local", "Android TV", "tv"),
    ("_nvstream._tcp.local", "NVIDIA Shield / GameStream", "tv"),
    ("_workstation._tcp.local", "Computer", "pc"),
    ("_ssh._tcp.local", "SSH", ""),
    ("_rfb._tcp.local", "Screen sharing (VNC)", ""),
    ("_http._tcp.local", "Web page", ""),
    ("_esphomelib._tcp.local", "ESPHome", "iot"),
    ("_home-assistant._tcp.local", "Home Assistant", "iot"),
    ("_philipshue._tcp.local", "Philips Hue", "iot"),
    ("_hue._tcp.local", "Philips Hue", "iot"),
];

#[derive(Default, Debug)]
pub struct Mdns {
    pub hosts: HashMap<Ipv4Addr, Vec<String>>,
    pub services: HashMap<Ipv4Addr, Vec<String>>,
    pub friendly: HashMap<Ipv4Addr, String>,
    pub model: HashMap<Ipv4Addr, String>,
    pub kinds: HashMap<Ipv4Addr, String>,
}

/// Folds the records of all answers into per-address names, services and models.
pub fn fold_mdns(records: &[(String, RData)]) -> Mdns {
    let mut a: HashMap<String, Vec<Ipv4Addr>> = HashMap::new();
    let mut srv: HashMap<String, String> = HashMap::new();
    let mut ptr: Vec<(String, String)> = Vec::new();
    let mut txt: HashMap<String, Vec<String>> = HashMap::new();
    for (name, d) in records {
        let n = name.to_lowercase();
        match d {
            RData::A(ip) => a.entry(n).or_default().push(*ip),
            RData::Srv(t) => {
                srv.insert(n, t.to_lowercase());
            }
            RData::Ptr(p) => ptr.push((n, p.clone())),
            RData::Txt(v) => {
                txt.insert(n, v.clone());
            }
            RData::Other => {}
        }
    }
    let mut m = Mdns::default();
    for (host, ips) in &a {
        for ip in ips {
            let pretty = host.trim_end_matches(".local").to_string();
            let e = m.hosts.entry(*ip).or_default();
            if !e.contains(&pretty) {
                e.push(pretty);
            }
        }
    }
    // Reverse lookups answered over mDNS: "4.1.168.192.in-addr.arpa" -> "macbook.local".
    for (n, p) in &ptr {
        if let Some(rev) = n.strip_suffix(".in-addr.arpa") {
            let o: Vec<u8> = rev.split('.').rev().filter_map(|x| x.parse().ok()).collect();
            if o.len() == 4 {
                let ip = Ipv4Addr::new(o[0], o[1], o[2], o[3]);
                let pretty = p.trim_end_matches('.').trim_end_matches(".local").to_string();
                let e = m.hosts.entry(ip).or_default();
                if !e.contains(&pretty) {
                    e.push(pretty);
                }
            }
        }
    }
    for (stype, inst) in &ptr {
        let Some(&(_, label, kind)) = SERVICES.iter().find(|s| s.0 == stype.as_str()) else { continue };
        let il = inst.to_lowercase();
        let Some(target) = srv.get(&il) else { continue };
        let Some(ips) = a.get(target) else { continue };
        let instance = inst.split("._").next().unwrap_or("").to_string();
        let kv: HashMap<String, String> = txt
            .get(&il)
            .into_iter()
            .flatten()
            .filter_map(|s| s.split_once('=').map(|(k, v)| (k.to_lowercase(), v.to_string())))
            .collect();
        for ip in ips {
            if !label.is_empty() {
                let e = m.services.entry(*ip).or_default();
                if !e.iter().any(|x| x == label) {
                    e.push(label.to_string());
                }
            }
            if !kind.is_empty() {
                m.kinds.entry(*ip).or_insert_with(|| kind.to_string());
            }
            // Google Cast: fn = room name, md = model. AirPlay: model. Printers: ty = make and model.
            let friendly = kv.get("fn").cloned().filter(|s| !s.is_empty()).unwrap_or_else(|| instance.clone());
            if !friendly.is_empty() && !friendly.contains('@') {
                m.friendly.entry(*ip).or_insert(friendly);
            }
            if let Some(md) = kv.get("md").or(kv.get("ty")).or(kv.get("model")).or(kv.get("am")).filter(|s| !s.is_empty()) {
                m.model.entry(*ip).or_insert_with(|| md.clone());
            }
        }
    }
    m
}

fn mdns(local: Ipv4Addr, ips: &[Ipv4Addr]) -> Mdns {
    let Ok(s) = UdpSocket::bind(SocketAddrV4::new(local, 0)) else { return Mdns::default() };
    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = s.set_multicast_ttl_v4(255);
    let group = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353);
    let types: Vec<(&str, u16)> = SERVICES.iter().map(|x| (x.0, 12u16)).collect();
    for chunk in types.chunks(10) {
        let _ = s.send_to(&dns_query(0, chunk), group);
    }
    for chunk in ips.chunks(12) {
        let names: Vec<String> = chunk.iter().map(|ip| { let o = ip.octets(); format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]) }).collect();
        let qs: Vec<(&str, u16)> = names.iter().map(|n| (n.as_str(), 12u16)).collect();
        let _ = s.send_to(&dns_query(0, &qs), group);
    }
    let until = Instant::now() + Duration::from_millis(2500);
    let mut recs = Vec::new();
    let mut buf = [0u8; 9000];
    while Instant::now() < until {
        if let Ok((n, _)) = s.recv_from(&mut buf) {
            recs.extend(parse_dns(&buf[..n]));
        }
    }
    fold_mdns(&recs)
}

// ------------------------------------------------------------------ UPnP / SSDP

#[derive(Default, Debug, Clone)]
pub struct Upnp {
    pub friendly: String,
    pub maker: String,
    pub model: String,
    pub dtype: String,
    pub server: String,
}

fn tag(xml: &str, t: &str) -> String {
    let open = format!("<{t}>");
    xml.find(&open)
        .and_then(|i| xml[i + open.len()..].find(&format!("</{t}>")).map(|j| xml[i + open.len()..i + open.len() + j].trim().to_string()))
        .map(|s| s.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'"))
        .unwrap_or_default()
}

pub fn parse_upnp_xml(xml: &str) -> Upnp {
    Upnp { friendly: tag(xml, "friendlyName"), maker: tag(xml, "manufacturer"), model: [tag(xml, "modelName"), tag(xml, "modelNumber")].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" "), dtype: tag(xml, "deviceType"), server: String::new() }
}

fn ssdp(local: Ipv4Addr) -> HashMap<Ipv4Addr, Upnp> {
    let mut out: HashMap<Ipv4Addr, Upnp> = HashMap::new();
    let Ok(s) = UdpSocket::bind(SocketAddrV4::new(local, 0)) else { return out };
    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = s.set_multicast_ttl_v4(2);
    let msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";
    let group = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
    for _ in 0..2 {
        let _ = s.send_to(msg.as_bytes(), group);
    }
    let mut locs: HashMap<Ipv4Addr, (String, String)> = HashMap::new();
    let until = Instant::now() + Duration::from_millis(2600);
    let mut buf = [0u8; 4096];
    while Instant::now() < until {
        if let Ok((n, std::net::SocketAddr::V4(from))) = s.recv_from(&mut buf) {
            let text = String::from_utf8_lossy(&buf[..n]);
            let mut loc = String::new();
            let mut server = String::new();
            for l in text.lines() {
                if let Some((k, v)) = l.split_once(':') {
                    match k.trim().to_ascii_lowercase().as_str() {
                        "location" => loc = v.trim().to_string(),
                        "server" => server = v.trim().to_string(),
                        _ => {}
                    }
                }
            }
            let e = locs.entry(*from.ip()).or_default();
            if e.0.is_empty() && !loc.is_empty() {
                e.0 = loc;
            }
            if e.1.is_empty() {
                e.1 = server;
            }
        }
    }
    // Descriptions only from the device that answered, over plain http on the local network.
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(3)).build();
    let results: Arc<Mutex<HashMap<Ipv4Addr, Upnp>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut hs = Vec::new();
    for (ip, (loc, server)) in locs {
        let agent = agent.clone();
        let results = results.clone();
        hs.push(std::thread::spawn(move || {
            let mut u = Upnp { server, ..Default::default() };
            let same_host = loc.strip_prefix("http://").and_then(|r| r.split(['/', ':']).next()).is_some_and(|h| h == ip.to_string());
            if same_host {
                if let Ok(r) = agent.get(&loc).call() {
                    use std::io::Read;
                    let mut b = Vec::new();
                    let _ = r.into_reader().take(256 * 1024).read_to_end(&mut b);
                    let x = parse_upnp_xml(&String::from_utf8_lossy(&b));
                    u = Upnp { server: u.server, ..x };
                }
            }
            results.lock().unwrap_or_else(|p| p.into_inner()).insert(ip, u);
        }));
    }
    for h in hs {
        let _ = h.join();
    }
    out.extend(results.lock().unwrap_or_else(|p| p.into_inner()).drain());
    out
}

// ------------------------------------------------------------------ putting it together

/// What a device probably is, from everything known about it.
pub fn guess_kind(d: &Device, upnp_type: &str) -> String {
    if d.gateway {
        return "router".into();
    }
    if d.me {
        return "pc".into();
    }
    if !d.kind.is_empty() {
        return d.kind.clone();
    }
    let t = upnp_type.to_lowercase();
    if t.contains("internetgatewaydevice") || t.contains("wanconnection") {
        return "router".into();
    }
    if t.contains("mediarenderer") {
        return "tv".into();
    }
    if t.contains("mediaserver") {
        return "nas".into();
    }
    let all = format!("{} {} {}", d.vendor, d.model, d.names.join(" ")).to_lowercase();
    let names = d.names.join(" ").to_lowercase();
    let has = |ws: &[&str]| ws.iter().any(|w| all.contains(w));
    let named = |ws: &[&str]| ws.iter().any(|w| names.contains(w));
    if has(&["iphone", "android", "galaxy", "pixel", "redmi", "oneplus", "huawei p", "phone"]) {
        return "phone".into();
    }
    if has(&["ipad", "tablet", "kindle"]) {
        return "tablet".into();
    }
    if has(&["macbook", "imac", "mac mini", "mac-mini", "macmini"]) {
        return "mac".into();
    }
    if has(&["playstation", "xbox", "nintendo", "steam deck"]) {
        return "console".into();
    }
    if has(&["printer", "laserjet", "officejet", "deskjet", "epson", "brother", "canon", "kyocera", "ricoh", "xerox", "lexmark"]) {
        return "printer".into();
    }
    if has(&["synology", "qnap", "western digital", "nas", "truenas", "unraid"]) {
        return "nas".into();
    }
    if has(&["camera", "hikvision", "dahua", "reolink", "wyze", "ring ", "arlo", "eufy"]) {
        return "camera".into();
    }
    if has(&["tv", "roku", "chromecast", "bravia", "fire tv", "shield", "vizio", "hisense", "tcl"]) {
        return "tv".into();
    }
    if has(&["sonos", "echo", "homepod", "bose", "speaker", "nest audio", "nest mini"]) {
        return "speaker".into();
    }
    // A Windows (or Samba) computer name: a computer, whoever made the network card.
    if !d.workgroup.is_empty() || named(&["desktop-", "laptop-", "-pc", "win-", "-server", "server-", "workstation"]) {
        return "pc".into();
    }
    if has(&["espressif", "tuya", "shelly", "sonoff", "philips lighting", "signify", "nest", "ecobee", "smartthings", "xiaomi", "aqara", "broadlink", "tp-link smart"]) {
        return "iot".into();
    }
    if has(&["ubiquiti", "tp-link", "netgear", "asus", "mikrotik", "cisco", "aruba", "d-link", "zyxel", "linksys", "eero", "fritz", "avm", "huawei tech", "buffalo"]) {
        return "network".into();
    }
    if has(&["intel", "realtek", "dell", "lenovo", "hewlett", "hp inc", "micro-star", "gigabyte", "asrock", "raspberry", "desktop-", "laptop-", "-pc"]) {
        return "pc".into();
    }
    if d.random_mac {
        return "phone".into(); // phones and tablets use private addresses per Wi-Fi network
    }
    String::new()
}

fn push_name(d: &mut Device, n: &str) {
    let n = n.trim().trim_end_matches('.');
    if n.is_empty() || n.parse::<Ipv4Addr>().is_ok() {
        return;
    }
    if !d.names.iter().any(|x| x.eq_ignore_ascii_case(n)) {
        d.names.push(n.to_string());
    }
}

/// One full scan of this PC's network(s). Returns the devices found and the network key.
pub fn scan(nets: &[(Ipv4Addr, u8, String)], stage: &dyn Fn(&str)) -> Result<(String, String, String, Vec<Device>), String> {
    let Some(&(local, pfx, ref my_mac)) = nets.first() else {
        return Err("This PC is not connected to a local network (Wi-Fi or cable) right now.".into());
    };
    std::thread::spawn(refresh_oui);
    let gw = gateway().filter(|g| hosts_of(local, pfx).contains(g) || *g == local);
    let targets = hosts_of(local, pfx);
    stage(&format!("Asking {} addresses who is there…", targets.len()));
    let found: Arc<Mutex<HashMap<Ipv4Addr, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let next = Arc::new(AtomicUsize::new(0));
    let targets = Arc::new(targets);
    let mut hs = Vec::new();
    for _ in 0..128 {
        let (found, next, targets) = (found.clone(), next.clone(), targets.clone());
        hs.push(std::thread::spawn(move || loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(ip) = targets.get(i) else { break };
            if let Some(mac) = arp(*ip) {
                found.lock().unwrap_or_else(|p| p.into_inner()).insert(*ip, mac);
            }
        }));
    }
    for h in hs {
        let _ = h.join();
    }
    let mut found = std::mem::take(&mut *found.lock().unwrap_or_else(|p| p.into_inner()));
    // Neighbours Windows knows that did not answer just now (sleeping phones) on this network.
    for (ip, mac) in neighbors() {
        if targets.contains(&ip) {
            found.entry(ip).or_insert(mac);
        }
    }
    let ips: Vec<Ipv4Addr> = found.keys().copied().collect();
    stage(&format!("{} devices answered. Asking them for their names…", ips.len()));
    let ips2 = ips.clone();
    let nb = std::thread::spawn(move || netbios(local, &ips2));
    let ips3 = ips.clone();
    let md = std::thread::spawn(move || mdns(local, &ips3));
    let up = std::thread::spawn(move || ssdp(local));
    // Reverse DNS: all at once, and no waiting for the slow ones (an address without a name can
    // take Windows several seconds to give up on).
    let (rtx, rrx) = std::sync::mpsc::channel::<(Ipv4Addr, Option<String>)>();
    for ip in ips.iter().copied() {
        let rtx = rtx.clone();
        std::thread::spawn(move || {
            let _ = rtx.send((ip, reverse_dns(ip)));
        });
    }
    drop(rtx);
    let mut rdns: HashMap<Ipv4Addr, String> = HashMap::new();
    let deadline = Instant::now() + Duration::from_millis(3500);
    let mut answered = 0;
    while answered < ips.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        match rrx.recv_timeout(left) {
            Ok((ip, name)) => {
                answered += 1;
                if let Some(n) = name {
                    rdns.insert(ip, n);
                }
            }
            Err(_) => break,
        }
    }
    let nb = nb.join().unwrap_or_default();
    let md = md.join().unwrap_or_default();
    let up = up.join().unwrap_or_default();
    stage("Putting it together…");
    let now = now_ms();
    let mut devs = Vec::new();
    let mut all_ips: Vec<Ipv4Addr> = ips.clone();
    all_ips.push(local);
    for ip in all_ips {
        let me = ip == local;
        let mac = if me { my_mac.clone() } else { found.get(&ip).cloned().unwrap_or_default() };
        let mut d = Device { mac: mac.clone(), ip: ip.to_string(), me, gateway: Some(ip) == gw, random_mac: is_random(&mac), first: now, last: now, ..Default::default() };
        if me {
            push_name(&mut d, &std::env::var("COMPUTERNAME").unwrap_or_default());
        }
        if let Some(f) = md.friendly.get(&ip) {
            push_name(&mut d, f);
        }
        let u = up.get(&ip).cloned().unwrap_or_default();
        push_name(&mut d, &u.friendly);
        if let Some((n, g)) = nb.get(&ip) {
            push_name(&mut d, n);
            d.workgroup = g.clone();
        }
        for h in md.hosts.get(&ip).into_iter().flatten() {
            push_name(&mut d, h);
        }
        if let Some(n) = rdns.get(&ip) {
            let short = n.split('.').next().unwrap_or(n);
            push_name(&mut d, if n.ends_with(".lan") || n.ends_with(".home") || n.ends_with(".local") || n.ends_with(".localdomain") || n.ends_with(".fritz.box") { short } else { n });
        }
        d.vendor = if !u.maker.is_empty() { u.maker.clone() } else { vendor(&mac) };
        if d.vendor.is_empty() && !u.maker.is_empty() {
            d.vendor = u.maker.clone();
        }
        d.model = md.model.get(&ip).cloned().filter(|s| !s.is_empty()).unwrap_or_else(|| u.model.clone());
        d.services = md.services.get(&ip).cloned().unwrap_or_default();
        if !u.dtype.is_empty() {
            let short = u.dtype.split(':').nth(3).unwrap_or("").to_string();
            let label = match short.as_str() {
                "InternetGatewayDevice" => "Router (UPnP)",
                "MediaRenderer" => "Media player (UPnP)",
                "MediaServer" => "Media server (UPnP)",
                "Basic" | "" => "",
                _ => "UPnP device",
            };
            if !label.is_empty() && !d.services.iter().any(|x| x == label) {
                d.services.push(label.to_string());
            }
        }
        d.kind = md.kinds.get(&ip).cloned().unwrap_or_default();
        d.kind = guess_kind(&d, &u.dtype);
        devs.push(d);
    }
    devs.sort_by_key(|d| d.ip.parse::<Ipv4Addr>().map(u32::from).unwrap_or(0));
    let gw_mac = gw.and_then(|g| found.get(&g).cloned()).unwrap_or_default();
    let mask: u32 = !(u32::MAX >> pfx.max(1));
    let subnet = format!("{}/{}", Ipv4Addr::from(u32::from(local) & mask), pfx);
    let key = if gw_mac.is_empty() { subnet.clone() } else { gw_mac };
    Ok((key, subnet, gw.map(|g| g.to_string()).unwrap_or_default(), devs))
}

/// Merges a scan into the saved list. Returns the devices seen for the first time (only after
/// the network's first scan, which learns quietly).
pub fn merge(key: &str, subnet: &str, gw: &str, devs: Vec<Device>, now: u64) -> Vec<Device> {
    with(|st| {
        st.current = key.to_string();
        let i = match st.store.networks.iter().position(|n| n.key == key) {
            Some(i) => i,
            None => {
                st.store.networks.push(Network { key: key.into(), subnet: subnet.into(), gateway: gw.into(), ..Default::default() });
                st.store.networks.len() - 1
            }
        };
        let net = &mut st.store.networks[i];
        let learning = net.first_scan == 0;
        let mut new = Vec::new();
        for mut d in devs {
            let k = if d.mac.is_empty() { d.ip.clone() } else { d.mac.clone() };
            match net.devices.iter_mut().find(|x| (if x.mac.is_empty() { &x.ip } else { &x.mac }) == &k) {
                Some(old) => {
                    d.first = old.first;
                    d.custom = old.custom.clone();
                    // Names learnt before stay (a device that slept through this scan's queries).
                    for n in old.names.clone() {
                        push_name(&mut d, &n);
                    }
                    if d.vendor.is_empty() {
                        d.vendor = old.vendor.clone();
                    }
                    if d.model.is_empty() {
                        d.model = old.model.clone();
                    }
                    if d.kind.is_empty() {
                        d.kind = old.kind.clone();
                    }
                    *old = d;
                }
                None => {
                    if !learning && !d.me {
                        new.push(d.clone());
                    }
                    net.devices.push(d);
                }
            }
        }
        if learning {
            net.first_scan = now;
        }
        net.last_scan = now;
        net.subnet = subnet.into();
        net.gateway = gw.into();
        cap(&mut net.devices);
        save(&st.store);
        new
    })
}

#[cfg(not(demo))]
pub fn simulate(_now: u64) {}

/// The --simulate demo's network: made-up devices (documentation addresses and hardware
/// addresses, nothing from this PC's real network), one of them new since the first scan.
/// Debug builds and --features demo only.
#[cfg(demo)]
pub fn simulate(now: u64) {
    const DAY: u64 = 24 * 3600_000;
    let dev = |mac: &str, ip: &str, names: &[&str], vendor: &str, model: &str, kind: &str, services: &[&str]| Device {
        mac: mac.into(),
        ip: ip.into(),
        names: names.iter().map(|n| n.to_string()).collect(),
        vendor: vendor.into(),
        model: model.into(),
        kind: kind.into(),
        services: services.iter().map(|n| n.to_string()).collect(),
        first: now - 40 * DAY,
        last: now,
        ..Default::default()
    };
    let mut devs = vec![
        Device { gateway: true, ..dev("02:00:5e:10:00:01", "192.168.1.1", &["Home router"], "TP-Link", "Archer AX55", "router", &["Web admin", "UPnP"]) },
        Device { me: true, ..dev("02:00:5e:10:00:0a", "192.168.1.10", &["DESKTOP-KESTRYL"], "Intel", "", "pc", &["File sharing"]) },
        dev("02:00:5e:10:00:14", "192.168.1.20", &["Living Room TV"], "Samsung", "QE55Q80", "tv", &["AirPlay", "DLNA"]),
        dev("02:00:5e:10:00:15", "192.168.1.21", &["Kitchen speaker"], "Google", "Nest Mini", "speaker", &["Chromecast"]),
        dev("02:00:5e:10:00:1e", "192.168.1.30", &["OFFICE-PRINTER"], "HP", "LaserJet M234", "printer", &["Printer", "Scanner"]),
        dev("02:00:5e:10:00:28", "192.168.1.40", &["NAS-01"], "Synology", "DS224+", "nas", &["File sharing", "Web admin"]),
        Device { random_mac: true, ..dev("0a:00:5e:10:00:32", "192.168.1.50", &["Alex's iPhone"], "", "iPhone", "phone", &[]) },
        Device { random_mac: true, ..dev("0e:00:5e:10:00:33", "192.168.1.51", &["Galaxy Tab"], "", "", "tablet", &[]) },
        dev("02:00:5e:10:00:3c", "192.168.1.60", &["Doorbell camera"], "Ring", "Video Doorbell", "camera", &[]),
        dev("02:00:5e:10:00:46", "192.168.1.70", &["PlayStation 5"], "Sony", "PS5", "console", &["UPnP"]),
    ];
    let newcomer = dev("02:00:5e:10:00:50", "192.168.1.80", &["ESP_3A7F21"], "Espressif", "", "iot", &[]);
    merge("demo", "192.168.1.0/24", "192.168.1.1", devs.clone(), now - 40 * DAY);
    devs.push(Device { first: now - 2 * 3600_000, ..newcomer });
    merge("demo", "192.168.1.0/24", "192.168.1.1", devs, now);
}

/// A cheap look without sending anything: Windows' neighbour table on the current network.
/// Returns devices seen for the first time on a network that was scanned before.
pub fn passive(nets: &[(Ipv4Addr, u8, String)], now: u64) -> Vec<Device> {
    let Some(&(local, pfx, _)) = nets.first() else { return Vec::new() };
    let hosts: HashSet<Ipv4Addr> = hosts_of(local, pfx).into_iter().collect();
    let gw = gateway();
    let table = neighbors();
    let gw_mac = gw.and_then(|g| table.iter().find(|(ip, _)| *ip == g).map(|(_, m)| m.clone()));
    let mask: u32 = !(u32::MAX >> pfx.max(1));
    let subnet = format!("{}/{}", Ipv4Addr::from(u32::from(local) & mask), pfx);
    let key = gw_mac.unwrap_or(subnet);
    with(|st| {
        st.current = key.clone();
        let Some(net) = st.store.networks.iter_mut().find(|n| n.key == key) else { return Vec::new() };
        if net.first_scan == 0 {
            return Vec::new();
        }
        let mut new = Vec::new();
        let mut changed = false;
        for (ip, mac) in table.into_iter().filter(|(ip, _)| hosts.contains(ip)) {
            match net.devices.iter_mut().find(|d| d.mac == mac) {
                Some(d) => {
                    if d.last + 60_000 < now || d.ip != ip.to_string() {
                        d.last = now;
                        d.ip = ip.to_string();
                        changed = true;
                    }
                }
                None => {
                    let mut d = Device { mac: mac.clone(), ip: ip.to_string(), random_mac: is_random(&mac), vendor: vendor(&mac), first: now, last: now, ..Default::default() };
                    d.kind = guess_kind(&d, "");
                    new.push(d.clone());
                    net.devices.push(d);
                    changed = true;
                }
            }
        }
        if changed {
            cap(&mut net.devices);
            save(&st.store);
        }
        new
    })
}

const MAX_DEVICES: usize = 2000;

/// At most `MAX_DEVICES` per network: the ones seen longest ago go (ones you named last). Cutting
/// the end of the list dropped the newest, so each one was "new" again at every scan.
fn cap(devs: &mut Vec<Device>) {
    let excess = devs.len().saturating_sub(MAX_DEVICES);
    if excess == 0 {
        return;
    }
    let mut order: Vec<(bool, u64, usize)> = devs.iter().enumerate().map(|(i, d)| (!d.custom.is_empty(), d.last, i)).collect();
    order.sort_unstable();
    let gone: HashSet<usize> = order.iter().take(excess).map(|x| x.2).collect();
    let mut i = 0;
    devs.retain(|_| {
        i += 1;
        !gone.contains(&(i - 1))
    });
}

pub fn set_stage(s: &str) {
    with(|st| st.stage = s.to_string());
}

/// Starts a scan unless one is running. `done` gets the devices seen for the first time.
pub fn begin() -> bool {
    with(|st| {
        if st.scanning {
            return false;
        }
        st.scanning = true;
        st.err.clear();
        st.stage = "Starting…".into();
        true
    })
}

pub fn finish(err: Option<String>) {
    with(|st| {
        st.scanning = false;
        st.stage.clear();
        st.err = err.unwrap_or_default();
    });
}

pub fn rename(mac: &str, name: &str) -> Result<(), String> {
    with(|st| {
        let mut hit = false;
        for n in st.store.networks.iter_mut() {
            for d in n.devices.iter_mut().filter(|d| d.mac == mac || (d.mac.is_empty() && d.ip == mac)) {
                d.custom = name.trim().chars().take(60).collect();
                hit = true;
            }
        }
        if hit {
            save(&st.store);
            Ok(())
        } else {
            Err("That device is no longer in the list.".into())
        }
    })
}

pub fn forget(mac: &str) {
    with(|st| {
        for n in st.store.networks.iter_mut() {
            n.devices.retain(|d| !(d.mac == mac || (d.mac.is_empty() && d.ip == mac)));
        }
        save(&st.store);
    });
}

/// The Devices page.
pub fn view(now: u64) -> Value {
    with(|st| {
        let net = st.store.networks.iter().find(|n| n.key == st.current).or_else(|| st.store.networks.iter().max_by_key(|n| n.last_scan));
        let devices: Vec<Value> = net
            .map(|n| {
                n.devices
                    .iter()
                    .map(|d| {
                        let mut v = serde_json::to_value(d).unwrap_or(Value::Null);
                        v["online"] = json!(d.me || d.last + 10 * 60_000 > now || d.last >= n.last_scan);
                        v["new"] = json!(n.first_scan > 0 && d.first > n.first_scan && d.first + 24 * 3600_000 > now);
                        v
                    })
                    .collect()
            })
            .unwrap_or_default();
        json!({ "scanning": st.scanning, "stage": st.stage, "err": st.err, "devices": devices,
                "network": net.map(|n| json!({ "key": n.key, "subnet": n.subnet, "gateway": n.gateway, "first_scan": n.first_scan, "last_scan": n.last_scan })),
                "networks": st.store.networks.len(), "vendors": oui().is_some() })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_list_drops_the_devices_seen_longest_ago() {
        let d = |mac: &str, last: u64, custom: &str| Device { mac: mac.into(), last, custom: custom.into(), ..Default::default() };
        let mut v: Vec<Device> = (0..MAX_DEVICES).map(|i| d(&format!("m{i}"), 100 + i as u64, "")).collect();
        v[0].custom = "My TV".into(); // seen longest ago, but named
        v.push(d("new", 10_000, ""));
        cap(&mut v);
        assert_eq!(v.len(), MAX_DEVICES);
        assert!(v.iter().any(|x| x.mac == "new"), "the newest stays");
        assert!(v.iter().any(|x| x.mac == "m0"), "a named one stays");
        assert!(!v.iter().any(|x| x.mac == "m1"), "the oldest unnamed one goes");
    }

    /// Run by hand (no administrator needed): scans this PC's network and prints what it found.
    #[test]
    #[ignore]
    fn live_scan() {
        let mut nets = Vec::new();
        let sys = sysinfo::Networks::new_with_refreshed_list();
        for (name, d) in sys.list() {
            let a = crate::engine::Adapter { name: name.clone(), mac: d.mac_address().to_string(), ips: d.ip_networks().iter().map(|i| format!("{}/{}", i.addr, i.prefix)).collect(), ..Default::default() };
            nets.extend(local_nets(&[a]));
        }
        println!("networks: {nets:?}  gateway: {:?}", gateway());
        refresh_oui();
        let t = std::time::Instant::now();
        let (key, subnet, gw, devs) = scan(&nets, &|s| println!("  .. {s}")).unwrap();
        println!("network {key} {subnet} gw {gw}: {} devices in {:?}", devs.len(), t.elapsed());
        for d in &devs {
            println!("  {:15} {:17} {:10} {:28} | {} | {} | {}", d.ip, d.mac, d.kind, d.names.join(", "), d.vendor, d.model, d.services.join(", "));
        }
        assert!(!devs.is_empty());
    }

    #[test]
    fn address_ranges() {
        let h = hosts_of(Ipv4Addr::new(192, 168, 1, 23), 24);
        assert_eq!(h.len(), 253);
        assert!(h.contains(&Ipv4Addr::new(192, 168, 1, 1)) && !h.contains(&Ipv4Addr::new(192, 168, 1, 23)) && !h.contains(&Ipv4Addr::new(192, 168, 1, 255)));
        assert_eq!(hosts_of(Ipv4Addr::new(10, 0, 5, 9), 8).len(), 1021, "big networks: the /22 around this PC");
        assert!(is_random("da:a1:19:00:00:01") && !is_random("00:1b:c5:00:00:01"));
    }

    #[test]
    fn vendor_table() {
        let o = parse_oui("# c\n00:1B:C5\tConverging\tConverging Systems Inc.\n00:1B:C5:00:00/36\tAbc\tAbc Ltd\nFC:FB:FB\tCisco\n");
        assert_eq!(o.short.get(&0x001BC5).map(String::as_str), Some("Converging Systems Inc."));
        assert_eq!(o.short.get(&0xFCFBFB).map(String::as_str), Some("Cisco"));
        assert_eq!(o.long.len(), 1);
    }

    #[test]
    fn netbios_answer() {
        let mut b = vec![0u8; 56];
        b.push(2);
        let mut e1 = b"NAS-01         ".to_vec();
        e1.extend_from_slice(&[0x00, 0x04, 0x00]);
        let mut e2 = b"WORKGROUP      ".to_vec();
        e2.extend_from_slice(&[0x00, 0x84, 0x00]);
        b.extend(e1);
        b.extend(e2);
        assert_eq!(parse_nbstat(&b), Some(("NAS-01".into(), "WORKGROUP".into())));
        assert_eq!(nbstat_query(1).len(), 50);
    }

    #[test]
    fn mdns_answers_fold_into_devices() {
        // A Chromecast: PTR _googlecast -> instance, SRV instance -> host, A host -> ip, TXT fn/md.
        let ip = Ipv4Addr::new(192, 168, 1, 40);
        let recs = vec![
            ("_googlecast._tcp.local".to_string(), RData::Ptr("Chromecast-abc._googlecast._tcp.local".into())),
            ("Chromecast-abc._googlecast._tcp.local".to_string(), RData::Srv("abc.local".into())),
            ("abc.local".to_string(), RData::A(ip)),
            ("Chromecast-abc._googlecast._tcp.local".to_string(), RData::Txt(vec!["fn=Living Room TV".into(), "md=Chromecast Ultra".into()])),
            ("4.1.168.192.in-addr.arpa".to_string(), RData::Ptr("MacBook-Air.local".into())),
        ];
        let m = fold_mdns(&recs);
        assert_eq!(m.friendly.get(&ip).map(String::as_str), Some("Living Room TV"));
        assert_eq!(m.model.get(&ip).map(String::as_str), Some("Chromecast Ultra"));
        assert_eq!(m.kinds.get(&ip).map(String::as_str), Some("tv"));
        assert_eq!(m.services.get(&ip).unwrap(), &vec!["Chromecast / Google Cast".to_string()]);
        assert_eq!(m.hosts.get(&Ipv4Addr::new(192, 168, 1, 4)).unwrap(), &vec!["MacBook-Air".to_string()]);
    }

    #[test]
    fn dns_messages_round_trip() {
        // Our query parses as a message with one question and no records.
        let q = dns_query(7, &[("_ipp._tcp.local", 12)]);
        assert!(parse_dns(&q).is_empty());
        // An answer with a compressed name pointer.
        let mut a = vec![0, 7, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        a.extend_from_slice(&[3, b'a', b'b', b'c', 5, b'l', b'o', b'c', b'a', b'l', 0, 0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 9]);
        let r = parse_dns(&a);
        assert!(matches!(&r[0], (n, RData::A(ip)) if n == "abc.local" && *ip == Ipv4Addr::new(192, 168, 1, 9)));
    }

    #[test]
    fn upnp_description_and_kinds() {
        let u = parse_upnp_xml("<root><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><friendlyName>FRITZ!Box 7590</friendlyName><manufacturer>AVM</manufacturer><modelName>FRITZ!Box</modelName><modelNumber>7590</modelNumber></device></root>");
        assert_eq!(u.friendly, "FRITZ!Box 7590");
        assert_eq!(u.model, "FRITZ!Box 7590");
        let d = Device { vendor: "AVM".into(), ..Default::default() };
        assert_eq!(guess_kind(&d, &u.dtype), "router");
        let p = Device { names: vec!["Jane's iPhone".into()], ..Default::default() };
        assert_eq!(guess_kind(&p, ""), "phone");
        let r = Device { random_mac: true, ..Default::default() };
        assert_eq!(guess_kind(&r, ""), "phone");
        let asus_pc = Device { vendor: "ASUSTek COMPUTER INC.".into(), names: vec!["DESKTOP-RJET4TK".into()], ..Default::default() };
        assert_eq!(guess_kind(&asus_pc, ""), "pc", "a PC with an ASUS network card is not network gear");
        let asus_router = Device { vendor: "ASUSTek COMPUTER INC.".into(), ..Default::default() };
        assert_eq!(guess_kind(&asus_router, ""), "network");
    }
}
