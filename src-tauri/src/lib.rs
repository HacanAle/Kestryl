mod adblock;
mod analytics;
mod audit;
mod away;
mod clip;
mod collect;
mod config;
mod decrypt;
mod detect;
mod devices;
mod engine;
mod firewall;
mod geo;
mod history;
mod intel;
mod ipinfo;
mod origin;
mod peek;
mod safe;
mod scan;
mod sensors;
mod update;
mod usage;
mod util;
mod web;
mod wfp;
#[cfg(test)]
mod incident_tests;

use engine::{lock, Adapter, Alert, Engine, Shared, SigInfo};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use util::*;

struct AppState {
    eng: Shared,
}

type Res<T> = Result<T, String>;

async fn bg<T: Send + 'static>(f: impl FnOnce() -> Res<T> + Send + 'static) -> Res<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())?
}

fn need_admin(eng: &Shared) -> Res<()> {
    if lock(eng).elevated {
        Ok(())
    } else {
        Err("Blocking changes Windows Firewall, which needs administrator rights. Use \"Restart as administrator\" at the top.".into())
    }
}

fn persist(eng: &Shared) {
    let _saving = config::SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (alerts, cfg, today, done, away_r) = {
        let mut e = lock(eng);
        if e.sim {
            return; // the --simulate demo never touches real data
        }
        e.hist_dirty = false;
        e.away_dirty = false;
        let done = std::mem::take(&mut e.done_days);
        let away_r: Vec<away::Report> = e.away_reports.iter().cloned().collect();
        (e.alerts.iter().filter(|a| !a.sim).cloned().collect::<Vec<_>>(), e.take_cfg_for_save(), e.today.clone(), done, away_r)
    };
    config::save_alerts(&alerts);
    config::save(&cfg);
    away::save(&away_r);
    let u = {
        let mut e = lock(eng);
        e.usage_dirty = false;
        e.usage.clone()
    };
    usage::save(&u);
    for d in &done {
        history::save(d);
    }
    history::save(&today);
}

// ------------------------------------------------------------------ read-only views

#[tauri::command]
fn snapshot(st: State<AppState>) -> Value {
    lock(&st.eng).snapshot(now_ms())
}

#[tauri::command]
fn flows(st: State<AppState>, pid: Option<u32>) -> Value {
    lock(&st.eng).flow_rows(pid)
}

#[tauri::command]
fn alerts(st: State<AppState>) -> Value {
    let e = lock(&st.eng);
    // Each alert with what was done about it since ("blocked", "site_blocked", "allowed", "trusted" or ""), read
    // from the blocks and lists as they are now: an alert answered from its pop-up shows as
    // handled, and comes back with its buttons when the block is removed.
    Value::Array(
        e.alerts
            .iter()
            .map(|a| {
                let mut v = serde_json::to_value(a).unwrap_or(Value::Null);
                v["done"] = json!(e.alert_done(a));
                v
            })
            .collect(),
    )
}

#[tauri::command]
fn dns(st: State<AppState>) -> Value {
    lock(&st.eng).dns_rows()
}

#[tauri::command]
fn network(st: State<AppState>) -> Value {
    lock(&st.eng).network_rows()
}

#[tauri::command]
async fn network_extra() -> Res<Value> {
    bg(firewall::network_extra).await
}

#[tauri::command]
async fn rules(st: State<'_, AppState>) -> Res<Value> {
    let v = bg(firewall::list).await?;
    let ids: Vec<String> = v["rules"].as_array().map(|a| a.iter().filter_map(|r| r["id"].as_str().map(String::from)).collect()).unwrap_or_default();
    let mut e = lock(&st.eng);
    e.fw_check(now_ms(), ids);
    e.set_blocks(&v);
    let mut v = v;
    v["expiry"] = json!(e.cfg.expiry);
    v["profiles_k"] = json!(e.cfg.profiles);
    v["profile_k"] = json!(e.cfg.profile);
    v["only"] = json!(e.only);
    v["now"] = json!(now_ms());
    Ok(v)
}

#[tauri::command]
fn status(st: State<AppState>) -> Value {
    lock(&st.eng).status(now_ms())
}

/// Runs the security check now (a few seconds) and returns the new status.
#[tauri::command]
async fn audit_now(st: State<'_, AppState>) -> Res<Value> {
    let eng = st.eng.clone();
    bg(move || {
        run_audit(&eng);
        Ok(())
    })
    .await?;
    Ok(lock(&st.eng).status(now_ms()))
}

#[tauri::command]
fn history_days(st: State<AppState>) -> Value {
    let e = lock(&st.eng);
    let mut extra: Vec<history::Day> = e.done_days.clone();
    extra.extend(e.sim_days.iter().cloned());
    Value::Array(history::list(&e.today, &extra, !e.sim))
}

#[tauri::command]
fn history_day(st: State<AppState>, day: String) -> Res<Value> {
    let e = lock(&st.eng);
    if day == e.today.day {
        return Ok(history::view(&e.today));
    }
    if let Some(d) = e.sim_days.iter().chain(e.done_days.iter()).find(|d| d.day == day) {
        return Ok(history::view(d));
    }
    let sim = e.sim;
    drop(e);
    if sim || day.len() != 10 || day_number(&day).is_none() {
        return Err("No history for that day.".into());
    }
    history::load(&day).map(|d| history::view(&d)).ok_or_else(|| "No history for that day.".into())
}

#[tauri::command]
fn ack_startup(st: State<AppState>, key: String, on: bool) -> Res<String> {
    lock(&st.eng).ack_startup(&key, on);
    Ok(if on { "Marked as yours. It no longer counts as a risk; a change to it would be reported again.".into() } else { "Unmarked.".into() })
}

#[tauri::command]
fn proc_extra(st: State<AppState>, pid: u32) -> Value {
    lock(&st.eng).proc_extra(pid)
}

/// A short packet capture of one connection, explained.
#[tauri::command]
async fn peek(st: State<'_, AppState>, ip: String, port: Option<u16>, secs: u64) -> Res<Value> {
    let (sim, elevated) = {
        let e = lock(&st.eng);
        (e.sim, e.elevated)
    };
    if sim {
        let secs = secs.min(3);
        return bg(move || {
            std::thread::sleep(Duration::from_secs(secs));
            Ok(peek::demo(&ip, port))
        })
        .await;
    }
    if !elevated {
        return Err("Peek uses Windows' packet capture, which needs administrator rights. Use \"Restart as administrator\" at the top.".into());
    }
    bg(move || peek::capture(&ip, port, secs.clamp(5, 60))).await
}

#[tauri::command]
fn set_file_watch(st: State<AppState>, on: bool) -> Res<String> {
    let eng = st.eng.clone();
    let live = {
        let mut e = lock(&eng);
        e.cfg.file_watch = on;
        e.dirty_cfg = true;
        e.mode == "full" && !e.sim
    };
    if !live {
        return Ok(if on { "Saved. File monitoring starts with full monitoring (administrator).".into() } else { "File monitoring is off.".into() });
    }
    if on {
        match collect::start_files(&eng) {
            Ok(()) => {
                let mut e = lock(&eng);
                e.health.files = Some(true);
                e.health.files_error.clear();
                Ok("File monitoring is on.".into())
            }
            Err(err) => {
                lock(&eng).health.files_error = err.clone();
                Err(format!("File monitoring could not start: {err}"))
            }
        }
    } else {
        collect::stop_files();
        lock(&eng).health.files = None;
        Ok("File monitoring is off.".into())
    }
}

#[tauri::command]
async fn ip_info(st: State<'_, AppState>, ip: String) -> Res<Value> {
    let ip2 = ip.clone();
    let sim = lock(&st.eng).sim;
    let mut v = if sim { ipinfo::demo(&ip2)? } else { bg(move || ipinfo::lookup(&ip2)).await? };
    if let Ok(addr) = ip.trim().parse() {
        v["seen"] = lock(&st.eng).ip_usage(addr);
    }
    Ok(v)
}

#[tauri::command]
fn settings(st: State<AppState>) -> Value {
    let e = lock(&st.eng);
    json!({
        "upload_mb": e.cfg.upload_mb, "popups": e.cfg.popups, "popup_min": e.cfg.popup_min, "theme": e.cfg.theme,
        "trusted": e.cfg.trusted, "muted": e.cfg.muted, "trusted_dests": e.cfg.trusted_dests,
        "data_dir": config::dir().display().to_string(),
        "exe": std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default(),
        "elevated": e.elevated, "stats": e.stats, "mode": e.mode, "etw_error": e.etw_error,
        "file_watch": e.cfg.file_watch, "health": e.health, "file_results": collect::open_stats(),
        "abuse_key_set": !e.cfg.abuse_key.is_empty(), "intel": e.intel.lists, "intel_demo": e.intel.demo,
        "scans": e.scans.values().filter(|s| s.state != "running").count(),
        "advanced": e.cfg.advanced, "clip_guard": e.cfg.clip_guard, "geo": e.geo.info(), "home": e.home,
        "home_set": e.cfg.home_country, "home_win": geo::home_country(),
        "cam_notify": e.cfg.cam_notify, "mic_notify": e.cfg.mic_notify,
        "safe_on": e.cfg.safe_on, "safe_off": e.cfg.safe_off, "safe": e.safe.lists,
        "sim": e.sim,
    })
}

// ------------------------------------------------------------------ simple / advanced, clipboard, places

#[tauri::command]
fn set_view(st: State<AppState>, advanced: bool) {
    let mut e = lock(&st.eng);
    e.cfg.advanced = advanced;
    e.dirty_cfg = true;
}

#[tauri::command]
fn set_clip_guard(st: State<AppState>, on: bool) -> Res<String> {
    let mut e = lock(&st.eng);
    e.cfg.clip_guard = on;
    e.dirty_cfg = true;
    Ok(if on { "Clipboard guard is on.".into() } else { "Clipboard guard is off.".into() })
}

// ------------------------------------------------------------------ known-safe services

#[tauri::command]
fn set_safe(st: State<AppState>, on: bool) -> Res<String> {
    let mut e = lock(&st.eng);
    e.cfg.safe_on = on;
    e.dirty_cfg = true;
    e.refresh_safe();
    Ok(if on { "Known-safe services are on.".into() } else { "Known-safe services are off: every address is judged the same.".into() })
}

#[tauri::command]
fn set_safe_service(st: State<AppState>, id: String, on: bool) -> Res<String> {
    let i = safe::svc_index(&id).ok_or("Unknown service.")?;
    let mut e = lock(&st.eng);
    e.cfg.safe_off.retain(|x| *x != id);
    if !on {
        e.cfg.safe_off.push(id);
    }
    e.dirty_cfg = true;
    e.refresh_safe();
    let name = safe::SERVICES[i as usize].name;
    Ok(if on { format!("{name} counts as a known-safe service.") } else { format!("{name} is treated like any other address now.") })
}

/// Every range (or name) of one known-safe service, for the viewer.
#[tauri::command]
fn safe_entries(st: State<AppState>, id: String) -> Res<Value> {
    let i = safe::svc_index(&id).ok_or("Unknown service.")?;
    let e = lock(&st.eng);
    let s = &safe::SERVICES[i as usize];
    Ok(json!({
        "id": s.id, "name": s.name, "desc": s.desc, "source": s.source,
        "entries": e.safe.entries(i),
        "excluded": if s.id == "google" { e.safe.excluded() } else { Vec::new() },
    }))
}

/// Settings → Test an address.
#[tauri::command]
fn safe_test(st: State<AppState>, ip: String) -> Res<Value> {
    let addr: std::net::IpAddr = ip.trim().parse().map_err(|_| "Type an IP address, like 142.250.74.46.".to_string())?;
    let e = lock(&st.eng);
    let name = e.dns.get(&addr).cloned();
    Ok(safe::explain(&e.safe, &addr, name.as_deref(), e.cfg.safe_on, &e.cfg.safe_off))
}

#[tauri::command]
fn safe_refresh() -> Res<String> {
    safe::REFRESH_NOW.store(true, Ordering::Relaxed);
    Ok("Downloading the Google and Microsoft lists now.".into())
}

// ------------------------------------------------------------------ updates

/// The signing public key is set in tauri.conf.json (until then: no in-app install).
fn update_key_set(app: &AppHandle) -> bool {
    app.config().plugins.0.get("updater").and_then(|u| u.get("pubkey")).and_then(Value::as_str).is_some_and(|k| !k.trim().is_empty())
}

fn update_json(app: &AppHandle, eng: &Shared) -> Value {
    let s = update::STATE.lock().map(|s| s.clone()).unwrap_or_default();
    let installed = update::installed();
    let signed = s.available.as_ref().is_some_and(|r| r.signed);
    json!({
        "current": update::current(), "auto": lock(eng).cfg.update_check,
        "available": s.available, "checked": s.checked, "checking": s.checking, "err": s.err, "installing": s.installing,
        "installed": installed, "can_install": installed && signed && update_key_set(app),
        "page": s.available.as_ref().map(|r| r.url.clone()).unwrap_or_else(|| update::PAGE.to_string()),
    })
}

#[tauri::command]
fn update_state(app: AppHandle, st: State<AppState>) -> Value {
    update_json(&app, &st.eng)
}

#[tauri::command]
async fn update_check_now(app: AppHandle, st: State<'_, AppState>) -> Res<Value> {
    let eng = st.eng.clone();
    let rel = bg(|| Ok(update::run_check())).await?;
    if let Some(r) = rel {
        lock(&eng).announce_update(now_ms(), &r.version, &r.notes);
    }
    let v = update_json(&app, &eng);
    if !v["err"].as_str().unwrap_or("").is_empty() {
        return Err(format!("Could not check: {}.", v["err"].as_str().unwrap_or("")));
    }
    Ok(v)
}

#[tauri::command]
fn set_update_check(st: State<AppState>, on: bool) -> Res<String> {
    let mut e = lock(&st.eng);
    e.cfg.update_check = on;
    e.dirty_cfg = true;
    Ok(if on { "Kestryl checks GitHub for a new version once a day.".into() } else { "Automatic update checks are off. Use Check now any time.".into() })
}

/// Opens the release page in the browser (only Kestryl's own GitHub releases).
#[tauri::command]
fn update_open_page() -> Res<()> {
    let url = update::STATE
        .lock()
        .ok()
        .and_then(|s| s.available.as_ref().map(|r| r.url.clone()))
        .filter(|u| u.starts_with(&format!("https://github.com/{}/", update::REPO)))
        .unwrap_or_else(|| update::PAGE.to_string());
    let mut cmd = std::process::Command::new(windows_dir().join("explorer.exe"));
    cmd.arg(url);
    own_spawn(&mut cmd).map_err(|e| e.to_string())
}

/// Settings → Support Kestryl: opens the project's Ko-fi page in the default browser. The address
/// is fixed here, so the page cannot ask Kestryl to open anything else.
#[tauri::command]
fn open_support() -> Res<()> {
    let mut cmd = std::process::Command::new(windows_dir().join("explorer.exe"));
    cmd.arg(update::SUPPORT);
    own_spawn(&mut cmd).map_err(|e| e.to_string())
}

/// Downloads the signed setup, checks its signature against the key built into Kestryl, stops
/// monitoring cleanly and runs it. The installer restarts Kestryl when it is done.
#[tauri::command]
async fn update_install(app: AppHandle, st: State<'_, AppState>) -> Res<String> {
    use tauri_plugin_updater::UpdaterExt;
    if !update::installed() {
        return Err("This is the portable Kestryl.exe: download the new version from the release page.".into());
    }
    if !update_key_set(&app) {
        return Err("This copy of Kestryl has no update key built in yet: download the new version from the release page.".into());
    }
    let set = |on: bool| {
        if let Ok(mut s) = update::STATE.lock() {
            s.installing = on;
        }
    };
    set(true);
    let eng = st.eng.clone();
    let r: Res<String> = async {
        let updater = app
            .updater_builder()
            .on_before_exit(move || shutdown(&eng))
            .build()
            .map_err(|e| format!("The updater could not start ({e})."))?;
        let up = updater
            .check()
            .await
            .map_err(|e| format!("Could not read the update information on GitHub ({e})."))?
            .ok_or("No newer signed update was found on GitHub.")?;
        let bytes = up.download(|_, _| {}, || {}).await.map_err(|e| format!("The download failed ({e})."))?;
        // Checks the signature first; refuses anything not signed with Kestryl's key.
        up.install(bytes).map_err(|e| format!("The update was not installed ({e})."))?;
        Ok(format!("Installing Kestryl {}…", up.version))
    }
    .await;
    if r.is_err() {
        set(false);
        CLOSING.store(false, Ordering::SeqCst); // still here: monitoring is kept alive again
    }
    r
}

/// Pop up every time the camera (kind "camera") or microphone turns on.
#[tauri::command]
fn set_sensor_notify(st: State<AppState>, kind: String, on: bool) -> Res<String> {
    let mut e = lock(&st.eng);
    let what = match kind.as_str() {
        "camera" => {
            e.cfg.cam_notify = on;
            "camera"
        }
        "microphone" => {
            e.cfg.mic_notify = on;
            "microphone"
        }
        _ => return Err("Unknown sensor.".into()),
    };
    e.dirty_cfg = true;
    Ok(if on { format!("Kestryl now tells you every time an app turns on the {what}.") } else { format!("Only unusual {what} use is reported now.") })
}

/// "Where my data went" for a day: per country and per company.
#[tauri::command]
fn data_map(st: State<AppState>, day: Option<String>) -> Res<Value> {
    let e = lock(&st.eng);
    let d = match day.filter(|d| *d != e.today.day) {
        None => e.today.clone(),
        Some(d) => match e.sim_days.iter().chain(e.done_days.iter()).find(|x| x.day == d) {
            Some(x) => x.clone(),
            None if !e.sim && d.len() == 10 && day_number(&d).is_some() => history::load(&d).ok_or("No history for that day.")?,
            None => return Err("No history for that day.".into()),
        },
    };
    let mut v = geo::data_map(&e.geo, &d);
    v["home"] = json!(e.home);
    v["geo"] = e.geo.info();
    Ok(v)
}

#[tauri::command]
fn geo_refresh(st: State<AppState>) -> Res<String> {
    if lock(&st.eng).sim {
        return Ok("Simulation: the demo uses made-up places.".into());
    }
    geo::REFRESH_NOW.store(true, Ordering::Relaxed);
    Ok("Downloading the country and company data (about 12 MB).".into())
}

// ------------------------------------------------------------------ analytics blocking

#[tauri::command]
fn analytics_list(st: State<AppState>) -> Value {
    analytics::list(&lock(&st.eng).cfg.analytics)
}

#[tauri::command]
async fn set_analytics(st: State<'_, AppState>, id: String, on: bool) -> Res<String> {
    let eng = st.eng.clone();
    if lock(&eng).sim {
        let mut e = lock(&eng);
        if on {
            e.cfg.analytics.insert(id, config::AnalyticsState { on: true, t: now_ms(), ..Default::default() });
        } else {
            e.cfg.analytics.remove(&id);
        }
        return Ok("Simulation: shown as changed, but nothing in Windows was touched.".into());
    }
    need_admin(&eng)?;
    if id == analytics::SERVERS_ID {
        return block_servers(eng, on).await;
    }
    let it = analytics::item(&id).ok_or("Unknown item.")?;
    if on {
        if lock(&eng).cfg.analytics.get(&id).is_some_and(|s| s.on) {
            return Ok(format!("{} is already blocked.", it.name));
        }
        let (backup, errs) = bg(move || analytics::apply(it)).await?;
        let mut e = lock(&eng);
        e.cfg.analytics.insert(id, config::AnalyticsState { on: true, t: now_ms(), backup, errors: errs.clone() });
        e.dirty_cfg = true;
        Ok(if errs.is_empty() {
            format!("{}: analytics off. Undo any time with the same switch.", it.name)
        } else {
            format!("{}: mostly done, but {} setting(s) could not be changed: {}", it.name, errs.len(), errs.join("; "))
        })
    } else {
        let backup = lock(&eng).cfg.analytics.get(&id).map(|s| s.backup.clone()).unwrap_or(Value::Null);
        let out = bg(move || analytics::restore(it, &backup)).await?;
        let mut e = lock(&eng);
        e.cfg.analytics.remove(&id);
        e.fw_forget(&analytics::fw_id(it.id));
        e.dirty_cfg = true;
        Ok(if out.trim().is_empty() { format!("{}: back to how it was.", it.name) } else { format!("{}: restored, with problems: {out}", it.name) })
    }
}

/// The firewall part of analytics blocking: one rule per collector domain (kind "tracker"),
/// kept up to date with new addresses like any blocked site.
async fn block_servers(eng: Shared, on: bool) -> Res<String> {
    if on {
        let made = bg(|| {
            use std::net::ToSocketAddrs;
            let mut made = Vec::new();
            for (domain, probes) in analytics::SERVERS {
                let mut ips: Vec<String> = probes
                    .iter()
                    .filter_map(|h| (*h, 443).to_socket_addrs().ok())
                    .flatten()
                    .map(|a| norm_ip(a.ip()))
                    .filter(|ip| scope(ip) == Scope::Internet)
                    .map(|ip| ip.to_string())
                    .collect();
                ips.sort();
                ips.dedup();
                let id = firewall::rule_id("tracker", domain);
                if !ips.is_empty() {
                    let _one = firewall::changing();
                    firewall::block_ips("tracker", domain, &ips)?;
                }
                made.push(config::DomainBlock { domain: domain.to_string(), id, ips, tracker: true });
            }
            Ok(made)
        })
        .await?;
        let mut e = lock(&eng);
        e.cfg.domain_blocks.retain(|b| !b.tracker);
        let n = made.len();
        e.cfg.domain_blocks.extend(made);
        e.cfg.analytics.insert(analytics::SERVERS_ID.into(), config::AnalyticsState { on: true, t: now_ms(), ..Default::default() });
        e.dirty_cfg = true;
        Ok(format!("{n} analytics services are blocked for every program. New addresses are added as they show up."))
    } else {
        let ids: Vec<String> = lock(&eng).cfg.domain_blocks.iter().filter(|b| b.tracker).map(|b| b.id.clone()).collect();
        let e2 = eng.clone();
        bg(move || {
            let _one = firewall::changing();
            for id in ids {
                firewall::remove(&id)?;
                lock(&e2).rule_removed(&id);
            }
            Ok(())
        })
        .await?;
        let mut e = lock(&eng);
        e.cfg.domain_blocks.retain(|b| !b.tracker);
        e.cfg.analytics.remove(analytics::SERVERS_ID);
        e.fw_forget("Kestryl-tracker-");
        e.dirty_cfg = true;
        Ok("Analytics servers are no longer blocked.".into())
    }
}

// ------------------------------------------------------------------ HTTPS decryption

#[tauri::command]
fn decrypt_state(st: State<AppState>) -> Value {
    let e = lock(&st.eng);
    json!({ "set": !e.cfg.decrypt.hash.is_empty(), "locked_until": e.cfg.decrypt.locked_until, "session": decrypt::current(),
            "elevated": e.elevated, "sim": e.sim, "max": decrypt::MAX_MIN, "now": now_ms() })
}

fn wrong_password(e: &mut engine::Engine, msg: &str) {
    let locked = msg.contains("locked");
    e.raise_sys(
        now_ms(),
        detect::Finding {
            rule: "decrypt_password",
            sev: if locked { 2 } else { 1 },
            title: if locked { "HTTPS decryption locked after wrong passwords".into() } else { "Wrong HTTPS decryption password entered".into() },
            why: "Someone tried to use HTTPS decryption with the wrong password. If that was not you, someone else is using this PC: change the decryption password in Kestryl (Decrypt page) and your Windows password.".into(),
            group: "decrypt-pw".into(),
        },
        "Kestryl",
    );
}

#[tauri::command]
fn decrypt_set_password(st: State<AppState>, old: String, new: String) -> Res<String> {
    let mut e = lock(&st.eng);
    if !e.elevated && !e.sim {
        return Err("Setting the decryption password needs administrator rights. Use \"Restart as administrator\" at the top.".into());
    }
    let had = !e.cfg.decrypt.hash.is_empty();
    if had {
        let r = decrypt::check_password(&mut e.cfg.decrypt, &old, now_ms());
        e.dirty_cfg = true;
        if let Err(m) = r {
            wrong_password(&mut e, &m);
            return Err(m);
        }
    }
    decrypt::password_rules(&new)?;
    e.cfg.decrypt.hash = decrypt::hash_password(&new)?;
    e.dirty_cfg = true;
    let now = now_ms();
    e.raise_sys(
        now,
        detect::Finding {
            rule: "decrypt_password",
            sev: 1,
            title: if had { "The HTTPS decryption password was changed".into() } else { "An HTTPS decryption password was set".into() },
            why: "Whoever knows this password (and has administrator rights) can read what a program sends inside its encrypted connections, one program at a time, for up to 30 minutes, with a red banner shown. If this was not you, change it.".into(),
            group: format!("pw{now}"),
        },
        "Kestryl",
    );
    Ok(if had { "Password changed.".into() } else { "Password set. Keep it to yourself: it is the key to HTTPS decryption.".into() })
}

#[tauri::command]
async fn decrypt_start(st: State<'_, AppState>, exe: String, name: String, minutes: u64, password: String) -> Res<Value> {
    let eng = st.eng.clone();
    {
        let mut e = lock(&eng);
        if !e.sim && !e.elevated {
            return Err("HTTPS decryption needs administrator rights. Use \"Restart as administrator\" at the top.".into());
        }
        if e.is_own_exe(&exe.to_lowercase()) {
            return Err("Kestryl does not decrypt itself.".into());
        }
        let r = decrypt::check_password(&mut e.cfg.decrypt, &password, now_ms());
        e.dirty_cfg = true;
        if let Err(m) = r {
            wrong_password(&mut e, &m);
            return Err(m);
        }
    }
    let e2 = eng.clone();
    let (exe2, name2) = (exe.clone(), name.clone());
    let info = bg(move || decrypt::start(&e2, &exe2, &name2, minutes)).await?;
    let mins = (info.until - info.start) / 60_000;
    lock(&eng).raise_sys(
        now_ms(),
        detect::Finding {
            rule: "decrypt_session",
            sev: 1,
            title: format!("HTTPS decryption started for {name} ({mins} min)"),
            why: format!("Kestryl is reading what {name} sends inside its encrypted connections until {mins} minutes from the start, through a temporary certificate that is removed afterwards. Other programs are not decrypted. Started with the decryption password; if this was not you, press Stop on the Decrypt page and change the password."),
            group: format!("dec{}", info.id),
        },
        "Kestryl",
    );
    Ok(json!(info))
}

/// Kestryl is closing: monitoring that stops now was stopped by Kestryl itself.
static CLOSING: AtomicBool = AtomicBool::new(false);

/// Stops monitoring cleanly and saves everything: on quit, and before an update installs (the
/// updater ends the process itself, so the normal exit event never comes).
fn shutdown(eng: &Shared) {
    CLOSING.store(true, Ordering::SeqCst);
    end_session(eng, "Kestryl was closed");
    collect::stop_etw();
    collect::stop_files();
    persist(eng);
}

fn end_session(eng: &Shared, why: &str) -> Option<decrypt::Info> {
    let info = decrypt::stop(eng)?;
    lock(eng).raise_sys(
        now_ms(),
        detect::Finding {
            rule: "decrypt_session",
            sev: 1,
            title: format!("HTTPS decryption ended for {} ({why})", info.name),
            why: "The temporary certificate was removed from Windows and the proxy setting put back. What was recorded stays visible on the Decrypt page until you clear it or quit Kestryl; it is never saved to disk.".into(),
            group: format!("dec-end{}", info.id),
        },
        "Kestryl",
    );
    Some(info)
}

#[tauri::command]
async fn decrypt_stop(st: State<'_, AppState>) -> Res<String> {
    let eng = st.eng.clone();
    let ended = bg(move || Ok(end_session(&eng, "stopped"))).await?;
    Ok(if ended.is_some() { "Stopped. The temporary certificate is gone and your proxy setting is back.".into() } else { "No session was running.".into() })
}

/// Recorded requests; with the password, passwords, cookies and tokens are shown too.
#[tauri::command]
fn decrypt_entries(st: State<AppState>, password: Option<String>) -> Res<Value> {
    let reveal = match password {
        Some(pw) => {
            let mut e = lock(&st.eng);
            let r = decrypt::check_password(&mut e.cfg.decrypt, &pw, now_ms());
            e.dirty_cfg = true;
            if let Err(m) = r {
                wrong_password(&mut e, &m);
                return Err(m);
            }
            true
        }
        None => false,
    };
    Ok(decrypt::entries(reveal))
}

#[tauri::command]
fn decrypt_clear() {
    decrypt::clear_log();
}

// ------------------------------------------------------------------ threat lists, scans

#[tauri::command]
fn intel_refresh(st: State<AppState>) -> Res<String> {
    if lock(&st.eng).sim {
        return Ok("Simulation: the demo uses made-up lists and downloads nothing.".into());
    }
    intel::REFRESH_NOW.store(true, Ordering::Relaxed);
    Ok("Downloading the threat lists. This takes a few seconds.".into())
}

#[tauri::command]
fn set_abuse_key(st: State<AppState>, key: String) -> Res<String> {
    let key = key.trim().to_string();
    if !key.is_empty() && (key.len() < 16 || key.len() > 128 || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')) {
        return Err("That does not look like an abuse.ch Auth-Key (letters and digits, from auth.abuse.ch → Optional → API keys).".into());
    }
    let mut e = lock(&st.eng);
    e.cfg.abuse_key = key.clone();
    e.dirty_cfg = true;
    intel::REFRESH_NOW.store(true, Ordering::Relaxed);
    Ok(if key.is_empty() { "Key removed. ThreatFox is no longer used.".into() } else { "Saved. Downloading ThreatFox now.".into() })
}

/// Hash + Microsoft Defender scan of one program file, now.
#[tauri::command]
async fn scan_file(st: State<'_, AppState>, path: String) -> Res<Value> {
    if path.trim().is_empty() {
        return Err("This process has no file path.".into());
    }
    let sim = lock(&st.eng).sim;
    let p2 = path.clone();
    let skip = lock(&st.eng).defender_skip();
    let r = if sim { scan::demo(&path) } else { bg(move || Ok(scan::run(&p2, skip.as_deref()))).await? };
    lock(&st.eng).on_scan(now_ms(), &path, r.clone());
    Ok(json!(r))
}

/// Opens the file's VirusTotal page in the browser: only the SHA-256 is sent, and only on click.
#[tauri::command]
fn open_virustotal(sha256: String) -> Res<()> {
    if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Not a SHA-256 hash.".into());
    }
    let mut cmd = std::process::Command::new(windows_dir().join("explorer.exe"));
    cmd.arg(format!("https://www.virustotal.com/gui/file/{}", sha256.to_lowercase()));
    own_spawn(&mut cmd).map_err(|e| e.to_string())
}

// ------------------------------------------------------------------ alerts

#[tauri::command]
fn alert_read(st: State<AppState>, id: Option<u64>) {
    let mut e = lock(&st.eng);
    for a in e.alerts.iter_mut().filter(|a| id.is_none_or(|i| a.id == i)) {
        a.read = true;
    }
    e.dirty_alerts = true;
}

#[tauri::command]
fn alert_dismiss(st: State<AppState>, id: Option<u64>) {
    let mut e = lock(&st.eng);
    match id {
        Some(i) => e.alerts.retain(|a| a.id != i),
        None => e.alerts.clear(),
    }
    e.dirty_alerts = true;
}

/// Removes every alert of one kind (e.g. after a flood of the same alert).
#[tauri::command]
fn alert_dismiss_rule(st: State<AppState>, rule: String) -> Res<String> {
    let mut e = lock(&st.eng);
    let before = e.alerts.len();
    e.alerts.retain(|a| a.rule != rule);
    e.dirty_alerts = true;
    let n = before - e.alerts.len();
    Ok(format!("Dismissed {n} alert{}.", if n == 1 { "" } else { "s" }))
}

#[tauri::command]
fn trust(st: State<AppState>, exe_key: String, on: bool) -> Res<String> {
    let key = exe_key.to_lowercase();
    if key.is_empty() {
        return Err("Nothing to trust.".into());
    }
    let mut e = lock(&st.eng);
    e.cfg.trusted.retain(|t| *t != key);
    e.cfg.trusted_fp.remove(&key); // recorded again from the file as it is now
    e.trust_broken.remove(&key);
    if on {
        e.cfg.trusted.push(key.clone());
        for a in e.alerts.iter_mut() {
            let k = if a.exe.is_empty() { a.name.to_lowercase() } else { a.exe.to_lowercase() };
            if k == key {
                a.read = true;
            }
        }
        e.dirty_alerts = true;
    }
    e.dirty_cfg = true;
    let name = std::path::Path::new(&key).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or(key);
    Ok(if on {
        format!("{name} is trusted: its traffic is still shown but raises no alerts.")
    } else {
        format!("{name} is no longer trusted.")
    })
}

/// Trust an IP, range or domain. `site` widens a host name to its whole site (cdn.x.com -> x.com).
#[tauri::command]
fn trust_dest(st: State<AppState>, target: String, site: bool) -> Res<String> {
    let raw = target.trim().to_lowercase();
    let entry = match parse_net(&raw) {
        Some((ip, len)) if len == if ip.is_ipv4() { 32 } else { 128 } => ip.to_string(),
        Some((ip, len)) => format!("{ip}/{len}"),
        None => {
            let d = firewall::clean_domain(&raw).ok_or_else(|| format!("\"{}\" is not a domain, IP address or range.", target.trim()))?;
            if site { base_domain(&d) } else { d }
        }
    };
    let mut e = lock(&st.eng);
    if !e.cfg.trusted_dests.iter().any(|t| t.target == entry) {
        e.cfg.trusted_dests.push(config::TrustedDest { target: entry.clone(), show: false });
    }
    e.rebuild_trust();
    e.dirty_cfg = true;
    let what = if parse_net(&entry).is_some() { entry } else { format!("{entry} (and its subdomains)") };
    Ok(format!("Trusted {what}. Its traffic is hidden and never alerted; Settings has a Show traffic switch."))
}

#[tauri::command]
fn untrust_dest(st: State<AppState>, target: String) -> Res<String> {
    let mut e = lock(&st.eng);
    e.cfg.trusted_dests.retain(|t| t.target != target);
    e.rebuild_trust();
    e.dirty_cfg = true;
    Ok(format!("{target} is no longer trusted."))
}

#[tauri::command]
fn set_dest_show(st: State<AppState>, target: String, show: bool) -> Res<String> {
    let mut e = lock(&st.eng);
    let t = e.cfg.trusted_dests.iter_mut().find(|t| t.target == target).ok_or("Not in the trusted list.")?;
    t.show = show;
    e.rebuild_trust();
    e.dirty_cfg = true;
    Ok(if show { format!("Showing traffic to {target}.") } else { format!("Hiding traffic to {target}.") })
}

#[tauri::command]
fn mute(st: State<AppState>, rule: String, on: bool) -> Res<String> {
    let mut e = lock(&st.eng);
    e.cfg.muted.retain(|r| *r != rule);
    if on {
        e.cfg.muted.push(rule.clone());
    }
    e.dirty_cfg = true;
    Ok(if on { "This kind of alert is muted.".into() } else { "Alert type un-muted.".into() })
}

#[tauri::command]
fn set_theme(app: AppHandle, st: State<AppState>, theme: String) -> Res<()> {
    if !matches!(theme.as_str(), "dark" | "light" | "kestryl" | "frost" | "frost-light" | "system") {
        return Err("Unknown theme.".into());
    }
    let mut e = lock(&st.eng);
    e.cfg.theme = theme.clone();
    e.cfg.theme_chosen = true;
    e.dirty_cfg = true;
    let _ = app.emit_to("toast", "theme", theme);
    Ok(())
}

/// Home country for Places and "data leaving your country": a two-letter code, or "" for
/// Windows' region setting.
#[tauri::command]
fn set_home(st: State<AppState>, country: String) -> Res<String> {
    let cc = country.trim().to_ascii_uppercase();
    if !cc.is_empty() && !geo::valid_cc(&cc) {
        return Err("Unknown country.".into());
    }
    let mut e = lock(&st.eng);
    e.home = geo::home_for(&cc);
    e.cfg.home_country = cc;
    e.dirty_cfg = true;
    Ok("Saved.".into())
}

#[tauri::command]
fn save_settings(app: AppHandle, st: State<AppState>, upload_mb: u64, popups: bool, popup_min: u8) -> Res<String> {
    {
        let mut e = lock(&st.eng);
        e.cfg.upload_mb = upload_mb.clamp(1, 10_000);
        e.cfg.popups = popups;
        e.cfg.popup_min = popup_min.clamp(1, 3);
        e.dirty_cfg = true;
    }
    if let Some(item) = app.try_state::<PauseItem>() {
        let _ = item.0.set_text(pause_text(popups));
    }
    Ok("Saved.".into())
}

/// The tray menu's pop-up switch; its text follows the setting, wherever that is changed.
struct PauseItem(MenuItem<tauri::Wry>);

fn pause_text(popups: bool) -> &'static str {
    if popups { "Pause pop-ups" } else { "Resume pop-ups" }
}

// ------------------------------------------------------------------ actions

fn is_sim(eng: &Shared, pid: Option<u32>) -> bool {
    pid.is_some_and(|p| lock(eng).procs.get(&p).is_some_and(|i| i.sim))
}

async fn do_block_app(eng: Shared, exe: String, pid: Option<u32>) -> Res<String> {
    if is_sim(&eng, pid) {
        return Err("That is a simulated program from --simulate; there is nothing real to block.".into());
    }
    need_admin(&eng)?;
    let (exe2, e2) = (exe.clone(), eng.clone());
    let mut msg = bg(move || {
        let _one = firewall::changing();
        let msg = firewall::block_app(&exe2)?;
        lock(&e2).blocked_apps.insert(exe2.to_lowercase(), firewall::rule_id("app", &exe2));
        Ok(msg)
    })
    .await?;
    // Every running copy of the program, not only the one the button was on.
    let pids = {
        let e = lock(&eng);
        let mut p = e.pids_of(&exe);
        p.extend(pid);
        p.sort();
        p.dedup();
        p
    };
    let n = bg(move || Ok(pids.into_iter().map(|p| firewall::drop_tcp(Some(p), None)).sum::<usize>())).await?;
    if n > 0 {
        msg += &format!(" Closed {n} open connection(s).");
    }
    Ok(msg)
}

/// After a block was made: its time limit (`minutes`) and profile, if chosen. A rule put in a
/// profile that is off is switched off at once; one made outside a profile is on, whatever
/// profile an earlier block of the same thing was in.
async fn after_block(eng: &Shared, id: &str, minutes: Option<u64>, profile: Option<String>) -> String {
    let mut note = String::new();
    let off = {
        let mut e = lock(eng);
        if let Some(m) = minutes.filter(|m| *m > 0) {
            e.cfg.expiry.insert(id.to_string(), now_ms() + m * 60_000);
            note = format!(" It is removed by itself {}.", if m % 1440 == 0 { format!("in {} day(s)", m / 1440) } else if m % 60 == 0 { format!("in {} hour(s)", m / 60) } else { format!("in {m} minutes") });
        } else {
            e.cfg.expiry.remove(id);
        }
        let mut off = false;
        for p in e.cfg.profiles.iter_mut() {
            p.rules.retain(|r| r != id);
        }
        if let Some(p) = profile.filter(|p| !p.is_empty()) {
            if let Some(pr) = e.cfg.profiles.iter_mut().find(|x| x.name == p) {
                pr.rules.push(id.to_string());
                off = e.cfg.profile != p;
                note += &format!(" It belongs to the profile \"{p}\"{}.", if off { ", which is off, so it waits until you switch that profile on" } else { "" });
            }
        }
        e.rule_paused(id, false);
        e.dirty_cfg = true;
        off
    };
    if off {
        let ids = vec![id.to_string()];
        match bg(move || firewall::set_enabled(&ids, false)).await {
            Ok(()) => lock(eng).rule_paused(id, true),
            Err(err) => note += &format!(" Windows Firewall could not pause it, so it is on now ({err})."),
        }
    }
    save_cfg_now(eng);
    note
}

/// Saves the settings right away instead of at the next save (every 5 seconds): for changes
/// that must survive a crash or a power cut right after, like the end time of a block (lost,
/// the block would stay for good).
fn save_cfg_now(eng: &Shared) {
    let _saving = config::SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = {
        let mut e = lock(eng);
        if e.sim {
            return;
        }
        e.take_cfg_for_save()
    };
    config::save(&cfg);
}

#[tauri::command]
async fn block_app(st: State<'_, AppState>, exe: String, pid: Option<u32>, minutes: Option<u64>, profile: Option<String>) -> Res<String> {
    let msg = do_block_app(st.eng.clone(), exe.clone(), pid).await?;
    Ok(msg + &after_block(&st.eng, &firewall::rule_id("app", &exe), minutes, profile).await)
}

#[tauri::command]
async fn block_ip(st: State<'_, AppState>, ip: String, minutes: Option<u64>, profile: Option<String>) -> Res<String> {
    let ip = ip.trim().to_string();
    if !firewall::valid_ip(&ip) {
        return Err(format!("\"{ip}\" is not an IP address."));
    }
    need_admin(&st.eng)?;
    let (ip2, e2) = (ip.clone(), st.eng.clone());
    let id = bg(move || {
        let _one = firewall::changing();
        let id = firewall::block_ips("ip", &ip2, &[ip2.clone()])?;
        let mut e = lock(&e2);
        e.blocked_nets.retain(|(v, _)| *v != id);
        if let Some(n) = parse_net(&ip2) {
            e.blocked_nets.push((id.clone(), n));
        }
        Ok(id)
    })
    .await?;
    let note = after_block(&st.eng, &id, minutes, profile).await;
    let n = match ip.parse() {
        Ok(addr) => bg(move || Ok(firewall::drop_tcp(None, Some(addr)))).await?,
        Err(_) => 0,
    };
    Ok(format!(
        "Nothing on this PC can reach {ip} any more.{}{note}",
        if n > 0 { format!(" Closed {n} open connection(s).") } else { String::new() }
    ))
}

#[tauri::command]
async fn block_domain(st: State<'_, AppState>, domain: String, minutes: Option<u64>, profile: Option<String>) -> Res<String> {
    let domain = firewall::clean_domain(&domain).ok_or_else(|| format!("\"{domain}\" is not a domain name."))?;
    need_admin(&st.eng)?;
    let (known, shared) = {
        let e = lock(&st.eng);
        let known: Vec<String> = e.dns.iter().filter(|(_, n)| domain_is(n, &domain)).map(|(ip, _)| ip.to_string()).collect();
        (known, e.shared_with_others(&domain))
    };
    let (d2, e2) = (domain.clone(), st.eng.clone());
    let (id, ips) = bg(move || {
        let ips = firewall::domain_ips(&d2, known, &shared)?;
        let _one = firewall::changing();
        let id = firewall::block_ips("domain", &d2, &ips)?;
        let mut e = lock(&e2);
        // Only the block made here before: "Block analytics" can have one for the same name,
        // with a rule of its own.
        e.cfg.domain_blocks.retain(|b| b.id != id);
        e.cfg.domain_blocks.push(config::DomainBlock { domain: d2, id: id.clone(), ips: ips.clone(), tracker: false });
        e.dirty_cfg = true;
        Ok((id, ips))
    })
    .await?;
    let note = after_block(&st.eng, &id, minutes, profile).await;
    let addrs: Vec<std::net::IpAddr> = ips.iter().filter_map(|i| i.parse().ok()).collect();
    let n = bg(move || Ok(addrs.into_iter().map(|a| firewall::drop_tcp(None, Some(a))).sum::<usize>())).await?;
    Ok(format!(
        "{domain} is blocked ({} address{}). While Kestryl runs it adds the site's new addresses as they show up and closes connections that get through first.{}{note}",
        ips.len(),
        if ips.len() == 1 { "" } else { "es" },
        if n > 0 { format!(" Closed {n} open connection(s).") } else { String::new() }
    ))
}

#[tauri::command]
async fn unblock(st: State<'_, AppState>, id: String) -> Res<String> {
    need_admin(&st.eng)?;
    let e2 = st.eng.clone();
    bg(move || {
        let _one = firewall::changing();
        firewall::remove(&id)?;
        let mut e = lock(&e2);
        e.rule_removed(&id);
        e.wfp_dirty |= e.cfg.ask.on; // a program blocked from an ask prompt may be allowed now
        Ok(())
    })
    .await?;
    save_cfg_now(&st.eng);
    Ok("Rule removed.".into())
}

#[tauri::command]
async fn block_port(st: State<'_, AppState>, proto: String, port: u16, minutes: Option<u64>, profile: Option<String>) -> Res<String> {
    need_admin(&st.eng)?;
    let target = format!("{} {port}", proto.to_ascii_uppercase());
    let msg = bg(move || firewall::block_port(&proto, port)).await?;
    Ok(msg + &after_block(&st.eng, &firewall::rule_id("port", &target), minutes, profile).await)
}

#[tauri::command]
async fn set_lockdown(st: State<'_, AppState>, on: bool) -> Res<String> {
    need_admin(&st.eng)?;
    let msg = bg(move || firewall::set_lockdown(on)).await?;
    if !on {
        lock(&st.eng).fw_forget("Kestryl-script-");
    }
    Ok(msg)
}

/// Cut off: WFP filters of Kestryl's own session, so it ends when Kestryl quits or crashes
/// and with every restart (1.9.1 and earlier switched Windows Firewall to "block outgoing",
/// which stayed on for days and through restarts). Restore also undoes that older one.
#[tauri::command]
async fn set_cutoff(st: State<'_, AppState>, on: bool) -> Res<String> {
    need_admin(&st.eng)?;
    if on {
        let (seq, plan) = {
            let mut e = lock(&st.eng);
            e.cut = true;
            e.wfp_request()
        };
        if let Err(err) = bg(move || wfp::set_seq(seq, &plan, held_tx())).await {
            let mut e = lock(&st.eng);
            e.cut = false;
            e.wfp_dirty = true;
            return Err(err);
        }
        // Filters only stop new connections: close the open ones as well.
        let n = bg(|| Ok(firewall::drop_tcp_except(&HashSet::new()))).await?;
        log("cut off: on");
        return Ok(format!(
            "Internet cut off: no program can go online{}. Press Restore to undo. Quitting Kestryl or restarting the PC undoes it too.",
            if n > 0 { format!(" ({n} open connection(s) closed)") } else { String::new() }
        ));
    }
    let (seq, plan, legacy) = {
        let mut e = lock(&st.eng);
        e.cut = false;
        let (seq, plan) = e.wfp_request();
        (seq, plan, e.cut_off)
    };
    bg(move || wfp::set_seq(seq, &plan, held_tx())).await?;
    if legacy {
        bg(firewall::restore_outbound).await?;
        log("cut off: Windows Firewall's default for outgoing connections set back to allow");
        if let Ok(v) = bg(firewall::list).await {
            lock(&st.eng).set_blocks(&v);
        }
    }
    log("cut off: off");
    Ok("Internet restored. Apps whose connections were cut retry on their own; reload a web page to reconnect it right away.".into())
}

#[tauri::command]
fn kill(st: State<AppState>, pid: u32) -> Res<String> {
    if is_sim(&st.eng, Some(pid)) {
        return Err("That is a simulated program from --simulate.".into());
    }
    if pid <= 4 {
        return Err("That is part of Windows and can't be ended.".into());
    }
    match end_process(pid) {
        Ok(()) => Ok(format!("Process {pid} ended.")),
        Err(e) if e.trim().is_empty() => Err("Could not end the process.".into()),
        Err(e) => Err(format!("Could not end the process: {}", e.trim())),
    }
}

#[tauri::command]
async fn autostart(st: State<'_, AppState>, on: Option<bool>) -> Res<Value> {
    if let Some(on) = on {
        need_admin(&st.eng)?;
        let msg = bg(move || firewall::set_autostart(on)).await?;
        return Ok(json!({ "on": on, "msg": msg }));
    }
    let on = bg(|| Ok(firewall::autostart_on())).await?;
    Ok(json!({ "on": on }))
}

#[tauri::command]
async fn restart_admin(app: AppHandle, st: State<'_, AppState>) -> Res<()> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?.display().to_string();
    // Our process id goes along, so the new copy waits until this one is really gone.
    let me = std::process::id();
    bg(move || start_elevated(&exe, &format!("--restarted {me}"))).await?;
    persist(&st.eng);
    app.exit(0);
    Ok(())
}

#[tauri::command]
fn reveal(path: String) -> Res<()> {
    let p = std::path::Path::new(&path);
    if path.contains('"') {
        return Err("Not a file path.".into());
    }
    let mut cmd = std::process::Command::new(windows_dir().join("explorer.exe"));
    if p.is_dir() {
        cmd.arg(&path);
    } else if p.is_file() {
        // explorer.exe reads its own command line: it needs  /select,"C:\Program Files\x.exe".
        // A normal arg gets quoted as a whole ("/select,C:\Program Files\x.exe") when the path
        // has spaces, and explorer then opens Documents instead.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.raw_arg(format!("/select,\"{path}\""));
        }
    } else if let Some(dir) = p.parent().filter(|d| d.is_dir()) {
        cmd.arg(dir);
    } else {
        return Err(format!("{path} no longer exists."));
    }
    own_spawn(&mut cmd).map_err(|e| e.to_string())
}

// ------------------------------------------------------------------ ad and tracker blocking

#[tauri::command]
fn adblock_state(st: State<AppState>) -> Value {
    let e = lock(&st.eng);
    let mut v = adblock::view(&e.cfg.adblock, &e.adblock_applied);
    v["stats"] = e.adblock_stats();
    v["elevated"] = json!(e.elevated);
    v["now"] = json!(now_ms());
    v
}

fn adblock_change(eng: &Shared, f: impl FnOnce(&mut adblock::Cfg)) {
    let mut e = lock(eng);
    f(&mut e.cfg.adblock);
    e.dirty_cfg = true;
    adblock::APPLY_NOW.store(true, Ordering::Relaxed);
}

#[tauri::command]
fn adblock_set(st: State<AppState>, on: bool) -> Res<String> {
    need_admin(&st.eng)?;
    adblock_change(&st.eng, |c| {
        c.on = on;
        c.paused_until = 0;
    });
    if on {
        adblock::REFRESH_NOW.store(true, Ordering::Relaxed);
    }
    Ok(if on { "Ad and tracker blocking is turning on: downloading the lists…".into() } else { "Ad and tracker blocking is off. Kestryl's lines are removed from the hosts file.".into() })
}

#[tauri::command]
fn adblock_list(st: State<AppState>, id: String, on: bool) -> Res<String> {
    if !adblock::LISTS.iter().any(|l| l.id == id) {
        return Err("Unknown list.".into());
    }
    adblock_change(&st.eng, |c| {
        c.lists.retain(|x| *x != id);
        if on {
            c.lists.push(id.clone());
        }
    });
    if on {
        adblock::REFRESH_NOW.store(true, Ordering::Relaxed);
    }
    Ok(String::new())
}

/// Adds (on = Some), switches (on = Some) or removes (remove) your own list address.
#[tauri::command]
fn adblock_custom(st: State<AppState>, url: String, on: Option<bool>, remove: Option<bool>) -> Res<String> {
    let url = url.trim().to_string();
    if !url.starts_with("https://") || url.len() > 500 || url.contains(char::is_whitespace) {
        return Err("Use a full https:// address of a hosts file, a list of names, or an adblock DNS list.".into());
    }
    let remove = remove.unwrap_or(false);
    let mut added = false;
    adblock_change(&st.eng, |c| {
        if remove {
            c.custom.retain(|x| x.url != url);
        } else if let Some(x) = c.custom.iter_mut().find(|x| x.url == url) {
            x.on = on.unwrap_or(true);
        } else if c.custom.len() < 20 {
            c.custom.push(adblock::Custom { url: url.clone(), on: on.unwrap_or(true) });
            added = true;
        }
    });
    if added || on == Some(true) {
        adblock::REFRESH_NOW.store(true, Ordering::Relaxed);
    }
    Ok(if added { "List added. Downloading it…".into() } else { String::new() })
}

/// Back to the recommended lists (Peter Lowe's only); your own lists and names stay as they are.
#[tauri::command]
fn adblock_recommended(st: State<AppState>) -> Res<String> {
    adblock_change(&st.eng, |c| c.lists = adblock::Cfg::default().lists);
    adblock::REFRESH_NOW.store(true, Ordering::Relaxed);
    Ok("Using the recommended list: Peter Lowe's.".into())
}

/// Your own names: kind "block" or "allow".
#[tauri::command]
fn adblock_name(st: State<AppState>, kind: String, name: String, add: bool) -> Res<String> {
    let n = adblock::clean(&firewall::clean_domain(&name).unwrap_or(name.clone())).ok_or_else(|| format!("\"{name}\" is not a name like ads.example.com."))?;
    if kind == "block" && adblock::protected(&n) && add {
        return Err(format!("{n} is needed by Windows, Microsoft Defender or Kestryl, so it is never blocked here. Use Block something below to block it in Windows Firewall instead."));
    }
    adblock_change(&st.eng, |c| {
        let list = if kind == "allow" { &mut c.allow } else { &mut c.block };
        list.retain(|x| *x != n);
        if add {
            list.push(n.clone());
        }
    });
    Ok(String::new())
}

#[tauri::command]
fn adblock_pause(st: State<AppState>, minutes: u64) -> Res<String> {
    need_admin(&st.eng)?;
    adblock_change(&st.eng, |c| c.paused_until = if minutes == 0 { 0 } else { now_ms() + minutes.min(24 * 60) * 60_000 });
    Ok(if minutes == 0 { "Blocking ads and trackers again.".into() } else { format!("Ad and tracker blocking paused for {minutes} minutes.") })
}

#[tauri::command]
fn adblock_refresh() -> Res<String> {
    adblock::REFRESH_NOW.store(true, Ordering::Relaxed);
    Ok("Downloading the lists again…".into())
}

/// Ad blocking in the background: applies changes, re-applies after a pause, downloads lists
/// you asked for. Lists are never updated by themselves (adblock::refresh).
fn adblock_loop(eng: Shared) {
    std::thread::sleep(Duration::from_secs(4));
    // Only a list that was never downloaded (the download failed when you ticked it) is fetched
    // by itself: 10 minutes after the start, then hourly. Not at once: right after signing in
    // Windows' DNS Client is still reading the hosts file it loaded at boot.
    let mut last_refresh = now_ms().saturating_sub(3600 * 1000) + 10 * 60 * 1000;
    let mut first = true;
    // A write that failed (the file held by another program) is tried again: 5 s, 10 s, ... 1 min.
    let mut retry_at = 0u64;
    let mut retry_gap = 5_000u64;
    // The write that failed was a change you made: its retries are written at once too, not
    // held back like automatic ones (a one-name change is under 1 %, and one a day).
    let mut yours_pending = false;
    loop {
        let now = now_ms();
        let (cfg, elevated, sim) = {
            let mut e = lock(&eng);
            if e.cfg.adblock.paused_until != 0 && e.cfg.adblock.paused_until <= now {
                e.cfg.adblock.paused_until = 0;
                e.dirty_cfg = true;
                adblock::APPLY_NOW.store(true, Ordering::Relaxed);
            }
            (e.cfg.adblock.clone(), e.elevated, e.sim)
        };
        let force = adblock::REFRESH_NOW.swap(false, Ordering::Relaxed);
        let asked = adblock::APPLY_NOW.swap(false, Ordering::Relaxed);
        let retrying = retry_at != 0 && now >= retry_at;
        let mut apply = asked || first || retrying;
        let yours = asked || force || (retrying && yours_pending);
        // Windows' name cache is emptied only for changes you make (so they apply at once).
        let flush = yours;
        if !sim && cfg.on && (force || now >= last_refresh + 3600 * 1000) {
            last_refresh = now;
            let (errs, changed) = adblock::refresh(&cfg, force);
            for (k, e) in &errs {
                log(&format!("adblock {k}: {e}"));
            }
            lock(&eng).adblock_applied.per.iter_mut().for_each(|p| p.3.clear());
            if changed || force {
                apply = true;
            }
            let mut e = lock(&eng);
            for (k, err) in errs {
                if let Some(p) = e.adblock_applied.per.iter_mut().find(|p| p.0 == k) {
                    p.3 = err;
                } else {
                    e.adblock_applied.per.push((k, 0, 0, err));
                }
            }
        }
        if apply && !sim {
            let was_first = std::mem::replace(&mut first, false);
            let active = cfg.on && cfg.paused_until <= now;
            let (names, per) = if active { adblock::build(&cfg) } else { (Vec::new(), Vec::new()) };
            // Automatic applies (start, list downloads, retries) wait for a real change, at most
            // one write a day (adblock::due); what you change is written at once.
            let current = std::fs::read(adblock::hosts_path()).unwrap_or_default();
            let wait = if yours { Ok(()) } else { adblock::due(&current, &names, cfg.written, now) };
            let mut kept: Option<HashSet<String>> = None;
            // Without administrator rights nothing is written; an existing section stays as it is.
            let res = if let Err(why) = wait {
                if why != "nothing to write" && why != "no change" {
                    log(&format!("adblock: hosts file left as it is ({why}); {} names would change it", names.len()));
                }
                kept = adblock::section_names(&current);
                Ok(())
            } else if elevated {
                adblock::write(&names, flush).map(|written| {
                    if written {
                        log(&format!("adblock: hosts section now {} names{}", names.len(), if names.len() > adblock::BIG { " (above the warning level)" } else { "" }));
                        let mut e = lock(&eng);
                        e.cfg.adblock.written = now;
                        e.dirty_cfg = true;
                    }
                })
            } else if active {
                Err("Needs administrator rights: use \"Restart as administrator\" at the top.".into())
            } else {
                Ok(())
            };
            let res = match res {
                Err(e) if elevated => {
                    yours_pending |= yours;
                    retry_at = now + retry_gap;
                    retry_gap = (retry_gap * 2).min(60_000);
                    log(&format!("adblock: {e}; trying again in {} s", (retry_at - now) / 1000));
                    Err(format!("{e}. Kestryl tries again by itself."))
                }
                r => {
                    retry_at = 0;
                    retry_gap = 5_000;
                    yours_pending = false;
                    r
                }
            };
            // Kestryl looks after the hosts file again: a cleanup an uninstall left for the next
            // start (then a reinstall or an update before the restart) is not needed.
            if was_first && elevated {
                adblock::cancel_boot_cleanup();
            }
            // What is in force: the names written, or the ones left in the file.
            let set: HashSet<String> = match (&res, kept) {
                (Ok(()), Some(k)) => k,
                (Ok(()), None) => names.iter().cloned().collect(),
                _ => lock(&eng).adblock.as_ref().clone(),
            };
            let shown = set.len();
            let mut e = lock(&eng);
            let errs: Vec<(String, String)> = e.adblock_applied.per.iter().filter(|p| !p.3.is_empty() && p.3 != "not downloaded yet").map(|p| (p.0.clone(), p.3.clone())).collect();
            e.adblock_names = set.len();
            e.adblock = Arc::new(set);
            let mut per = per;
            for (k, err) in errs {
                if let Some(p) = per.iter_mut().find(|p| p.0 == k) {
                    p.3 = err;
                }
            }
            e.adblock_applied = adblock::Applied { t: now, names: shown, err: res.err().unwrap_or_default(), per };
        }
        for _ in 0..20 {
            std::thread::sleep(Duration::from_millis(500));
            if adblock::APPLY_NOW.load(Ordering::Relaxed) || adblock::REFRESH_NOW.load(Ordering::Relaxed) {
                break;
            }
        }
    }
}

// ------------------------------------------------------------------ ask before connecting / only one program

#[tauri::command]
fn ask_state(st: State<AppState>) -> Value {
    // Before the engine is locked: while filters are being set this waits for them, and
    // everything else in Kestryl would wait with it.
    let plan = format!("{:?}", wfp::current()).split([' ', '{']).next().unwrap_or("").to_string();
    let e = lock(&st.eng);
    let allowed: Vec<Value> = e
        .cfg
        .ask
        .allowed
        .iter()
        .map(|k| json!({ "exe": k, "name": k.rsplit('\\').next().unwrap_or(k), "exists": std::path::Path::new(k).exists(), "windows": k.starts_with(&windows_dir().display().to_string().to_lowercase()) }))
        .collect();
    json!({ "on": e.cfg.ask.on, "allowed": allowed, "pending": e.ask_pending, "elevated": e.elevated, "plan": plan })
}

#[tauri::command]
fn ask_set(st: State<AppState>, on: bool) -> Res<String> {
    need_admin(&st.eng)?;
    let mut e = lock(&st.eng);
    log(&format!("ask before connecting: {}", if on { "on" } else { "off" }));
    if on {
        let n = e.ask_start();
        Ok(format!("Ask before connecting is on. {n} programs Kestryl has already seen are allowed; any other program is held back until you answer its pop-up."))
    } else {
        e.cfg.ask.on = false;
        e.ask_pending.clear();
        e.dirty_cfg = true;
        e.wfp_dirty = true;
        Ok("Ask before connecting is off: programs connect without asking again.".into())
    }
}

#[tauri::command]
fn ask_answer(st: State<AppState>, exe: String, allow: bool) -> Res<String> {
    answer_ask(&st.eng, &exe, allow)
}

fn answer_ask(eng: &Shared, exe: &str, allow: bool) -> Res<String> {
    if !allow {
        need_admin(eng)?; // it is blocked with a Windows Firewall rule
    }
    let msg = lock(eng).ask_answer(exe, allow);
    save_cfg_now(eng);
    Ok(msg)
}

/// Takes a program off the allow list (it is asked about again next time).
#[tauri::command]
fn ask_remove(st: State<AppState>, exe: String) -> Res<String> {
    let mut e = lock(&st.eng);
    let k = exe.to_lowercase();
    e.cfg.ask.allowed.retain(|a| *a != k);
    e.dirty_cfg = true;
    e.wfp_dirty = true;
    Ok(String::new())
}

#[tauri::command]
async fn only_start(st: State<'_, AppState>, exe: String, minutes: u64, folder: bool) -> Res<String> {
    need_admin(&st.eng)?;
    let p = std::path::Path::new(&exe);
    if !p.is_file() || !exe.to_lowercase().ends_with(".exe") {
        return Err("Choose a program (.exe) that exists on this PC.".into());
    }
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let dir = p.parent().map(|d| d.display().to_string()).unwrap_or_default();
    if folder && (dir.len() < 4 || in_windows_dir(&dir)) {
        return Err("The program's folder is the Windows folder or a drive; choose without \"its folder\".".into());
    }
    let now = now_ms();
    let o = engine::OnlyApp { name: name.clone(), apps: vec![exe.clone()], dirs: if folder { vec![dir] } else { vec![] }, start: now, until: if minutes == 0 { 0 } else { now + minutes.min(24 * 60) * 60_000 } };
    let (seq, plan, before) = {
        let mut e = lock(&st.eng);
        let before = e.only.replace(o);
        let (seq, plan) = e.wfp_request();
        (seq, plan, before)
    };
    if let Err(err) = bg(move || wfp::set_seq(seq, &plan, held_tx())).await {
        // The filters are as they were (all or nothing): so is the engine.
        let mut e = lock(&st.eng);
        e.only = before;
        e.wfp_dirty = true;
        return Err(err);
    }
    log(&format!("only one program online: {exe}{}{}", if folder { " and its folder" } else { "" }, if minutes == 0 { String::new() } else { format!(", {minutes} min") }));
    // Filters only stop new connections: close the others' open ones.
    let keep: HashSet<u32> = {
        let e = lock(&st.eng);
        let k = exe.to_lowercase();
        let d = if folder { p.parent().map(|d| d.display().to_string().to_lowercase() + "\\") } else { None };
        e.procs.values().filter(|x| !x.exited && (x.exe_key() == k || d.as_ref().is_some_and(|d| x.exe_key().starts_with(d.as_str())))).map(|x| x.pid).collect()
    };
    let n = bg(move || Ok(firewall::drop_tcp_except(&keep))).await?;
    Ok(format!("Only {name}{} can go online now{}. Closed {n} open connection(s) of other programs. Press End in the red bar to undo; quitting Kestryl undoes it too.", if folder { " and the programs in its folder" } else { "" }, if minutes == 0 { String::new() } else { format!(", for {minutes} minutes") }))
}

#[tauri::command]
async fn only_stop(st: State<'_, AppState>) -> Res<String> {
    let (seq, plan, before) = {
        let mut e = lock(&st.eng);
        let before = e.only.take();
        let (seq, plan) = e.wfp_request();
        (seq, plan, before)
    };
    if let Err(err) = bg(move || wfp::set_seq(seq, &plan, held_tx())).await {
        // The filters are still in force (all or nothing): the red bar must keep saying so.
        let mut e = lock(&st.eng);
        if e.only.is_none() {
            e.only = before;
        }
        e.wfp_dirty = true;
        return Err(err);
    }
    log("only one program online: ended");
    Ok("Every program can go online again. Apps whose connections were cut retry on their own and may need a moment; reload a web page to reconnect it right away.".into())
}

fn in_windows_dir(p: &str) -> bool {
    p.to_lowercase().starts_with(&windows_dir().display().to_string().to_lowercase())
}

static HELD_TX: std::sync::OnceLock<std::sync::mpsc::Sender<wfp::Blocked>> = std::sync::OnceLock::new();

fn held_tx() -> Option<std::sync::mpsc::Sender<wfp::Blocked>> {
    HELD_TX.get().cloned()
}

// ------------------------------------------------------------------ profiles and timed blocks

#[tauri::command]
fn profile_add(st: State<AppState>, name: String) -> Res<String> {
    let name = name.trim().chars().take(30).collect::<String>();
    if name.is_empty() {
        return Err("Give the profile a name, like Gaming or Public Wi-Fi.".into());
    }
    let mut e = lock(&st.eng);
    if e.cfg.profiles.iter().any(|p| p.name.eq_ignore_ascii_case(&name)) {
        return Err(format!("There is a profile called {name} already."));
    }
    if e.cfg.profiles.len() >= 12 {
        return Err("12 profiles at most.".into());
    }
    e.cfg.profiles.push(config::Profile { name: name.clone(), rules: vec![] });
    e.dirty_cfg = true;
    Ok(format!("Profile {name} added. Put blocks in it with the Profile menu next to each block."))
}

#[tauri::command]
async fn profile_remove(st: State<'_, AppState>, name: String) -> Res<String> {
    // Its blocks are switched on again, which only an administrator can do.
    if lock(&st.eng).cfg.profiles.iter().any(|p| p.name == name && !p.rules.is_empty()) {
        need_admin(&st.eng)?;
    }
    let ids = {
        let mut e = lock(&st.eng);
        let ids: Vec<String> = e.cfg.profiles.iter().find(|p| p.name == name).map(|p| p.rules.clone()).unwrap_or_default();
        e.cfg.profiles.retain(|p| p.name != name);
        if e.cfg.profile == name {
            e.cfg.profile.clear();
        }
        e.dirty_cfg = true;
        ids
    };
    // Its blocks stay, and apply all the time again.
    if !ids.is_empty() {
        let e2 = st.eng.clone();
        bg(move || {
            firewall::set_enabled(&ids, true)?;
            refresh_blocks(&e2);
            Ok(())
        })
        .await?;
    }
    Ok(format!("Profile {name} removed; its blocks now apply all the time."))
}

/// Switches to a profile ("" = none).
#[tauri::command]
async fn profile_set(st: State<'_, AppState>, name: String) -> Res<String> {
    need_admin(&st.eng)?;
    let (on, off) = {
        let mut e = lock(&st.eng);
        if !name.is_empty() && !e.cfg.profiles.iter().any(|p| p.name == name) {
            return Err("That profile is gone.".into());
        }
        e.cfg.profile = name.clone();
        e.dirty_cfg = true;
        e.profile_rules()
    };
    let (n_on, n_off) = (on.len(), off.len());
    let e2 = st.eng.clone();
    bg(move || {
        firewall::set_enabled(&off, false)?;
        firewall::set_enabled(&on, true)?;
        refresh_blocks(&e2); // which blocks are in force now (Data use, ask before connecting)
        Ok(())
    })
    .await?;
    save_cfg_now(&st.eng);
    Ok(if name.is_empty() { format!("No profile on. {n_off} profile block(s) paused.") } else { format!("Profile {name} is on: {n_on} block(s) on, {n_off} block(s) of other profiles paused.") })
}

/// Puts a rule in a profile ("" = in none: always on).
#[tauri::command]
async fn profile_assign(st: State<'_, AppState>, id: String, profile: String) -> Res<String> {
    need_admin(&st.eng)?;
    if !firewall::is_own_rule(&id) {
        return Err("Only Kestryl's own blocks can go in a profile.".into());
    }
    let on = {
        let mut e = lock(&st.eng);
        for p in e.cfg.profiles.iter_mut() {
            p.rules.retain(|r| *r != id);
        }
        if !profile.is_empty() {
            let Some(p) = e.cfg.profiles.iter_mut().find(|p| p.name == profile) else { return Err("That profile is gone.".into()) };
            p.rules.push(id.clone());
        }
        e.dirty_cfg = true;
        profile.is_empty() || e.cfg.profile == profile
    };
    save_cfg_now(&st.eng);
    let ids = vec![id];
    let e2 = st.eng.clone();
    bg(move || {
        firewall::set_enabled(&ids, on)?;
        refresh_blocks(&e2);
        Ok(())
    })
    .await?;
    Ok(String::new())
}

/// A block's time limit: removed by itself after `minutes` (None or 0: kept until removed).
#[tauri::command]
fn rule_expiry(st: State<AppState>, id: String, minutes: Option<u64>) -> Res<String> {
    if !firewall::is_own_rule(&id) {
        return Err("Only Kestryl's own blocks can have a time limit.".into());
    }
    let mut e = lock(&st.eng);
    match minutes.filter(|m| *m > 0) {
        Some(m) => {
            e.cfg.expiry.insert(id, now_ms() + m * 60_000);
        }
        None => {
            e.cfg.expiry.remove(&id);
        }
    }
    e.dirty_cfg = true;
    drop(e);
    save_cfg_now(&st.eng);
    Ok(String::new())
}

// ------------------------------------------------------------------ data use

#[tauri::command]
fn usage_view(st: State<AppState>, start: Option<String>) -> Value {
    let e = lock(&st.eng);
    let mut v = e.usage.view(&local_day_hour().0, start.as_deref(), &e.cfg.limits, &e.blocked_apps);
    v["day"] = json!(e.cfg.usage_day);
    v["now"] = json!(now_ms());
    v
}

/// Sets (bytes > 0) or removes a limit; key "" = all programs together.
#[tauri::command]
fn usage_limit(st: State<AppState>, key: String, name: String, bytes: u64, block: bool) -> Res<String> {
    let msg = lock(&st.eng).set_limit(&key, &name, bytes, block, now_ms())?;
    save_cfg_now(&st.eng);
    Ok(msg)
}

/// The day of the month the data plan renews; the current period is counted again from history.
#[tauri::command]
fn usage_day(st: State<AppState>, day: u32) -> Res<String> {
    let day = day.clamp(1, 28);
    let mut e = lock(&st.eng);
    if e.cfg.usage_day == day {
        return Ok(String::new());
    }
    e.cfg.usage_day = day;
    e.dirty_cfg = true;
    let (today, _) = local_day_hour();
    let mut days: Vec<history::Day> = e.done_days.clone();
    days.push(e.today.clone());
    if !e.sim {
        for n in 1..=31i64 {
            if let Some(d) = day_number(&today).map(|t| day_string(t - n)).and_then(|d| history::load(&d)) {
                days.push(d);
            }
        }
    }
    e.usage.backfill(&today, day, &days);
    e.usage_dirty = true;
    Ok(format!("Periods now start on day {day} of each month. This period was counted again from the daily history."))
}

// ------------------------------------------------------------------ devices on the network

#[tauri::command]
fn devices_view(st: State<AppState>) -> Value {
    let mut v = devices::view(now_ms());
    v["alerts"] = json!(lock(&st.eng).cfg.device_alerts);
    v
}

#[tauri::command]
fn devices_scan(st: State<AppState>) -> Res<String> {
    if lock(&st.eng).sim {
        devices::simulate(now_ms()); // the demo never scans the real network
        return Ok(String::new());
    }
    if !devices::begin() {
        return Ok(String::new());
    }
    let eng = st.eng.clone();
    std::thread::spawn(move || {
        let nets = devices::local_nets(&lock(&eng).adapters);
        match devices::scan(&nets, &devices::set_stage) {
            Ok((key, subnet, gw, devs)) => {
                let new = devices::merge(&key, &subnet, &gw, devs, now_ms());
                devices::finish(None);
                device_notes(&eng, new);
            }
            Err(err) => devices::finish(Some(err)),
        }
    });
    Ok(String::new())
}

fn device_notes(eng: &Shared, new: Vec<devices::Device>) {
    let mut e = lock(eng);
    if !e.cfg.device_alerts || e.sim {
        return;
    }
    let now = now_ms();
    for d in new {
        let what = d.names.first().cloned().unwrap_or_else(|| if d.vendor.is_empty() { if d.random_mac { "A phone or tablet (private address)".into() } else { "An unknown device".into() } } else { format!("A {} device", d.vendor) });
        e.raise_sys(
            now,
            detect::Finding {
                rule: "new_device",
                sev: 1,
                title: format!("New device on your network: {what} ({})", d.ip),
                why: format!("{what} at {} ({}) joined this network for the first time since Kestryl started watching it. A new phone, TV or guest is normal. If you don't know it and this is your home network, change your Wi-Fi password.", d.ip, if d.mac.is_empty() { "no hardware address" } else { &d.mac }),
                group: format!("dev|{}", d.mac),
            },
            "Your network",
        );
    }
}

#[tauri::command]
fn device_rename(mac: String, name: String) -> Res<String> {
    devices::rename(&mac, &name).map(|_| String::new())
}

#[tauri::command]
fn device_forget(mac: String) -> Res<String> {
    devices::forget(&mac);
    Ok("Removed from the list. It shows up again (as new) when it is seen next time.".into())
}

#[tauri::command]
fn set_device_alerts(st: State<AppState>, on: bool) -> Res<String> {
    let mut e = lock(&st.eng);
    e.cfg.device_alerts = on;
    e.dirty_cfg = true;
    Ok(String::new())
}

/// Every 5 minutes, without sending anything: devices seen for the first time in Windows'
/// neighbour table.
fn devices_loop(eng: Shared) {
    std::thread::sleep(Duration::from_secs(90));
    loop {
        let (on, sim, nets) = {
            let e = lock(&eng);
            (e.cfg.device_alerts, e.sim, devices::local_nets(&e.adapters))
        };
        if on && !sim {
            let new = devices::passive(&nets, now_ms());
            device_notes(&eng, new);
        }
        std::thread::sleep(Duration::from_secs(300));
    }
}

// ------------------------------------------------------------------ dashboard in a browser

#[tauri::command]
fn web_state(st: State<AppState>) -> Value {
    let e = lock(&st.eng);
    let nets = devices::local_nets(&e.adapters);
    let c = &e.cfg.web;
    json!({ "on": c.on, "port": c.port, "lan": c.lan, "running": web::running().map(|r| r.0), "links": web::links(c, &nets),
            "err": web::LAST_ERR.lock().map(|s| s.clone()).unwrap_or_default(), "elevated": e.elevated })
}

#[tauri::command]
async fn web_set(st: State<'_, AppState>, on: bool, port: u16, lan: bool) -> Res<String> {
    if lan && on {
        need_admin(&st.eng)?; // the firewall rule
    }
    let cfg = {
        let e = lock(&st.eng);
        let mut c = e.cfg.web.clone();
        c.on = on;
        c.port = port;
        c.lan = lan;
        if c.token.is_empty() {
            c.token = web::new_token();
        }
        c
    };
    web::apply(&cfg, &st.eng)?;
    {
        let mut e = lock(&st.eng);
        e.cfg.web = cfg.clone();
        e.dirty_cfg = true;
    }
    let rule = if cfg.on && cfg.lan { Some(cfg.port) } else { None };
    if lock(&st.eng).elevated {
        bg(move || firewall::web_rule(rule)).await?;
        lock(&st.eng).fw_forget(firewall::WEB_RULE);
    }
    Ok(if !cfg.on { "The dashboard is off.".into() } else if cfg.lan { format!("The dashboard is on, port {}, for this PC and your local network.", cfg.port) } else { format!("The dashboard is on, port {}, for this PC only.", cfg.port) })
}

/// A new secret key: links given out before stop working.
#[tauri::command]
fn web_new_key(st: State<AppState>) -> Res<String> {
    let cfg = {
        let mut e = lock(&st.eng);
        e.cfg.web.token = web::new_token();
        e.dirty_cfg = true;
        e.cfg.web.clone()
    };
    web::apply(&cfg, &st.eng)?;
    Ok("New link made. Old links no longer open the dashboard.".into())
}

/// Opens the dashboard on this PC in the default browser.
#[tauri::command]
fn web_open(st: State<AppState>) -> Res<()> {
    let (c, running) = {
        let e = lock(&st.eng);
        (e.cfg.web.clone(), web::running())
    };
    if running.is_none() {
        return Err("Switch the dashboard on first.".into());
    }
    // explorer.exe opens it in the default browser, not elevated like Kestryl. It cannot take
    // a "?k=" link (it opened a folder), so the key goes in the path.
    let url = web::open_link(&c);
    let mut cmd = std::process::Command::new(windows_dir().join("explorer.exe"));
    cmd.arg(url);
    own_spawn(&mut cmd).map_err(|e| e.to_string())
}

// ------------------------------------------------------------------ review, issues

/// Status, "Action needed": Seen hides a row until what it says changes (`sig`: the row's text,
/// which counts what is new). None shows it again.
#[tauri::command]
fn status_seen(st: State<AppState>, key: String, sig: Option<String>) -> Res<String> {
    let mut e = lock(&st.eng);
    match sig {
        Some(s) => {
            e.cfg.status_seen.insert(key, s);
        }
        None if key.is_empty() => e.cfg.status_seen.clear(),
        None => {
            e.cfg.status_seen.remove(&key);
        }
    }
    e.dirty_cfg = true;
    Ok(String::new())
}

/// "Programs to review once": mark as seen (or not). A changed file comes back.
#[tauri::command]
fn review_seen(st: State<AppState>, keys: Vec<String>, on: bool) -> Res<String> {
    let mut e = lock(&st.eng);
    let n = keys.len();
    for k in keys {
        let k = k.to_lowercase();
        if on {
            let fp = e.review_fp(&k);
            e.cfg.reviewed.insert(k, fp);
        } else {
            e.cfg.reviewed.remove(&k);
        }
    }
    e.dirty_cfg = true;
    Ok(if on && n > 1 { format!("{n} programs marked as seen.") } else { String::new() })
}

/// Fixed pages the UI may open in the browser (the page can never ask for any other address):
/// "issues" = report a problem on GitHub, "abuse" = get a free abuse.ch Auth-Key.
#[tauri::command]
fn open_link(which: String) -> Res<()> {
    let url = match which.as_str() {
        "issues" => format!("https://github.com/{}/issues/new/choose", update::REPO),
        "abuse" => "https://auth.abuse.ch/".to_string(),
        _ => return Err("Unknown page.".into()),
    };
    let mut cmd = std::process::Command::new(windows_dir().join("explorer.exe"));
    cmd.arg(url);
    own_spawn(&mut cmd).map_err(|e| e.to_string())
}

// ------------------------------------------------------------------ pop-up

#[tauri::command]
fn toast_current(st: State<AppState>) -> Value {
    let e = lock(&st.eng);
    json!({ "alert": e.last_toast, "more": 0, "theme": e.cfg.theme })
}

#[tauri::command]
async fn toast_action(app: AppHandle, st: State<'_, AppState>, id: u64, action: String) -> Res<String> {
    let a = {
        let mut e = lock(&st.eng);
        let a = e.alerts.iter_mut().find(|a| a.id == id).ok_or("That alert is gone.")?;
        a.read = true;
        a.clone()
    };
    match action.as_str() {
        "allow" | "deny" if a.rule == "ask_connect" => answer_ask(&st.eng, &a.exe, action == "allow"),
        "block" if a.rule == "ask_connect" => answer_ask(&st.eng, &a.exe, false),
        "block" => do_block_app(st.eng.clone(), a.exe, Some(a.pid)).await,
        "details" => {
            show_main(&app);
            let _ = app.emit_to("main", "open-alert", id);
            Ok(String::new())
        }
        _ => Ok(String::new()),
    }
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        // Opened from the tray, Windows often refuses the focus (it protects the window the
        // user was in) and leaves Kestryl behind others; on top for a moment brings it forward.
        let _ = w.set_always_on_top(true);
        let _ = w.set_focus();
        let _ = w.set_always_on_top(false);
    }
}

fn show_toast(app: &AppHandle, a: &Alert, more: usize, theme: &str) {
    let Some(w) = app.get_webview_window("toast") else { return };
    if let Ok(Some(m)) = w.primary_monitor() {
        let wa = m.work_area();
        let sf = m.scale_factor();
        let (ww, wh) = ((380.0 * sf) as i32, (156.0 * sf) as i32);
        let margin = (14.0 * sf) as i32;
        let x = wa.position.x + wa.size.width as i32 - ww - margin;
        let y = wa.position.y + wa.size.height as i32 - wh - margin;
        let _ = w.set_position(tauri::PhysicalPosition::new(x, y));
    }
    let _ = app.emit_to("toast", "toast", json!({ "alert": a, "more": more, "theme": theme }));
    let _ = w.show();
}

// ------------------------------------------------------------------ background loop

/// Hides loopback, virtual switches and filter-driver layers ("Ethernet-WFP Packet
/// Filter Driver-0000"), which repeat the real adapter's counters and would double-count.
fn skip_adapter(name: &str) -> bool {
    let n = name.to_lowercase();
    let b = n.as_bytes();
    let filter_layer = b.len() > 5 && b[b.len() - 5] == b'-' && b[b.len() - 4..].iter().all(u8::is_ascii_digit);
    filter_layer
        || [
            "loopback", "-wfp", "-qos", "filter", "-npcap", "kernel debug", "teredo", "isatap", "6to4", "ip-https",
            "vethernet (wsl", "vethernet (default switch)", "-virtual switch extension",
        ]
        .iter()
        .any(|s| n.contains(s))
}

/// Is monitoring intact? ETW sessions alive, events flowing. Restarts what was stopped.
fn health_check(eng: &Shared, traffic: u64, events_before: &mut u64, minute: bool) {
    let (full, sim, files_expected, events) = {
        let e = lock(eng);
        (e.mode == "full", e.sim, e.cfg.file_watch && e.health.files.is_some(), e.stats.events)
    };
    lock(eng).stats.file_events = collect::FILE_EVENTS.load(std::sync::atomic::Ordering::Relaxed);
    if !full || sim {
        return;
    }
    let now = now_ms();
    let net = collect::session_query(collect::SESSION);
    let files = files_expected.then(|| collect::session_query(collect::FILE_SESSION));
    let gone = |r: &Result<(u32, u32), u32>| matches!(r, Err(4201));
    let lost: u64 = [Some(&net), files.as_ref()].into_iter().flatten().filter_map(|r| r.as_ref().ok()).map(|(a, b)| *a as u64 + *b as u64).sum();
    // Stopped by Kestryl itself meanwhile: it is closing, or file monitoring was switched off.
    if CLOSING.load(Ordering::SeqCst) {
        return;
    }
    let files_on = {
        let e = lock(eng);
        e.cfg.file_watch && e.health.files.is_some()
    };
    let (restart_net, restart_files) = (gone(&net), files_on && files.as_ref().is_some_and(gone));
    // Bytes moving on the adapters but not one network event in a minute: blinded.
    let blind = minute && *events_before > 0 && events == *events_before && traffic >= 20 * MB && !restart_net;
    if minute {
        *events_before = events;
    }
    {
        let mut e = lock(eng);
        e.health.net = Some(!restart_net);
        if files_expected && files_on {
            e.health.files = Some(!restart_files);
        }
        e.health.lost = lost;
        e.health.checked = now;
        e.health.blind = blind;
        if restart_net || restart_files || blind {
            e.health.restarts += 1;
            let fd = if blind {
                detect::Finding {
                    rule: "monitor_blind",
                    sev: 1,
                    title: "Kestryl stopped receiving network events".into(),
                    why: "Over 20 MB moved on the network adapters, but Windows sent Kestryl no network events for a whole minute, so it could not see who was talking. Kestryl restarted its tracing. Virtual machines (WSL, Docker, Hyper-V) can cause this when nothing else is online. If it keeps happening while you use the PC, something with administrator rights may be interfering; run a full virus scan.".into(),
                    group: "blind".into(),
                }
            } else {
                detect::Finding {
                    rule: "monitor_stopped",
                    sev: 3,
                    title: "Something stopped Kestryl's monitoring".into(),
                    why: format!("Windows reports that Kestryl's {} tracing session is gone, so for a moment Kestryl could not see {}. Only a program with administrator rights can stop it: malware does this to hide. Kestryl restarted it. If this happens again, run a full virus scan.", if restart_net { "network" } else { "file" }, if restart_net { "network traffic" } else { "which programs open your passwords and files" }),
                    group: "etw".into(),
                }
            };
            e.raise_sys(now, fd, "Kestryl");
        }
    }
    if restart_net || blind {
        if blind {
            collect::stop_etw();
        }
        match collect::start_etw(eng) {
            Ok(()) => lock(eng).health.net = Some(true),
            Err(err) => log(&format!("ETW restart failed: {err}")),
        }
    }
    if restart_files {
        match collect::start_files(eng) {
            Ok(()) => lock(eng).health.files = Some(true),
            Err(err) => log(&format!("file trace restart failed: {err}")),
        }
    }
}

/// Firewall work queued by the engine: timed blocks ending, data-limit and ask-prompt blocks.
fn run_fw_tasks(eng: &Shared, tasks: Vec<engine::FwTask>) {
    let _one = firewall::changing();
    let mut changed = false;
    for t in tasks {
        match t {
            engine::FwTask::Remove(id) => match firewall::remove(&id) {
                Ok(()) => {
                    log(&format!("time is up: removed {id}"));
                    lock(eng).rule_removed(&id);
                    save_cfg_now(eng);
                    changed = true;
                }
                Err(err) => log(&format!("could not remove {id}: {err}")),
            },
            engine::FwTask::Block { exe, until, why } => match firewall::block_app(&exe) {
                Ok(_) => {
                    let id = firewall::rule_id("app", &exe);
                    let pids = {
                        let mut e = lock(eng);
                        if until > 0 {
                            e.cfg.expiry.insert(id.clone(), until);
                        } else {
                            e.cfg.expiry.remove(&id); // blocked for good: an older end time goes
                        }
                        e.blocked_apps.insert(exe.to_lowercase(), id);
                        e.dirty_cfg = true;
                        e.pids_of(&exe)
                    };
                    for p in pids {
                        firewall::drop_tcp(Some(p), None);
                    }
                    save_cfg_now(eng);
                    log(&format!("blocked {exe} ({why})"));
                    changed = true;
                }
                Err(err) => {
                    log(&format!("could not block {exe} ({why}): {err}"));
                    if why == engine::LIMIT_WHY {
                        lock(eng).limit_block_failed(&exe, now_ms());
                    }
                }
            },
        }
    }
    if changed {
        if let Ok(v) = firewall::list() {
            lock(eng).set_blocks(&v);
        }
    }
}

static AUDIT_LOCK: Mutex<()> = Mutex::new(());

/// The security check (antivirus, firewall, certificates, startup, ...), then alerts for changes.
fn run_audit(eng: &Shared) {
    let _one = AUDIT_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    match audit::run() {
        Ok(v) => lock(eng).apply_audit(now_ms(), v),
        Err(err) => {
            log(&format!("security check failed: {err}"));
            lock(eng).audit_error = err;
        }
    }
    // Blocks changed outside Kestryl (Windows' own firewall window) are seen even while the
    // window is closed to the tray (it no longer reads the rules every 30 s then).
    refresh_blocks(eng);
}

/// Reads Kestryl's firewall rules again, so the engine knows which blocks are on.
fn refresh_blocks(eng: &Shared) {
    if lock(eng).sim {
        return;
    }
    if let Ok(v) = firewall::list() {
        lock(eng).set_blocks(&v);
    }
}

/// At start (administrator only): cleans up after a crashed decryption session and
/// re-pushes blocked sites, then reads which programs and IPs are blocked.
fn firewall_start(eng: &Shared) {
    if is_elevated() {
        // A decryption session cut short by a crash: proxy back, certificate gone.
        decrypt::cleanup_after_crash(eng);
        firewall::autostart_follow_me();
        // Every blocked domain's rule gets its saved address list again: a run without
        // administrator rights, or a failed update, may have left the two different.
        let mut e = lock(eng);
        e.clean_domain_blocks();
        let all: Vec<String> = e.cfg.domain_blocks.iter().map(|b| b.domain.clone()).collect();
        for d in all {
            if !e.fw_updates.contains(&d) {
                e.fw_updates.push(d);
            }
        }
    }
    match firewall::list() {
        Ok(v) => lock(eng).set_blocks(&v),
        Err(err) => log(&format!("reading firewall rules failed: {err}")),
    }
    // Windows Firewall blocking every outgoing connection by default: most often the Cut off
    // of Kestryl 1.9.1 or earlier, still on after a restart. Once, at the first start of this
    // version as administrator, Kestryl sets back what that Cut off left: all three profiles on
    // Block in the PC's own settings (one set by Group Policy, or on one profile only, is left
    // alone). After that it never changes it by itself (some people set it on purpose), but
    // says so at once, with the way back.
    let first_check = is_elevated() && !lock(eng).cfg.legacy_cut_checked;
    if first_check {
        let cut = lock(eng).cut_off;
        if cut && firewall::outbound_block_left_by_old_cut_off() {
            match firewall::restore_outbound() {
                Ok(()) => {
                    log("cut off of Kestryl 1.9.1 or earlier found at start: Windows Firewall's default for outgoing connections set back to allow");
                    if let Ok(v) = firewall::list() {
                        lock(eng).set_blocks(&v);
                    }
                    lock(eng).raise_sys(
                        now_ms(),
                        detect::Finding {
                            rule: "fw_cut_off",
                            sev: 1,
                            title: "Internet restored: an old Cut off was still on".into(),
                            why: "Windows Firewall was still blocking every outgoing connection, as Kestryl's Cut off did up to version 1.9.1 (it outlived Kestryl and restarts). Kestryl set it back to Windows' default once, at the first start of this version. Cut off now ends by itself when Kestryl quits or the PC restarts.".into(),
                            group: "fw_cut_off_fixed".into(),
                        },
                        "Windows Firewall",
                    );
                }
                Err(err) => log(&format!("setting back an old cut off failed: {err}")),
            }
        }
        let mut e = lock(eng);
        e.cfg.legacy_cut_checked = true;
        e.dirty_cfg = true;
    }
    {
        let mut e = lock(eng);
        if e.cut_off {
            log("Windows Firewall blocks outgoing connections by default (cut off)");
            e.raise_sys(
                now_ms(),
                detect::Finding {
                    rule: "fw_cut_off",
                    sev: 3,
                    title: "Windows Firewall is blocking programs from going online".into(),
                    why: "Windows Firewall's default for outgoing connections is set to Block, so only programs with their own allow rule can connect: most apps, the Microsoft Store and Windows Search have no internet. Kestryl's Cut off button did this up to version 1.9.1, and it stayed on after Kestryl closed and after restarts. If you did not set it on purpose, press Restore in Kestryl's top bar (needs administrator).".into(),
                    group: "fw_cut_off".into(),
                },
                "Windows Firewall",
            );
        }
    }
    if is_elevated() {
        // Block profiles: rules of profiles that are off stay off (and the others on).
        let (on, off) = lock(eng).profile_rules();
        if let Err(err) = firewall::set_enabled(&off, false).and_then(|_| firewall::set_enabled(&on, true)) {
            log(&format!("block profiles: {err}"));
        }
        // Ask before connecting survives a restart (its filters ended with the last run). Said at
        // once: its filters do not show in Windows Firewall, and a hidden start at sign-in left
        // programs offline with nothing on screen saying why.
        let mut e = lock(eng);
        if e.cfg.ask.on {
            e.wfp_dirty = true;
            let n = e.cfg.ask.allowed.len();
            log(&format!("ask before connecting: on at start ({n} programs allowed)"));
            e.raise_sys(
                now_ms(),
                detect::Finding {
                    rule: "ask_on_at_start",
                    sev: 2,
                    title: "Ask before connecting is on: new programs are held back".into(),
                    why: format!("Only the {n} programs on your list and Windows' own programs may go online; any other program waits for your answer in Kestryl. If programs have no internet, turn Ask before connecting off in Settings."),
                    group: "ask_on_at_start".into(),
                },
                "Kestryl",
            );
        }
    }
}

/// The full check every 15 minutes, and within a minute of a change to a startup place.
fn audit_loop(eng: Shared) {
    std::thread::sleep(Duration::from_secs(3));
    run_audit(&eng);
    let mut last = now_ms();
    let mut fp = audit::quick_fingerprint();
    loop {
        std::thread::sleep(Duration::from_secs(20));
        let now = now_ms();
        let f = audit::quick_fingerprint();
        let changed = f != fp && now >= last + 60_000;
        if changed || now >= last + 15 * 60_000 {
            run_audit(&eng);
            last = now_ms();
            fp = audit::quick_fingerprint();
        }
    }
}

/// Threat lists: the cached copies at once, fresh downloads every 12 hours or on request.
fn intel_loop(eng: Shared) {
    let mut errs = HashMap::new();
    let key_set = !lock(&eng).cfg.abuse_key.is_empty();
    let first = intel::build(key_set, &errs);
    lock(&eng).set_intel(Arc::new(first));
    std::thread::sleep(Duration::from_secs(15));
    loop {
        let force = intel::REFRESH_NOW.swap(false, Ordering::Relaxed);
        let key = lock(&eng).cfg.abuse_key.clone();
        if intel::refresh(&key, force, &mut errs) || force {
            let fresh = intel::build(!key.is_empty(), &errs);
            lock(&eng).set_intel(Arc::new(fresh));
        }
        // A download that broke off or could not connect (a big ThreatFox answer on a flaky line,
        // the PC just woke up) is tried again in 3 minutes instead of 30.
        let flaky = errs.values().any(|e| e.contains("broke off") || e.contains("could not reach"));
        for _ in 0..(if flaky { 180 } else { 1800 }) {
            std::thread::sleep(Duration::from_secs(1));
            if intel::REFRESH_NOW.load(Ordering::Relaxed) {
                break;
            }
        }
    }
}

/// Known-safe services: the saved copies at once, fresh downloads once a day or on request.
fn safe_loop(eng: Shared) {
    let mut errs = HashMap::new();
    lock(&eng).set_safe(Arc::new(safe::build(&errs)));
    std::thread::sleep(Duration::from_secs(25));
    loop {
        let force = safe::REFRESH_NOW.swap(false, Ordering::Relaxed);
        if safe::refresh(force, &mut errs) || force {
            let fresh = safe::build(&errs);
            lock(&eng).set_safe(Arc::new(fresh));
        }
        for _ in 0..3600 {
            std::thread::sleep(Duration::from_secs(1));
            if safe::REFRESH_NOW.load(Ordering::Relaxed) {
                break;
            }
        }
    }
}

/// New Kestryl versions: a minute after start, then once a day (when switched on). A check that
/// failed (no internet yet after sign-in) is tried again after an hour, and one that was due
/// while the switch was off runs within a minute of switching it on.
fn update_loop(eng: Shared) {
    let mut next = now_ms() + 60_000;
    loop {
        std::thread::sleep(Duration::from_secs(30));
        let now = now_ms();
        // (A clock set back must not put the next check off for longer than a day.)
        if next > now + 24 * 3_600_000 {
            next = now;
        }
        if now < next || !lock(&eng).cfg.update_check {
            continue;
        }
        if let Some(r) = update::run_check() {
            lock(&eng).announce_update(now_ms(), &r.version, &r.notes);
        }
        let failed = update::STATE.lock().map(|s| !s.err.is_empty()).unwrap_or(false);
        next = now_ms() + if failed { 3_600_000 } else { 24 * 3_600_000 };
    }
}

/// Country and company data: the saved copy at once, a fresh download once a month.
fn geo_loop(eng: Shared) {
    if lock(&eng).sim {
        lock(&eng).geo = Arc::new(geo::demo());
        return;
    }
    let first = geo::build(); // a second or two of parsing, outside the engine lock
    lock(&eng).geo = Arc::new(first);
    std::thread::sleep(Duration::from_secs(20));
    loop {
        let force = geo::REFRESH_NOW.swap(false, Ordering::Relaxed);
        match geo::refresh(force) {
            Ok(saved) => {
                if let Ok(mut e) = geo::ERR.lock() {
                    e.clear();
                }
                if saved || force {
                    let g = geo::build();
                    lock(&eng).geo = Arc::new(g);
                }
            }
            Err(err) => {
                log(&format!("geo: {err}"));
                if let Ok(mut e) = geo::ERR.lock() {
                    *e = err;
                }
            }
        }
        for _ in 0..6 * 3600 {
            std::thread::sleep(Duration::from_secs(1));
            if geo::REFRESH_NOW.load(Ordering::Relaxed) {
                break;
            }
        }
    }
}

/// Screen lock and idle time, for "while you were away".
fn away_loop(eng: Shared) {
    loop {
        let (locked, idle) = away::presence();
        lock(&eng).on_presence(now_ms(), locked, idle);
        std::thread::sleep(Duration::from_secs(3));
    }
}

/// One file at a time: hash, then Microsoft Defender.
fn scan_loop(eng: Shared) {
    loop {
        let job = lock(&eng).next_scan();
        let Some(p) = job else {
            std::thread::sleep(Duration::from_secs(2));
            continue;
        };
        let (sim, skip) = {
            let e = lock(&eng);
            (e.sim, e.defender_skip())
        };
        let r = if sim { scan::demo(&p) } else { scan::run(&p, skip.as_deref()) };
        lock(&eng).on_scan(now_ms(), &p, r);
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Camera and microphone use, every 3 seconds (a few registry reads).
fn sensor_loop(eng: Shared) {
    loop {
        let uses = sensors::read();
        lock(&eng).on_sensors(now_ms(), uses);
        std::thread::sleep(Duration::from_secs(3));
    }
}

fn tick_loop(app: AppHandle, eng: Shared) {
    let mut nets = sysinfo::Networks::new_with_refreshed_list();
    let mut n: u64 = 0;
    let mut traffic_min: u64 = 0;
    let mut events_before: u64 = 0;
    loop {
        std::thread::sleep(Duration::from_secs(1));
        n += 1;
        nets.refresh(true);
        let (mut up, mut down) = (0u64, 0u64);
        let mut ads = Vec::new();
        let mut locals = HashSet::new();
        for (name, d) in nets.list() {
            for ipn in d.ip_networks() {
                locals.insert(norm_ip(ipn.addr));
            }
            if skip_adapter(name) {
                continue;
            }
            up += d.transmitted();
            down += d.received();
            ads.push(Adapter {
                name: name.clone(),
                mac: d.mac_address().to_string(),
                ips: d.ip_networks().iter().map(|i| format!("{}/{}", i.addr, i.prefix)).collect(),
                rx_rate: d.received(),
                tx_rate: d.transmitted(),
                rx_total: d.total_received(),
                tx_total: d.total_transmitted(),
            });
        }
        ads.sort_by(|a, b| b.rx_total.cmp(&a.rx_total));
        let now = now_ms();
        let (notify, fw, tip, save, theme) = {
            let mut e = lock(&eng);
            e.up = up;
            e.down = down;
            e.history.push_back([up, down]);
            if e.history.len() > 300 {
                e.history.pop_front();
            }
            e.adapters = ads;
            e.local_ips = locals;
            e.tick(now);
            let mut notify = std::mem::take(&mut e.notify);
            notify.sort_by_key(|a| a.sev); // the most severe of this second's alerts is shown
            if let Some(a) = notify.last() {
                e.last_toast = Some(a.clone());
            }
            // Without administrator rights the rules cannot change; every one is brought up
            // to date at the next start that has them (`firewall_start`).
            let mut fw = std::mem::take(&mut e.fw_updates);
            if !e.elevated || e.sim {
                fw.clear();
            }
            // Only one program online / ask before connecting: filters set outside the lock.
            let again = e.wfp_retry_due(now);
            if (std::mem::take(&mut e.wfp_dirty) || again) && e.elevated && !e.sim {
                let (seq, plan) = e.wfp_request();
                let e2 = eng.clone();
                std::thread::spawn(move || {
                    let r = wfp::set_seq(seq, &plan, held_tx());
                    lock(&e2).wfp_result(r.is_ok(), now_ms());
                    if let Err(err) = r {
                        log(&format!("filters: {err}"));
                    }
                });
            }
            let tasks = std::mem::take(&mut e.fw_tasks);
            if !tasks.is_empty() && e.elevated && !e.sim {
                let e2 = eng.clone();
                std::thread::spawn(move || run_fw_tasks(&e2, tasks));
            }
            let drops = std::mem::take(&mut e.drops);
            if !drops.is_empty() {
                std::thread::spawn(move || {
                    for (pid, ip) in drops {
                        let n = firewall::drop_tcp(Some(pid), Some(ip));
                        if n > 0 {
                            log(&format!("closed {n} connection(s) of pid {pid} to blocked {ip}"));
                        }
                    }
                });
            }
            let unread = e.alerts.iter().filter(|a| !a.read).count();
            let tip = format!(
                "Kestryl: up {}/s, down {}/s{}",
                fmt_bytes(up),
                fmt_bytes(down),
                if unread > 0 { format!(", {unread} new alert(s)") } else { String::new() }
            );
            let save = n % 5 == 0 && (e.dirty_alerts || e.dirty_cfg || e.away_dirty || (n % 60 == 0 && e.usage_dirty));
            if save {
                e.dirty_alerts = false;
                e.dirty_cfg = false;
            }
            // History: once a minute, and at once when the date changed.
            if e.sim {
                e.done_days.clear();
            } else if !e.done_days.is_empty() || (n % 60 == 0 && e.hist_dirty) {
                let e2 = eng.clone();
                std::thread::spawn(move || {
                    // One save at a time, and the numbers read once it is this one's turn: two
                    // at once mixed up the file, or put an older copy of today back.
                    let _saving = config::SAVE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
                    let (done, today) = {
                        let mut e = lock(&e2);
                        e.hist_dirty = false;
                        (std::mem::take(&mut e.done_days), e.today.clone())
                    };
                    for d in &done {
                        history::save(d);
                    }
                    history::save(&today);
                    if !done.is_empty() {
                        history::prune(&today.day);
                    }
                });
            }
            (notify, fw, tip, save, e.cfg.theme.clone())
        };
        // A decryption session ends by itself when its time is up.
        if decrypt::current().is_some_and(|d| now >= d.until) {
            let e2 = eng.clone();
            std::thread::spawn(move || end_session(&e2, "time is up"));
        }
        traffic_min += up + down;
        if n % 10 == 0 {
            let minute = n % 60 == 0;
            let e2 = eng.clone();
            let t = traffic_min;
            health_check(&e2, t, &mut events_before, minute);
            if minute {
                traffic_min = 0;
            }
        }
        if let Some(a) = notify.last() {
            show_toast(&app, a, notify.len() - 1, &theme);
        }
        if save {
            persist(&eng);
        }
        if !fw.is_empty() {
            let e2 = eng.clone();
            std::thread::spawn(move || {
                // The blocks as they are when it is this update's turn: one that was removed
                // meanwhile stays removed, and the newest address list is the one that is set.
                let _one = firewall::changing();
                let blocks = lock(&e2).domain_rules(&fw);
                for b in blocks {
                    if let Err(e) = firewall::update_ips(&b.id, &b.domain, &b.ips) {
                        log(&format!("domain rule update failed: {e}"));
                    }
                }
            });
        }
        if n % 2 == 0 {
            if let Some(t) = app.tray_by_id("tray") {
                let _ = t.set_tooltip(Some(tip));
            }
        }
    }
}

pub fn run() {
    // Running as administrator, the window's browser engine (WebView2) must not take its
    // settings from the environment: per-user variables can be set by any program the user
    // runs, and WEBVIEW2_BROWSER_EXECUTABLE_FOLDER would start that program's "browser" as
    // administrator (WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS could open a remote-control port).
    // Done first, before any other thread exists.
    // A build with the "qa" feature (never released) keeps them, for testing as administrator.
    if is_elevated() && !cfg!(feature = "qa") {
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().to_ascii_uppercase().starts_with("WEBVIEW2_") {
                std::env::remove_var(&k);
            }
        }
    }
    let args: Vec<String> = std::env::args().collect();
    let has = |f: &str| args.iter().any(|a| a == f);
    // The uninstaller: Kestryl's ad-blocking lines out of the hosts file, nothing else.
    if has("--cleanup") {
        adblock::cleanup();
        return;
    }
    let hidden = has("--hidden");
    // The demo is not in the published exe (build.rs); there --simulate starts Kestryl normally.
    let simulate = cfg!(demo) && has("--simulate");
    if has("--simulate") && !simulate {
        log("--simulate: the demo is not in this build (debug builds and --features demo have it)");
    }
    if has("--restarted") {
        // Let the old instance exit first: while it runs, the single-instance check would hand
        // over to it and end this one, and then it would quit too, leaving no Kestryl at all.
        // Up to 20 s (stopping the tracing and saving can take a while); 1.5 s without its id.
        let old = args.iter().position(|a| a == "--restarted").and_then(|i| args.get(i + 1)).and_then(|p| p.parse::<u32>().ok());
        match old {
            Some(pid) => {
                for _ in 0..200 {
                    if exe_of_pid(pid).is_empty() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            None => std::thread::sleep(Duration::from_millis(1500)),
        }
    }
    let (mut cfg, fresh) = config::load();
    if fresh {
        cfg.learning_until = now_ms() + 10 * 60_000;
    }
    let mut engine = Engine::new(cfg, config::load_alerts());
    engine.elevated = is_elevated();
    engine.sim = simulate;
    devices::NO_SAVE.store(simulate, Ordering::Relaxed);
    engine.home = geo::home_for(&engine.cfg.home_country);
    if !simulate {
        if let Some(d) = history::load(&engine.today.day) {
            engine.today = d; // continue today's numbers after a restart
        }
        history::prune(&engine.today.day);
        engine.away_reports = away::load().into_iter().collect();
        // Data use: the saved periods, or (first run of this version) this period from history.
        let (today, _) = local_day_hour();
        match usage::load() {
            Some(u) => engine.usage = u,
            None => {
                let mut days = vec![engine.today.clone()];
                for n in 1..=31i64 {
                    if let Some(d) = day_number(&today).map(|t| day_string(t - n)).and_then(|d| history::load(&d)) {
                        days.push(d);
                    }
                }
                engine.usage.backfill(&today, engine.cfg.usage_day, &days);
                engine.usage_dirty = true;
            }
        }
    }
    let eng: Shared = Arc::new(Mutex::new(engine));
    if fresh {
        persist(&eng);
    }
    let eng_setup = eng.clone();
    let eng_exit = eng.clone();

    let mut builder = tauri::Builder::default();
    if !simulate {
        // The demo may run next to the real monitor; the real one stays single.
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show_main(app)));
    }
    // Signed in-app updates (see update.rs); does nothing until Update now is used.
    builder = builder.plugin(tauri_plugin_updater::Builder::new().build());
    builder
        .manage(AppState { eng: eng.clone() })
        .invoke_handler(tauri::generate_handler![
            snapshot,
            flows,
            alerts,
            dns,
            network,
            network_extra,
            ip_info,
            rules,
            settings,
            alert_read,
            alert_dismiss,
            alert_dismiss_rule,
            trust,
            trust_dest,
            untrust_dest,
            set_dest_show,
            mute,
            save_settings,
            set_theme,
            set_home,
            block_app,
            block_ip,
            block_domain,
            block_port,
            unblock,
            set_lockdown,
            set_cutoff,
            kill,
            autostart,
            restart_admin,
            reveal,
            toast_current,
            toast_action,
            status,
            audit_now,
            history_days,
            history_day,
            proc_extra,
            ack_startup,
            peek,
            set_file_watch,
            intel_refresh,
            set_abuse_key,
            scan_file,
            open_virustotal,
            set_view,
            set_clip_guard,
            set_sensor_notify,
            set_safe,
            set_safe_service,
            safe_entries,
            safe_test,
            safe_refresh,
            update_state,
            update_check_now,
            set_update_check,
            update_open_page,
            open_support,
            update_install,
            data_map,
            geo_refresh,
            analytics_list,
            set_analytics,
            decrypt_state,
            decrypt_set_password,
            decrypt_start,
            decrypt_stop,
            decrypt_entries,
            decrypt_clear,
            adblock_state,
            adblock_set,
            adblock_list,
            adblock_recommended,
            adblock_custom,
            adblock_name,
            adblock_pause,
            adblock_refresh,
            ask_state,
            ask_set,
            ask_answer,
            ask_remove,
            only_start,
            only_stop,
            profile_add,
            profile_remove,
            profile_set,
            profile_assign,
            rule_expiry,
            usage_view,
            usage_limit,
            usage_day,
            devices_view,
            devices_scan,
            device_rename,
            device_forget,
            set_device_alerts,
            web_state,
            web_set,
            web_new_key,
            web_open,
            review_seen,
            status_seen,
            open_link
        ])
        .setup(move |app| {
            let eng = eng_setup;
            // The demo gets its own WebView2 profile: WebView2 cannot share one between the
            // elevated real monitor and a non-elevated demo.
            let webdir = simulate.then(|| std::env::temp_dir().join("kestryl-simulate-webview"));
            let mut main = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()));
            let mut toast = WebviewWindowBuilder::new(app, "toast", WebviewUrl::App("toast.html".into()));
            if let Some(d) = &webdir {
                main = main.data_directory(d.clone());
                toast = toast.data_directory(d.clone());
            }
            // Test builds only (the "qa" feature, never released): a remote-control port, since
            // WebView2 ignores WEBVIEW2_* settings when Kestryl runs as administrator.
            #[cfg(feature = "qa")]
            {
                const QA: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --remote-debugging-port=9333";
                main = main.additional_browser_args(QA);
                toast = toast.additional_browser_args(QA);
            }
            let main = main
                .title(if simulate { "Kestryl (simulation)" } else { "Kestryl" })
                .inner_size(1220.0, 780.0)
                .min_inner_size(940.0, 580.0)
                .center()
                .visible(!hidden)
                .build()?;
            let m2 = main.clone();
            main.on_window_event(move |ev| {
                if let WindowEvent::CloseRequested { api, .. } = ev {
                    api.prevent_close();
                    let _ = m2.hide();
                }
            });
            toast
                .title(if simulate { "Kestryl alert (simulation)" } else { "Kestryl alert" })
                .inner_size(380.0, 156.0)
                .decorations(false)
                .always_on_top(true)
                .skip_taskbar(true)
                .resizable(false)
                .focused(false)
                .focusable(false)
                .visible(false)
                .build()?;

            // Detection data (which files stealers go for) ships inside the app's compressed
            // UI assets rather than as plain text in kestryl.exe; see ui/rules.json.
            let loaded = app.asset_resolver().get("rules.json".into()).map(|a| a.bytes).ok_or_else(|| "rules.json is missing".to_string());
            if let Err(err) = loaded.and_then(|b| detect::load_rules(&b)) {
                log(&format!("detection rules: {err}"));
                lock(&eng).health.files_error = format!("Detection rules could not load: {err}");
            }
            // The browser dashboard's page and logo, from the same compressed assets.
            let asset = |n: &str| app.asset_resolver().get(n.into()).map(|a| a.bytes).unwrap_or_default();
            web::set_assets(asset("dash.html"), asset("brand-mark.png"));

            let popups = lock(&eng).cfg.popups;
            let pause = MenuItem::with_id(app, "popups", pause_text(popups), true, None::<&str>)?;
            app.manage(PauseItem(pause.clone()));
            let menu = Menu::with_items(
                app,
                &[
                    &MenuItem::with_id(app, "open", "Open Kestryl", true, None::<&str>)?,
                    &pause,
                    &PredefinedMenuItem::separator(app)?,
                    &MenuItem::with_id(app, "quit", "Quit (stops monitoring)", true, None::<&str>)?,
                ],
            )?;
            let eng_menu = eng.clone();
            let pause2 = pause.clone();
            TrayIconBuilder::with_id("tray")
                // A bolder 32 px drawing: the full icon's thin lines vanish at tray size.
                .icon(tauri::image::Image::from_bytes(include_bytes!("../icons/tray.png"))?)
                .tooltip("Kestryl")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(move |app, ev| match ev.id().as_ref() {
                    "open" => show_main(app),
                    "popups" => {
                        let on = {
                            let mut e = lock(&eng_menu);
                            e.cfg.popups = !e.cfg.popups;
                            e.dirty_cfg = true;
                            e.cfg.popups
                        };
                        let _ = pause2.set_text(pause_text(on));
                    }
                    "quit" => {
                        shutdown(&eng_menu);
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, ev| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                        show_main(tray.app_handle());
                    }
                })
                .build(app)?;

            let elevated = lock(&eng).elevated;
            let etw_ok = if elevated && !simulate {
                match collect::start_etw(&eng) {
                    Ok(()) => true,
                    Err(err) => {
                        log(&format!("ETW start failed: {err}"));
                        lock(&eng).etw_error = err;
                        false
                    }
                }
            } else {
                false
            };
            lock(&eng).mode = if etw_ok { "full" } else { "limited" }.into();
            if etw_ok {
                lock(&eng).health.net = Some(true);
                if lock(&eng).cfg.file_watch {
                    match collect::start_files(&eng) {
                        Ok(()) => lock(&eng).health.files = Some(true),
                        Err(err) => {
                            log(&format!("file trace start failed: {err}"));
                            lock(&eng).health.files_error = err;
                        }
                    }
                }
            }

            let e = eng.clone();
            std::thread::spawn(move || collect::poll_loop(e, !etw_ok));
            let (tx, rx) = std::sync::mpsc::channel();
            let e = eng.clone();
            let tx_known = tx.clone();
            std::thread::spawn(move || collect::proc_loop(e, tx));
            // Signatures of every program ever seen online, for the Status page review (slowly,
            // so checks for newly seen programs are not held up).
            let e = eng.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(60));
                let keys: Vec<String> = {
                    let e = lock(&e);
                    e.known.iter().filter(|k| k.contains('\\') && !e.sigs.contains_key(*k)).cloned().collect()
                };
                for chunk in keys.chunks(20) {
                    let ok: Vec<&String> = chunk.iter().filter(|k| std::path::Path::new(k.as_str()).is_file()).collect();
                    {
                        let mut e = lock(&e);
                        for k in &ok {
                            e.sigs.entry((*k).clone()).or_insert(SigInfo { status: "pending".into(), signer: String::new() });
                        }
                    }
                    for k in ok {
                        let _ = tx_known.send(k.clone());
                    }
                    std::thread::sleep(Duration::from_secs(8));
                }
            });
            if !simulate {
                let e = eng.clone();
                std::thread::spawn(move || firewall_start(&e));
            }
            let e = eng.clone();
            std::thread::spawn(move || audit_loop(e));
            let e = eng.clone();
            std::thread::spawn(move || scan_loop(e));
            if !simulate {
                let e = eng.clone();
                std::thread::spawn(move || intel_loop(e));
                let e = eng.clone();
                std::thread::spawn(move || safe_loop(e));
                let e = eng.clone();
                std::thread::spawn(move || update_loop(e));
                let e = eng.clone();
                std::thread::spawn(move || sensor_loop(e));
                let e = eng.clone();
                std::thread::spawn(move || away_loop(e));
                let e = eng.clone();
                std::thread::spawn(move || {
                    if let Err(err) = clip::listen(e) {
                        log(&format!("clipboard guard could not start: {err}"));
                    }
                });
            }
            let e = eng.clone();
            std::thread::spawn(move || geo_loop(e));
            if !simulate {
                let e = eng.clone();
                std::thread::spawn(move || adblock_loop(e));
                let e = eng.clone();
                std::thread::spawn(move || devices_loop(e));
                // Programs held back by "ask before connecting".
                let (htx, hrx) = std::sync::mpsc::channel::<wfp::Blocked>();
                let _ = HELD_TX.set(htx);
                let e = eng.clone();
                std::thread::spawn(move || {
                    while let Ok(b) = hrx.recv() {
                        if !b.inbound {
                            lock(&e).on_held(now_ms(), &b.app, &b.remote, b.port);
                        }
                    }
                });
                // The dashboard, if it was on.
                let wc = lock(&eng).cfg.web.clone();
                if wc.on {
                    if let Err(err) = web::apply(&wc, &eng) {
                        log(&format!("dashboard: {err}"));
                        *web::LAST_ERR.lock().unwrap_or_else(|p| p.into_inner()) = err;
                    }
                }
            }
            let e = eng.clone();
            std::thread::spawn(move || collect::sig_loop(e, rx));
            let e = eng.clone();
            let handle = app.handle().clone();
            std::thread::spawn(move || tick_loop(handle, e));
            if simulate {
                let e = eng.clone();
                std::thread::spawn(move || collect::simulate(e));
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building Kestryl")
        .run(move |_app, ev| {
            if let tauri::RunEvent::Exit = ev {
                shutdown(&eng_exit);
            }
        });
}

#[cfg(test)]
mod tests {
    #[test]
    fn adapters() {
        assert!(super::skip_adapter("Ethernet-WFP Packet Filter Driver-0000"));
        assert!(super::skip_adapter("Wi-Fi-WFP Native MAC Layer LightWeight Filter-0000"));
        assert!(super::skip_adapter("vEthernet (Default Switch)"));
        assert!(super::skip_adapter("Loopback Pseudo-Interface 1"));
        assert!(!super::skip_adapter("イーサネット"));
        assert!(!super::skip_adapter("イーサネット 2"));
        assert!(!super::skip_adapter("Wi-Fi"));
    }
}
