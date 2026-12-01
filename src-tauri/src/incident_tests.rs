//! Regression tests from the 2026-11-30 "whole PC offline, only Chrome works" incident.
//! Report: Claude outputs/incident-2026-11-30/INCIDENT_REPORT.md
//!
//! Tests marked BUG failed on 1.9.2 and pass with the fix.
//! Tests marked BEHAVIOUR pin down what happens today, so a change to it is a decision.

use crate::adblock;

/// Windows' DNS Client re-reads the whole hosts file at boot, on every change in the etc
/// folder and on `ipconfig /flushdns`. 20,000 names took about 40 s at boot, 65,000 about 3 minutes; with
/// 142,000 names on the affected PC Dnscache hung (SCM event 7011, every 3 min) and every
/// program using Windows DNS was offline. Chrome resolves names itself and kept working.
const SAFE_HOSTS_NAMES: usize = 20_000;

/// BUG: the lists switched on by default already hold ~66,500 names (OISD Small + Peter Lowe).
#[test]
fn incident_default_lists_fit_a_safe_hosts_file() {
    let n: usize = adblock::LISTS.iter().filter(|l| l.default_on).map(|l| l.approx).sum();
    assert!(n <= SAFE_HOSTS_NAMES, "default lists = ~{n} hosts entries");
}

/// BEHAVIOUR: the Ad blocking page warns (and asks before another list is turned on) well
/// below the size that hung Dnscache. The 20,000-name cap itself was removed on 1 Dec 2026
/// (the user's decision): big lists are written whole after that warning.
#[test]
#[allow(clippy::assertions_on_constants)] // a guard on the constant is the point
fn incident_warning_comes_before_a_slow_hosts_file() {
    assert!(adblock::BIG <= SAFE_HOSTS_NAMES, "BIG = {}", adblock::BIG);
}

/// BEHAVIOUR: the size of the section on the affected PC, and that an unchanged list never
/// rewrites the file (each rewrite costs a full Dnscache re-read).
#[test]
fn incident_hosts_section_size_and_no_needless_rewrite() {
    let names: Vec<String> = (0..142_000).map(|i| format!("ad{i:06}.tracker-example.net")).collect();
    let base = b"127.0.0.1 localhost\r\n".to_vec();
    let once = adblock::with_section(&base, &names);
    println!("hosts with 142,000 names: {} bytes", once.len());
    assert!(once.len() > 3_500_000);
    assert_eq!(adblock::with_section(&once, &names), once, "same names: identical bytes, nothing written");
    assert_eq!(adblock::with_section(&once, &[]), base, "turning off gives the user's file back");
}

/// BEHAVIOUR (keep passing): nothing may set Windows Firewall's default outbound action to
/// Block again. Kestryl <= 1.9.1 did for Cut off; on the affected PC it stayed on from
/// 27 Nov 17:14 to 30 Nov 07:04 through restarts.
#[test]
fn incident_no_code_sets_a_persistent_outbound_block() {
    let srcs = [
        ("lib.rs", include_str!("lib.rs")),
        ("firewall.rs", include_str!("firewall.rs")),
        ("engine.rs", include_str!("engine.rs")),
        ("wfp.rs", include_str!("wfp.rs")),
        ("safe.rs", include_str!("safe.rs")),
        ("away.rs", include_str!("away.rs")),
    ];
    for (name, s) in srcs {
        for line in s.lines() {
            let l = line.to_ascii_lowercase();
            if l.trim_start().starts_with("//") || l.contains("assert") {
                continue;
            }
            // Setting it (reading it is fine): "-DefaultOutboundAction Block", or netsh's "blockoutbound".
            let sets = l.contains("defaultoutboundaction block") || (l.contains("set-netfirewallprofile") && l.contains("block")) || l.contains("blockoutbound");
            assert!(!sets, "{name}: {line}");
        }
    }
}

/// BEHAVIOUR: "Ask before connecting" saved ON comes back at every start (also the hidden
/// start at logon) and holds back every program not on its list, through WFP filters that
/// Windows Firewall does not show and that stay with the firewall switched off. The affected
/// PC had it on since QA on 26 Nov. Change this test when the start-up behaviour changes
/// (for example: a visible notice, or ask mode not re-armed without the window open).
#[test]
fn incident_saved_ask_mode_is_armed_again_after_restart() {
    let mut cfg = crate::config::Config::default();
    cfg.ask.on = true;
    cfg.ask.allowed = vec![r"c:\program files\google\chrome\application\chrome.exe".into()];
    let e = crate::engine::Engine::new(cfg, vec![]);
    match e.wfp_plan() {
        crate::wfp::Plan::Allow { apps } => assert_eq!(apps.len(), 1, "only chrome.exe (and Windows' own programs) may connect"),
        p => panic!("expected ask mode, got {p:?}"),
    }
}

/// BUG: `cargo test` writes into the real %LOCALAPPDATA%\Kestryl (its log had test lines like
/// "block of tracker.example" mixed into the incident timeline).
#[test]
fn incident_tests_do_not_write_into_the_real_kestryl_folder() {
    let real = std::env::var_os("LOCALAPPDATA").map(|p| std::path::PathBuf::from(p).join("Kestryl"));
    assert_ne!(Some(crate::config::dir()), real, "tests share the user's data folder and log");
}

/// Alerts list: an alert whose program was blocked from its pop-up (or allowed, or trusted)
/// shows as handled, and gets its buttons back when the block is removed.
#[test]
fn alerts_show_what_was_done_about_them() {
    use crate::engine::{Alert, Engine};
    let mut e = Engine::new(crate::config::Config::default(), vec![]);
    let exe = r"C:\Tools\app.exe";
    let a = Alert { rule: "upload".into(), exe: exe.into(), name: "app.exe".into(), domain: "paste.example".into(), ..Default::default() };
    assert_eq!(e.alert_done(&a), "");
    e.blocked_apps.insert(exe.to_lowercase(), "Kestryl-app-1".into());
    assert_eq!(e.alert_done(&a), "blocked");
    e.blocked_apps.clear();
    assert_eq!(e.alert_done(&a), "", "unblocked: the buttons come back");
    e.cfg.trusted.push(exe.to_lowercase());
    assert_eq!(e.alert_done(&a), "trusted");
    let ask = Alert { rule: "ask_connect".into(), exe: r"C:\New\new.exe".into(), name: "new.exe".into(), ..Default::default() };
    assert_eq!(e.alert_done(&ask), "");
    e.cfg.ask.allowed.push(r"c:\new\new.exe".into());
    assert_eq!(e.alert_done(&ask), "allowed");
}
