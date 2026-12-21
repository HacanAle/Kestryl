//! Data use per program per month, or per billing period starting on the day your plan
//! renews, with limits: an alert at 80 % and at 100 %, and optionally a block that lifts by
//! itself when the next period starts. Counts internet traffic only (both directions), every
//! byte, also to trusted destinations whose traffic is hidden elsewhere. Saved once a minute to
//! %LOCALAPPDATA%\Kestryl\usage.json; the last 13 periods are kept.

use crate::util::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

pub const KEEP: usize = 13;

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct App {
    pub name: String,
    pub out: u64,
    #[serde(rename = "in")]
    pub inn: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Period {
    /// First day ("2026-11-01") and the day after the last one.
    pub start: String,
    pub end: String,
    pub apps: HashMap<String, App>,
    /// Limit notices already given this period ("key|80", "key|100").
    pub told: Vec<String>,
    /// Filled from the daily history (Kestryl was installed or updated during this period),
    /// so hidden trusted traffic before that day is missing.
    pub partial: bool,
}

impl Period {
    pub fn totals(&self) -> (u64, u64) {
        self.apps.values().fold((0, 0), |a, x| (a.0 + x.out, a.1 + x.inn))
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Usage {
    /// Oldest first; the last one is the current period.
    pub periods: Vec<Period>,
}

/// A data limit: `key` is a program (lower-case path) or "" for all programs together.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Limit {
    pub key: String,
    pub name: String,
    pub bytes: u64,
    /// Block the program when it reaches the limit, until the period ends.
    pub block: bool,
}

/// The billing period (start, end) that contains `day`, for plans renewing on `start_day`
/// (1-28) of each month.
pub fn period_of(day: &str, start_day: u32) -> (String, String) {
    let sd = start_day.clamp(1, 28);
    let n = day_number(day).unwrap_or(0);
    let (y, m, d) = civil_from_days(n);
    let (sy, sm) = if d >= sd { (y, m) } else if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    let (ey, em) = if sm == 12 { (sy + 1, 1) } else { (sy, sm + 1) };
    (format!("{sy:04}-{sm:02}-{sd:02}"), format!("{ey:04}-{em:02}-{sd:02}"))
}

pub fn path() -> std::path::PathBuf {
    crate::config::dir().join("usage.json")
}

pub fn load() -> Option<Usage> {
    std::fs::read_to_string(path()).ok().and_then(|s| serde_json::from_str(&s).ok())
}

pub fn save(u: &Usage) {
    if let Ok(s) = serde_json::to_string(u) {
        crate::config::write_atomic_in(&crate::config::dir(), "usage.json", &s);
    }
}

impl Usage {
    /// The period for `today`, started (and older ones trimmed) when the date passed its end.
    pub fn current(&mut self, today: &str, start_day: u32) -> &mut Period {
        let (s, e) = period_of(today, start_day);
        // Not only the last one: a clock that was wrong for a moment starts another period, and
        // back at the right time a second, empty one with these dates would count from zero.
        let i = match self.periods.iter().position(|p| p.start == s) {
            Some(i) => i,
            None => {
                self.periods.push(Period { start: s, end: e, ..Default::default() });
                while self.periods.len() > KEEP {
                    self.periods.remove(0);
                }
                self.periods.len() - 1
            }
        };
        &mut self.periods[i]
    }

    pub fn add(&mut self, today: &str, start_day: u32, key: &str, name: &str, out: u64, inn: u64) {
        if out == 0 && inn == 0 {
            return;
        }
        let p = self.current(today, start_day);
        let a = p.apps.entry(key.to_string()).or_insert_with(|| App { name: name.to_string(), ..Default::default() });
        a.out += out;
        a.inn += inn;
        if a.name.is_empty() || a.name.starts_with("pid ") {
            a.name = name.to_string();
        }
    }

    /// The current period rebuilt from the daily history (first run, or the renewal day was
    /// changed): internet rows of every day in the period that history still has.
    pub fn backfill(&mut self, today: &str, start_day: u32, days: &[crate::history::Day]) {
        let (s, e) = period_of(today, start_day);
        let (sn, en) = (day_number(&s).unwrap_or(0), day_number(&e).unwrap_or(0));
        // Every period that overlaps the rebuilt one goes, not only one with the same start:
        // after 1 -> 15 -> 1 the "15th to 15th" period stayed last, current() then no longer
        // found this one and started a second, empty period with the same dates.
        self.periods.retain(|p| p.end.as_str() <= s.as_str() || p.start.as_str() >= e.as_str());
        let mut p = Period { start: s, end: e, partial: true, ..Default::default() };
        for d in days {
            let Some(n) = day_number(&d.day) else { continue };
            if n < sn || n >= en {
                continue;
            }
            for r in d.rows.iter().filter(|r| !r.lan) {
                let a = p.apps.entry(r.key.clone()).or_insert_with(|| App { name: r.name.clone(), ..Default::default() });
                a.out += r.out;
                a.inn += r.inn;
            }
        }
        // Older periods stay in order; the rebuilt one is the newest.
        self.periods.push(p);
        self.periods.sort_by(|a, b| a.start.cmp(&b.start));
        while self.periods.len() > KEEP {
            self.periods.remove(0);
        }
    }

    /// Limits reached in the current period that were not reported yet: (limit, used,
    /// percent step 80 or 100). Marks them reported.
    pub fn check(&mut self, today: &str, start_day: u32, limits: &[Limit]) -> Vec<(Limit, u64, u8)> {
        let p = self.current(today, start_day);
        let mut out = Vec::new();
        for l in limits.iter().filter(|l| l.bytes > 0) {
            let used = if l.key.is_empty() {
                let t = p.totals();
                t.0 + t.1
            } else {
                p.apps.get(&l.key).map(|a| a.out + a.inn).unwrap_or(0)
            };
            for step in [100u8, 80] {
                if used * 100 >= l.bytes * step as u64 {
                    let tag = format!("{}|{step}|{}", l.key, l.bytes);
                    if !p.told.contains(&tag) {
                        p.told.push(tag);
                        // Reaching 100 % at once also counts as having passed 80 %.
                        if step == 100 {
                            p.told.push(format!("{}|80|{}", l.key, l.bytes));
                        }
                        out.push((l.clone(), used, step));
                    }
                    break;
                }
            }
        }
        out
    }

    /// The Data use page: the periods (newest first, none from a clock that was set ahead), and
    /// one period's programs with their limits.
    pub fn view(&self, today: &str, start: Option<&str>, limits: &[Limit], blocked: &HashMap<String, String>) -> Value {
        let mut known: Vec<&Period> = self.periods.iter().filter(|p| p.start.as_str() <= today).collect();
        known.sort_by(|a, b| b.start.cmp(&a.start));
        let periods: Vec<Value> = known
            .iter()
            .map(|p| {
                let (o, i) = p.totals();
                json!({ "start": p.start, "end": p.end, "out": o, "in": i, "partial": p.partial })
            })
            .collect();
        let Some(p) = start.and_then(|s| known.iter().find(|p| p.start == s)).or(known.first()) else {
            return json!({ "periods": periods, "period": Value::Null, "limits": limits });
        };
        let mut apps: Vec<(&String, &App)> = p.apps.iter().collect();
        apps.sort_by(|a, b| (b.1.out + b.1.inn).cmp(&(a.1.out + a.1.inn)).then(a.0.cmp(b.0)));
        let rows: Vec<Value> = apps
            .iter()
            .take(400)
            .map(|(k, a)| {
                let lim = limits.iter().find(|l| &l.key == *k);
                json!({ "key": k, "name": a.name, "out": a.out, "in": a.inn, "limit": lim, "blocked": blocked.get(*k) })
            })
            .collect();
        let (o, i) = p.totals();
        json!({ "periods": periods, "limits": limits,
                "period": { "start": p.start, "end": p.end, "out": o, "in": i, "partial": p.partial, "apps": rows, "n": p.apps.len() } })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn billing_periods() {
        assert_eq!(period_of("2026-11-26", 1), ("2026-11-01".into(), "2026-12-01".into()));
        assert_eq!(period_of("2026-11-26", 15), ("2026-11-15".into(), "2026-12-15".into()));
        assert_eq!(period_of("2026-11-14", 15), ("2026-10-15".into(), "2026-11-15".into()));
        assert_eq!(period_of("2026-01-03", 10), ("2025-12-10".into(), "2026-01-10".into()));
        assert_eq!(period_of("2026-12-31", 28), ("2026-12-28".into(), "2027-01-28".into()));
        assert_eq!(period_of("2026-11-26", 31), ("2026-10-28".into(), "2026-11-28".into()), "29-31 count as the 28th");
    }

    #[test]
    fn counts_rolls_over_and_warns_once() {
        let mut u = Usage::default();
        u.add("2026-11-26", 1, r"c:\a\steam.exe", "steam.exe", 600 * MB, 300 * MB);
        u.add("2026-11-26", 1, r"c:\a\steam.exe", "steam.exe", 0, 100 * MB);
        u.add("2026-11-26", 1, "system", "System", MB, MB);
        let lim = vec![Limit { key: r"c:\a\steam.exe".into(), name: "steam.exe".into(), bytes: 1200 * MB, block: true },
                       Limit { key: String::new(), name: String::new(), bytes: 100_000 * MB, block: false }];
        let hits = u.check("2026-11-26", 1, &lim);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].2, 80);
        assert!(u.check("2026-11-26", 1, &lim).is_empty(), "told once");
        u.add("2026-11-27", 1, r"c:\a\steam.exe", "steam.exe", 300 * MB, 0);
        let hits = u.check("2026-11-27", 1, &lim);
        assert_eq!((hits.len(), hits[0].2), (1, 100));
        // A new month starts from zero, older months stay.
        u.add("2026-12-01", 1, r"c:\a\steam.exe", "steam.exe", MB, 0);
        assert_eq!(u.periods.len(), 2);
        assert_eq!(u.periods[1].apps[r"c:\a\steam.exe"].out, MB);
        assert!(u.check("2026-12-01", 1, &lim).is_empty());
        let v = u.view("2026-12-01", Some("2026-11-01"), &lim, &HashMap::new());
        assert_eq!(v["period"]["apps"][0]["name"], "steam.exe");
        assert_eq!(v["periods"][0]["start"], "2026-12-01");
    }

    #[test]
    fn a_wrong_clock_does_not_start_the_period_again() {
        let mut u = Usage::default();
        u.add("2026-11-26", 1, "a", "a", 5 * MB, 0);
        u.add("2027-03-01", 1, "a", "a", MB, 0); // clock a few months ahead
        u.add("2026-11-26", 1, "a", "a", 2 * MB, 0);
        assert_eq!(u.periods.iter().filter(|p| p.start == "2026-11-01").count(), 1);
        let v = u.view("2026-11-26", None, &[], &HashMap::new());
        assert_eq!(v["period"]["start"], "2026-11-01");
        assert_eq!(v["period"]["out"], 7 * MB);
        assert_eq!(v["periods"].as_array().unwrap().len(), 1, "the period from the wrong clock is not shown");
    }

    #[test]
    fn backfill_from_history() {
        let mut d = crate::history::Day::new("2026-11-20".into());
        d.add(r"c:\a\b.exe", "b.exe", "example.com", "203.0.113.1", 443, false, false, 5 * MB, MB, 10, 1);
        d.add(r"c:\a\b.exe", "b.exe", "192.168.1.2", "192.168.1.2", 445, false, true, 50 * MB, 0, 10, 2);
        let old = crate::history::Day::new("2026-10-20".into());
        let mut u = Usage::default();
        u.backfill("2026-11-26", 1, &[d, old]);
        let p = u.periods.last().unwrap();
        assert!(p.partial);
        assert_eq!(p.totals(), (5 * MB, MB), "local network left out");
    }

    #[test]
    fn renewal_day_changed_back_and_forth() {
        let mut d = crate::history::Day::new("2026-11-20".into());
        d.add(r"c:\a\b.exe", "b.exe", "example.com", "203.0.113.1", 443, false, false, 5 * MB, MB, 10, 1);
        let mut u = Usage::default();
        u.add("2026-11-27", 1, r"c:\a\b.exe", "b.exe", 7 * MB, MB);
        u.backfill("2026-11-27", 15, std::slice::from_ref(&d));
        u.backfill("2026-11-27", 1, std::slice::from_ref(&d));
        let starts: Vec<&str> = u.periods.iter().map(|p| p.start.as_str()).collect();
        assert_eq!(starts, ["2026-11-01"], "one period for these dates, none left over from day 15");
        u.add("2026-11-27", 1, r"c:\a\b.exe", "b.exe", MB, 0);
        assert_eq!(u.periods.len(), 1, "new traffic goes into the rebuilt period");
        assert_eq!(u.periods[0].totals(), (6 * MB, MB));
    }
}
