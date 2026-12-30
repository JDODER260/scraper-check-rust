use crate::address::name;
use crate::data::RULES;
use crate::settings::Settings;
use crate::store::{Clock, Down, Guarded};
use crate::text::{day, hex};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::IpAddr;

pub(crate) const HIDDEN_FILE: &str = "hidden file";
const NO_COOKIE: &str = "never keeps a cookie";
const DAY: u64 = 86400;
const WINDOWS: [u64; 2] = [60, 3600];

/// The traffic watcher: finds addresses that behave like programs, from what they ask for, and counts.
///
/// * Hidden files: nobody's browser asks for /.env. One request is enough.
/// * Never keeps a cookie: many page loads in a day, and hardly any of them brings back the cookie the site gave out.
///
/// What it finds gets the check for `keep_days` after it was last seen, never a block. Nobody is watched where somebody signed in in the last
/// `keep_days`, or passed the check in the last `pass_hours` (a program can pay for that).
pub struct Watcher {
    store: Guarded,
    clock: Clock,
    keep: u64,
    pass: u64,
    limits: [u64; 2],
}

pub(crate) fn is_hidden(path: &str, but_not: &[String]) -> bool {
    let small = path.to_lowercase();
    RULES.hidden.is_match(path) && !but_not.iter().any(|one| small.starts_with(&one.to_lowercase()))
}

/// Page loads without the cookie and with it, over that long: is it a program?
pub(crate) fn mostly_without(without: u64, kept: u64, seconds: f64) -> bool {
    let limits = &RULES.watcher;
    without >= limits.many && seconds >= limits.spread_seconds && without as f64 >= limits.mostly * (without + kept) as f64
}

fn watched(address: IpAddr) -> String {
    format!("scraper_check:watched:{}", name(address))
}

fn person(address: IpAddr) -> String {
    format!("scraper_check:person:{}", name(address))
}

fn passed(address: IpAddr) -> String {
    person(address) + ":passed"
}

impl Watcher {
    pub(crate) fn new(settings: &Settings, store: Guarded, clock: Clock) -> Self {
        Self {
            store,
            clock,
            keep: ((settings.keep_days * DAY as f64) as u64).max(1),
            pass: ((settings.pass_hours * 3600.0) as u64).max(1),
            limits: [settings.pages_a_minute.into(), settings.pages_an_hour.into()],
        }
    }

    fn now(&self) -> u64 {
        (self.clock)() as u64
    }

    fn day(&self, ago: u64) -> String {
        day(self.now().saturating_sub(ago * DAY))
    }

    fn pages(&self, who: &str, window: u64, ago: u64) -> String {
        format!("scraper_check:pages:{window}:{who}:{}", (self.now() / window).saturating_sub(ago))
    }

    fn get(&self, key: &str) -> Result<Option<String>, Down> {
        self.store.go(|store| store.get(key))
    }

    fn set(&self, key: &str, value: &str, seconds: u64) -> Result<(), Down> {
        self.store.go(|store| store.set(key, value, seconds))
    }

    fn incr(&self, key: &str, seconds: u64) -> Result<u64, Down> {
        self.store.go(|store| store.incr(key, seconds))
    }

    fn add(&self, key: &str, value: &str, seconds: u64) -> Result<bool, Down> {
        self.store.go(|store| store.add(key, value, seconds))
    }

    fn number(&self, key: &str) -> Result<Option<u64>, Down> {
        Ok(self.get(key)?.and_then(|text| text.parse().ok()))
    }

    pub(crate) fn is_watched(&self, address: IpAddr) -> Result<bool, Down> {
        Ok(self.get(&watched(address))?.is_some())
    }

    /// Watch this address from now on. True if it is watched.
    pub(crate) fn watch(&self, address: IpAddr, reason: &str, detail: &str) -> Result<bool, Down> {
        if self.get(&person(address))?.is_some() || self.get(&passed(address))?.is_some() {
            return Ok(false);
        }
        self.remember(address, reason, detail)?;
        Ok(true)
    }

    fn remember(&self, address: IpAddr, reason: &str, detail: &str) -> Result<(), Down> {
        let now = self.now();
        let found = self.get(&watched(address))?.and_then(|text| serde_json::from_str::<Value>(&text).ok()).filter(|row| row.get("last_seen").is_some());
        let mut row = found.unwrap_or_else(|| json!({"reason": reason, "detail": detail.chars().take(200).collect::<String>(), "first_seen": now}));
        row["last_seen"] = json!(now);
        self.set(&watched(address), &row.to_string(), self.keep)
    }

    /// A watched address came back: its time starts again (written down once an hour at most).
    pub(crate) fn seen_again(&self, address: IpAddr) -> Result<(), Down> {
        if self.add(&(watched(address) + ":seen"), "1", 3600)? {
            self.remember(address, "", "")?;
        }
        Ok(())
    }

    /// Somebody signed in or passed the check here: not watched any more, and not again for a while.
    pub(crate) fn is_a_person(&self, address: IpAddr, signed_in: bool) -> Result<(), Down> {
        if signed_in {
            self.set(&person(address), "1", self.keep)?;
        } else {
            self.set(&passed(address), "1", self.pass)?; // under a name of its own, so that it never shortens the other
        }
        self.store.go(|store| store.delete(&watched(address)))
    }

    /// Counts this page; true once it is over either limit. Only different pages count: some pages reload themselves every few seconds, and nobody
    /// copies a site by reloading. `who` is an address, or the name of a pass.
    pub(crate) fn is_too_many(&self, who: &str, target: &str) -> Result<bool, Down> {
        let page = hex(&Sha256::digest(target)[..8]);
        if !self.add(&format!("scraper_check:page:{who}:{page}"), "1", 3600)? {
            return Ok(false);
        }
        let mut over = false;
        for (window, limit) in WINDOWS.into_iter().zip(self.limits) {
            over |= self.incr(&self.pages(who, window, 0), window + 5)? > limit;
        }
        Ok(over)
    }

    /// Counts this page load; true once the address is one that never keeps the cookie.
    pub(crate) fn never_keeps_cookies(&self, address: IpAddr, has_cookie: bool, route: Option<&str>) -> Result<bool, Down> {
        let base = format!("scraper_check:day:{}:{}", self.day(0), name(address));
        if has_cookie {
            self.incr(&(base + ":kept"), DAY)?;
            return Ok(false);
        }
        let now = self.now();
        self.add(&format!("{base}:first"), &now.to_string(), DAY)?;
        let without = self.incr(&format!("{base}:without"), DAY)?;
        if without < RULES.watcher.many {
            return Ok(false);
        }
        let first = self.number(&format!("{base}:first"))?.unwrap_or(now);
        let kept = self.number(&format!("{base}:kept"))?.unwrap_or(0);
        let last = route.map_or(String::new(), |route| format!(", last to {route}"));
        Ok(mostly_without(without, kept, now.saturating_sub(first) as f64) && self.watch(address, NO_COOKIE, &format!("{without} visits{last}"))?)
    }

    /// One more check shown (its reason), or "passed", for the owner's daily totals.
    pub(crate) fn tally(&self, what: &str) -> Result<(), Down> {
        self.incr(&format!("scraper_check:tally:{}:{what}", self.day(0)), 366 * DAY).map(|_| ())
    }

    /// Who was asked, day by day, the newest first: ("2026-12-30", [("cloud", 12), ("passed", 1), ("ok-cloud", 1)]).
    pub fn totals(&self, days: u64) -> Vec<(String, Vec<(String, u64)>)> {
        let reasons = || RULES.why.iter().map(|(name, _)| name);
        let kinds: Vec<String> = reasons().cloned().chain(["passed".to_owned()]).chain(reasons().map(|name| format!("ok-{name}"))).collect();
        let row = |day: &str| {
            let count = |what: &String| self.number(&format!("scraper_check:tally:{day}:{what}")).ok().flatten().filter(|&n| n > 0).map(|n| (what.clone(), n));
            kinds.iter().filter_map(count).collect()
        };
        (0..days).map(|ago| self.day(ago)).map(|day| (day.clone(), row(&day))).collect()
    }

    /// Everything kept about somebody, for when they ask. Not which pages were opened: that is only kept as fingerprints, for an hour.
    pub fn kept_about(&self, address: IpAddr) -> Vec<(String, String)> {
        self.names(address).into_iter().filter_map(|key| self.get(&key).ok().flatten().map(|value| (key, value))).collect()
    }

    /// Takes all of that away.
    pub fn forget_about(&self, address: IpAddr) {
        for key in self.names(address) {
            let _ = self.store.go(|store| store.delete(&key));
        }
    }

    fn names(&self, address: IpAddr) -> Vec<String> {
        let address = crate::address::plain(address);
        let mut out = vec![watched(address), watched(address) + ":seen", person(address), passed(address)];
        for ago in 0..2 {
            out.extend(["first", "kept", "without"].map(|what| format!("scraper_check:day:{}:{}:{what}", self.day(ago), name(address))));
            out.extend(WINDOWS.map(|window| self.pages(&address.to_string(), window, ago)));
        }
        out
    }
}
