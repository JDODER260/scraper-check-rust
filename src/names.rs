//! Names: of scrapers, of hosting and VPN companies, and of the AI crawlers for robots.txt.
//!
//! They are in data/names.json. With `update_names` the weekly update also downloads the newest ones from django-scraper-check's page on GitHub. What
//! comes from there is treated as a stranger's: plain names only, never patterns, not too many, and none that a real browser, a search engine or a link
//! preview has.

use crate::data::{any_of, find, NAMES, RULES};
use crate::lists::swap_in;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime};

pub(crate) const URL: &str = "https://raw.githubusercontent.com/JDODER260/django-scraper-check/main/scraper_check/data/names.json";
const RECHECK: Duration = Duration::from_secs(600);

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct All {
    pub scrapers: Vec<String>,
    pub hosting: Vec<String>,
    pub vpn: Vec<String>,
    pub not_hosting: Vec<String>,
    pub robots: Vec<String>,
}

pub(crate) struct Names {
    /// Where newer ones are kept, beside the lists file.
    downloaded: Option<PathBuf>,
    now: RwLock<Arc<(All, Option<Regex>)>>,
    looked: Mutex<(Option<Instant>, Option<SystemTime>)>,
}

/// The names, or what is wrong with them.
pub(crate) fn checked(text: &str) -> Result<All, String> {
    let all: All = serde_json::from_str(text).map_err(|e| e.to_string())?;
    for names in [&all.scrapers, &all.hosting, &all.vpn, &all.not_hosting, &all.robots] {
        if names.len() > RULES.most_names {
            return Err("too many names".into());
        }
        if let Some(name) = names.iter().find(|name| !RULES.plain_name.is_match(name)) {
            return Err(format!("not a plain name: {}", name.chars().take(60).collect::<String>()));
        }
    }
    let innocent = |name: &str| RULES.innocent.iter().any(|agent| agent.to_lowercase().contains(&name.to_lowercase()));
    if let Some(name) = all.scrapers.iter().find(|name| name.len() < 5 || innocent(name)) {
        return Err(format!("{name} would match people's browsers or a search engine"));
    }
    let home = |name: &str| RULES.home_companies.iter().any(|home| home.contains(name) || name.contains(home.as_str()));
    if let Some(name) = all.hosting.iter().chain(&all.vpn).find(|name| home(&name.to_lowercase())) {
        return Err(format!("{name} would match people's home connections"));
    }
    Ok(all)
}

impl Names {
    pub fn new(downloaded: Option<PathBuf>) -> Self {
        let ours = checked(NAMES).expect("our own names are right");
        let scrapers = any_of(&ours.scrapers);
        Self { downloaded, now: RwLock::new(Arc::new((ours, scrapers))), looked: Mutex::default() }
    }

    pub fn now(&self) -> Arc<(All, Option<Regex>)> {
        if let Some(path) = &self.downloaded {
            let mut looked = self.looked.lock().unwrap_or_else(PoisonError::into_inner);
            if looked.0.is_none_or(|last| last.elapsed() > RECHECK) {
                looked.0 = Some(Instant::now());
                let when = fs::metadata(path).and_then(|about| about.modified()).ok();
                if when.is_some() && when != looked.1 {
                    if let Some(all) = fs::read_to_string(path).ok().and_then(|text| checked(&text).ok()) {
                        let scrapers = any_of(&all.scrapers);
                        *self.now.write().unwrap_or_else(PoisonError::into_inner) = Arc::new((all, scrapers));
                        looked.1 = when;
                    } // else a bad one: what we have is better
                }
            }
        }
        self.now.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub fn is_scraper(&self, agent: &str) -> bool {
        self.now().1.as_ref().is_some_and(|pattern| pattern.is_match(agent))
    }

    /// Keeps a downloaded names.json, if there is nothing wrong with it.
    pub fn save(&self, text: &str) -> io::Result<()> {
        let path = self.downloaded.as_ref().ok_or_else(|| io::Error::other("there is nowhere to keep them"))?;
        let good = serde_json::to_string(&checked(text).map_err(io::Error::other)?)?;
        swap_in(path, |out| out.write_all(good.as_bytes()))?;
        self.looked.lock().unwrap_or_else(PoisonError::into_inner).0 = None;
        Ok(())
    }

    /// Whether the owner of a network, as the routing tables name it, is a "hosting" or a "vpn" company.
    pub fn company(&self, kind: &str) -> impl FnMut(&str) -> bool {
        let words = |names: &[String]| find(&format!("(?<![a-z0-9])(?:{})(?![a-z0-9])", names.iter().map(|n| regex::escape(n)).collect::<Vec<_>>().join("|")));
        let now = self.now();
        let hosting = kind == "hosting";
        let yes = words(if hosting { &now.0.hosting } else { &now.0.vpn });
        let no = words(&now.0.not_hosting);
        let mut known: HashMap<String, bool> = HashMap::new(); // it lives as long as one update: a company has many networks
        move |owner| {
            if let Some(&found) = known.get(owner) {
                return found;
            }
            let plain = owner.replace(['-', '_', ','], " ");
            let found = (yes.is_match(&plain) || hosting && RULES.host_in_it.is_match(&plain)) && !no.is_match(&plain);
            known.insert(owner.to_owned(), found);
            found
        }
    }
}
