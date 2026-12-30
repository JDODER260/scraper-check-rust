//! Downloading the lists: by the command update-lists, or by the site itself (`auto_update`).

use crate::lists::{built, save, Groups};
use crate::names::{self, Names};
use crate::settings::Settings;
use crate::source::{self, wanted};
use crate::spans::Piles;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const TRY_AGAIN: Duration = Duration::from_secs(6 * 60 * 60); // before a failed update by the site itself is tried again
const CUT_OFF: Duration = Duration::from_secs(30 * 60); // one that never finished, because the site was restarted in the middle

/// Gives the text at an address. To be replaced in tests.
pub(crate) type Fetch = dyn Fn(&str) -> io::Result<String> + Send + Sync;

/// The new lists aren't good enough to use, or couldn't be saved. The old file is kept.
#[derive(Debug)]
pub struct UpdateError(String);

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UpdateError {}

/// Downloads every list and saves the file. How many addresses or networks each list had.
///
/// One list being down is only reported, unless it is a needed one. A pile that came back far too small or too wide is refused, and the old file kept.
pub(crate) fn update(
    settings: &Settings,
    names: &Names,
    fetch: &Fetch,
    say: &mut dyn FnMut(String),
    warn: &mut dyn FnMut(String),
) -> Result<Vec<(String, usize)>, UpdateError> {
    if settings.lists_file.is_empty() {
        return Err(UpdateError("lists_file isn't set, so there is nowhere to save the lists.".into()));
    }
    if settings.update_names {
        match fetch(names::URL).and_then(|text| names.save(&text)) {
            Ok(()) => say("Newest names: saved".into()),
            Err(e) => warn(format!("Newest names: skipped ({e})")), // the ones we have are fine
        }
    }
    let all = wanted(settings);
    let mut order: Vec<usize> = (0..all.len()).collect();
    order.sort_by_key(|&i| &all[i].url); // one download for two lists
    let mut piles: HashMap<&str, Piles> = HashMap::new();
    let mut counted: Vec<Option<usize>> = vec![None; all.len()];
    let mut last = (String::new(), String::new());
    for i in order {
        let one = &all[i];
        let got = if last.0 == one.url {
            Ok(())
        } else {
            last = (String::new(), String::new()); // let go of the old one first: some are large
            fetch(&one.url).map(|text| last = (one.url.clone(), text)).map_err(|e| e.to_string())
        };
        match got.and_then(|()| source::read(&one.format, &last.1, &settings.home_countries, names)) {
            Ok(both) => {
                counted[i] = Some(both.len());
                piles.entry(&one.group).or_default().add(both);
            }
            Err(why) if one.needed => return Err(UpdateError(format!("{}: {why} (needed; the old file is kept)", one.name))),
            Err(why) => warn(format!("{}: skipped ({why})", one.name)), // one list down shouldn't lose the others
        }
    }
    let groups: Groups = piles.into_iter().map(|(group, pile)| (group.to_owned(), pile.joined())).collect();
    refuse_odd(&groups, &settings.home_countries)?;
    let counted: Vec<(String, usize)> = all.iter().zip(counted).filter_map(|(one, n)| Some((one.name.clone(), n?))).collect();
    let sources: Map<String, Value> = counted.iter().map(|(name, n)| (name.clone(), json!(n))).collect();
    save(Path::new(&settings.lists_file), &groups, &sources, crate::text::now() as u64).map_err(|e| UpdateError(format!("{}: {e}", settings.lists_file)))?;
    for (name, n) in &counted {
        say(format!("{name}: {n}"));
    }
    Ok(counted)
}

/// Half a list of a country would send half its people to the check, and so on: refuse those.
fn refuse_odd(groups: &Groups, home_countries: &[String]) -> Result<(), UpdateError> {
    let four = |group: &str| groups.get(group).map_or((0, 0), |both| (both.four.0.len(), both.four.addresses()));
    let mut wrong = Vec::new();
    if !home_countries.is_empty() {
        let size = four("home").1;
        let six = groups.get("home").map_or(0, |both| both.six.0.len());
        let usa = home_countries.iter().any(|code| code.eq_ignore_ascii_case("US")); // the one whose size is known here
        if size == 0 || usa && (size < 1_200_000_000 || six < 10_000) {
            wrong.push("home countries");
        }
    }
    if four("cloud").0 < 1000 {
        wrong.push("cloud");
    }
    if four("search").0 == 0 {
        wrong.push("search");
    }
    // Gone wrong the other way: nobody's list covers a quarter of the internet.
    wrong.extend(["cloud", "scrapers", "vpn"].into_iter().filter(|group| four(group).1 > 1_100_000_000));
    // Let through without a look, so these must stay small.
    wrong.extend(["search", "monitors"].into_iter().filter(|group| four(group).1 > 20_000_000));
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(UpdateError(format!("Came back wrong, the old file is kept: {}", wrong.join(", "))))
    }
}

/// One server at a time, and after a failure not again for a while.
fn is_our_turn(lock: &Path) -> bool {
    if let Some(folder) = lock.parent().filter(|folder| !folder.as_os_str().is_empty()) {
        let _ = fs::create_dir_all(folder);
    }
    if let Ok(about) = fs::metadata(lock) {
        let age = about.modified().ok().and_then(|when| SystemTime::now().duration_since(when).ok()).unwrap_or_default();
        if age > if about.len() == 0 { CUT_OFF } else { TRY_AGAIN } {
            let _ = fs::remove_file(lock);
        }
    }
    File::create_new(lock).is_ok()
}

/// Does the work beside the site's own, if the lists are missing or old and it was asked for. Whether it does.
pub(crate) fn in_background(settings: &Settings, work: impl FnOnce() -> Result<(), UpdateError> + Send + 'static) -> bool {
    let age = crate::text::now() - built(Path::new(&settings.lists_file)) as f64;
    let lock = PathBuf::from(format!("{}.updating", settings.lists_file));
    if !settings.auto_update || !settings.enabled || settings.lists_file.is_empty() || age < settings.update_days * 86400.0 || !is_our_turn(&lock) {
        return false;
    }
    let thread = std::thread::Builder::new().name("scraper-check-lists".into());
    thread
        .spawn(move || match work() {
            Ok(()) => {
                let _ = fs::remove_file(&lock);
                log::info!("scraper-check: new address lists");
            }
            Err(e) => {
                // Tried again in TRY_AGAIN; the old lists still work.
                log::warn!("scraper-check: the address lists were not updated: {e}");
                let _ = fs::write(&lock, "failed");
            }
        })
        .is_ok()
}
