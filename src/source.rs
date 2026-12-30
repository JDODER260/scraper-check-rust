//! Where an address list comes from, and how to read it.
//!
//! This library contains no lists: your server downloads them from the people who make them. The addresses and terms are in data/sources.json. The ones
//! that are off have terms you must read yourself first; name them in `lists_on`.

use crate::data::{NETWORKS, SOURCES};
use crate::names::Names;
use crate::settings::Settings;
use crate::spans::{Both, Piles};
use serde_json::Value;

/// The formats a list of your own may have.
const YOUR_OWN: [&str; 2] = ["lines", "prefixes"];

#[derive(Clone)]
pub(crate) struct Source {
    pub name: String,
    pub group: String,
    pub url: String,
    pub format: String,
    pub needed: bool,
}

/// A downloaded list as joined ranges.
pub(crate) fn read(format: &str, text: &str, home_countries: &[String], names: &Names) -> Result<Both, String> {
    let json = || serde_json::from_str::<Value>(text).map_err(|e| e.to_string());
    Ok(match format {
        "lines" => Piles::of(lines(text)),
        "prefixes" => Piles::of(values(&json()?["prefixes"], &["ipv4Prefix", "ipv6Prefix"])?),
        "aws" => {
            let all = json()?;
            Piles::of([values(&all["prefixes"], &["ip_prefix"])?, values(&all["ipv6_prefixes"], &["ipv6_prefix"])?].concat())
        }
        "oracle" => {
            let all = json()?;
            let mut found = Vec::new();
            for region in all["regions"].as_array().ok_or("not the list it was")? {
                found.extend(values(&region["cidrs"], &["cidr"])?);
            }
            Piles::of(found)
        }
        _ => numbers(format, text, home_countries, names)?,
    }
    .joined())
}

/// One address or network a line; a CSV's first column; more after a ; # or , is left out.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .filter_map(|line| line.trim().split(|c: char| matches!(c, ';' | '#' | ',') || c.is_whitespace()).next())
        .filter(|a| a.starts_with(|c: char| c.is_ascii_digit()) || a.contains(':'))
}

fn values(rows: &Value, names: &[&str]) -> Result<Vec<String>, String> {
    let rows = rows.as_array().ok_or("not the list it was")?;
    Ok(rows.iter().filter_map(|row| names.iter().find_map(|name| row[name].as_str())).map(str::to_owned).collect())
}

/// ip-location-db's files: first and last address as numbers (IPv6: made those of the /64), and the country, or a number and the owner.
fn numbers(format: &str, text: &str, home_countries: &[String], names: &Names) -> Result<Piles, String> {
    let codes: Vec<String> = home_countries.iter().map(|code| code.to_uppercase()).collect();
    let mut company = names.company(format);
    let mut piles = Piles::default();
    for line in text.lines() {
        let row = row(line);
        if row.len() < 3 {
            continue;
        }
        let number = |text: &str| text.parse::<u128>().map_err(|_| "an address that can't be".to_owned());
        let (first, last) = (number(&row[0])?, number(&row[1])?);
        let six = last > u32::MAX.into();
        let (first, last) = if six { ((first >> 64) as u64, (last >> 64) as u64) } else { (first as u64, last as u64) };
        if first > last {
            return Err("an address that can't be".into());
        }
        if if format == "home" { codes.contains(&row[2]) } else { company(&row[row.len() - 1]) } {
            (if six { &mut piles.six } else { &mut piles.four }).push((first, last));
        }
    }
    Ok(piles)
}

/// A row of a CSV, maybe with a company's name in quotes: 1,2,3,"Shop, Inc".
fn row(line: &str) -> Vec<String> {
    if !line.contains('"') {
        return line.split(',').map(str::to_owned).collect();
    }
    let mut out = vec![String::new()];
    let mut inside = false;
    let mut all = line.chars().peekable();
    while let Some(c) = all.next() {
        if c == '"' && inside && all.peek() == Some(&'"') {
            all.next();
            out.last_mut().expect("one").push('"');
        } else if c == '"' {
            inside = !inside;
        } else if c == ',' && !inside {
            out.push(String::new());
        } else {
            out.last_mut().expect("one").push(c);
        }
    }
    out
}

/// What is wrong with `lists_on`, `lists_off` and `extra_lists`, in words.
pub(crate) fn problems(settings: &Settings) -> Vec<String> {
    let mut found = Vec::new();
    for name in settings.lists_on.iter().chain(&settings.lists_off).filter(|name| !SOURCES.contains_key(*name)) {
        found.push(format!("There is no list called \"{name}\"."));
    }
    for name in settings.lists_off.iter().filter(|name| SOURCES.get(*name).is_some_and(|one| one["needed"] == true)) {
        found.push(format!("\"{name}\" can't be left out: the check needs it."));
    }
    for (name, list) in &settings.extra_lists {
        if !NETWORKS.groups.contains(&list.group) || list.group == "home" {
            found.push(format!("\"{name}\": there is no group \"{}\".", list.group));
        } else if !list.url.starts_with("https://") && !list.url.starts_with("file://") {
            found.push(format!("\"{name}\": only https:// and file:// addresses."));
        } else if !YOUR_OWN.contains(&list.format.as_str()) {
            found.push(format!("\"{name}\": the format is one of {}.", YOUR_OWN.join(", ")));
        }
    }
    found
}

/// The lists a site uses.
pub(crate) fn wanted(settings: &Settings) -> Vec<Source> {
    let text = |one: &Value, name: &str, usual: &str| one[name].as_str().unwrap_or(usual).to_owned();
    let mut out: Vec<Source> = SOURCES
        .iter()
        .filter(|(name, one)| {
            (one["on"] != false || settings.lists_on.contains(name))
                && (one["needed"] == true || !settings.lists_off.contains(name))
                && (one["group"] != "home" || !settings.home_countries.is_empty())
        })
        .map(|(name, one)| Source {
            name: name.clone(),
            group: text(one, "group", ""),
            url: text(one, "url", ""),
            format: text(one, "format", "lines"),
            needed: one["needed"] == true,
        })
        .collect();
    out.extend(settings.extra_lists.iter().map(|(name, list)| Source {
        name: name.clone(),
        group: list.group.clone(),
        url: list.url.clone(),
        format: list.format.clone(),
        needed: false,
    }));
    out
}
