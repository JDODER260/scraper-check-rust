//! What comes along in data/, the same in every language's version.

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};
use std::sync::LazyLock;

pub(crate) const HUMAN_CSS: &str = include_str!("../data/human.css");
pub(crate) const NAMES: &str = include_str!("../data/names.json");

#[derive(Deserialize)]
pub(crate) struct Rules {
    #[serde(deserialize_with = "pairs")]
    pub why: Vec<(String, String)>,
    #[serde(deserialize_with = "pattern")]
    pub hidden: Regex,
    #[serde(deserialize_with = "pattern")]
    pub monitors: Regex,
    #[serde(deserialize_with = "pattern")]
    pub programs: Regex,
    /// Bots that say so: link previews, other search engines.
    #[serde(deserialize_with = "pattern")]
    pub honest: Regex,
    #[serde(deserialize_with = "pattern")]
    pub sends_fetch_mode: Regex,
    pub sends_fetch_mode_since: u64,
    #[serde(deserialize_with = "whole")]
    pub plain_name: Regex,
    pub most_names: usize,
    pub innocent: Vec<String>,
    pub home_companies: Vec<String>,
    #[serde(deserialize_with = "pattern")]
    pub host_in_it: Regex,
    pub not_pages: Vec<String>,
    pub watcher: Limits,
}

#[derive(Deserialize)]
pub(crate) struct Limits {
    pub many: u64,
    pub spread_seconds: f64,
    pub mostly: f64,
}

#[derive(Deserialize)]
pub(crate) struct Networks {
    pub local: Vec<String>,
    pub local_except: Vec<String>,
    pub cloudflare: Vec<String>,
    /// Read by position: never in another order.
    pub groups: Vec<String>,
}

pub(crate) static RULES: LazyLock<Rules> = LazyLock::new(|| read(include_str!("../data/rules.json")));
pub(crate) static NETWORKS: LazyLock<Networks> = LazyLock::new(|| read(include_str!("../data/networks.json")));
pub(crate) static PROVIDERS: LazyLock<Map<String, Value>> = LazyLock::new(|| read(include_str!("../data/providers.json")));
pub(crate) static WORDS: LazyLock<Map<String, Value>> = LazyLock::new(|| read(include_str!("../data/words.json")));
pub(crate) static SOURCES: LazyLock<Map<String, Value>> = LazyLock::new(|| read(include_str!("../data/sources.json")));

fn read<T: for<'a> Deserialize<'a>>(text: &str) -> T {
    serde_json::from_str(text).expect("our own data is right")
}

fn pairs<'a, D: Deserializer<'a>>(from: D) -> Result<Vec<(String, String)>, D::Error> {
    let all = Map::deserialize(from)?;
    Ok(all.into_iter().map(|(name, words)| (name, words.as_str().unwrap_or_default().to_owned())).collect())
}

fn pattern<'a, D: Deserializer<'a>>(from: D) -> Result<Regex, D::Error> {
    Ok(find(&String::deserialize(from)?))
}

fn whole<'a, D: Deserializer<'a>>(from: D) -> Result<Regex, D::Error> {
    Ok(Regex::new(&format!("^(?:{})$", String::deserialize(from)?)).expect("a pattern"))
}

/// A pattern that looks for something, big and small letters alike. What may not stand beside it is taken along instead: this kind of pattern can't look
/// around itself, and here it only matters whether there is a match.
pub(crate) fn find(pattern: &str) -> Regex {
    let pattern = pattern.replace("(?<![a-z0-9])", "(?:^|[^a-z0-9])").replace("(?![a-z0-9])", "(?:$|[^a-z0-9])");
    RegexBuilder::new(&pattern).case_insensitive(true).size_limit(64 << 20).build().expect("a pattern")
}

/// Finds any of these pieces of text. None for no names.
pub(crate) fn any_of(names: &[String]) -> Option<Regex> {
    let pieces: Vec<String> = names.iter().filter(|name| !name.is_empty()).map(|name| regex::escape(name)).collect();
    (!pieces.is_empty()).then(|| find(&pieces.join("|")))
}
