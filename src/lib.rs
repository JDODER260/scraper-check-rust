#![doc = include_str!("../README.md")]

mod address;
mod check;
mod csp;
mod data;
mod lists;
mod names;
mod net;
mod page;
mod passes;
#[cfg(feature = "redis")]
mod redis_store;
mod settings;
mod source;
mod spans;
mod store;
#[cfg(test)]
mod tests;
mod text;
mod updating;
mod watcher;

pub use check::{Answer, ScraperCheck, Trace, Visit};
pub use lists::Lists;
pub use page::{Link, Page, Provider};
#[cfg(feature = "redis")]
pub use redis_store::RedisStore;
pub use settings::{ExtraList, Settings, SettingsError};
pub use store::{MemoryStore, Store, StoreError};
pub use updating::UpdateError;
pub use watcher::Watcher;

/// The reasons somebody is asked for, and their words: ("cloud", "Rented server") and so on.
pub fn reasons() -> impl Iterator<Item = (&'static str, &'static str)> {
    data::RULES.why.iter().map(|(name, words)| (name.as_str(), words.as_str()))
}
