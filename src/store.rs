//! Where things are counted and remembered.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Whatever a store can go wrong with.
pub type StoreError = Box<dyn std::error::Error + Send + Sync>;

/// Where things are counted and remembered. Keys and values are text. A store that fails stops nobody: the visitor is let through.
pub trait Store: Send + Sync {
    /// Only if the key isn't there; whether it was put there.
    fn add(&self, key: &str, value: &str, seconds: u64) -> Result<bool, StoreError>;
    /// One more, and how many there are now. A new key starts at 1 and lives that long.
    fn incr(&self, key: &str, seconds: u64) -> Result<u64, StoreError>;
    /// The value, if there is one.
    fn get(&self, key: &str) -> Result<Option<String>, StoreError>;
    /// Whatever was there before.
    fn set(&self, key: &str, value: &str, seconds: u64) -> Result<(), StoreError>;
    /// Fine if it isn't there.
    fn delete(&self, key: &str) -> Result<(), StoreError>;
}

pub(crate) type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;

const A_DAY: u64 = 86400;

struct Entry {
    value: String,
    until: f64,
    used: u64,
}

/// Entries, and in which order they were used.
#[derive(Default)]
struct Shelf {
    all: HashMap<String, Entry>,
    order: BTreeMap<u64, String>,
}

impl Shelf {
    fn remove(&mut self, key: &str) -> Option<Entry> {
        let entry = self.all.remove(key)?;
        self.order.remove(&entry.used);
        Some(entry)
    }
}

#[derive(Default)]
struct Inside {
    pages: Shelf,
    kept: Shelf,
    turn: u64,
    swept: f64,
}

impl Inside {
    /// Taken out, to be put back with `put`.
    fn take(&mut self, key: &str, now: f64) -> Option<(Entry, bool)> {
        let found = self.pages.remove(key).map(|entry| (entry, false)).or_else(|| self.kept.remove(key).map(|entry| (entry, true)))?;
        (found.0.until > now).then_some(found)
    }

    fn put(&mut self, key: &str, value: String, until: f64, longer: bool, most: usize) {
        self.pages.remove(key);
        self.kept.remove(key);
        self.turn += 1;
        let shelf = if longer { &mut self.kept } else { &mut self.pages };
        shelf.order.insert(self.turn, key.to_owned());
        shelf.all.insert(key.to_owned(), Entry { value, until, used: self.turn });
        if shelf.all.len() > most {
            if let Some((_, oldest)) = shelf.order.pop_first() {
                shelf.all.remove(&oldest);
            }
        }
    }

    fn sweep(&mut self, now: f64) {
        if now - self.swept >= 60.0 || now < self.swept {
            self.swept = now;
            for shelf in [&mut self.pages, &mut self.kept] {
                shelf.all.retain(|_, entry| entry.until > now);
                let all = &shelf.all;
                shelf.order.retain(|_, key| all.contains_key(key));
            }
        }
    }
}

/// In this program's own memory: with three servers the limits are about three times as high, and a restart forgets everything.
///
/// It never holds more than 100,000 pages and page counts, and 100,000 watched addresses and people: apart, so that a flood of visitors can't push the
/// watched addresses out.
pub struct MemoryStore {
    inside: Mutex<Inside>,
    most: usize,
    clock: Clock,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new(100_000, Arc::new(crate::text::now))
    }
}

impl MemoryStore {
    pub(crate) fn new(most: usize, clock: Clock) -> Self {
        Self { inside: Mutex::default(), most, clock }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        let inside = self.inside.lock().unwrap();
        assert_eq!(inside.pages.all.len() + inside.kept.all.len(), inside.pages.order.len() + inside.kept.order.len());
        inside.pages.all.len() + inside.kept.all.len()
    }

    fn go<T>(&self, work: impl FnOnce(&mut Inside, f64) -> T) -> Result<T, StoreError> {
        let mut inside = self.inside.lock().unwrap_or_else(PoisonError::into_inner);
        let now = (self.clock)();
        inside.sweep(now);
        Ok(work(&mut inside, now))
    }
}

impl Store for MemoryStore {
    fn add(&self, key: &str, value: &str, seconds: u64) -> Result<bool, StoreError> {
        self.go(|all, now| {
            let found = all.take(key, now);
            let new = found.is_none();
            let (entry, longer) = found.map_or_else(|| ((value.to_owned(), now + seconds as f64), seconds >= A_DAY), |(e, l)| ((e.value, e.until), l));
            all.put(key, entry.0, entry.1, longer, self.most);
            new
        })
    }

    fn incr(&self, key: &str, seconds: u64) -> Result<u64, StoreError> {
        self.go(|all, now| {
            let (n, until, longer) = match all.take(key, now) {
                Some((entry, longer)) => (entry.value.parse().unwrap_or(0) + 1, entry.until, longer),
                None => (1, now + seconds as f64, seconds >= A_DAY),
            };
            all.put(key, n.to_string(), until, longer, self.most);
            n
        })
    }

    fn get(&self, key: &str) -> Result<Option<String>, StoreError> {
        self.go(|all, now| {
            let (entry, longer) = all.take(key, now)?;
            all.put(key, entry.value.clone(), entry.until, longer, self.most);
            Some(entry.value)
        })
    }

    fn set(&self, key: &str, value: &str, seconds: u64) -> Result<(), StoreError> {
        self.go(|all, now| all.put(key, value.to_owned(), now + seconds as f64, seconds >= A_DAY, self.most))
    }

    fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.go(|all, _| {
            all.pages.remove(key);
            all.kept.remove(key);
        })
    }
}

/// The store failed a moment ago. That was logged where it happened.
#[derive(Debug)]
pub(crate) struct Down;

impl std::fmt::Display for Down {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the store is down")
    }
}

impl std::error::Error for Down {}

/// A store that is left alone for a few seconds after it failed, so that visitors don't all wait for it in turn.
pub(crate) struct Guarded {
    store: Arc<dyn Store>,
    until: Mutex<Option<Instant>>,
}

impl Guarded {
    const REST: Duration = Duration::from_secs(5);

    pub fn new(store: Arc<dyn Store>) -> Self {
        Self { store, until: Mutex::default() }
    }

    pub fn go<T>(&self, work: impl FnOnce(&dyn Store) -> Result<T, StoreError>) -> Result<T, Down> {
        if self.until.lock().unwrap_or_else(PoisonError::into_inner).is_some_and(|until| Instant::now() < until) {
            return Err(Down);
        }
        work(&*self.store).map_err(|e| {
            *self.until.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now() + Self::REST);
            log::error!("scraper-check: the store failed ({e}), so nobody is asked for a moment");
            Down
        })
    }
}
