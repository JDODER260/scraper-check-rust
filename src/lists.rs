//! The packed file the address lists are kept in, the same in every language's version, and the lists a running site goes by.
//!
//! ADDRLST1, the length of the head (4 bytes, little-endian), the head (JSON), and then for each group, for IPv4 (4 bytes a number) and for IPv6
//! (8 bytes: the /64), all first addresses and then all last ones.

use crate::address::{number, Networks};
use crate::data::NETWORKS;
use crate::spans::{Both, Spans};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

pub(crate) type Groups = HashMap<String, Both>;

const MAGIC: &[u8; 8] = b"ADDRLST1";
const BIGGEST_HEAD: usize = 1 << 20;
const RECHECK: Duration = Duration::from_secs(600); // between looks for a newer file
const RECHECK_NONE: Duration = Duration::from_secs(15); // the same while there is no file at all

/// Cloudflare's edge, for when a file has none.
static CLOUDFLARE: LazyLock<Networks> = LazyLock::new(|| Networks::new(&NETWORKS.cloudflare, false));

fn odd(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// A file beside the real one, that takes its place when it is whole. So never half a file.
pub(crate) fn swap_in(path: &Path, write: impl FnOnce(&mut BufWriter<File>) -> io::Result<()>) -> io::Result<()> {
    if let Some(folder) = path.parent().filter(|folder| !folder.as_os_str().is_empty()) {
        fs::create_dir_all(folder)?;
    }
    let mut name = path.file_name().ok_or_else(|| odd("not a file"))?.to_owned();
    name.push(format!(".{}-{}.part", std::process::id(), crate::text::hex(&crate::passes::random::<4>())));
    let part = path.with_file_name(name);
    let done = File::create_new(&part).and_then(|file| {
        let mut out = BufWriter::new(file);
        write(&mut out)?;
        out.into_inner().map_err(|e| e.into_error())?.sync_all()
    });
    let done = done.and_then(|()| fs::rename(&part, path));
    if done.is_err() {
        let _ = fs::remove_file(&part);
    }
    done
}

pub(crate) fn save(path: &Path, groups: &Groups, sources: &Map<String, Value>, built: u64) -> io::Result<()> {
    let none = Both::default();
    let all = || NETWORKS.groups.iter().flat_map(|group| [true, false].map(|four| (group, four)));
    let spans = |group: &String, four: bool| groups.get(group).unwrap_or(&none).of(four);
    let counts: Map<String, Value> = all().map(|(group, four)| (format!("{group}.{}", if four { 4 } else { 6 }), json!(spans(group, four).0.len()))).collect();
    let head = json!({"built": built, "sources": sources, "counts": counts}).to_string();
    swap_in(path, |out| {
        out.write_all(MAGIC)?;
        out.write_all(&(head.len() as u32).to_le_bytes())?;
        out.write_all(head.as_bytes())?;
        for (group, four) in all() {
            let rows = &spans(group, four).0;
            for number in rows.iter().map(|row| row.0).chain(rows.iter().map(|row| row.1)) {
                if four {
                    out.write_all(&(number as u32).to_le_bytes())?
                } else {
                    out.write_all(&number.to_le_bytes())?
                }
            }
        }
        Ok(())
    })
}

/// The head, and how long it is with what stands before it.
fn head(from: &mut impl Read) -> io::Result<(Value, u64)> {
    let mut start = [0; 12];
    from.read_exact(&mut start)?;
    let size = u32::from_le_bytes([start[8], start[9], start[10], start[11]]) as usize;
    if &start[..8] != MAGIC || size > BIGGEST_HEAD {
        return Err(odd("not an address list"));
    }
    let mut text = vec![0; size];
    from.read_exact(&mut text)?;
    Ok((serde_json::from_slice(&text)?, 12 + size as u64))
}

fn built_in(head: &Value) -> io::Result<u64> {
    head["built"].as_u64().ok_or_else(|| odd("not an address list"))
}

/// When a file's lists were made; 0 if there is no good file there.
pub(crate) fn built(path: &Path) -> u64 {
    File::open(path).and_then(|file| built_in(&head(&mut BufReader::new(file))?.0)).unwrap_or(0)
}

/// A short or odd file is an error.
pub(crate) fn read(path: &Path) -> io::Result<(Groups, u64)> {
    let file = File::open(path)?;
    let whole = file.metadata()?.len();
    let mut from = BufReader::with_capacity(1 << 16, file);
    let (head, head_size) = head(&mut from)?;
    let mut sizes = Vec::new();
    let mut needed = head_size;
    for group in &NETWORKS.groups {
        for (four, width) in [(4, 4), (6, 8)] {
            let count =
                head["counts"].get(format!("{group}.{four}")).map_or(Some(0), Value::as_u64).filter(|&n| n <= whole).ok_or_else(|| odd("odd counts"))?;
            needed += 2 * count * width;
            sizes.push((count as usize, width as usize));
        }
    }
    // Before anything is read: a wrong count must not ask for gigabytes. More than that is a newer version's group.
    if whole < needed {
        return Err(odd("half a file"));
    }
    let mut spans = Vec::new();
    for (count, width) in sizes {
        let mut bytes = vec![0; 2 * count * width];
        from.read_exact(&mut bytes)?;
        let (firsts, lasts) = bytes.split_at(count * width);
        let number = |bytes: &[u8]| {
            let mut all = [0; 8];
            all[..width].copy_from_slice(bytes);
            u64::from_le_bytes(all)
        };
        spans.push(Spans(firsts.chunks_exact(width).map(number).zip(lasts.chunks_exact(width).map(number)).collect()));
    }
    let mut spans = spans.into_iter();
    let groups = NETWORKS.groups.iter().map(|group| (group.clone(), Both { four: spans.next().unwrap_or_default(), six: spans.next().unwrap_or_default() }));
    Ok((groups.collect(), built_in(&head)?))
}

/// The address lists a running site goes by: read when first needed, and again when the file is newer.
pub struct Lists {
    path: Option<PathBuf>,
    now: RwLock<Arc<(Groups, u64)>>,
    looked: Mutex<Option<Instant>>,
}

impl Lists {
    pub(crate) fn new(path: &str) -> Self {
        Self { path: (!path.is_empty()).then(|| path.into()), now: RwLock::default(), looked: Mutex::default() }
    }

    fn now(&self) -> Arc<(Groups, u64)> {
        self.now.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Looks for a newer file at the next question. What there is stays in use until then.
    pub fn look_again(&self) {
        *self.looked.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Looks for a newer file, if it is time to. Whether it did.
    pub(crate) fn look(&self) -> bool {
        let mut looked = self.looked.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.now();
        if looked.is_some_and(|last| last.elapsed() < if now.0.is_empty() { RECHECK_NONE } else { RECHECK }) {
            return false;
        }
        if let Some(path) = &self.path {
            let made = built(path);
            if made != 0 && made != now.1 {
                if let Ok(new) = read(path) {
                    *self.now.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(new);
                } // else a bad new file: what we have is better
            }
        }
        *looked = Some(Instant::now());
        true
    }

    pub(crate) fn built(&self) -> u64 {
        self.now().1
    }

    pub(crate) fn has(&self, group: &str) -> bool {
        self.now().0.get(group).is_some_and(|both| both.len() > 0)
    }

    /// Without lists Google's crawler can't be told from somebody using its name, so then nobody is asked.
    pub fn are_ready(&self) -> bool {
        self.has("search")
    }

    /// Days since the lists in use were made, or None without any.
    pub fn age(&self) -> Option<f64> {
        self.are_ready().then(|| (crate::text::now() - self.built() as f64) / 86400.0)
    }

    pub(crate) fn inside(&self, group: &str, address: IpAddr) -> bool {
        self.now().0.get(group).is_some_and(|both| both.of(address.is_ipv4()).has(number(address)))
    }

    pub(crate) fn groups_of(&self, address: IpAddr) -> Vec<&'static str> {
        NETWORKS.groups.iter().map(String::as_str).filter(|group| self.inside(group, address)).collect()
    }

    pub(crate) fn is_cloudflare(&self, address: IpAddr) -> bool {
        CLOUDFLARE.has(address) || self.inside("cloudflare", address)
    }

    /// Outside the home countries. False too when it can't be told.
    pub(crate) fn is_abroad(&self, address: IpAddr) -> bool {
        self.now().0.get("home").is_some_and(|home| !home.of(address.is_ipv4()).0.is_empty()) && !self.inside("home", address)
    }
}
