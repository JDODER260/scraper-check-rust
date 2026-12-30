//! Percent signs, forms, and the time.

use std::fmt::Write;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

/// 2026-12-30, for seconds since 1970 (UTC).
pub(crate) fn day(seconds: u64) -> String {
    let z = seconds / 86400 + 719_468; // days since the first of March of the year 0
    let era = z / 146_097;
    let of_era = z % 146_097;
    let year = (of_era - of_era / 1460 + of_era / 36524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let month = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    format!("{:04}-{month:02}-{day:02}", year + era * 400 + u64::from(month <= 2))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

pub(crate) fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let digit = |at: usize| bytes.get(at).and_then(|&b| (b as char).to_digit(16));
        if let (b'%', Some(high), Some(low)) = (bytes[i], digit(i + 1), digit(i + 2)) {
            out.push((high << 4 | low) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Everything that isn't a letter, a number or one of `but`, with percent signs.
pub(crate) fn encode(text: &str, but: &str) -> String {
    text.bytes().fold(String::new(), |mut out, b| {
        if b.is_ascii_alphanumeric() || but.as_bytes().contains(&b) {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
        out
    })
}

/// The first one of each name in "next=/a&...". Nothing out of a form with very many.
pub(crate) fn form(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    if text.split('&').take(51).count() > 50 {
        return out;
    }
    for (name, value) in text.split('&').filter_map(|piece| piece.split_once('=')).filter(|(_, value)| !value.is_empty()) {
        let name = decode(&name.replace('+', " "));
        if out.iter().all(|(there, _)| *there != name) {
            out.push((name, decode(&value.replace('+', " "))));
        }
    }
    out
}

pub(crate) fn field<'a>(form: &'a [(String, String)], name: &str) -> Option<&'a str> {
    form.iter().find(|(there, _)| there == name).map(|(_, value)| value.as_str())
}
