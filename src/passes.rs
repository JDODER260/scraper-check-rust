//! Remembering who passed: a signed cookie. v1.id.until.signature, the same in every language's version.

use crate::text::hex;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

pub(crate) const COOKIE: &str = "scraper_check_pass";

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    getrandom::fill(&mut out).expect("the system gives random numbers");
    out
}

fn signer(secret: &str, text: &str) -> Hmac<Sha256> {
    let key = Sha256::digest(format!("scraper-check pass v1:{secret}"));
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).expect("any length will do");
    mac.update(text.as_bytes());
    mac
}

pub(crate) fn signature(secret: &str, text: &str) -> String {
    hex(&signer(secret, text).finalize().into_bytes())
}

pub(crate) fn make(secret: &str, until: f64) -> String {
    let text = format!("v1.{}.{}", hex(&random::<8>()), until as u64);
    format!("{text}.{}", signature(secret, &text))
}

/// What tells this pass from others, or None for one that is no good or has run out.
pub(crate) fn read(secret: &str, cookie: &str, now: f64) -> Option<String> {
    let small_hex = |text: &str, length: usize| text.len() == length && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let (text, signed) = cookie.rsplit_once('.')?;
    let (id, until) = text.strip_prefix("v1.")?.split_once('.')?;
    if secret.is_empty() || !small_hex(id, 16) || !small_hex(signed, 64) || until.len() > 12 || !until.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let bytes: Vec<u8> = signed.as_bytes().chunks(2).filter_map(|two| u8::from_str_radix(std::str::from_utf8(two).ok()?, 16).ok()).collect();
    signer(secret, text).verify_slice(&bytes).ok()?;
    (now < until.parse::<f64>().ok()?).then(|| id.to_owned())
}

pub(crate) fn header(value: &str, seconds: f64, https: bool) -> String {
    format!("{COOKIE}={value}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{}", seconds as u64, if https { "; Secure" } else { "" })
}
