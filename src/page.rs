//! The "Are you human?" page.

use crate::data::{PROVIDERS, WORDS};
use regex::Regex;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::sync::LazyLock;

/// Who draws the check, as its own page describes it.
#[derive(Clone, Debug, Deserialize)]
pub struct Provider {
    /// The address of its script.
    pub script: String,
    /// The class its box must have.
    pub css_class: String,
    /// The form's field its answer comes in.
    pub field: String,
    pub(crate) verify_url: String,
    pub(crate) hosts: Vec<String>,
}

/// A link: its address and its text.
#[derive(Clone, Debug, PartialEq)]
pub struct Link {
    /// Where it goes.
    pub href: String,
    /// What it says. Empty for a page: the words have one for that.
    pub text: String,
}

/// Everything the page needs. Nothing in it is escaped yet: a template of your own must do that, with [`Page::escape`].
#[derive(Clone, Debug)]
pub struct Page {
    /// Where the form posts to.
    pub action: String,
    /// The address of the style sheet.
    pub style: String,
    /// The page they wanted; the form sends it along.
    pub next: String,
    /// The reason; the form sends it along.
    pub why: String,
    /// They tried, and it didn't work.
    pub failed: bool,
    /// Your site key.
    pub site_key: String,
    /// Who draws the check.
    pub provider: Provider,
    /// For who can't do the check.
    pub contact: Option<Link>,
    /// The language of the words.
    pub lang: String,
    /// The texts of the page, by name.
    pub words: &'static Map<String, Value>,
    /// For a Content-Security-Policy that goes by them.
    pub nonce: String,
}

pub(crate) fn provider(name: &str) -> Option<Provider> {
    PROVIDERS.get(name).and_then(|about| Provider::deserialize(about).ok())
}

/// Where to go on to: a path on this site, or "/". Never another site.
pub(crate) fn next_path(text: &str) -> &str {
    let strange = |c: char| c == '\\' || c < ' ' || c == '\x7f';
    if text.starts_with('/') && !text.starts_with("//") && !text.contains(strange) {
        text
    } else {
        "/"
    }
}

/// The best of our languages for an Accept-Language header.
pub(crate) fn language(accept: &str) -> &'static str {
    static WORTH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*q\s*=\s*([01](?:\.[0-9]{0,3})?)\s*$").expect("a pattern"));
    let find = |tag: &str| WORDS.keys().map(String::as_str).find(|ours| ours.eq_ignore_ascii_case(tag)).or((tag == "pt").then_some("pt-BR"));
    let mut best = ("en", 0.0);
    for piece in accept.chars().take(1000).collect::<String>().to_lowercase().split(',') {
        let (tag, q) = piece.trim().split_once(';').unwrap_or((piece.trim(), ""));
        let worth = if q.is_empty() {
            1.0
        } else if let Some(worth) = WORTH.captures(q).and_then(|found| found[1].parse().ok()) {
            worth
        } else {
            continue;
        };
        if let Some(found) = find(tag).or_else(|| find(tag.split('-').next().unwrap_or_default())) {
            if worth > best.1 {
                best = (found, worth);
            }
        }
    }
    best.0
}

pub(crate) fn contact_link(given: &str) -> Option<Link> {
    let said = given.trim();
    let web = ["http://", "https://"].iter().any(|start| said.strip_prefix(start).is_some_and(|rest| !rest.is_empty()));
    if (said.starts_with('/') && !said.starts_with("//") || web) && !said.contains(char::is_whitespace) {
        return Some(Link { href: said.to_owned(), text: String::new() });
    }
    let plain = said.strip_prefix("mailto:").or_else(|| said.strip_prefix("tel:")).unwrap_or(said);
    if let Some((name, host)) = plain.split_once('@') {
        let odd = |text: &str| text.is_empty() || text.contains(|c: char| c.is_whitespace() || "@/:?".contains(c));
        return (!odd(name) && !odd(host)).then(|| Link { href: format!("mailto:{plain}"), text: plain.to_owned() });
    }
    let rest = plain.strip_prefix('+').unwrap_or(plain);
    let phone = rest.chars().count() >= 5 && rest.chars().all(|c| c.is_ascii_digit() || c.is_whitespace() || "().-".contains(c));
    phone.then(|| Link { href: format!("tel:{}", plain.replace(|c: char| !c.is_ascii_digit() && c != '+', "")), text: plain.to_owned() })
}

impl Page {
    /// Text made safe to put into HTML.
    pub fn escape(text: &str) -> String {
        text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#x27;")
    }

    /// The built-in page.
    pub fn html(&self) -> String {
        let word = |name: &str| Self::escape(self.words.get(name).and_then(Value::as_str).unwrap_or_default());
        let nonce = if self.nonce.is_empty() { String::new() } else { format!(" nonce=\"{}\"", Self::escape(&self.nonce)) };
        let failed = if self.failed { format!("\n  <p class=\"error\" role=\"alert\">{}</p>", word("failed")) } else { String::new() };
        let contact = self.contact.as_ref().map_or(String::new(), |link| {
            let text = if link.text.is_empty() { word("contact") } else { Self::escape(&link.text) };
            format!("\n  <p>{} <a href=\"{}\">{text}</a></p>", word("cant"), Self::escape(&link.href))
        });
        format!(
            r#"<!doctype html>
<html lang="{lang}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <link rel="stylesheet" href="{style}">
  <script src="{script}"{nonce} async defer></script>
</head>
<body>
<main>
  <h1>{title}</h1>
  <p>{intro}</p>{failed}
  <form method="post" action="{action}">
    <input type="hidden" name="next" value="{next}">
    <input type="hidden" name="why" value="{why}">
    <div class="{class}" data-sitekey="{key}"></div>
    <button type="submit">{go_on}</button>
  </form>
  <noscript><p>{noscript}</p></noscript>
  <p class="small">{cookies}</p>{contact}
</main>
</body>
</html>
"#,
            lang = Self::escape(&self.lang),
            title = word("title"),
            style = Self::escape(&self.style),
            script = Self::escape(&self.provider.script),
            intro = word("intro"),
            action = Self::escape(&self.action),
            next = Self::escape(&self.next),
            why = Self::escape(&self.why),
            class = Self::escape(&self.provider.css_class),
            key = Self::escape(&self.site_key),
            go_on = word("continue"),
            noscript = word("noscript"),
            cookies = word("cookies"),
        )
    }
}
