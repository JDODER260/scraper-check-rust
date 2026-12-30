//! Every setting, with what it is when you leave it out.

use crate::address::range;
use crate::data::PROVIDERS;
use crate::page::{contact_link, Page};
use crate::source::problems;
use crate::store::Store;
use http::request::Parts;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Every setting. Name the ones you want, and leave the others as they are:
///
/// ```
/// use scraper_check::Settings;
///
/// let settings = Settings { contact: "help@example.com".into(), exempt_paths: vec!["/api/".into()], ..Settings::default() };
/// ```
#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// False switches the check off.
    pub enabled: bool,
    /// Who draws the check: "turnstile", "hcaptcha" or "recaptcha". The two keys come from them. Without both keys, nobody is ever asked.
    pub provider: String,
    /// Left out: SCRAPER_CHECK_SITE_KEY in the environment.
    pub site_key: String,
    /// Left out: SCRAPER_CHECK_SECRET_KEY in the environment.
    pub secret_key: String,
    /// Where the address lists are saved. Without that file, nobody is ever asked.
    pub lists_file: String,
    /// True = a running site downloads new lists by itself once they are `update_days` old. Leave it false if the command update-lists runs from
    /// cron or the like.
    pub auto_update: bool,
    /// False switches the check off.
    pub update_days: f64,
    /// True = also download the newest names of scrapers from django-scraper-check's page on GitHub.
    pub update_names: bool,
    /// Lists (by the names in data/sources.json) to leave out.
    pub lists_off: Vec<String>,
    /// Lists to add from the ones that are off. Read their terms first.
    pub lists_on: Vec<String>,
    /// Lists of your own, by the name you give them.
    pub extra_lists: BTreeMap<String, ExtraList>,
    /// The header your own proxy writes the visitor's address in: "X-Real-IP", or "X-Forwarded-For", which is read from the right. Empty when there
    /// is no proxy.
    pub address_header: String,
    /// Proxies of yours with public addresses (a load balancer, a CDN). Private ones needn't be here.
    pub trusted_proxies: Vec<String>,
    /// False = Cloudflare isn't in front of this site, so whoever comes from there is a program on its servers, and the header it names visitors in
    /// (CF-Connecting-IP) is made up.
    pub behind_cloudflare: bool,
    /// True = count and log who would be asked, but show the check to nobody.
    pub only_watch: bool,
    /// True = also ask everybody from outside `home_countries`. Update the lists after changing those.
    pub ask_abroad: bool,
    /// Two letters each.
    pub home_countries: Vec<String>,
    /// Addresses or networks that are never asked: your own server's, the office's.
    pub allow_ips: Vec<String>,
    /// Addresses or networks that are always asked.
    pub ask_ips: Vec<String>,
    /// Parts of a browser's name (User-Agent) that are always asked.
    pub ask_names: Vec<String>,
    /// Parts of a browser's name that are never asked. Anybody can type a name, so one in here is a way in for whoever reads your settings.
    pub allow_names: Vec<String>,
    /// Beginnings of addresses that aren't pages: an API, webhooks, downloads. Never asked.
    pub exempt_paths: Vec<String>,
    /// The same, for the folders your files (pictures, scripts, styles) are in.
    pub static_paths: Vec<String>,
    /// Beginnings of addresses that are never taken for hidden files, like "/wp-login.php" on a WordPress site.
    pub not_hidden: Vec<String>,
    /// A cookie EVERY visitor gets on their first page, if your site has one: who never keeps it is a program.
    pub visitor_cookie: String,
    /// Beginnings of addresses where a visitor with no cookie and no page before it is asked at once. It can ask real people who open a link from an
    /// email or a message.
    pub ask_straight_to: Vec<String>,
    /// Different pages one visitor may open in a minute before being asked (again).
    pub pages_a_minute: u32,
    /// The same for an hour.
    pub pages_an_hour: u32,
    /// How long somebody who passed isn't asked again.
    pub pass_hours: f64,
    /// Days an address the traffic watcher caught is kept after it was last seen.
    pub keep_days: f64,
    /// For who can't do the check: an email address, a phone number, or a page ("/contact/", never asked).
    pub contact: String,
    /// The check's own address. The filter answers it itself.
    pub human_path: String,
    /// Where things are counted. None = in this program's own memory.
    #[serde(skip)]
    pub store: Option<Arc<dyn Store>>,
    /// Called with the request: true for people who are never asked.
    #[serde(skip)]
    pub signed_in: Option<Arc<dyn Fn(&Parts) -> bool + Send + Sync>>,
    /// Called with the request and the reason, when somebody is asked.
    #[serde(skip)]
    pub on_asked: Option<Arc<dyn Fn(&Parts, &str) + Send + Sync>>,
    /// The same, when somebody passed.
    #[serde(skip)]
    pub on_passed: Option<Arc<dyn Fn(&Parts, &str) + Send + Sync>>,
    /// Gives the HTML for a Page: your own page in place of the built-in one.
    #[serde(skip)]
    pub template: Option<Arc<dyn Fn(&Page) -> String + Send + Sync>>,
}

impl Default for Settings {
    fn default() -> Self {
        let env = |name| std::env::var(name).unwrap_or_default();
        Self {
            enabled: true,
            provider: "turnstile".into(),
            site_key: env("SCRAPER_CHECK_SITE_KEY"),
            secret_key: env("SCRAPER_CHECK_SECRET_KEY"),
            lists_file: String::new(),
            auto_update: false,
            update_days: 7.0,
            update_names: false,
            lists_off: Vec::new(),
            lists_on: Vec::new(),
            extra_lists: BTreeMap::new(),
            address_header: String::new(),
            trusted_proxies: Vec::new(),
            behind_cloudflare: true,
            only_watch: false,
            ask_abroad: false,
            home_countries: vec!["US".into()],
            allow_ips: Vec::new(),
            ask_ips: Vec::new(),
            ask_names: Vec::new(),
            allow_names: Vec::new(),
            exempt_paths: Vec::new(),
            static_paths: Vec::new(),
            not_hidden: Vec::new(),
            visitor_cookie: String::new(),
            ask_straight_to: Vec::new(),
            pages_a_minute: 60,
            pages_an_hour: 600,
            pass_hours: 12.0,
            keep_days: 30.0,
            contact: String::new(),
            human_path: "/are-you-human/".into(),
            store: None,
            signed_in: None,
            on_asked: None,
            on_passed: None,
            template: None,
        }
    }
}

/// A list of your own.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExtraList {
    /// scrapers, vpn, cloud, search or monitors.
    pub group: String,
    /// https:// or file://.
    pub url: String,
    /// "lines" (one address or network a line) or "prefixes" (JSON as Google has it).
    pub format: String,
}

/// Settings that can't be right: every one there is, one a line.
#[derive(Clone, Debug, PartialEq)]
pub struct SettingsError(pub(crate) Vec<String>);

impl std::fmt::Display for SettingsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.join("\n"))
    }
}

impl std::error::Error for SettingsError {}

impl Settings {
    /// Settings out of a JSON file's {...}, by the names of the fields.
    pub fn from_json(text: &str) -> Result<Self, SettingsError> {
        serde_json::from_str(text).map_err(|e| SettingsError(vec![e.to_string()]))
    }

    pub(crate) fn check(&self) -> Result<(), SettingsError> {
        let mut found = Vec::new();
        if !PROVIDERS.contains_key(&self.provider) {
            found.push(format!("provider is one of {}.", PROVIDERS.keys().map(String::as_str).collect::<Vec<_>>().join(", ")));
        }
        for (name, number) in [
            ("update_days", self.update_days),
            ("pages_a_minute", self.pages_a_minute.into()),
            ("pages_an_hour", self.pages_an_hour.into()),
            ("pass_hours", self.pass_hours),
            ("keep_days", self.keep_days),
        ] {
            if !(number > 0.0 && number.is_finite()) {
                found.push(format!("{name} is a number above 0, not {number}."));
            }
        }
        for (name, paths) in [
            ("exempt_paths", &self.exempt_paths),
            ("static_paths", &self.static_paths),
            ("not_hidden", &self.not_hidden),
            ("ask_straight_to", &self.ask_straight_to),
        ] {
            found.extend(paths.iter().filter(|path| !path.starts_with('/')).map(|path| format!("{name}: \"{path}\" doesn't start with a /.")));
        }
        for (name, networks) in [("allow_ips", &self.allow_ips), ("ask_ips", &self.ask_ips), ("trusted_proxies", &self.trusted_proxies)] {
            found.extend(networks.iter().filter(|text| range(text).is_none()).map(|text| format!("{name}: \"{text}\" isn't an address or a network.")));
        }
        found.extend(problems(self).into_iter().map(|text| format!("The lists: {text}")));
        let path = self.human_path.strip_prefix('/').map(|rest| rest.strip_suffix('/').unwrap_or(rest));
        let piece = |piece: &str| !piece.is_empty() && piece.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b));
        if !path.is_some_and(|path| path.split('/').all(piece)) {
            found.push(format!("human_path is a path of its own on this site, like \"/are-you-human/\", not \"{}\".", self.human_path));
        }
        let header = &self.address_header;
        if !header.is_empty() && (http::HeaderName::try_from(header.as_str()).is_err() || header.to_uppercase().replace('_', "-").starts_with("HTTP-")) {
            found.push(format!("address_header is the header as it is sent, like \"X-Real-IP\", not \"{header}\"."));
        }
        if found.is_empty() {
            Ok(())
        } else {
            Err(SettingsError(found))
        }
    }

    /// What isn't wrong, but means that nobody is asked, or not what you'd think.
    pub(crate) fn worries(&self) -> Vec<String> {
        let mut found = Vec::new();
        if !self.contact.is_empty() && contact_link(&self.contact).is_none() {
            found.push("contact is an email address, a phone number, or a page: '/contact/' or 'https://...'. It isn't shown now.".to_owned());
        }
        for (name, paths) in [("exempt_paths", &self.exempt_paths), ("static_paths", &self.static_paths)] {
            if paths.iter().any(|path| path == "/") {
                found.push(format!(
                    "{name} has '/' in it, which every address begins with, so nobody is ever asked. To switch the check off, set enabled to false."
                ));
            }
        }
        if self.ask_abroad && self.home_countries.is_empty() {
            found.push("ask_abroad is on without any home_countries, so nobody is asked for being abroad.".to_owned());
        }
        if self.enabled && self.only_watch {
            found.push("only_watch is on: it counts who would be asked, and asks nobody.".to_owned());
        }
        if self.enabled && (self.site_key.is_empty() || self.secret_key.is_empty()) {
            found.push("site_key and secret_key aren't both set, so nobody is asked anything.".to_owned());
        } else if self.enabled && self.lists_file.is_empty() {
            found.push("lists_file isn't set, so nobody is asked anything.".to_owned());
        }
        found
    }
}
