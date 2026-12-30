use crate::address::{is_local, parse, plain, Networks};
use crate::data::{any_of, HUMAN_CSS, RULES, WORDS};
use crate::lists::Lists;
use crate::names::Names;
use crate::net::{self, Ask};
use crate::page::{contact_link, language, next_path, provider, Page, Provider};
use crate::passes;
use crate::settings::{Settings, SettingsError};
use crate::store::{Clock, Down, Guarded, MemoryStore};
use crate::text::{decode, encode, field, form};
use crate::updating::{in_background, update, Fetch, UpdateError};
use crate::watcher::{is_hidden, Watcher, HIDDEN_FILE};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::request::Parts;
use http::{Method, StatusCode};
use regex::Regex;
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const BIGGEST_FORM: usize = 64 * 1024;
const OLD: f64 = 30.0; // days
const CSRF_COOKIES: [&str; 4] = ["csrftoken", "csrf_token", "xsrf-token", "_csrf"];
const KEPT_IN_AN_ADDRESS: &str = "/:;?#[]@!$&'()*+,=%-._~";
const SEC_FETCH_SITE: &str = "sec-fetch-site";

/// One visit. `Visit::new(&parts)`, and then what you know besides.
#[derive(Clone, Copy)]
pub struct Visit<'a> {
    /// The request without its body.
    pub parts: &'a Parts,
    /// The address of the connection. None for a socket file.
    pub remote: Option<IpAddr>,
    /// Whether it came over https, as far as this server knows. X-Forwarded-Proto is read besides, from your own proxies.
    pub https: bool,
    /// Where the site is mounted ("/shop"), already part of the address.
    pub prefix: &'a str,
    /// The framework's pattern for this page ("/item/{id}"), if it is known. Never the page's own address.
    pub route: Option<&'a str>,
    /// The form that was sent. Only needed where [`ScraperCheck::is_own_page`] is true.
    pub body: &'a [u8],
    /// For a Content-Security-Policy that goes by them.
    pub nonce: &'a str,
}

impl<'a> Visit<'a> {
    /// A visit nothing else is known about.
    pub fn new(parts: &'a Parts) -> Self {
        Self { parts, remote: None, https: false, prefix: "", route: None, body: &[], nonce: "" }
    }

    fn target(&self) -> &'a str {
        self.parts.uri.path_and_query().map_or("/", |target| target.as_str())
    }

    fn path(&self) -> String {
        decode(self.parts.uri.path())
    }

    fn has(&self, name: &str) -> bool {
        self.parts.headers.contains_key(name)
    }

    /// One that was sent twice is one with a comma.
    fn header(&self, name: &str) -> String {
        let all: Vec<_> = self.parts.headers.get_all(name).iter().map(|value| String::from_utf8_lossy(value.as_bytes())).collect();
        all.join(if name == "cookie" { "; " } else { ", " })
    }

    fn agent(&self) -> String {
        self.header("user-agent")
    }

    /// Read one by one, so that an odd cookie of somebody else's doesn't hide the others.
    fn cookies(&self) -> Vec<(String, String)> {
        let header = self.header("cookie");
        header
            .split(';')
            .filter_map(|piece| piece.split_once('='))
            .map(|(name, value)| (name.trim().to_owned(), value.trim().trim_matches('"').to_owned()))
            .collect()
    }
}

/// What to send instead of the page.
#[derive(Clone, Debug)]
pub struct Answer {
    /// 200, 303, 403 or 405.
    pub status: StatusCode,
    /// All of them.
    pub headers: HeaderMap,
    /// Empty for a HEAD.
    pub body: Vec<u8>,
    /// Whether it is the check itself: then the site's Content-Security-Policy goes through [`ScraperCheck::csp`].
    pub asking: bool,
}

/// The visitor's address, if it can be told, and how that was found out.
#[derive(Clone, Debug, PartialEq)]
pub struct Trace {
    /// The visitor's address.
    pub address: Option<IpAddr>,
    /// In words.
    pub how: String,
}

struct Found {
    reason: &'static str,
    address: Option<IpAddr>,
}

pub(crate) struct Inside {
    settings: Settings,
    clock: Clock,
    watcher: Watcher,
    lists: Lists,
    names: Names,
    provider: Provider,
    allowed: Networks,
    asked: Networks,
    proxies: Networks,
    ask_names: Option<Regex>,
    allow_names: Option<Regex>,
    skip: Vec<String>,
    contact_path: String,
    told_header: AtomicBool,
    told_old: AtomicBool,
    fetch: Box<Fetch>,
    ask: Box<Ask>,
}

/// Who gets the "Are you human?" page, and why. One for a site, made when it starts. A clone is the same one.
///
/// It never blocks anybody: a person always gets the check, passes it once and goes on. And a check that breaks stops nobody: whatever goes wrong in
/// here, the visitor gets the page they came for.
#[derive(Clone)]
pub struct ScraperCheck(Arc<Inside>);

fn finds(pattern: &Option<Regex>, text: &str) -> bool {
    pattern.as_ref().is_some_and(|pattern| pattern.is_match(text))
}

/// Some load balancers write 203.0.113.9:51234 or [2001:db8::1]:51234.
fn without_port(text: &str) -> &str {
    if let Some(rest) = text.strip_prefix('[') {
        return rest.split(']').next().unwrap_or_default();
    }
    if text.matches(':').count() == 1 {
        text.split(':').next().unwrap_or_default()
    } else {
        text
    }
}

impl ScraperCheck {
    /// A mistake in the settings is an error that names every one there is.
    pub fn new(settings: Settings) -> Result<Self, SettingsError> {
        Self::made(settings, Arc::new(crate::text::now), Box::new(net::fetch), Box::new(net::ask))
    }

    pub(crate) fn made(settings: Settings, clock: Clock, fetch: Box<Fetch>, ask: Box<Ask>) -> Result<Self, SettingsError> {
        settings.check()?;
        for worry in settings.worries() {
            log::warn!("scraper-check: {worry}");
        }
        let store = settings.store.clone().unwrap_or_else(|| Arc::new(MemoryStore::new(100_000, clock.clone())));
        let names = (settings.update_names && !settings.lists_file.is_empty()).then(|| PathBuf::from(&settings.lists_file).with_file_name("names.json"));
        Ok(Self(Arc::new(Inside {
            watcher: Watcher::new(&settings, Guarded::new(store), clock.clone()),
            lists: Lists::new(&settings.lists_file),
            names: Names::new(names),
            provider: provider(&settings.provider).expect("checked before"),
            allowed: Networks::new(&settings.allow_ips, false),
            asked: Networks::new(&settings.ask_ips, false),
            proxies: Networks::new(&settings.trusted_proxies, false),
            ask_names: any_of(&settings.ask_names),
            allow_names: any_of(&settings.allow_names),
            skip: [&RULES.not_pages, &settings.exempt_paths, &settings.static_paths].into_iter().flatten().cloned().collect(),
            contact_path: settings.contact.split(['?', '#']).next().unwrap_or_default().to_owned(),
            told_header: AtomicBool::new(false),
            told_old: AtomicBool::new(false),
            settings,
            clock,
            fetch,
            ask,
        })))
    }

    /// The answer to send instead of the page, or None for "go on".
    ///
    /// It may read the lists, ask Redis or the provider, so in an async server call it where waiting is allowed (tokio's `spawn_blocking`).
    pub fn check(&self, visit: &Visit) -> Option<Answer> {
        let done = catch_unwind(AssertUnwindSafe(|| {
            if self.0.lists.look() {
                self.if_old();
            }
            if self.is_own_page(visit) {
                Ok(Some(self.0.human(visit)))
            } else {
                self.0.look(visit).map(|found| found.and_then(|found| self.0.settle(visit, &found)))
            }
        }));
        match done {
            Ok(Ok(answer)) => answer,
            Ok(Err(Down)) => None,
            Err(_) => {
                log::error!("scraper-check failed, so this visitor wasn't asked");
                // The check's own address has no page behind it. Whoever is there wants to go on.
                self.is_own_page(visit).then(|| go_on("/", None))
            }
        }
    }

    /// Whether this is the check's own address, for which [`ScraperCheck::check`] wants the body.
    pub fn is_own_page(&self, visit: &Visit) -> bool {
        self.0.own_page(visit).is_some()
    }

    /// Switched on, and the check itself can work: it has its keys and its lists.
    pub fn is_on(&self) -> bool {
        if self.0.lists.look() {
            self.if_old();
        }
        self.0.is_on()
    }

    /// Whether this is something no check may ever stop. For a site that has a check of its own for everybody.
    pub fn is_never_asked(&self, visit: &Visit) -> bool {
        self.0.lists.look();
        self.0.left_alone(visit).is_err()
    }

    /// The visitor's real address, or None when it can't be told for sure, and how that was found out.
    pub fn trace(&self, visit: &Visit) -> Trace {
        self.0.lists.look();
        self.0.trace(visit)
    }

    /// The settings it was made with.
    pub fn settings(&self) -> &Settings {
        &self.0.settings
    }

    /// The address lists.
    pub fn lists(&self) -> &Lists {
        &self.0.lists
    }

    /// The traffic watcher, and its totals.
    pub fn watcher(&self) -> &Watcher {
        &self.0.watcher
    }

    /// A Content-Security-Policy header with the check's box let in: for the check page only.
    pub fn csp(&self, policy: &str) -> String {
        crate::csp::header_with_check(policy, &self.0.provider.hosts)
    }

    /// robots.txt's part for the AI crawlers.
    pub fn robots_lines(&self) -> Vec<String> {
        let start = "# AI crawlers: please stay out.".to_owned();
        let names: Vec<String> = self.0.names.now().0.robots.iter().map(|name| format!("User-agent: {name}")).collect();
        [vec![start], names, vec!["Disallow: /".to_owned()]].concat()
    }

    /// Downloads every list now, which takes a minute or two. How many addresses or networks each had.
    pub fn update_lists(&self) -> Result<Vec<(String, usize)>, UpdateError> {
        self.update_lists_with(&mut |_| (), &mut |text| log::warn!("scraper-check: {text}"))
    }

    /// The same, with what there is to say and to warn of.
    pub fn update_lists_with(&self, say: &mut dyn FnMut(String), warn: &mut dyn FnMut(String)) -> Result<Vec<(String, usize)>, UpdateError> {
        let counted = update(&self.0.settings, &self.0.names, &*self.0.fetch, say, warn)?;
        self.0.lists.look_again();
        Ok(counted)
    }

    fn if_old(&self) {
        let again = self.clone();
        in_background(&self.0.settings, move || again.update_lists().map(|_| ()));
        if self.0.lists.age().is_some_and(|age| age > OLD) && !self.0.told_old.swap(true, Ordering::Relaxed) {
            log::warn!(
                "scraper-check: the address lists are over {OLD} days old. Addresses change hands, so people get asked for nothing. Run update-lists every week, or set auto_update."
            );
        }
    }

    /// Would this address be asked, and why? What, and the answer. It counts nothing.
    pub fn explain(&self, address: IpAddr, agent: &str) -> Vec<(&'static str, String)> {
        let on = self.is_on();
        let address = plain(address);
        let never = self.0.let_through(address, agent);
        let reason = if never.is_none() { self.0.on_a_list(address, agent).ok().flatten() } else { None };
        let groups = self.0.lists.groups_of(address);
        let asked = match (on, never, reason) {
            (false, _, _) => "no: the check is off, or has no keys or no lists".to_owned(),
            (_, Some(never), _) => format!("never: {never}"),
            (_, _, Some(reason)) => format!("yes: {}", words_of(reason)),
            _ => "not for its address or name. What it does can still change that".to_owned(),
        };
        vec![("Address", address.to_string()), ("On the lists as", if groups.is_empty() { "nothing".to_owned() } else { groups.join(", ") }), ("Asked", asked)]
    }
}

fn words_of(reason: &str) -> &'static str {
    RULES.why.iter().find(|(name, _)| name == reason).map_or("", |(_, words)| words)
}

fn go_on(to: &str, cookie: Option<String>) -> Answer {
    let mut headers = HeaderMap::new();
    headers.insert(header::LOCATION, encode(to, KEPT_IN_AN_ADDRESS).parse().unwrap_or(HeaderValue::from_static("/")));
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    if let Some(cookie) = cookie.and_then(|cookie| cookie.parse().ok()) {
        headers.insert(header::SET_COOKIE, cookie);
    }
    Answer { status: StatusCode::SEE_OTHER, headers, body: Vec::new(), asking: false }
}

fn sent(visit: &Visit, status: StatusCode, all: &[(HeaderName, &'static str)], text: &str, asking: bool) -> Answer {
    let mut headers: HeaderMap = all.iter().map(|(name, value)| (name.clone(), HeaderValue::from_static(value))).collect();
    headers.insert(header::CONTENT_LENGTH, text.len().into());
    Answer { status, headers, body: if visit.parts.method == Method::HEAD { Vec::new() } else { text.into() }, asking }
}

impl Inside {
    fn is_on(&self) -> bool {
        let settings = &self.settings;
        settings.enabled && !settings.site_key.is_empty() && !settings.secret_key.is_empty() && self.lists.are_ready()
    }

    // ------------------------------------------------------------------ whose address is it

    fn is_ours(&self, address: IpAddr) -> bool {
        is_local(address) || self.proxies.has(address)
    }

    /// `address_header` is read only when the connection comes from this server, a private network or a trusted proxy. Every proxy adds an entry on the
    /// right, so it is read from there, past our own proxies, to the first address that isn't ours: anything further left is only what the visitor
    /// typed.
    ///
    /// When that address is Cloudflare's, the visitor is the one Cloudflare names. If it names nobody, nobody is judged: that would be judging everybody
    /// at once. No address of the connection at all is a server listening on a socket file: only this machine's own proxy gets in there.
    fn trace(&self, visit: &Visit) -> Trace {
        let settings = &self.settings;
        let mut address = visit.remote.map(plain);
        let mut how = "the connection itself".to_owned();
        if address.is_none_or(|address| self.is_ours(address)) && !settings.address_header.is_empty() {
            for entry in visit.header(&settings.address_header.to_lowercase()).split(',').rev() {
                let Some(said) = parse(without_port(entry.trim())) else { break };
                address = Some(said);
                how.clone_from(&settings.address_header);
                if !self.is_ours(said) {
                    break;
                }
            }
        }
        let Some(address) = address else { return Trace { address: None, how: "no address at all".into() } };
        if is_local(address) {
            return Trace { address: Some(address), how: how + ": this server or a private network" };
        }
        if self.proxies.has(address) {
            return Trace { address: None, how: "one of trusted_proxies, which didn't say who it is".into() };
        }
        if settings.behind_cloudflare && self.lists.is_cloudflare(address) {
            return match parse(&visit.header("cf-connecting-ip")).filter(|&visitor| !is_local(visitor)) {
                Some(visitor) => Trace { address: Some(visitor), how: "CF-Connecting-IP, from Cloudflare".into() },
                None if self.asked.has(address) => Trace { address: Some(address), how: how + ", one of Cloudflare's own in ask_ips" },
                None => Trace { address: None, how: "from Cloudflare, which didn't say who it is".into() },
            };
        }
        Trace { address: Some(address), how }
    }

    fn is_https(&self, visit: &Visit) -> bool {
        let said = visit.header("x-forwarded-proto");
        visit.https
            || said.rsplit(',').next().is_some_and(|last| last.trim().eq_ignore_ascii_case("https"))
                && visit.remote.is_none_or(|remote| self.is_ours(plain(remote)))
    }

    // ------------------------------------------------------------------ the rules

    /// Whether this isn't a page somebody opens, or is the one for who can't do the check.
    fn is_skipped(&self, path: &str) -> bool {
        self.skip.iter().any(|start| path.starts_with(start))
            || path == self.contact_path
            || path.starts_with("/sitemap") && [".xml", ".xml.gz", ".txt"].iter().any(|end| path.ends_with(end))
    }

    /// The visitor's address, or why this is never asked, in words.
    fn left_alone(&self, visit: &Visit) -> Result<IpAddr, &'static str> {
        if visit.parts.method != Method::GET && visit.parts.method != Method::HEAD {
            return Err("not a GET for a page");
        }
        if self.is_skipped(&visit.path()) {
            return Err("not a page (exempt_paths, static_paths, robots.txt...)");
        }
        let agent = visit.agent();
        if finds(&self.allow_names, &agent) {
            return Err("its name is in allow_names");
        }
        let address = self.trace(visit).address.ok_or("its address can't be told")?;
        if is_local(address) {
            self.hidden_visitors(visit);
        }
        self.let_through(address, &agent).map_or(Ok(address), Err)
    }

    /// Why nobody at this address is ever asked, in words.
    fn let_through(&self, address: IpAddr, agent: &str) -> Option<&'static str> {
        if is_local(address) {
            return Some("this server or a private network");
        }
        if self.lists.inside("search", address) {
            return Some("a search engine's own crawler");
        }
        // By name only while the lists don't have the monitors' addresses.
        if self.lists.inside("monitors", address) || RULES.monitors.is_match(agent) && !self.lists.has("monitors") {
            return Some("an uptime monitor");
        }
        self.allowed.has(address).then_some("in allow_ips")
    }

    /// What the names, the lists and the traffic watcher have on somebody, before looking at what they do.
    fn on_a_list(&self, address: IpAddr, agent: &str) -> Result<Option<&'static str>, Down> {
        let lists = &self.lists;
        Ok(if self.names.is_scraper(agent) || finds(&self.ask_names, agent) {
            Some("name")
        } else if self.asked.has(address) || lists.inside("scrapers", address) {
            Some("scraper")
        } else if lists.inside("vpn", address) {
            Some("vpn")
        } else if lists.inside("cloud", address) || lists.is_cloudflare(address) {
            Some("cloud") // nobody lives at Cloudflare's: a program on its servers
        } else if self.settings.ask_abroad && lists.is_abroad(address) {
            Some("abroad")
        } else {
            self.watcher.is_watched(address)?.then_some("watcher")
        })
    }

    /// Cheap things first. The sign-in is asked after this, and only when it matters.
    fn look(&self, visit: &Visit) -> Result<Option<Found>, Down> {
        if !self.is_on() {
            return Ok(None);
        }
        let Ok(address) = self.left_alone(visit) else { return Ok(None) };
        let cookies = visit.cookies();
        if let Some(pass) = field(&cookies, passes::COOKIE).and_then(|cookie| passes::read(&self.settings.secret_key, cookie, (self.clock)())) {
            // Counted by the pass, not the address: a school behind one address shares no limit, and passing again starts a new count. There is nobody
            // to unwatch, so no address either.
            let over = self.watcher.is_too_many(&format!("pass:{pass}"), visit.target())?;
            return Ok(over.then_some(Found { reason: "pages", address: None }));
        }
        Ok(self.reason(visit, address, &cookies)?.map(|reason| Found { reason, address: Some(address) }))
    }

    fn reason(&self, visit: &Visit, address: IpAddr, cookies: &[(String, String)]) -> Result<Option<&'static str>, Down> {
        let agent = visit.agent();
        if is_hidden(&visit.path(), &self.settings.not_hidden) {
            self.watcher.watch(address, HIDDEN_FILE, "")?;
            return Ok(Some("watcher"));
        }
        if self.watcher.is_too_many(&address.to_string(), visit.target())? {
            return Ok(Some("pages"));
        }
        if let Some(listed) = self.on_a_list(address, &agent)? {
            if listed == "watcher" {
                self.watcher.seen_again(address)?;
            }
            return Ok(Some(listed));
        }
        if self.is_https(visit) && is_not_a_browser(visit, &agent) {
            return Ok(Some("browser")); // browsers send those headers over https only
        }
        if RULES.honest.is_match(&agent) {
            return Ok(None);
        }
        let cookie = &self.settings.visitor_cookie;
        if !cookie.is_empty() && self.watcher.never_keeps_cookies(address, field(cookies, cookie).is_some(), visit.route)? {
            return Ok(Some("watcher"));
        }
        Ok(self.is_straight_there(visit, cookies).then_some("direct"))
    }

    /// At one of ask_straight_to, from nowhere (typed in, a bookmark, a link in a message) and with no cookie.
    fn is_straight_there(&self, visit: &Visit, cookies: &[(String, String)]) -> bool {
        let path = visit.path();
        if !self.settings.ask_straight_to.iter().any(|start| path.starts_with(start))
            || !visit.header("referer").is_empty()
            || visit.has(SEC_FETCH_SITE) && visit.header(SEC_FETCH_SITE) != "none"
        {
            return false;
        }
        if !self.settings.visitor_cookie.is_empty() {
            return field(cookies, &self.settings.visitor_cookie).is_none();
        }
        cookies.iter().all(|(name, _)| CSRF_COOKIES.contains(&name.to_lowercase().as_str()) || name == passes::COOKIE)
    }

    /// Every visitor looks like this server: say so, because then nobody is ever asked.
    fn hidden_visitors(&self, visit: &Visit) {
        let host = visit.header("host");
        let here =
            ["", "localhost", "127.0.0.1", "[::1]"].iter().any(|name| host.strip_prefix(name).is_some_and(|port| port.is_empty() || port.starts_with(':')));
        if !here
            && self.settings.address_header.is_empty()
            && (visit.has("x-forwarded-for") || visit.has("x-real-ip"))
            && !self.told_header.swap(true, Ordering::Relaxed)
        {
            log::warn!("scraper-check: visitors come through a proxy, but address_header isn't set, so nobody is asked anything");
        }
    }

    fn settle(&self, visit: &Visit, found: &Found) -> Option<Answer> {
        if self.settings.signed_in.as_ref().is_some_and(|signed_in| signed_in(visit.parts)) {
            if let Some(address) = found.address {
                let _ = self.watcher.is_a_person(address, true);
            }
            return None;
        }
        if self.watcher.tally(found.reason).is_err() {
            return None;
        }
        self.tell(&self.settings.on_asked, visit, found.reason);
        if self.settings.only_watch {
            log::info!("scraper-check would ask: {}", found.reason);
            return None;
        }
        Some(self.page(visit, visit.target(), StatusCode::FORBIDDEN, found.reason, false))
    }

    /// A callback of the site's own must not change what happens.
    fn tell(&self, callback: &Option<Arc<dyn Fn(&Parts, &str) + Send + Sync>>, visit: &Visit, reason: &str) {
        if let Some(callback) = callback {
            if catch_unwind(AssertUnwindSafe(|| callback(visit.parts, reason))).is_err() {
                log::error!("scraper-check: a callback failed");
            }
        }
    }

    // ------------------------------------------------------------------ the check's own page

    /// What comes after the check's own address: "", "/" or "/style.css". None anywhere else.
    fn own_page(&self, visit: &Visit) -> Option<String> {
        let path = visit.path();
        let rest = path.strip_prefix(visit.prefix)?.strip_prefix(self.settings.human_path.strip_suffix('/').unwrap_or(&self.settings.human_path))?;
        ["", "/", "/style.css"].contains(&rest).then(|| rest.to_owned())
    }

    /// The form posts here, and passing goes on to the page they wanted.
    fn human(&self, visit: &Visit) -> Answer {
        if self.own_page(visit).is_some_and(|rest| rest == "/style.css") {
            let headers = [(header::CONTENT_TYPE, "text/css; charset=utf-8"), (header::CACHE_CONTROL, "public, max-age=86400")];
            return sent(visit, StatusCode::OK, &headers, HUMAN_CSS, false);
        }
        let method = &visit.parts.method;
        if ![Method::GET, Method::HEAD, Method::POST].contains(method) {
            return sent(visit, StatusCode::METHOD_NOT_ALLOWED, &[(header::CONTENT_TYPE, "text/plain"), (header::ALLOW, "GET, HEAD, POST")], "", false);
        }
        let posted = method == Method::POST;
        let ours = posted && visit.header("content-type").starts_with("application/x-www-form-urlencoded") && visit.body.len() <= BIGGEST_FORM;
        let sent = if ours { form(&String::from_utf8_lossy(visit.body)) } else { Vec::new() };
        let asked_for = form(visit.parts.uri.query().unwrap_or_default());
        let onward = next_path(field(&sent, "next").or(field(&asked_for, "next")).unwrap_or("/"));
        if !self.is_on() {
            return go_on(onward, None);
        }
        if !posted {
            return self.page(visit, onward, StatusCode::OK, "", false);
        }
        let why = field(&sent, "why").filter(|why| !words_of(why).is_empty()).unwrap_or_default();
        if !net::verify(&self.settings, &self.provider, field(&sent, &self.provider.field).unwrap_or_default(), &*self.ask) {
            return self.page(visit, onward, StatusCode::FORBIDDEN, why, true);
        }
        let seconds = self.settings.pass_hours * 3600.0;
        let cookie = passes::header(&passes::make(&self.settings.secret_key, (self.clock)() + seconds), seconds, self.is_https(visit));
        let _ = self.passed(visit, why); // they passed, whatever the store does
        go_on(onward, Some(cookie))
    }

    fn passed(&self, visit: &Visit, why: &str) -> Result<(), Down> {
        self.tell(&self.settings.on_passed, visit, why);
        if let Some(address) = self.trace(visit).address.filter(|&address| !is_local(address)) {
            self.watcher.is_a_person(address, false)?;
        }
        self.watcher.tally("passed")?;
        if why.is_empty() {
            Ok(())
        } else {
            self.watcher.tally(&format!("ok-{why}"))
        }
    }

    /// The check itself. 403 so no search engine or cache keeps it as the page that was asked for.
    fn page(&self, visit: &Visit, onward: &str, status: StatusCode, why: &str, failed: bool) -> Answer {
        let action = format!("{}{}", visit.prefix, self.settings.human_path);
        let lang = language(&visit.header("accept-language"));
        let page = Page {
            style: format!("{}/style.css", action.strip_suffix('/').unwrap_or(&action)),
            action,
            next: next_path(onward).to_owned(),
            why: why.to_owned(),
            failed,
            site_key: self.settings.site_key.clone(),
            provider: self.provider.clone(),
            contact: contact_link(&self.settings.contact),
            lang: lang.to_owned(),
            words: WORDS[lang].as_object().expect("words"),
            nonce: visit.nonce.to_owned(),
        };
        let html = self.settings.template.as_ref().map_or_else(|| page.html(), |template| template(&page));
        let headers = [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (HeaderName::from_static("x-robots-tag"), "noindex, nofollow"),
            (header::CACHE_CONTROL, "max-age=0, no-cache, no-store, must-revalidate, private"),
            (header::VARY, "Accept-Language, Cookie"),
        ];
        sent(visit, status, &headers, &html, true)
    }
}

/// A program: no name, a program's name, or a browser's name without what it always sends.
fn is_not_a_browser(visit: &Visit, agent: &str) -> bool {
    if agent.is_empty() || RULES.programs.is_match(agent) {
        return true;
    }
    if RULES.honest.is_match(agent) || !agent.starts_with("Mozilla/") {
        return false;
    }
    if !visit.has("accept-language") {
        return true;
    }
    let version = RULES.sends_fetch_mode.captures(agent).map(|found| found[1].bytes().take(6).fold(0, |n: u64, b| n * 10 + u64::from(b.wrapping_sub(b'0'))));
    version.is_some_and(|version| version >= RULES.sends_fetch_mode_since) && !visit.has("sec-fetch-mode")
}
