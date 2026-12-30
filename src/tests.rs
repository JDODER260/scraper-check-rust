use crate::address::{is_local, name, parse};
use crate::lists::{read, save, Groups};
use crate::page::{contact_link, language, next_path};
use crate::spans::Piles;
use crate::store::{Clock, MemoryStore};
use crate::text::{day, encode, hex};
use crate::*;
use http::request::Parts;
use http::Request;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

const HOME: &str = "8.20.30.40";
const CLOUD: &str = "3.10.20.30";
const GOOGLE: &str = "66.249.64.5";
const HUMAN: &str = "/are-you-human/";
const LISTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/test-lists.bin");
const AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";

static CASES: LazyLock<Value> = LazyLock::new(|| serde_json::from_str(include_str!("../tests/conformance.json")).unwrap());

// ---------------------------------------------------------------------- made-up visitors, who are in test-lists.bin

static NOW: AtomicU64 = AtomicU64::new(1_800_000_000);

fn still() -> Clock {
    Arc::new(|| 1_800_000_000.0)
}

fn settings() -> Settings {
    Settings {
        site_key: "site-key".into(),
        secret_key: "secret-key".into(),
        lists_file: LISTS.into(),
        address_header: "X-Real-IP".into(),
        ..Settings::default()
    }
}

fn made(settings: Settings, clock: Clock) -> ScraperCheck {
    let ask = |_: &str, _: &str, token: &str| Ok(json!({"success": token == "good"}).to_string());
    ScraperCheck::made(settings, clock, Box::new(|_| Err(io::Error::other("not in tests"))), Box::new(ask)).unwrap()
}

fn make(settings: Settings) -> ScraperCheck {
    made(settings, still())
}

/// More headers; an empty one leaves it out.
fn parts(address: &str, method: &str, target: &str, more: &[(&str, &str)]) -> Parts {
    let mut all = vec![("user-agent", AGENT), ("accept-language", "en-US,en;q=0.9"), ("sec-fetch-mode", "navigate"), ("x-real-ip", address)];
    all.retain(|(name, _)| !more.iter().any(|(other, _)| name == other));
    all.extend(more);
    let request = all.iter().filter(|(_, value)| !value.is_empty()).fold(Request::builder().method(method).uri(target), |r, (n, v)| r.header(*n, *v));
    request.body(()).unwrap().into_parts().0
}

fn visit(parts: &Parts) -> Visit<'_> {
    Visit { remote: Some("127.0.0.1".parse().unwrap()), https: true, ..Visit::new(parts) }
}

fn ask_more(check: &ScraperCheck, address: &str, target: &str, more: &[(&str, &str)]) -> Option<Answer> {
    check.check(&visit(&parts(address, "GET", target, more)))
}

fn ask(check: &ScraperCheck, address: &str, target: &str) -> Option<Answer> {
    ask_more(check, address, target, &[])
}

fn post(check: &ScraperCheck, address: &str, form: &[(&str, &str)]) -> Answer {
    let body = form.iter().map(|(name, value)| format!("{name}={}", encode(value, ""))).collect::<Vec<_>>().join("&");
    let parts = parts(address, "POST", HUMAN, &[("content-type", "application/x-www-form-urlencoded")]);
    check.check(&Visit { body: body.as_bytes(), ..visit(&parts) }).unwrap()
}

fn pass(check: &ScraperCheck, address: &str) -> Answer {
    post(check, address, &[("cf-turnstile-response", "good")])
}

fn text(answer: &Answer) -> &str {
    std::str::from_utf8(&answer.body).unwrap()
}

fn said<'a>(answer: &'a Answer, header: &str) -> &'a str {
    answer.headers.get(header).map_or("", |value| value.to_str().unwrap())
}

fn went_to(answer: &Answer) -> String {
    format!("{} {}", answer.status.as_u16(), said(answer, "location"))
}

struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        let folder = std::env::temp_dir().join(format!("scraper-check-{}", hex(&passes::random::<8>())));
        std::fs::create_dir(&folder).unwrap();
        Self(folder)
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------------- the cases every language's version answers alike

fn settings_of(one: &Value, header: Option<&str>) -> Settings {
    let mut all: Map<String, Value> = CASES["base_settings"].as_object().unwrap().clone();
    all.extend(one["settings"].as_object().into_iter().flatten().map(|(name, value)| (name.clone(), value.clone())));
    if all.get("lists_file") != Some(&json!("")) {
        all.insert("lists_file".into(), json!(LISTS));
    }
    if let Some(header) = header {
        all.insert("address_header".into(), json!(header));
    }
    Settings::from_json(&Value::from(all).to_string()).unwrap()
}

fn case_parts(one: &Value, method: &str, target: &str, cookie: &str) -> Parts {
    let headers = one["headers"].as_object().unwrap();
    let all = headers.iter().map(|(name, value)| (name.as_str(), value.as_str().unwrap())).chain((!cookie.is_empty()).then_some(("cookie", cookie)));
    all.fold(Request::builder().method(method).uri(target), |r, (n, v)| r.header(n, v.as_bytes())).body(()).unwrap().into_parts().0
}

fn remote(one: &Value) -> Option<IpAddr> {
    one["remote"].as_str().and_then(parse)
}

#[test]
fn who_is_asked() {
    for one in CASES["why"].as_array().unwrap() {
        let asked = Arc::new(Mutex::new(None::<String>));
        let signed_in = Arc::new(Mutex::new(false));
        let mut settings = settings_of(one, None);
        settings.on_asked = Some(Arc::new({
            let asked = asked.clone();
            move |_, why| *asked.lock().unwrap() = Some(why.to_owned())
        }));
        settings.signed_in = Some(Arc::new({
            let signed_in = signed_in.clone();
            move |_| *signed_in.lock().unwrap()
        }));
        let check = make(settings);
        for step in one["steps"].as_array().unwrap() {
            *signed_in.lock().unwrap() = step["signed_in"] == true;
            *asked.lock().unwrap() = None;
            let mut cookies: Vec<String> =
                step["cookies"].as_object().into_iter().flatten().map(|(name, value)| format!("{name}={}", value.as_str().unwrap())).collect();
            if let Some(pass) = step["pass"].as_str().filter(|pass| !pass.is_empty()) {
                let text = format!("v1.{}.99999999999", hex(&Sha256::digest(pass)[..8]));
                cookies.push(format!("{}={text}.{}", passes::COOKIE, passes::signature("secret-key", &text)));
            }
            let parts = case_parts(step, step["method"].as_str().unwrap(), step["path"].as_str().unwrap(), &cookies.join("; "));
            let answer = check.check(&Visit { remote: remote(step), https: step["https"] == true, ..Visit::new(&parts) });
            assert_eq!(step["why"], json!(*asked.lock().unwrap()), "{}: {step}", one["name"]);
            assert_eq!(step["why"].is_null(), answer.is_none());
        }
    }
}

#[test]
fn whose_address() {
    for one in CASES["visitor"].as_array().unwrap() {
        let parts = case_parts(one, "GET", "/", "");
        let trace = make(settings_of(one, one["address_header"].as_str())).trace(&Visit { remote: remote(one), ..Visit::new(&parts) });
        assert_eq!(one["visitor"], json!(trace.address), "{one}");
    }
}

#[test]
fn reading_the_lists() {
    for one in CASES["reading"].as_array().unwrap() {
        let found = source::read(one["format"].as_str().unwrap(), one["text"].as_str().unwrap(), &["US".into()], &names::Names::new(None)).unwrap();
        let rows = |spans: &spans::Spans| spans.0.iter().map(|(first, last)| [first.to_string(), last.to_string()]).collect::<Vec<_>>();
        assert_eq!(one["spans"], json!({"4": rows(&found.four), "6": rows(&found.six)}), "{}", one["format"]);
    }
}

#[test]
fn the_small_ones() {
    let each = |part: &str, work: &dyn Fn(&str) -> Value| {
        let cases = CASES[part].as_object().unwrap();
        assert!(!cases.is_empty());
        for (text, right) in cases {
            assert_eq!(*right, work(text), "{part} {text:?}");
        }
    };
    each("hidden", &|text| json!(watcher::is_hidden(text, &[])));
    each("local", &|text| json!(is_local(parse(text).unwrap())));
    each("parse", &|text| json!(parse(text)));
    each("next", &|text| json!(next_path(text)));
    each("language", &|text| json!(language(text)));
    each("contact", &|text| contact_link(text).map_or(Value::Null, |link| json!({"href": link.href, "text": link.text})));
    let rows = |part: &str| CASES[part].as_array().unwrap().iter();
    for one in rows("mostly_without") {
        let count = |name: &str| one[name].as_u64().unwrap();
        assert_eq!(one["program"], watcher::mostly_without(count("without"), count("kept"), one["seconds"].as_f64().unwrap()), "{one}");
    }
    let hosts = page::provider("turnstile").unwrap().hosts;
    for one in rows("csp") {
        let after: Map<String, Value> =
            csp::with_check(&csp::read(one["before"].as_str().unwrap()), &hosts).into_iter().map(|(name, values)| (name, json!(values))).collect();
        assert_eq!(one["after"], Value::from(after), "{one}");
    }
    for one in rows("pass") {
        let found = passes::read(one["secret"].as_str().unwrap(), one["cookie"].as_str().unwrap(), one["now"].as_f64().unwrap());
        assert_eq!(one["id"], found.unwrap_or_default(), "{one}");
    }
    for one in rows("names") {
        let given = if one["names"].is_null() { data::NAMES.to_owned() } else { one["names"].to_string() };
        assert_eq!(one["ok"], names::checked(&given).is_ok(), "{}", one["what"]);
    }
    let all = [
        "about",
        "base_settings",
        "why",
        "visitor",
        "reading",
        "hidden",
        "local",
        "parse",
        "next",
        "language",
        "contact",
        "mostly_without",
        "csp",
        "pass",
        "names",
    ];
    for part in CASES.as_object().unwrap().keys() {
        assert!(all.contains(&part.as_str()), "{part} isn't looked at");
    }
}

// ---------------------------------------------------------------------- what is Rust's own

#[test]
fn asked_once_and_going_on() {
    let check = make(Settings { contact: "help@shop.example".into(), ..settings() });
    assert!(ask(&check, HOME, "/").is_none());
    let asked = ask(&check, CLOUD, "/a?b=1&c=2").unwrap();
    assert!(asked.status == 403 && asked.asking);
    assert!(text(&asked).contains(r#"name="next" value="/a?b=1&amp;c=2""#) && text(&asked).contains("mailto:help@shop.example"));
    assert!(said(&asked, "cache-control").contains("no-store"));
    assert_eq!(said(&asked, "content-length"), asked.body.len().to_string());
    let passed = post(&check, CLOUD, &[("cf-turnstile-response", "good"), ("next", "/a?b=1"), ("why", "cloud")]);
    assert_eq!(went_to(&passed), "303 /a?b=1");
    let cookie = said(&passed, "set-cookie");
    assert!(cookie.ends_with("; Path=/; Max-Age=43200; HttpOnly; SameSite=Lax; Secure"), "{cookie}");
    assert!(ask_more(&check, CLOUD, "/a", &[("cookie", cookie.split(';').next().unwrap())]).is_none());
    let forged = format!("{}=v1.0123456789abcdef.99999999999.{}", passes::COOKIE, "0".repeat(64));
    assert!(ask_more(&check, CLOUD, "/a", &[("cookie", &forged)]).is_some());
    let (_, totals) = check.watcher().totals(1).remove(0);
    assert_eq!(totals, [("cloud".to_owned(), 2), ("passed".to_owned(), 1), ("ok-cloud".to_owned(), 1)]);
    let failed = post(&check, CLOUD, &[("cf-turnstile-response", "bad")]);
    assert!(failed.status == 403 && text(&failed).contains(r#"role="alert""#));
}

#[test]
fn never_to_another_site() {
    for (next, to) in [("//evil.example", "/"), ("/caf\u{e9}", "/caf%C3%A9"), ("/x\r\nSet-Cookie: a=b", "/"), ("/%0d%0ax", "/%0d%0ax")] {
        assert_eq!(went_to(&post(&make(settings()), CLOUD, &[("cf-turnstile-response", "good"), ("next", next)])), format!("303 {to}"));
    }
}

#[test]
fn the_page_by_hand() {
    let check = make(settings());
    let page = ask_more(&check, HOME, HUMAN, &[("accept-language", "de-AT")]).unwrap();
    assert!(page.status == 200 && text(&page).contains(r#"<html lang="de">"#));
    let head = check.check(&visit(&parts(HOME, "HEAD", HUMAN, &[]))).unwrap();
    assert!(head.body.is_empty() && said(&head, "content-length") != "0");
    assert_eq!(check.check(&visit(&parts(HOME, "PUT", HUMAN, &[]))).unwrap().status, 405);
    assert!(said(&ask(&check, CLOUD, "/are-you-human/style.css").unwrap(), "content-type").starts_with("text/css"));
    let off = make(Settings { enabled: false, ..settings() });
    assert_eq!(went_to(&ask(&off, HOME, "/are-you-human/?next=/a").unwrap()), "303 /a");
    let under = |target| check.check(&Visit { prefix: "/shop", nonce: "a\"b", ..visit(&parts(CLOUD, "GET", target, &[])) }).unwrap();
    assert!(text(&under("/shop/item")).contains(r#"action="/shop/are-you-human/""#) && text(&under("/shop/item")).contains("nonce=\"a&quot;b\""));
    assert_eq!(under("/shop/are-you-human").status, 200);
    let own = Settings { provider: "hcaptcha".into(), template: Some(Arc::new(|page| format!("{} {}", page.provider.css_class, page.why))), ..settings() };
    assert_eq!(text(&ask(&make(own), CLOUD, "/").unwrap()), "h-captcha cloud");
}

#[test]
fn the_watcher() {
    let check = make(settings());
    assert!(ask(&check, HOME, "/.env").is_some() && ask(&check, HOME, "/").is_some());
    let who = HOME.parse().unwrap();
    let kept = check.watcher().kept_about(who);
    assert!(kept.iter().any(|(key, _)| key == "scraper_check:watched:8.20.30.40") && !format!("{kept:?}").contains(".env"));
    pass(&check, HOME);
    assert!(ask(&check, HOME, "/other").is_none());
    ask(&check, HOME, "/.env");
    assert!(ask(&check, HOME, "/third").is_none());
    check.watcher().forget_about(who);
    assert!(check.watcher().kept_about(who).is_empty());
    assert!(ask(&make(Settings { not_hidden: vec!["/wp-login.php".into()], ..settings() }), HOME, "/WP-login.php").is_none());
    assert_eq!(name(parse("2600:1f00:0:1:2::3").unwrap()), "2600:1f00:0:1::/64");
    assert_eq!([day(0), day(951_782_400), day(1_798_675_199), day(1_798_675_200)], ["1970-01-01", "2000-02-29", "2026-12-30", "2026-12-31"]);
}

#[test]
fn who_never_keeps_the_cookie() {
    let check = made(Settings { visitor_cookie: "visitor".into(), ..settings() }, Arc::new(|| NOW.load(Ordering::Relaxed) as f64));
    for _ in 0..6 {
        assert!(ask(&check, HOME, "/a").is_none());
    }
    NOW.fetch_add(600, Ordering::Relaxed);
    assert!(ask(&check, HOME, "/a").is_some());
    NOW.fetch_add(86400 * 31, Ordering::Relaxed);
    assert!(ask_more(&check, HOME, "/b", &[("cookie", "visitor=1")]).is_none());
}

#[test]
fn files_and_only_watching() {
    let check = make(Settings { static_paths: vec!["/static/".into()], ..settings() });
    assert!((0..100).all(|i| ask(&check, HOME, &format!("/static/{i}.js")).is_none()));
    assert!(ask(&check, HOME, "/").is_none());
    let check = make(Settings { only_watch: true, ..settings() });
    assert!(ask(&check, CLOUD, "/").is_none());
    assert_eq!(check.watcher().totals(1)[0].1, [("cloud".to_owned(), 1)]);
}

#[test]
fn forged_and_strange() {
    let check = make(settings());
    assert!(ask_more(&check, CLOUD, "/", &[("cf-connecting-ip", GOOGLE)]).is_some());
    let twice = parts(GOOGLE, "GET", "/", &[("x-real-ip", ""), ("x-real-ip", CLOUD)]);
    assert_eq!(check.trace(&visit(&twice)).address, parse(CLOUD));
    let long = format!("Mozilla/5.0 Chrome/{}", "9".repeat(6000));
    assert!(ask_more(&check, HOME, "/", &[("user-agent", &long), ("sec-fetch-mode", "")]).is_some());
    let mut odd = parts(CLOUD, "GET", "/%ff%zz%", &[("cookie", "=;;a;=\"")]);
    odd.headers.insert("user-agent", http::HeaderValue::from_bytes(b"Mozilla/5.0 \xff").unwrap());
    assert!(check.check(&visit(&odd)).is_some());
}

struct Broken;

impl Store for Broken {
    fn add(&self, _: &str, _: &str, _: u64) -> Result<bool, StoreError> {
        Err("down".into())
    }
    fn incr(&self, _: &str, _: u64) -> Result<u64, StoreError> {
        Err("down".into())
    }
    fn get(&self, _: &str) -> Result<Option<String>, StoreError> {
        panic!("worse")
    }
    fn set(&self, _: &str, _: &str, _: u64) -> Result<(), StoreError> {
        Err("down".into())
    }
    fn delete(&self, _: &str) -> Result<(), StoreError> {
        Err("down".into())
    }
}

#[test]
fn what_breaks_stops_nobody() {
    let check = make(Settings { store: Some(Arc::new(Broken)), ..settings() });
    assert!(ask(&check, CLOUD, "/").is_none());
    assert_eq!(pass(&check, CLOUD).status, 303);
    assert!(ask(&make(Settings { signed_in: Some(Arc::new(|_| panic!())), ..settings() }), CLOUD, "/").is_none());
    let bad = make(Settings { template: Some(Arc::new(|_| panic!())), ..settings() });
    assert!(ask(&bad, CLOUD, "/").is_none());
    assert_eq!(ask(&bad, CLOUD, HUMAN).unwrap().status, 303);
    let told = make(Settings { on_asked: Some(Arc::new(|_, _| panic!())), on_passed: Some(Arc::new(|_, _| panic!())), ..settings() });
    assert!(ask(&told, CLOUD, "/").is_some());
    assert_eq!(pass(&told, CLOUD).status, 303);
    for said in ["", "what?", "[]", r#"{"success": false, "error-codes": ["invalid-input-secret"]}"#] {
        let answer = move |_: &str, _: &str, _: &str| if said.is_empty() { Err(io::Error::other("down")) } else { Ok(said.to_owned()) };
        let check = ScraperCheck::made(settings(), still(), Box::new(|_| Ok(String::new())), Box::new(answer)).unwrap();
        assert_eq!(pass(&check, CLOUD).status, 303, "{said}");
    }
}

#[test]
fn bad_lists() {
    let folder = Folder::new();
    let path = folder.file("a.bin");
    let whole = std::fs::read(LISTS).unwrap();
    let mut deep = whole.clone();
    deep[12..212].fill(b'[');
    for junk in [&b""[..], b"ADDRLST1", &whole[..whole.len() - 1], &[0; 500], &deep] {
        std::fs::write(&path, junk).unwrap();
        assert!(ask(&make(Settings { lists_file: path.clone(), ..settings() }), CLOUD, "/").is_none());
    }
    std::fs::write(&path, &whole).unwrap();
    let check = make(Settings { lists_file: path.clone(), ..settings() });
    assert!(ask(&check, CLOUD, "/").is_some());
    std::fs::write(&path, &whole[..whole.len() - 9]).unwrap();
    check.lists().look_again();
    assert!(ask(&check, CLOUD, "/2").is_some());
    let only: Groups = [("search".to_owned(), Piles::of([GOOGLE]).joined())].into();
    save(Path::new(&path), &only, &Map::new(), 5).unwrap();
    check.lists().look_again();
    assert!(ask(&check, CLOUD, "/3").is_none());
    let (groups, built) = read(Path::new(LISTS)).unwrap();
    save(Path::new(&path), &groups, &Map::new(), built).unwrap();
    assert_eq!(read(Path::new(&path)).unwrap(), (groups, built));
}

#[test]
fn mistakes_are_said_at_the_start() {
    let list = |group: &str| ExtraList { group: group.into(), url: "https://x.example".into(), format: "lines".into() };
    let wrong: [&dyn Fn(&mut Settings); 10] = [
        &|s| s.exempt_paths = vec!["api".into()],
        &|s| s.allow_ips = vec!["1.2.3".into()],
        &|s| s.provider = "x".into(),
        &|s| s.lists_on = vec!["x".into()],
        &|s| s.lists_off = vec!["Googlebot".into()],
        &|s| s.pages_a_minute = 0,
        &|s| s.keep_days = f64::NAN,
        &|s| s.address_header = "HTTP_X_REAL_IP".into(),
        &|s| s.human_path = "/".into(),
        &|s| drop(s.extra_lists.insert("x".into(), list("home"))),
    ];
    for one in wrong {
        let mut settings = settings();
        one(&mut settings);
        assert_eq!(ScraperCheck::new(settings).err().unwrap().0.len(), 1);
    }
    assert!(Settings::from_json(r#"{"site_keys": "x"}"#).is_err());
    make(Settings { extra_lists: [("Office".to_owned(), list("vpn"))].into(), ..settings() });
}

#[test]
fn the_store_in_memory() {
    let clock = Arc::new(AtomicU64::new(1000));
    let store = MemoryStore::new(
        100,
        Arc::new({
            let clock = clock.clone();
            move || clock.load(Ordering::Relaxed) as f64
        }),
    );
    assert!(store.add("a", "1", 60).unwrap() && !store.add("a", "2", 60).unwrap());
    assert_eq!(store.get("a").unwrap().unwrap(), "1");
    std::thread::scope(|all| {
        for _ in 0..8 {
            all.spawn(|| (0..500).for_each(|_| drop(store.incr("many", 60))));
        }
    });
    assert_eq!(store.get("many").unwrap().unwrap(), "4000");
    store.set("watched", "1", 86400 * 30).unwrap();
    (0..1000).for_each(|i| drop(store.incr(&format!("k{i}"), 60)));
    assert_eq!(store.len(), 101);
    assert!(store.get("watched").unwrap().is_some());
    assert_eq!(store.incr("k999", 60).unwrap(), 2);
    clock.fetch_add(60, Ordering::Relaxed);
    assert!(store.get("k999").unwrap().is_none());
    assert_eq!(store.len(), 1);
    store.delete("watched").unwrap();
    assert!(store.get("watched").unwrap().is_none());
}

/// Made-up downloads that are big enough to be believed.
fn made_up(url: &str) -> String {
    if url.contains("country-ipv4") {
        "16777216,1300000000,US\n".into()
    } else if url.contains("country-ipv6") {
        (0..10_500u128).map(|i| (0x2600 << 112) + (i << 66)).map(|first| format!("{first},{},US\n", first + 10)).collect()
    } else if url.contains("asn-ipv4") {
        (0..1100u64).map(|i| 2_000_000_000 + i * 600).map(|first| format!("{first},{},1,Hetzner Online GmbH\n", first + 255)).collect()
    } else if url.contains("json") {
        r#"{"prefixes": [{"ipv4Prefix": "66.249.64.0/27"}], "ipv6_prefixes": [], "regions": []}"#.into()
    } else {
        String::new()
    }
}

fn updated(part: &'static str, text: Option<&'static str>) -> Result<ScraperCheck, UpdateError> {
    let folder = Folder::new();
    let fetch = move |url: &str| {
        if !part.is_empty() && url.contains(part) {
            text.map(str::to_owned).ok_or_else(|| io::Error::other("down"))
        } else {
            Ok(made_up(url))
        }
    };
    let settings = Settings { lists_file: folder.file("new/a.bin"), ..settings() };
    let check = ScraperCheck::made(settings, still(), Box::new(fetch), Box::new(|_, _, _| Ok(String::new()))).unwrap();
    check.update_lists()?;
    assert!(check.is_on() && ask(&check, GOOGLE, "/").is_none());
    Ok(check)
}

#[test]
fn new_lists_good_and_refused() {
    updated("", None).unwrap();
    updated("gptbot", None).unwrap();
    for (part, text) in [
        ("googlebot", None),
        ("asn-ipv4", Some("")),
        ("country-ipv4", Some("16777216,16777300,US\n")),
        ("gptbot", Some(r#"{"prefixes": [{"ipv4Prefix": "0.0.0.0/1"}]}"#)),
        ("bingbot", Some(r#"{"prefixes": [{"ipv4Prefix": "5.0.0.0/7"}]}"#)),
    ] {
        assert!(updated(part, text).is_err(), "{part}");
    }
    for url in ["http://x.example/", "ftp://x.example/", "/etc/passwd"] {
        assert!(net::fetch(url).is_err());
    }
    assert!(net::fetch(&format!("file://{}{LISTS}", if cfg!(windows) { "/" } else { "" })).unwrap().starts_with("ADDRLST1"));
}

#[test]
fn by_itself_and_one_at_a_time() {
    let folder = Folder::new();
    let path = folder.file("b.bin");
    let times = Arc::new(Mutex::new(Vec::new()));
    let fetch = {
        let times = times.clone();
        move |url: &str| {
            times.lock().unwrap().push(url.to_owned());
            Ok(made_up(url))
        }
    };
    let settings = Settings { lists_file: path.clone(), auto_update: true, ..settings() };
    let check = ScraperCheck::made(settings, still(), Box::new(fetch), Box::new(|_, _, _| Ok(String::new()))).unwrap();
    assert!(ask(&check, CLOUD, "/").is_none());
    let lock = format!("{path}.updating");
    for _ in 0..200 {
        if Path::new(&path).exists() && !Path::new(&lock).exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let mut all = times.lock().unwrap().clone();
    let count = all.len();
    all.sort();
    all.dedup();
    assert_eq!(count, all.len());
    check.lists().look_again();
    assert!(check.is_on());
    assert!(!updating::in_background(check.settings(), || Ok(())));
}

#[test]
fn explaining() {
    let check = make(settings());
    let answer = |address: &str| check.explain(address.parse().unwrap(), "").pop().unwrap().1;
    assert_eq!(answer(CLOUD), "yes: Rented server");
    assert_eq!(answer(GOOGLE), "never: a search engine's own crawler");
    assert!(check.robots_lines().len() > 10 && check.csp("default-src 'self'").contains("script-src 'self' https://challenges.cloudflare.com"));
}

/// Against a real Redis: REDIS_URL=redis://localhost/9
#[cfg(feature = "redis")]
#[test]
fn a_real_redis() {
    let Ok(url) = std::env::var("REDIS_URL") else { return };
    let store = Arc::new(RedisStore::new(&url).unwrap());
    for key in ["test:a", "test:n"] {
        store.delete(key).unwrap();
    }
    assert!(store.add("test:a", "1", 60).unwrap() && !store.add("test:a", "2", 60).unwrap());
    assert_eq!((store.incr("test:n", 60).unwrap(), store.incr("test:n", 60).unwrap()), (1, 2));
    store.set("test:a", "3", 60).unwrap();
    assert_eq!(store.get("test:a").unwrap().unwrap(), "3");
    store.delete("test:a").unwrap();
    assert!(store.get("test:a").unwrap().is_none());
    let check = make(Settings { store: Some(store), ..settings() });
    check.watcher().forget_about(HOME.parse().unwrap());
    assert!(ask(&check, HOME, "/.env").is_some() && ask(&check, HOME, "/x").is_some());
    assert_eq!(pass(&check, HOME).status, 303);
    assert!(ask(&check, HOME, "/y").is_none());
}
