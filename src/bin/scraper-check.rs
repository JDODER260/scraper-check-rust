//! The command: update-lists, explain, report, kept-about.

use scraper_check::{reasons, ScraperCheck, Settings};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "scraper-check [--config FILE] [--lists-file FILE] COMMAND
  update-lists                      download the newest address lists
  explain ADDRESS [--name NAME]     would this address be asked, and why? NAME is the browser's (User-Agent)
  report [--days N]                 who was asked, day by day
  kept-about ADDRESS [--delete]     everything kept about an address

FILE holds your settings as JSON, and for the last two also \"redis\": \"redis://...\", where the site counts.";

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err((said, code)) => {
            eprintln!("{said}");
            ExitCode::from(code)
        }
    }
}

fn settings(options: &HashMap<String, String>) -> Result<(Settings, bool), String> {
    let mut settings = Settings::default();
    let mut shared = false;
    if let Some(path) = options.get("--config") {
        let text = std::fs::read_to_string(path).map_err(|e| format!("Can't read {path}: {e}"))?;
        let mut all: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
        let redis = all.remove("redis");
        settings = Settings::from_json(&serde_json::Value::from(all).to_string()).map_err(|e| format!("{path}: {e}"))?;
        if !settings.lists_file.is_empty() {
            settings.lists_file = Path::new(path).with_file_name(&settings.lists_file).to_string_lossy().into_owned();
            // beside that file, unless it is a whole path
        }
        if let Some(url) = redis {
            settings.store = Some(store(url.as_str().unwrap_or_default())?);
            shared = true;
        }
    }
    if let Some(path) = options.get("--lists-file") {
        settings.lists_file.clone_from(path);
    }
    settings.auto_update = false;
    Ok((settings, shared))
}

#[cfg(feature = "redis")]
fn store(url: &str) -> Result<std::sync::Arc<dyn scraper_check::Store>, String> {
    scraper_check::RedisStore::new(url).map(|store| std::sync::Arc::new(store) as _).map_err(|e| e.to_string())
}

#[cfg(not(feature = "redis"))]
fn store(_: &str) -> Result<std::sync::Arc<dyn scraper_check::Store>, String> {
    Err("This command was made without Redis: cargo install scraper-check --features redis".into())
}

fn run(args: Vec<String>) -> Result<(), (String, u8)> {
    let usage = || (USAGE.to_owned(), 2);
    let (mut options, mut words) = (HashMap::new(), Vec::new());
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == "--delete" {
            options.insert(arg, String::new());
        } else if ["--config", "--lists-file", "--name", "--days"].contains(&arg.as_str()) {
            let value = args.next().ok_or_else(usage)?;
            options.insert(arg, value);
        } else {
            words.push(arg);
        }
    }
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let address = |text: &str| text.parse::<IpAddr>().map_err(|_| (format!("\"{text}\" isn't an address."), 1));
    let (settings, shared) = settings(&options).map_err(|e| (e, 2))?;
    let file = settings.lists_file.clone();
    let check = ScraperCheck::new(settings).map_err(|e| (e.to_string(), 2))?;
    let only_here = || {
        if !shared {
            println!("No Redis is given, so what the running site counted isn't seen here.");
        }
    };
    match words[..] {
        ["update-lists"] => {
            let counted = check.update_lists_with(&mut |text| println!("{text}"), &mut |text| eprintln!("{text}")).map_err(|e| (e.to_string(), 1))?;
            println!("Saved {} lists to {file}", counted.len());
        }
        ["explain", text] => {
            for (what, answer) in check.explain(address(text)?, options.get("--name").map_or("", String::as_str)) {
                println!("{what}: {answer}");
            }
        }
        ["report"] => {
            only_here();
            let days = options.get("--days").map_or(Ok(7), |days| days.parse()).map_err(|_| usage())?;
            for (day, row) in check.watcher().totals(days) {
                let count = |what: &str| row.iter().find(|(name, _)| name == what).map_or(0, |(_, n)| *n);
                println!("{day}: asked {}, passed {}", reasons().map(|(name, _)| count(name)).sum::<u64>(), count("passed"));
                for (name, words) in reasons().filter(|(name, _)| count(name) > 0) {
                    println!("    {words}: {} ({} passed)", count(name), count(&format!("ok-{name}")));
                }
            }
        }
        ["kept-about", text] => {
            only_here();
            let address = address(text)?;
            let kept = check.watcher().kept_about(address);
            for (key, value) in &kept {
                println!("{key} = {value}");
            }
            if options.contains_key("--delete") {
                check.watcher().forget_about(address);
                println!("Deleted.");
            } else {
                println!("{} things. --delete takes them away.", kept.len());
            }
        }
        _ => return Err(usage()),
    }
    Ok(())
}
