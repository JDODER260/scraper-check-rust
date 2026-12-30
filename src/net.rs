//! The two things that go over the network: downloading a list, and asking the check's provider.

use crate::page::Provider;
use crate::settings::Settings;
use serde_json::Value;
use std::fs;
use std::io;
use std::time::Duration;
use ureq::tls::TlsConfig;
use ureq::Agent;

const BIGGEST: u64 = 80 << 20; // no list is near this

fn agent(seconds: u64) -> Agent {
    #[cfg(feature = "rustls")]
    let tls = TlsConfig::builder();
    #[cfg(not(feature = "rustls"))]
    let tls = TlsConfig::builder().provider(ureq::tls::TlsProvider::NativeTls).root_certs(ureq::tls::RootCerts::PlatformVerifier);
    Agent::config_builder().timeout_global(Some(Duration::from_secs(seconds))).max_redirects(5).https_only(true).tls_config(tls.build()).build().new_agent()
}

/// A list, over https (or a file of the site's own). Anything else is an error.
pub(crate) fn fetch(url: &str) -> io::Result<String> {
    if let Some(path) = url.strip_prefix("file://") {
        let path = crate::text::decode(path);
        // file:///C:/lists/mine.txt
        let windows = path.as_bytes().get(2) == Some(&b':');
        return fs::read(if windows { &path[1..] } else { &path }).map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
    }
    if !url.to_lowercase().starts_with("https://") {
        return Err(io::Error::other("only https:// and file:// addresses"));
    }
    let mut answer = agent(120).get(url).header("User-Agent", "Mozilla/5.0 (compatible; address list update)").call().map_err(io::Error::other)?;
    let bytes = answer.body_mut().with_config().limit(BIGGEST).read_to_vec().map_err(io::Error::other)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub(crate) fn ask(url: &str, secret: &str, token: &str) -> io::Result<String> {
    let mut answer = agent(5).post(url).send_form([("secret", secret), ("response", token)]).map_err(io::Error::other)?;
    answer.body_mut().read_to_string().map_err(io::Error::other)
}

/// Asks at an address, with the secret key and the answer. To be replaced in tests.
pub(crate) type Ask = dyn Fn(&str, &str, &str) -> io::Result<String> + Send + Sync;

/// True if the provider says so, or can't be asked: a person must always be able to go on.
///
/// The visitor's address isn't sent along. None of them needs it.
pub(crate) fn verify(settings: &Settings, provider: &Provider, token: &str, ask: &Ask) -> bool {
    if token.is_empty() || token.len() > 8192 {
        return false;
    }
    let answer = ask(&provider.verify_url, &settings.secret_key, token).and_then(|text| Ok(serde_json::from_str::<Value>(&text)?));
    let answer = match answer {
        Ok(answer) if answer.is_object() => answer,
        other => {
            let why = other.err().map_or_else(|| "an odd answer".to_owned(), |e| e.kind().to_string());
            log::warn!("scraper-check: {} could not check a visitor ({why}); letting them through", settings.provider);
            return true;
        }
    };
    let passed = answer["success"] == true;
    if !passed && answer["error-codes"].as_array().is_some_and(|codes| codes.iter().any(|code| code.as_str().is_some_and(|c| c.contains("secret")))) {
        log::error!("scraper-check: the secret key is wrong, so everybody who answers the check gets through");
        return true;
    }
    passed
}
