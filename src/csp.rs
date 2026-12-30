//! Letting the check's box through a site's Content-Security-Policy, on the check page only.

pub(crate) type Policy = Vec<(String, Vec<String>)>;

pub(crate) fn read(policy: &str) -> Policy {
    let mut out: Policy = Vec::new();
    for part in policy.split(';') {
        let mut words = part.split_whitespace();
        if let Some(name) = words.next().map(str::to_lowercase) {
            if out.iter().all(|(there, _)| *there != name) {
                out.push((name, words.map(str::to_owned).collect()));
            }
        }
    }
    out
}

/// The same policy, with the provider's scripts and frames let in.
///
/// A policy without script-src (or frame-src) goes by a broader one, so that is copied first: a script-src with nothing but the provider in it would
/// shut the site's own scripts out.
pub(crate) fn with_check(policy: &Policy, hosts: &[String]) -> Policy {
    let mut changed = policy.clone();
    for names in [&["script-src", "default-src"][..], &["frame-src", "child-src", "default-src"], &["script-src-elem"]] {
        // If there is none, nothing is shut out, so there is nothing to let in.
        let Some((_, values)) = names.iter().find_map(|name| policy.iter().find(|(there, _)| there == name)) else { continue };
        let mut values: Vec<String> = values.iter().filter(|value| *value != "'none'").cloned().collect();
        for host in hosts {
            if !values.contains(host) {
                values.push(host.clone());
            }
        }
        match changed.iter_mut().find(|(there, _)| there == names[0]) {
            Some(there) => there.1 = values,
            None => changed.push((names[0].to_owned(), values)),
        }
    }
    changed
}

/// The same for a header as it is sent. It may hold several policies, with commas between them.
pub(crate) fn header_with_check(value: &str, hosts: &[String]) -> String {
    let one = |policy: &str| {
        let parts = with_check(&read(policy), hosts).into_iter().map(|(name, values)| format!("{name} {}", values.join(" ")).trim().to_owned());
        parts.collect::<Vec<_>>().join("; ")
    };
    value.split(',').filter(|policy| !policy.trim().is_empty()).map(one).collect::<Vec<_>>().join(", ")
}
