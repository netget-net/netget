//! The landing page's protocol groups list every protocol, and this keeps it that way.
//!
//! `site/protocol_groups.json` sorts every protocol into the hand-made groups the landing
//! page's protocol list offers as one of its orderings. It drifts silently — a
//! protocol lands in the registries and nobody thinks of the website — so this walks the files
//! a visitor's claims rest on: every registered protocol is on the page, and nothing on the
//! page is a protocol that no longer exists. Whole-tree source scan.
//!
//! A protocol's identity on the page is its id in `scripts/site_protocol_ids.json`, one entry
//! per `register()` call in either registry. Protocols are not Cargo features, so that file is
//! where the id lives; a new protocol adds its registrations there and its entry in a group.
//!
//! The same number is the headline: every "<N> Protocols" / "<N> network protocols" /
//! "<N> protocol features" on the page and in the README must be exactly the count of
//! protocols, and a rounded-down "150+" is a failure that names the line to fix. The page's
//! Protocols heading must state it; the README need not state a count at all.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

/// Every registration in both registries, as `role::path` (the id map's keys).
fn registrations() -> BTreeSet<String> {
    let mut all = BTreeSet::new();
    for role in ["server", "client"] {
        let source = fs::read_to_string(format!("src/protocol/{role}_registry.rs")).unwrap();
        let needle = "self.register(Arc::new(";
        let mut rest = source.as_str();
        while let Some(i) = rest.find(needle) {
            let after = rest[i + needle.len()..].trim_start();
            let path = after
                .strip_prefix(&format!("crate::{role}::"))
                .unwrap_or_else(|| panic!("unrecognised {role} registration: {}", &after[..60]));
            // Module segments up to and including the type (the first capitalised segment),
            // as scripts/site_protocol_stacks.py reads them: `tcp::TcpClientProtocol`, not
            // `tcp::TcpClientProtocol::new`.
            let end = path
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
                .unwrap();
            let mut segments = Vec::new();
            for segment in path[..end].split("::") {
                segments.push(segment);
                if segment.starts_with(|c: char| c.is_ascii_uppercase()) {
                    break;
                }
            }
            all.insert(format!("{role}::{}", segments.join("::")));
            rest = &rest[i + needle.len()..];
        }
    }
    all
}

fn site_ids() -> BTreeMap<String, String> {
    serde_json::from_str(&fs::read_to_string("scripts/site_protocol_ids.json").unwrap()).unwrap()
}

fn protocol_features() -> BTreeSet<String> {
    site_ids().into_values().collect()
}

#[test]
fn every_registration_has_a_site_id() {
    let ids = site_ids();
    let registered = registrations();
    assert!(
        registered.len() > 200,
        "registry scan found only {}",
        registered.len()
    );
    let missing: Vec<_> = registered
        .iter()
        .filter(|r| !ids.contains_key(*r))
        .collect();
    let stale: Vec<_> = ids.keys().filter(|k| !registered.contains(*k)).collect();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "scripts/site_protocol_ids.json drifted from the registries.\n  registered without an id: \
         {missing:?}\n  ids for no registration: {stale:?}"
    );
}

/// Every protocol id in `site/protocol_groups.json`, the landing page's groups (its list's
/// Group ordering, drawn by `site/js/catalog.js` from what `site/build_catalog.py` reads there).
fn page_tokens() -> BTreeSet<String> {
    let groups: serde_json::Value = serde_json::from_str(
        &fs::read_to_string("site/protocol_groups.json").expect("site/protocol_groups.json"),
    )
    .expect("site/protocol_groups.json is JSON");
    let mut all = BTreeSet::new();
    for group in groups.as_array().expect("a list of groups") {
        let heading = group["group"].as_str().expect("a group heading");
        assert!(!heading.trim().is_empty(), "a group without a heading");
        for protocol in group["protocols"].as_array().expect("a group's protocols") {
            let id = protocol["id"].as_str().expect("a protocol id");
            // The page the protocol links to; site/build_catalog.py fails on a slug with no
            // page, and its link check (run by site/deploy.sh) on a link that does not resolve.
            let slug = protocol["slug"].as_str().expect("a catalogue slug");
            assert!(
                !slug.is_empty()
                    && slug
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
                "catalogue slug of {id}: {slug:?}"
            );
            assert!(all.insert(id.to_string()), "duplicate protocol: {id}");
        }
    }
    all
}

#[test]
fn every_protocol_feature_is_in_the_landing_page_groups_and_nothing_else_is() {
    let features = protocol_features();
    let on_page = page_tokens();
    assert!(
        features.len() > 100,
        "feature scan found only {}",
        features.len()
    );
    let missing: Vec<_> = features.difference(&on_page).cloned().collect();
    let stale: Vec<_> = on_page.difference(&features).cloned().collect();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "site/protocol_groups.json drifted from scripts/site_protocol_ids.json.\n  missing from the groups: {missing:?}\n  in the groups but not a protocol: {stale:?}\n\
         Add each missing protocol to the fitting group, with the slug of its catalogue page, and remove stale ones."
    );
}

/// Every protocol-count claim in `text`: a number, with or without a `+`, followed by
/// "protocol…" or "network protocol…". Returns (1-based line, the claim as written, the
/// number, whether it carried a `+`).
fn count_claims(text: &str) -> Vec<(usize, String, usize, bool)> {
    let mut claims = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let words: Vec<&str> = line.split_whitespace().collect();
        for (j, word) in words.iter().enumerate() {
            // A tag or an attribute can sit right before the number (`>179`, `"179`).
            let word = word.rsplit(['>', '"', '(']).next().unwrap_or(word);
            let (digits, plus) = match word.strip_suffix('+') {
                Some(d) => (d, true),
                None => (word, false),
            };
            let Ok(n) = digits.parse::<usize>() else {
                continue;
            };
            let next = words.get(j + 1).copied().unwrap_or("");
            let after = words.get(j + 2).copied().unwrap_or("");
            // Headings capitalise ("240 Protocols", "50+ Network Protocols").
            let (lnext, lafter) = (next.to_lowercase(), after.to_lowercase());
            let names_protocols = lnext.starts_with("protocol")
                || (lnext == "network" && lafter.starts_with("protocol"));
            if names_protocols {
                let claim = if lnext == "network" {
                    format!("{word} {next} {after}")
                } else {
                    format!("{word} {next}")
                };
                claims.push((i + 1, claim, n, plus));
            }
        }
    }
    claims
}

/// The headline count is stated on the page's Protocols heading, and every count on the page or
/// in the README must be the exact number of protocol features, not a rounded-down "150+". The
/// redesigned page's meta, og and hero text and the shortened README state no count, so they are
/// not required to.
#[test]
fn every_headline_count_is_the_exact_number() {
    let n = protocol_features().len();
    let mut problems = Vec::new();
    let mut seen = 0;
    for file in ["site/index.html", "README.md"] {
        let text = fs::read_to_string(file).expect(file);
        let claims = count_claims(&text);
        assert!(
            file != "site/index.html" || !claims.is_empty(),
            "{file} states no protocol count at all; the Protocols heading lost its number or \
             the scan in this test has gone blind"
        );
        for (line, claim, count, plus) in claims {
            seen += 1;
            if plus || count != n {
                problems.push(format!(
                    "  {file}:{line}: \"{claim}\" — write the exact count, {n} (the protocol \
                     ids in scripts/site_protocol_ids.json), with no \"+\""
                ));
            }
        }
    }
    assert!(
        seen >= 1,
        "expected the count on the page's Protocols heading, found {seen}"
    );
    assert!(
        problems.is_empty(),
        "a protocol count on the site or in the README is not the exact number ({n}):\n{}",
        problems.join("\n")
    );
}
