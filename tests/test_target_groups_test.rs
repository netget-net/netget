//! A `tests/*.rs` file is a module of one of a few test binaries, never a binary of its own.
//!
//! Every test binary links the whole library — every protocol — which is about 870 MB
//! unoptimised. When each of the ~260 files under `tests/` was its own target, a full sweep
//! wrote about 200 GB of executables, and that filled a disk more than once. The files are
//! modules of group binaries now (`tests/ratchets.rs`, `tests/inprocess.rs`, `tests/cli.rs`,
//! `tests/tui.rs`, `tests/portable.rs`), `Cargo.toml` sets `autotests = false`, and the targets
//! are the `[[test]]` entries listed there.
//!
//! `autotests = false` brings back the hazard `tests/server/mod.rs` has always had: a file that
//! exists on disk and that no root declares is **never compiled and never run**, with no error
//! and no warning. This file is what makes that loud. It fails when
//!
//! - a `tests/*.rs` file is declared by no group root (and is not a target root or a support
//!   file), naming the root to add its `mod` line to;
//! - a file is declared by two roots, which would run its tests twice;
//! - `Cargo.toml` gains a `[[test]]` target that is not on the list here, because the cheap way
//!   to add a test file must stay the one-line `mod`, not another 870 MB binary;
//! - a file inside a group changes process-wide state (the environment, the working directory,
//!   the panic hook, the global tracing subscriber), which every other test in that binary
//!   would then run under;
//! - a file inside a group compiles its own copy of `tests/helpers/` instead of using the one
//!   its binary already has;
//! - one module's name ends with another's in the same group, so that the shorter
//!   `<name>::` filter would select both;
//! - a workflow passes cargo a `--test <name>` that is a file rather than a target, which
//!   cargo refuses (`no test target named …`) only when that job next runs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Binaries made of many `tests/*.rs` files: the root file declares each with `mod <stem>;`.
const GROUPS: &[(&str, &str)] = &[
    (
        "ratchets",
        "reads the source tree, walks the protocol registries or pins a fork; no NetGet socket, \
         no `netget` binary, builds with --no-default-features",
    ),
    (
        "inprocess",
        "drives the library inside the test process: pure functions, AppState, handlers, the \
         mock model, loopback sockets",
    ),
    (
        "cli",
        "spawns the built `netget` binary (CARGO_BIN_EXE_netget)",
    ),
    (
        "tui",
        "renders the dashboard or other operator-facing output in-process",
    ),
    (
        "portable",
        "also built and run on native Windows by CI, with --no-default-features",
    ),
];

/// Targets that are a directory of their own (`tests/<name>/`), rooted at `tests/<name>.rs`.
const SUITES: &[&str] = &["server", "client", "eval", "llm_live", "terminal_snapshot"];

/// Files that are a test binary of their own because they change or measure something
/// process-wide. Each entry says what; `Cargo.toml` repeats it beside the `[[test]]` entry.
/// This list is not a place to park a file that is merely inconvenient to group.
const ISOLATED: &[(&str, &str)] = &[
    (
        "client_credential_logging_test",
        "installs a process-wide tracing subscriber and asserts on everything the process logs",
    ),
    (
        "connection_map_race_test",
        "replaces the process panic hook and counts every panic in the process",
    ),
    (
        "ollama_lock_is_a_noop_test",
        "changes the process's working directory",
    ),
    (
        "ollama_model_test",
        "installs a process-wide tracing subscriber when a live model is asked for, and \
         test-models.sh runs its binary directly",
    ),
    (
        "protocol_startup_smoke_test",
        "probes this process's ports for leaks, and its watchdog ends the process",
    ),
    (
        "scripting_env_secrets_test",
        "sets NETGET_API_KEY and other variables in the process environment",
    ),
    (
        "scripting_environment_lazy_test",
        "asserts the process-wide script-runtime detection has not run yet",
    ),
    (
        "startup_dependency_gate_test",
        "rewrites PATH for the whole process",
    ),
    (
        "xmpp_client_batching_test",
        "sets SSL_CERT_FILE for the whole process",
    ),
];

/// `tests/*.rs` files that are neither a target nor a module of a group: code another module
/// includes with `#[path]`.
const SUPPORT_FILES: &[(&str, &str)] = &[(
    "snapshot_util",
    "included by tests/prompt/mod.rs and tests/terminal_snapshot/mod.rs",
)];

/// Calls that change state every test in the process shares.
const PROCESS_WIDE: &[(&str, &str)] = &[
    ("env::set_var(", "sets an environment variable"),
    ("env::remove_var(", "removes an environment variable"),
    ("set_current_dir(", "changes the working directory"),
    ("panic::set_hook(", "replaces the panic hook"),
    (
        "set_global_default(",
        "installs the global tracing subscriber",
    ),
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// Source with `//` comment lines removed, so prose that quotes a pattern is not a match.
fn code_of(source: &str) -> String {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `name -> path` for every `[[test]]` entry of the root `Cargo.toml`.
fn declared_targets(manifest: &str) -> BTreeMap<String, String> {
    let mut targets = BTreeMap::new();
    let mut in_test = false;
    let (mut name, mut path) = (None, None);
    let mut flush = |name: &mut Option<String>, path: &mut Option<String>| {
        if let (Some(n), Some(p)) = (name.take(), path.take()) {
            targets.insert(n, p);
        }
    };
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            flush(&mut name, &mut path);
            in_test = line == "[[test]]";
            continue;
        }
        if !in_test {
            continue;
        }
        let value = |key: &str| {
            line.strip_prefix(key)
                .map(str::trim_start)
                .and_then(|rest| rest.strip_prefix('='))
                .map(|v| v.trim().trim_matches('"').to_string())
        };
        if let Some(v) = value("name") {
            name = Some(v);
        } else if let Some(v) = value("path") {
            path = Some(v);
        }
    }
    flush(&mut name, &mut path);
    targets
}

/// The modules a root file declares at its top level with `mod <name>;`.
fn declared_modules(root_source: &str) -> Vec<String> {
    code_of(root_source)
        .lines()
        .filter(|line| !line.starts_with(' ') && !line.starts_with('\t'))
        .filter_map(|line| {
            let line = line.strip_prefix("pub ").unwrap_or(line);
            line.strip_prefix("mod ")?
                .strip_suffix(';')
                .map(str::to_string)
        })
        .collect()
}

/// Every `tests/<stem>.rs`.
fn top_level_files() -> BTreeSet<String> {
    let dir = repo_root().join("tests");
    fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .filter_map(|path| path.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .collect()
}

/// Which group a file that no root declares most likely belongs to, from what it does.
fn suggested_home(source: &str) -> String {
    let code = code_of(source);
    if let Some((_, what)) = PROCESS_WIDE.iter().find(|(call, _)| code.contains(call)) {
        return format!(
            "it {what}, which every other test in a shared binary would run under. Either \
             remove that (pass the value as a parameter, use a child process), or give the file \
             a `[[test]]` entry of its own in Cargo.toml and an `ISOLATED` entry in \
             tests/test_target_groups_test.rs, each saying why"
        );
    }
    let group = if code.contains("CARGO_BIN_EXE_netget")
        || code.contains("start_netget")
        || code.contains("helpers::netget")
        || code.contains("NetGetWrapper")
    {
        "cli"
    } else if code.contains("netget::tui") || code.contains("ratatui") {
        "tui"
    } else if !code.contains("tokio::test")
        && !code.contains("AppState")
        && (code.contains("CARGO_MANIFEST_DIR") || code.contains("registry"))
    {
        "ratchets"
    } else {
        "inprocess"
    };
    let why = GROUPS
        .iter()
        .find(|(name, _)| *name == group)
        .map(|(_, why)| *why)
        .unwrap_or_default();
    format!(
        "add `mod <stem>;` to tests/{group}.rs, in alphabetical position ({group}: {why}). If \
         the file says `mod helpers;` write `use crate::helpers;` instead, and \
         `use crate::helpers::<x>;` for a `#[path = \"helpers/<x>.rs\"] mod <x>;`. \
         `python3 scripts/fold_test_file.py tests/<stem>.rs` does all of it"
    )
}

struct Layout {
    targets: BTreeMap<String, String>,
    /// group -> the module names its root declares.
    modules: BTreeMap<&'static str, Vec<String>>,
}

fn layout() -> Layout {
    let manifest = read(&repo_root().join("Cargo.toml"));
    let targets = declared_targets(&manifest);
    let modules = GROUPS
        .iter()
        .map(|(group, _)| {
            let root = repo_root().join("tests").join(format!("{group}.rs"));
            (*group, declared_modules(&read(&root)))
        })
        .collect();
    Layout { targets, modules }
}

#[test]
fn test_targets_are_listed_not_discovered() {
    let manifest = read(&repo_root().join("Cargo.toml"));
    assert!(
        manifest
            .lines()
            .any(|line| line.trim() == "autotests = false"),
        "Cargo.toml no longer sets `autotests = false`. With auto-discovery every tests/*.rs \
         file becomes a test binary of its own again — about 260 of them at ~870 MB each."
    );

    let allowed: BTreeSet<String> = GROUPS
        .iter()
        .map(|(name, _)| *name)
        .chain(SUITES.iter().copied())
        .chain(ISOLATED.iter().map(|(name, _)| *name))
        .map(str::to_string)
        .collect();
    let declared = declared_targets(&manifest);
    let names: BTreeSet<String> = declared.keys().cloned().collect();

    let unexpected: Vec<_> = names.difference(&allowed).collect();
    assert!(
        unexpected.is_empty(),
        "Cargo.toml declares test target(s) {unexpected:?} that are not on the list in \
         tests/test_target_groups_test.rs.\n\nA new test file does not get a target. Add \
         `mod <stem>;` to the root of the group it belongs to and delete the `[[test]]` \
         entry:\n{}\n\nA target of its own is for a file that changes process-wide state, and \
         then it goes in `ISOLATED` here with the reason.",
        GROUPS
            .iter()
            .map(|(name, why)| format!("  tests/{name}.rs — {why}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    let missing: Vec<_> = allowed.difference(&names).collect();
    assert!(
        missing.is_empty(),
        "tests/test_target_groups_test.rs lists test target(s) {missing:?} that Cargo.toml no \
         longer declares. Nothing builds them, so nothing runs their tests: restore the \
         `[[test]]` entry, or remove the name here once its files are declared elsewhere."
    );
    for (name, path) in &declared {
        assert_eq!(
            path,
            &format!("tests/{name}.rs"),
            "test target `{name}` must be rooted at tests/{name}.rs, so that `--test {name}` \
             and the file name agree"
        );
        assert!(
            repo_root().join(path).is_file(),
            "test target `{name}` names {path}, which does not exist"
        );
    }
}

#[test]
fn every_top_level_test_file_is_declared_by_exactly_one_root() {
    let layout = layout();
    let mut owners: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (group, modules) in &layout.modules {
        for module in modules {
            owners
                .entry(module.clone())
                .or_default()
                .push(format!("tests/{group}.rs"));
        }
    }

    let mut problems = Vec::new();
    for stem in top_level_files() {
        if layout.targets.contains_key(&stem) {
            if let Some(roots) = owners.get(&stem) {
                problems.push(format!(
                    "tests/{stem}.rs is a test target of its own and is also declared in \
                     {roots:?}; its tests would run twice"
                ));
            }
            continue;
        }
        if SUPPORT_FILES.iter().any(|(name, _)| *name == stem) {
            continue;
        }
        match owners.get(&stem).map(Vec::as_slice) {
            Some([_one]) => {}
            Some(many) => problems.push(format!(
                "tests/{stem}.rs is declared by {many:?}; its tests would run once per root. \
                 Keep one `mod {stem};`."
            )),
            None => {
                let source = read(&repo_root().join("tests").join(format!("{stem}.rs")));
                problems.push(format!(
                    "tests/{stem}.rs is declared by no test target, so it is never compiled \
                     and its tests never run. To fix: {}",
                    suggested_home(&source).replace("<stem>", &stem)
                ));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "{} file(s) under tests/ are not wired into exactly one test binary:\n\n{}\n",
        problems.len(),
        problems.join("\n\n")
    );
}

#[test]
fn a_grouped_file_shares_its_binary_safely() {
    let layout = layout();
    let mut problems = Vec::new();
    for (group, modules) in &layout.modules {
        for module in modules {
            // This file quotes the calls it looks for.
            if module == "test_target_groups_test" {
                continue;
            }
            let file = repo_root().join("tests").join(format!("{module}.rs"));
            // A directory module (`tests/<module>/mod.rs`) is a suite with rules of its own.
            let Ok(source) = fs::read_to_string(&file) else {
                continue;
            };
            let code = code_of(&source);
            for (call, what) in PROCESS_WIDE {
                if code.contains(call) {
                    problems.push(format!(
                        "tests/{module}.rs {what} (`{call}…`), and it is a module of the \
                         `{group}` binary: every other test in that binary runs in the same \
                         process, at the same time. Pass the value in another way, or move the \
                         file to a target of its own (Cargo.toml `[[test]]` plus `ISOLATED` in \
                         tests/test_target_groups_test.rs, with the reason)."
                    ));
                }
            }
            if code.lines().any(|line| line.trim() == "mod helpers;")
                || code.contains("#[path = \"helpers/")
            {
                problems.push(format!(
                    "tests/{module}.rs compiles its own copy of tests/helpers/. Its binary \
                     already has one: write `use crate::helpers;` (or \
                     `use crate::helpers::<module>;`) instead of `mod helpers;` or \
                     `#[path = \"helpers/…\"] mod …;`."
                ));
            }
        }
        for shorter in modules {
            for longer in modules {
                if longer != shorter && longer.ends_with(&format!("_{shorter}")) {
                    problems.push(format!(
                        "in the `{group}` binary the filter `{shorter}::` also selects \
                         `{longer}::`, because a libtest filter is a substring. Rename one of \
                         the two files, or move one to another group."
                    ));
                }
            }
        }
    }
    assert!(
        problems.is_empty(),
        "{} problem(s) with files that share a test binary:\n\n{}\n",
        problems.len(),
        problems.join("\n\n")
    );
}

/// Every `--test <name>` a workflow line passes to cargo, with the line it is on.
///
/// `node --test web/test/x.mjs` and `--test "$target"` are not names: a name here is a bare
/// identifier, not followed by a path separator or a file extension.
fn cargo_test_targets_named(workflow: &str) -> Vec<(usize, String)> {
    let mut named = Vec::new();
    for (index, line) in workflow.lines().enumerate() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        let mut rest = line;
        while let Some(at) = rest.find("--test ") {
            rest = &rest[at + "--test ".len()..];
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let after = rest[name.len()..].chars().next();
            if !name.is_empty() && !matches!(after, Some('/' | '.' | '-' | '$' | '"')) {
                named.push((index + 1, name));
            }
        }
    }
    named
}

#[test]
fn workflows_name_only_real_test_targets() {
    let layout = layout();
    let home: BTreeMap<&str, &str> = layout
        .modules
        .iter()
        .flat_map(|(group, modules)| modules.iter().map(move |m| (m.as_str(), *group)))
        .collect();
    let dir = repo_root().join(".github").join("workflows");
    let mut problems = Vec::new();
    let mut seen = 0;
    let mut files: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "yml"))
        .collect();
    files.sort();
    for file in files {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        for (line, target) in cargo_test_targets_named(&read(&file)) {
            seen += 1;
            if layout.targets.contains_key(&target) {
                continue;
            }
            problems.push(match home.get(target.as_str()) {
                Some(group) => format!(
                    ".github/workflows/{name}:{line}: `--test {target}` names a file, not a \
                     test target. Write `--test {group} -- {target}::` (several files of one \
                     group share one `--test {group}`, each adding its `<stem>::` filter after \
                     the `--`)."
                ),
                None => format!(
                    ".github/workflows/{name}:{line}: `--test {target}` names no test target \
                     in Cargo.toml and no file declared by a group root."
                ),
            });
        }
    }
    assert!(
        seen > 50,
        "found only {seen} `--test <name>` arguments in .github/workflows — the scan is broken"
    );
    assert!(
        problems.is_empty(),
        "{} workflow line(s) name a test target that does not exist:\n\n{}\n",
        problems.len(),
        problems.join("\n")
    );
}

/// The checks above read real files; this pins what they would say about the cases they exist
/// for, so a refactor that makes them match nothing fails here.
#[test]
fn the_checks_recognise_what_they_are_for() {
    let manifest = "[package]\nname = \"x\"\nautotests = false\n\n[[test]]\nname = \"ratchets\"\n\
                    path = \"tests/ratchets.rs\"\n\n[[test]]\nname = \"extra_test\"\n\
                    path = \"tests/extra_test.rs\"\n\n[dependencies]\nname = \"not-a-test\"\n";
    let targets = declared_targets(manifest);
    assert_eq!(
        targets.keys().map(String::as_str).collect::<Vec<_>>(),
        ["extra_test", "ratchets"]
    );
    assert_eq!(targets["extra_test"], "tests/extra_test.rs");

    let root = "//! docs\n// mod commented_out;\npub mod helpers {\n    pub mod fork_source;\n}\n\n\
                mod a_test;\npub mod helpers;\nmod toolcall {\n    mod inner_test;\n}\nmod b_test;\n";
    assert_eq!(declared_modules(root), ["a_test", "helpers", "b_test"]);

    assert!(suggested_home("fn t() { std::env::set_var(\"A\", \"b\"); }").contains("ISOLATED"));
    assert!(
        suggested_home("const B: &str = env!(\"CARGO_BIN_EXE_netget\");").contains("tests/cli.rs")
    );
    assert!(suggested_home("use netget::tui::dashboard;").contains("tests/tui.rs"));
    assert!(
        suggested_home("fn t() { let root = env!(\"CARGO_MANIFEST_DIR\"); }")
            .contains("tests/ratchets.rs")
    );
    assert!(
        suggested_home("#[tokio::test]\nasync fn t() { AppState::new(); }")
            .contains("tests/inprocess.rs")
    );
    assert_eq!(
        cargo_test_targets_named(
            "  cargo test --test ratchets --test old_file_test -- a:: \\\n  # --test commented\n  \
             node --test web/test/a.mjs tests/b.cjs\n  --test \"$target\" -- x\n  --test server"
        ),
        [
            (1, "ratchets".to_string()),
            (1, "old_file_test".to_string()),
            (5, "server".to_string())
        ]
    );
    // A pattern quoted in a comment is not a call.
    assert!(
        suggested_home("// std::env::set_var(\"A\", \"b\") would be wrong here\nfn t() {}")
            .contains("tests/inprocess.rs")
    );
}
