//! The `portable` test binary: the tests CI also builds and runs on native Windows
//! (`windows-resource-checks`), with `--no-default-features`. Every module here must compile
//! on Windows and with no optional feature, which no other group promises.
//!
//! Each `mod` line below is one `tests/<name>.rs` file, compiled as a module of this binary
//! instead of as a test binary of its own (every test binary links the whole library, about
//! 870 MB unoptimised). Run one file's tests with its module path as the filter:
//!
//! ```text
//! cargo test --test portable -- <file stem>::
//! ```
//!
//! To add a test file to this group, create `tests/<name>_test.rs` and add its `mod` line
//! here, in alphabetical position. `tests/AGENTS.md` says which group a file belongs in and
//! what may not share a binary; `tests/test_target_groups_test.rs` fails on a `tests/*.rs`
//! file no group declares.

/// The one helper these files share. The full `tests/helpers` tree is not compiled here: it
/// is not written to build on Windows.
pub mod helpers {
    pub mod self_exec;
}

mod core_followup_test;
mod llm_config_test;
mod llm_rate_limiter_test;
mod process_group_windows_test;
