//! Naming one of this binary's own tests, for a test that re-executes its binary as a worker.
//!
//! A test that has to kill its own process, or run code under a different environment, starts
//! `current_exe()` again with `<test name> --exact` and a marker variable, and the named test
//! does the worker's half. libtest knows a test by its module path, so the name depends on
//! where the file is compiled: `worker` as a binary of its own, `some_test::worker` as a module
//! of a group binary. A bare function name passed to `--exact` in a group binary matches
//! nothing, the child runs zero tests and exits 0, and the parent waits for a worker that never
//! did anything.
// server, client and eval compile the helpers and never re-execute themselves.
#![allow(dead_code)]

/// The name libtest lists `function` under, for a caller that passes its `module_path!()`.
pub fn test_path(module_path: &str, function: &str) -> String {
    match module_path.split_once("::") {
        Some((_crate, module)) => format!("{module}::{function}"),
        None => function.to_string(),
    }
}
