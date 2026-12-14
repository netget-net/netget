//! The `cli` test binary: tests that spawn the built `netget` binary
//! (`CARGO_BIN_EXE_netget`) and talk to it from outside — through `tests/helpers/netget.rs`,
//! the `e2e` wrapper, the example framework or a hand-built `Command`.
//!
//! Each `mod` line below is one `tests/<name>.rs` file, compiled as a module of this binary
//! instead of as a test binary of its own (every test binary links the whole library, about
//! 870 MB unoptimised). Run one file's tests with its module path as the filter:
//!
//! ```text
//! cargo test --test cli -- <file stem>::
//! ```
//!
//! To add a test file to this group, create `tests/<name>_test.rs` and add its `mod` line
//! here, in alphabetical position. `tests/AGENTS.md` says which group a file belongs in and
//! what may not share a binary; `tests/test_target_groups_test.rs` fails on a `tests/*.rs`
//! file no group declares.

pub mod helpers;

/// `tests/toolcall/`: the `read_file` and `web_search` tool-call suites.
mod toolcall {
    mod read_file_integration_test;
    mod read_file_test;
    mod web_search_integration_test;
    mod web_search_test;
}

mod agent_listener_cli_test;
mod broken_stdout_pipe_test;
mod cli_args_test;
mod cli_protocol_names_test;
mod cli_server_direct_test;
mod e2e;
mod e2e_footer_test;
mod event_handler_llm_instruction_test;
mod examples;
mod feedback_loop_test;
mod fixture_helpers_test;
mod llm_concurrency_default_test;
mod llm_sampling_options_test;
mod load_model_flag_test;
mod logging_integration_test;
mod mcp_argument_errors_test;
mod mcp_events_stdio_test;
mod mcp_http_transport_test;
mod minimal_mock_test;
mod mock_server_test;
mod non_interactive_run_limits_test;
mod orphan_reaper_test;
mod protocol_catalog_test;
mod record_replay_cli_test;
mod test_infrastructure_review_test;
mod tool_call_integration_test;
mod validators;
mod wrapper_lifecycle_test;
