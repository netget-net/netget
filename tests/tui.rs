//! The `tui` test binary: what the operator sees, rendered in-process — the dashboard's models
//! and whole frames in ratatui's `TestBackend`, the input box, the status drain and the text
//! that reaches the terminal. No pty and no `netget` binary; `terminal_snapshot` is the target
//! that drives the real binary through a pty.
//!
//! Each `mod` line below is one `tests/<name>.rs` file, compiled as a module of this binary
//! instead of as a test binary of its own (every test binary links the whole library, about
//! 870 MB unoptimised). Run one file's tests with its module path as the filter:
//!
//! ```text
//! cargo test --test tui -- <file stem>::
//! ```
//!
//! To add a test file to this group, create `tests/<name>_test.rs` and add its `mod` line
//! here, in alphabetical position. `tests/AGENTS.md` says which group a file belongs in and
//! what may not share a binary; `tests/test_target_groups_test.rs` fails on a `tests/*.rs`
//! file no group declares.

mod dashboard_activity_test;
mod dashboard_create_flow_test;
mod dashboard_frame_test;
mod dashboard_rail_test;
mod dashboard_routing_test;
mod dashboard_wireshark_test;
mod display_rendering_test;
mod footer_visual_test;
mod input_state_unicode_test;
mod status_drain_test;
mod terminal_escape_injection_test;
