//! The `ratchets` test binary: checks that read the source tree, walk the protocol registries or
//! pin a published fork. None of them opens a listening socket for a NetGet server, spawns the
//! `netget` binary or asks a model, and all of them build with `--no-default-features` (CI's
//! `ratchets` job builds this binary that way).
//!
//! Each `mod` line below is one `tests/<name>.rs` file, compiled as a module of this binary
//! instead of as a test binary of its own (every test binary links the whole library, about
//! 870 MB unoptimised). Run one file's tests with its module path as the filter:
//!
//! ```text
//! cargo test --test ratchets -- <file stem>::
//! ```
//!
//! To add a test file to this group, create `tests/<name>_test.rs` and add its `mod` line
//! here, in alphabetical position. `tests/AGENTS.md` says which group a file belongs in and
//! what may not share a binary; `tests/test_target_groups_test.rs` fails on a `tests/*.rs`
//! file no group declares.

/// The one helper these checks share. The full `tests/helpers` tree is not compiled here.
pub mod helpers {
    pub mod fork_source;
}

mod action_descriptions_test;
mod advertised_actions_test;
mod affirmative_default_drift_test;
mod answer_schema_registry_test;
mod audit_ci_coverage_test;
mod base_stack_test;
mod client_event_wiring_test;
mod connect_hint_declaration_test;
mod connectionless_audit_test;
mod control_character_sanitizer_ratchet_test;
mod decision_tag_ratchet_test;
mod detached_task_drift_test;
mod doc_paths_exist_test;
mod doc_test_counts_test;
mod dual_protocol_test;
mod event_action_declarations_test;
mod event_emit_sites_test;
mod event_example_actions_test;
mod event_type_test;
mod example_hex_drift_test;
mod executable_examples_test;
mod failure_mode_declaration_test;
mod hand_rolled_dual_logging_ratchet_test;
mod handler_result_decides_the_bound_test;
mod history_batching_declaration_test;
mod llm_live_coverage_test;
mod llm_log_prefix_guard_test;
mod llm_native_tools_test;
mod log_patterns_test;
mod max_inbound_bytes_declaration_test;
mod mock_event_ids_test;
mod narrowing_cast_drift_test;
mod no_protocol_is_hidden_from_the_model_test;
mod parameter_type_agreement_test;
mod peer_handle_coverage_ratchet_test;
mod pgwire_frontend_screen_test;
mod placeholder_examples_test;
mod privilege_requirement_test;
mod privileged_port_availability_test;
mod protocol_dependencies_test;
mod protocol_docs_test;
mod protocol_name_resolution_test;
mod protocol_server_registry_test;
mod protocol_startup_examples_test;
mod real_client_evidence_is_run_test;
mod recursive_decoder_depth_test;
mod request_only_declaration_test;
mod reserved_action_names_test;
mod rustls_provider_gate_test;
mod send_first_is_refused_not_ignored_test;
mod site_protocol_list_test;
mod spawned_netget_is_tied_test;
mod startup_examples_validation_test;
mod startup_param_defaults_test;
mod startup_param_drift_test;
mod startup_privilege_transport_test;
mod system_library_probe_test;
mod tcp_server_bounds_ratchet_test;
mod test_suite_hygiene_test;
mod test_target_groups_test;
mod usb_accept_and_attach_ratchet_test;
mod vendor_default_fallback_test;
mod vendored_hyper_patch_test;
mod vendored_kafka_protocol_patch_test;
mod vendored_opensrv_patch_test;
mod vendored_tonic_patch_test;
mod vendored_wtransport_patch_test;
mod well_known_port_declaration_test;
mod wire_failure_test;
