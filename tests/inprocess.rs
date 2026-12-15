//! The `inprocess` test binary: tests that drive the library inside the test process — pure
//! functions, `AppState`, the handler and LLM layers against the in-process mock model, servers
//! and clients on loopback sockets. Nothing here spawns the `netget` binary.
//!
//! Each `mod` line below is one `tests/<name>.rs` file, compiled as a module of this binary
//! instead of as a test binary of its own (every test binary links the whole library, about
//! 870 MB unoptimised). Run one file's tests with its module path as the filter:
//!
//! ```text
//! cargo test --test inprocess -- <file stem>::
//! ```
//!
//! To add a test file to this group, create `tests/<name>_test.rs` and add its `mod` line
//! here, in alphabetical position. `tests/AGENTS.md` says which group a file belongs in and
//! what may not share a binary; `tests/test_target_groups_test.rs` fails on a `tests/*.rs`
//! file no group declares.

pub mod helpers;

/// The parts of the eval harness (`tests/eval/`) that `eval_probe_*_test` exercise without a
/// model. The `eval` target compiles the whole harness.
pub mod eval {
    pub mod case;
    pub mod classify;
    pub mod probe;
    pub mod scoring;
}

mod accept_bounded_test;
mod access_log_test;
mod action_normalization_test;
mod action_response_toolcall_test;
mod action_response_trailing_prose_test;
mod action_summary_test;
mod agent_queue_fifo_test;
mod agent_queue_recovery_test;
mod answer_reuse_test;
mod answer_schema_request_test;
mod app_state_contention_test;
mod app_state_off_lock_test;
mod append_to_log_name_test;
mod audit_server_decoder_bounds_test;
mod ble_uuid_test;
mod capture_pcap_test;
mod capture_startup_reports_failure_test;
mod capture_stop_releases_capture_test;
mod cli_help_test;
mod client_batching_test;
mod client_event_routing_test;
mod client_followup_test;
mod client_handle_test;
mod client_llm_budget_test;
mod client_provide_feedback_test;
mod client_restart_check_test;
mod client_review_regression_test;
mod client_session_progress_test;
mod client_stop_releases_socket_test;
mod codec_property_test;
mod connect_rpc_wire_test;
mod connection_history_test;
mod connection_memory_test;
mod connection_soak_test;
mod copied_note_example_test;
mod ctap2_cbor_depth_test;
mod database_name_validation_test;
mod datalink_test;
mod decision_only_prompt_test;
mod default_port_resolution_test;
mod embedded_inference_test;
mod empty_static_handler_test;
mod eval_probe_classification_test;
mod eval_probe_followup_test;
mod event_handler_config_rejection_test;
mod event_handler_validation_test;
mod event_logger_test;
mod fail_open_action_defaults_test;
mod fault_injection_test;
mod feedback_actions_test;
mod fuzz_crash_regression_test;
mod gnmi_bounds_test;
mod gnmi_semantic_test;
mod gnmi_tls_input_test;
mod gnmi_wire_test;
mod grpc_value_bounds_test;
mod grpc_web_wire_test;
mod harness_port_allocation_test;
mod http3_cancellation_test;
mod http_request_filter_test;
mod http_request_line_test;
mod hybrid_manager_test;
mod intercept_lifetime_test;
mod legacy_host_binding_test;
mod literal_ip_dns_bypass_test;
mod llm_activity_test;
mod llm_bridge_test;
mod llm_circuit_breaker_test;
mod llm_endpoint_proxy_bypass_test;
mod llm_model_not_installed_test;
mod llm_model_selection_test;
mod llm_roundtrip_logging_test;
mod llm_stream_accumulation_test;
mod llm_timeout_defaults_test;
mod log_template_injection_test;
mod log_template_test;
mod logging_facade_test;
mod logging_rotation_test;
mod logging_unit_test;
mod management_form_test;
mod management_test;
mod manual_intercept_test;
mod max_inbound_bytes_bound_plus_one_test;
mod mcp_client_send_test;
mod mcp_first_try_test;
mod mcp_handler_and_intercept_scope_test;
mod mcp_http_guard_test;
mod mcp_intercept_test;
mod mcp_observability_test;
mod mcp_scheduled_task_timer_test;
mod mcp_startup_config_test;
mod mcp_stdio_eof_test;
mod mcp_stdio_test;
mod mcp_stop_cleanup_test;
mod metrics_and_access_log_file_test;
mod min_stability_test;
mod model_selection_endpoint_test;
mod notify_operator_test;
mod operator_actions_run_once_test;
mod outbox_test;
mod panic_is_logged_test;
mod pcap_oracle_test;
mod pipe_test;
mod privileged_port_probe_test;
mod prompt;
mod prompt_growth_test;
mod prompt_memory_verbatim_test;
mod proxy_cert_cache_test;
mod real_server_helper_test;
mod recent_connections_test;
mod record_replay_test;
mod reference_parser_test;
mod response_drain_test;
mod scheduled_task_actions_test;
mod scheduled_task_claim_test;
mod scheduled_task_lifecycle_test;
mod script_synthesis_test;
mod scripting_detection_is_bounded_test;
mod scripting_environment_test;
mod scripting_executor_test;
mod scripting_highlight_test;
mod scripting_manager_test;
mod scripting_resident_test;
mod scripting_resources_test;
mod secret_redaction_test;
mod server_handle_registry_test;
mod server_startup_survives_llm_outage_test;
mod server_stop_cleans_scheduled_tasks_test;
mod server_stop_releases_port_test;
mod server_task_registry_test;
mod settings_scripting_mode_test;
mod silent_peer_probe_test;
mod sqlite_filesystem_escape_test;
mod sqlite_identifier_test;
mod sqlite_query_bounds_test;
mod sqlite_test;
mod startup_cancellation_test;
mod startup_constructed_input_test;
mod startup_examples_actually_start_test;
mod startup_params_result_test;
mod static_handler_action_catalog_test;
mod static_handler_interpolation_test;
mod static_handler_owner_scope_test;
mod stop_server_stops_connections_test;
mod system_stats_test;
mod task_registration_cancellation_test;
mod tcp_accumulate_loop_test;
mod tcp_client_encoding_test;
mod tool_classification_test;
mod truncate_test;
mod usb_fido2_approval_test;
mod utf8_truncation_panic_test;
mod utils_sanitize_test;
mod utils_save_load_test;
