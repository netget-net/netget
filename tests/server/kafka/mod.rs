//! Kafka protocol E2E tests

pub mod connection_bounds_test;
pub mod connection_task_cleanup_test;
pub mod consumer_group_test;
pub mod declared_array_length_test;
pub mod e2e_test;
pub mod event_description_bound_test;
pub mod flexible_versions_test;
pub mod group_bounds_test;
pub mod group_protocol_test;
pub mod inflation_bound_test;
pub mod legacy_nesting_test;
pub mod metadata_topic_bound_test;
pub mod peer_inject_test;
pub mod producer_options_test;
pub mod real_client_test;
pub mod request_bounds_test;
pub mod support;
pub mod topic_id_cache_test;
