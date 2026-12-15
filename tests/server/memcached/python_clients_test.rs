//! pymemcache and python-memcached — two independent clients that between them send every verb
//! the Memcached server implements.
//!
//! `real_client_test.rs` drives libmemcached's C tools, which read (`memcat`, `memstat`,
//! `memping`) and nothing else. These two are pure-Python clients with their own framers:
//! pymemcache (Pinterest) and python-memcached (the original). Neither shares a line with the
//! other, with libmemcached, or with `src/server/memcached/protocol.rs`. Each runs a whole
//! session — get, multi-get, gets, set, add, replace, append, prepend, cas, delete, incr, decr,
//! touch, stats, version (pymemcache), flush_all and quit (pymemcache) — through
//! `tests/server/memcached/python_clients.py`, which exits non-zero on the first answer a client
//! does not accept.
//!
//! The model's answers depend on what the server decoded: a store is `STORED` only when the data
//! block is exactly `data-<key>`, a `gets` carries cas_unique 4242 and a `cas` succeeds only with
//! that unique, and the counter is 10 before each incr/decr. So a client's `True` is an
//! assertion about the request framer as well as about the reply. The commands the server saw
//! are recorded from the events and compared against the verbs each client was made to send, so
//! a client that quietly substituted one verb for another (python-memcached turns `cas` into
//! `set` when it has no unique) fails here.
//!
//! Both sessions cross a recording relay, and Wireshark's memcache dissector reads all of it.
//! Fails rather than skips when either library is absent.
//!
//! LLM calls: 1 startup + 21 (pymemcache) + 18 (python-memcached).

use crate::helpers::{self, E2EResult, NetGetConfig};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Fail — never skip — when either client library is absent.
fn require_clients() {
    for (module, install) in [
        ("pymemcache", "'pymemcache==4.*'"),
        ("memcache", "'python-memcached==1.62'"),
    ] {
        let ok = std::process::Command::new("python3")
            .args(["-I", "-c", &format!("import {module}")])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(
            ok,
            "`python3 -I -c 'import {module}'` failed. This test drives the Memcached server's \
             independent clients for every write verb, and skipping it would leave those verbs \
             resting on nothing NetGet did not write. Install with \
             `python3 -m pip install {install}`."
        );
    }
}

/// The answer a deterministic memcached would give, from what the server decoded.
fn answer(event: &Value) -> Value {
    let command = event["command"].as_str().unwrap_or("");
    let key = event["key"].as_str().unwrap_or("");
    if let Some(keys) = event["keys"].as_array() {
        let values: Vec<Value> = keys
            .iter()
            .filter_map(|k| k.as_str())
            .filter(|k| *k != "missing")
            .map(|k| {
                let mut v = json!({"key": k, "value": format!("value-of-{k}")});
                if command == "gets" {
                    v["cas_unique"] = json!(4242);
                }
                v
            })
            .collect();
        return json!([{"type": "send_memcached_values", "values": values}]);
    }
    let status = |s: &str| json!([{"type": "send_memcached_status", "status": s}]);
    match command {
        "incr" | "decr" if key == "missing" => status("NOT_FOUND"),
        "incr" => json!([{"type": "send_memcached_number",
                           "value": 10 + event["delta"].as_u64().unwrap_or(0)}]),
        "decr" => json!([{"type": "send_memcached_number",
                           "value": 10u64.saturating_sub(event["delta"].as_u64().unwrap_or(0))}]),
        "add" if key == "exists" => status("NOT_STORED"),
        "cas" if event["cas_unique"].as_u64() != Some(4242) => status("EXISTS"),
        "set" | "add" | "replace" | "append" | "prepend" | "cas" => {
            if event["value"].as_str() == Some(&format!("data-{key}"))
                && event["bytes"].as_u64() == Some(format!("data-{key}").len() as u64)
            {
                status("STORED")
            } else {
                status("NOT_STORED")
            }
        }
        _ => status("ERROR"),
    }
}

#[tokio::test]
async fn pymemcache_and_python_memcached_complete_every_verb() -> E2EResult<()> {
    require_clients();

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let record = |name: &'static str, seen: &Arc<Mutex<Vec<String>>>| {
        let seen = seen.clone();
        move |event: &Value| {
            let verb = event["command"].as_str().unwrap_or(name).to_string();
            seen.lock().unwrap().push(verb);
            answer(event)
        }
    };
    let seen_for_mock = seen.clone();
    let config = NetGetConfig::new(
        "listen on port {AVAILABLE_PORT} via memcached. Answer as a deterministic cache.",
    )
    .with_log_level("debug")
    .with_mock(move |mock| {
        let seen = seen_for_mock;
        let delete_seen = seen.clone();
        let touch_seen = seen.clone();
        let stats_seen = seen.clone();
        let version_seen = seen.clone();
        let flush_seen = seen.clone();
        mock.on_instruction_containing("via memcached")
            .respond_with_actions(json!([{
                "type": "open_server",
                "port": 0,
                "base_stack": "memcached",
                "instruction": "Answer as a deterministic cache"
            }]))
            .expect_calls(1)
            .and()
            .on_event("memcached_get")
            .respond_with_actions_from_event(record("get", &seen))
            .expect_calls(9)
            .and()
            .on_event("memcached_store")
            .respond_with_actions_from_event(record("store", &seen))
            .expect_calls(15)
            .and()
            .on_event("memcached_arithmetic")
            .respond_with_actions_from_event(record("arithmetic", &seen))
            .expect_calls(5)
            .and()
            .on_event("memcached_delete")
            .respond_with_actions_from_event(move |event| {
                delete_seen.lock().unwrap().push("delete".into());
                let status = if event["key"] == "missing" {
                    "NOT_FOUND"
                } else {
                    "DELETED"
                };
                json!([{"type": "send_memcached_status", "status": status}])
            })
            .expect_calls(3)
            .and()
            .on_event("memcached_touch")
            .respond_with_actions_from_event(move |_| {
                touch_seen.lock().unwrap().push("touch".into());
                json!([{"type": "send_memcached_status", "status": "TOUCHED"}])
            })
            .expect_calls(2)
            .and()
            .on_event("memcached_stats")
            .respond_with_actions_from_event(move |_| {
                stats_seen.lock().unwrap().push("stats".into());
                json!([{"type": "send_memcached_stats",
                        "stats": {"pid": "4242", "version": "1.6.45", "curr_items": "5"}}])
            })
            .expect_calls(2)
            .and()
            .on_event("memcached_version")
            .respond_with_actions_from_event(move |_| {
                version_seen.lock().unwrap().push("version".into());
                json!([{"type": "send_memcached_version", "version": "1.6.45"}])
            })
            .expect_calls(1)
            .and()
            .on_event("memcached_flush_all")
            .respond_with_actions_from_event(move |_| {
                flush_seen.lock().unwrap().push("flush_all".into());
                json!([{"type": "send_memcached_status", "status": "OK"}])
            })
            .expect_calls(2)
            .and()
            .on_event("memcached_unknown_command")
            .respond_with_actions(json!([{"type": "send_memcached_error", "kind": "ERROR"}]))
            .expect_calls(0)
            .and()
    });

    let server = helpers::start_netget_server(config).await?;
    let (relay, streams) = crate::helpers::recording_relay::tcp_relay(
        format!("127.0.0.1:{}", server.port).parse().unwrap(),
    )
    .await;

    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/server/memcached/python_clients.py"
    );
    let mut per_client = Vec::new();
    for client in ["pymemcache", "python-memcached"] {
        let before = seen.lock().unwrap().len();
        let out = tokio::time::timeout(
            Duration::from_secs(180),
            tokio::process::Command::new("python3")
                .arg("-I")
                .arg(script)
                .arg(relay.port().to_string())
                .arg(client)
                .output(),
        )
        .await
        .unwrap_or_else(|_| panic!("{client} did not finish within 180s"))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        println!(
            "--- {client} (exit {:?}) ---\n{stdout}\n{stderr}",
            out.status.code()
        );
        assert!(
            out.status.success() && stdout.contains("ALL OK"),
            "{client} did not accept the server's replies:\n{stdout}\n{stderr}"
        );
        let mut verbs: Vec<String> = seen.lock().unwrap()[before..].to_vec();
        verbs.sort();
        verbs.dedup();
        per_client.push((client, verbs));
    }

    for (client, verbs) in &per_client {
        for verb in [
            "add",
            "append",
            "cas",
            "decr",
            "delete",
            "flush_all",
            "get",
            "gets",
            "incr",
            "prepend",
            "replace",
            "set",
            "stats",
            "touch",
        ] {
            assert!(
                verbs.iter().any(|v| v == verb),
                "{client} never sent `{verb}`; the server saw {verbs:?}"
            );
        }
    }
    assert!(
        per_client[0].1.iter().any(|v| v == "version"),
        "pymemcache never sent `version`: {:?}",
        per_client[0].1
    );

    let sessions = crate::helpers::recording_relay::recorded(&streams);
    assert_eq!(
        sessions.len(),
        2,
        "each client holds one connection for its whole session"
    );
    for session in &sessions {
        crate::helpers::recording_relay::replay(
            crate::helpers::pcap_oracle::PcapOracle::tcp("memcached"),
            session,
        )
        .assert_clean();
    }

    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}
