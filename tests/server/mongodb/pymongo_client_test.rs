//! pymongo — the second independent MongoDB client.
//!
//! `real_client_test.rs` drives mongosh (the Node.js driver, with `js-bson`). pymongo is
//! MongoDB's Python driver with its own C BSON codec; neither shares a line with the other or
//! with the `bson` crate the server encodes with. (The Rust `mongodb` driver in `e2e_test.rs`
//! is not counted: it is built on that same `bson` crate.)
//!
//! `tests/server/mongodb/pymongo_client.py` runs one real session: the OP_MSG `hello` handshake
//! (pymongo 4.18 no longer sends the legacy OP_QUERY one; mongosh without a server API does, in
//! `real_client_test.rs`), ping, find, insert_one, insert_many as a kind-1 document sequence,
//! update_one, delete_one, a refusal the
//! driver must surface as `OperationFailure` code 13, and an unacknowledged `w: 0` insert
//! followed by a find on the same pooled connection (`maxPoolSize=1`). The `w: 0` insert sets
//! `moreToCome`; before that bit was honoured the server closed the connection, and a server
//! that answered it anyway would be read as the reply to the find, which pymongo refuses on its
//! `responseTo`.
//!
//! The model's answers are computed from what the server decoded — a write is acknowledged only
//! when the event carries exactly the documents, filter and update the script sent — so a
//! driver's success is an assertion about the request decoder too. Every connection crosses a
//! recording relay and Wireshark's MongoDB dissector reads all of it. Fails rather than skips
//! when pymongo is absent.
//!
//! LLM calls: 1 startup + 2 finds + 1 refusal + 3 inserts + 1 update + 1 delete + ping and
//! endSessions (the catch-all).

use crate::helpers::{self, E2EResult, NetGetConfig};
use serde_json::{json, Value};
use std::time::Duration;

/// Fail — never skip — when pymongo is absent.
fn require_pymongo() {
    let ok = std::process::Command::new("python3")
        .args(["-I", "-c", "import pymongo, bson; assert bson.has_c()"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    assert!(
        ok,
        "`python3 -I -c 'import pymongo'` failed. This test drives pymongo, the MongoDB server's \
         second independent client, and skipping it would leave the rating resting on mongosh \
         alone. Install with `python3 -m pip install 'pymongo==4.*'`."
    );
}

fn refuse(why: &str) -> Value {
    json!([{"type": "error_response", "code": 2, "message": format!("BadValue: {why}")}])
}

fn names(docs: &Value) -> Vec<String> {
    docs.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|d| d["name"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn pymongo_completes_a_session_from_the_handshake_to_an_unacknowledged_write(
) -> E2EResult<()> {
    require_pymongo();

    let config = NetGetConfig::new(
        "Listen on port {AVAILABLE_PORT} via MongoDB. Serve the users collection.",
    )
    .with_log_level("debug")
    .with_mock(|mock| {
        mock.on_instruction_containing("via MongoDB")
            .respond_with_actions(json!([{
                "type": "open_server",
                "port": 0,
                "base_stack": "MongoDB",
                "instruction": "Serve the users collection"
            }]))
            .expect_calls(1)
            .and()
            .on_event("mongodb_command")
            .and_event_data_contains("command", "find")
            .and_event_data_contains("collection", "users")
            .respond_with_actions_from_event(|event| {
                if event["filter"] != json!({"age": {"$gt": 20}}) {
                    return refuse(&format!("unexpected filter {}", event["filter"]));
                }
                json!([{"type": "find_response", "documents": [
                    {"name": "Alice", "age": 30},
                    {"name": "Bob", "age": 25}
                ]}])
            })
            .expect_calls(2)
            .and()
            .on_event("mongodb_command")
            .and_event_data_contains("command", "find")
            .and_event_data_contains("collection", "secrets")
            .respond_with_actions(json!([{
                "type": "error_response",
                "code": 13,
                "message": "not authorized on testdb to execute command"
            }]))
            .expect_calls(1)
            .and()
            .on_event("mongodb_command")
            .and_event_data_contains("command", "insert")
            .and_event_data_contains("collection", "logs")
            .respond_with_actions_from_event(|event| {
                // This answer must never reach the wire: the write was sent with moreToCome.
                json!([{"type": "insert_response",
                        "inserted_count": event["document"].as_array().map_or(0, |a| a.len())}])
            })
            .expect_calls(1)
            .and()
            .on_event("mongodb_command")
            .and_event_data_contains("command", "insert")
            .respond_with_actions_from_event(|event| {
                let got = names(&event["document"]);
                let ok = got == ["Carol"] || got == ["Dan", "Eve", "Fay"];
                if !ok {
                    return refuse(&format!("unexpected documents {got:?}"));
                }
                json!([{"type": "insert_response", "inserted_count": got.len()}])
            })
            .expect_calls(2)
            .and()
            .on_event("mongodb_command")
            .and_event_data_contains("command", "update")
            .respond_with_actions_from_event(|event| {
                let u = &event["updates"][0];
                if u["q"] != json!({"name": "Carol"}) || u["u"] != json!({"$set": {"age": 42}}) {
                    return refuse(&format!("unexpected update {}", event["updates"]));
                }
                json!([{"type": "update_response", "matched_count": 1, "modified_count": 1}])
            })
            .expect_calls(1)
            .and()
            .on_event("mongodb_command")
            .and_event_data_contains("command", "delete")
            .respond_with_actions_from_event(|event| {
                if event["deletes"][0]["q"] != json!({"name": "Bob"}) {
                    return refuse(&format!("unexpected delete {}", event["deletes"]));
                }
                json!([{"type": "delete_response", "deleted_count": 1}])
            })
            .expect_calls(1)
            .and()
            // ping and endSessions: an empty cursor is this protocol's `ok: 1` with no data.
            .on_event("mongodb_command")
            .respond_with_actions(json!([{"type": "find_response", "documents": []}]))
            .expect_at_least(1)
            .and()
    });

    let server = helpers::start_netget_server(config).await?;
    let (relay, streams) = crate::helpers::recording_relay::tcp_relay(
        format!("127.0.0.1:{}", server.port).parse().unwrap(),
    )
    .await;

    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/server/mongodb/pymongo_client.py"
    );
    let out = tokio::time::timeout(
        Duration::from_secs(180),
        tokio::process::Command::new("python3")
            .arg("-I")
            .arg(script)
            .arg(relay.port().to_string())
            .output(),
    )
    .await
    .expect("pymongo did not finish within 180s")?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    println!(
        "--- pymongo (exit {:?}) ---\n{stdout}\n{stderr}",
        out.status.code()
    );
    assert!(
        out.status.success() && stdout.contains("ALL OK"),
        "pymongo did not accept the server's replies:\n{stdout}\n{stderr}"
    );

    let sessions = crate::helpers::recording_relay::recorded(&streams);
    for session in &sessions {
        crate::helpers::recording_relay::replay(
            crate::helpers::pcap_oracle::PcapOracle::tcp("mongodb"),
            session,
        )
        .assert_clean();
    }

    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}
