//! MySQL Connector/Python, in its pure-Python mode, against NetGet's MySQL server — the client
//! that covers the verbs the `mysql` CLI never sends.
//!
//! The CLI drives the handshake, COM_QUERY and COM_QUIT (`real_client_test.rs`); `mysql_async`
//! drives those and the prepared-statement commands. Without this test the prepared-statement
//! commands rest on `mysql_async` alone, and no third-party client sends COM_INIT_DB or COM_PING
//! at all. Connector/Python's `use_pure=True` protocol code is Oracle's own Python, sharing
//! nothing with `mysql_common` (mysql_async's codec) or `opensrv-mysql` (the server's).
//!
//! The commands are counted from the bytes that crossed the relay, not assumed from the script,
//! and Wireshark's `mysql` dissector reads the whole session: greeting, caching_sha2 fast-auth
//! (`AuthMoreData 01 03`), text and binary result sets, the ERR packet, OK packets.
//!
//! Hard-fails when `mysql.connector` is missing. No model: the LLM endpoint is a dead port and a
//! script answers every query.

use std::collections::BTreeSet;
use std::time::Duration;

use netget::cli::management::ServerForm;
use netget::state::app_state::AppState;
use tokio::sync::mpsc;

const SCRIPT: &str = r#"import json, sys
data = json.load(sys.stdin)
ev = data["event"]
q = str(ev.get("query", ""))
params = ev.get("params")
emails = {1: "alice@example.com", 2: "bob@example.com"}
if "missing_table" in q:
    actions = [{"type": "mysql_error_response", "error_code": 1146,
                "message": "Table 'netget.missing_table' doesn't exist"}]
elif "FROM users" in q and params:
    user_id = int(params[0]["value"])
    actions = [{"type": "mysql_query_response",
                "columns": [{"name": "email", "type": "VARCHAR"}],
                "rows": [[emails.get(user_id, "nobody")]]}]
elif "FROM users" in q:
    actions = [{"type": "mysql_query_response",
                "columns": [{"name": "id", "type": "INT"}, {"name": "email", "type": "VARCHAR"}],
                "rows": [[1, emails[1]], [2, emails[2]]]}]
elif q.lstrip().upper().startswith("SELECT"):
    actions = [{"type": "mysql_query_response",
                "columns": [{"name": "v", "type": "VARCHAR"}], "rows": [["netget"]]}]
else:
    actions = [{"type": "mysql_ok_response", "affected_rows": 0}]
print(json.dumps({"actions": actions}))"#;

async fn start_server() -> (AppState, u16) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    state
        .set_llm_client(netget::llm::OllamaClient::new(
            "http://127.0.0.1:1".to_string(),
        ))
        .await;
    let (tx, _rx) = mpsc::unbounded_channel();
    let server_id = ServerForm {
        protocol: "mysql".to_string(),
        port: Some(0),
        instruction: Some(String::new()),
        event_handlers: Some(vec![serde_json::json!({
            "event_pattern": "mysql_query",
            "handler": {"type": "script", "language": "python", "code": SCRIPT}
        })]),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .expect("create mysql server");
    for _ in 0..300 {
        if let Some(s) = state.get_server(server_id).await {
            if let Some(addr) = s.local_addr {
                return (state, addr.port());
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("MySQL server never bound a port");
}

/// The command byte of every packet the client opened an exchange with (sequence id 0).
fn commands_sent(to_server: &[u8]) -> BTreeSet<u8> {
    let mut out = BTreeSet::new();
    let mut rest = to_server;
    while rest.len() >= 4 {
        let len = rest[0] as usize | (rest[1] as usize) << 8 | (rest[2] as usize) << 16;
        let seq = rest[3];
        if rest.len() < 4 + len {
            break;
        }
        if seq == 0 && len > 0 {
            out.insert(rest[4]);
        }
        rest = &rest[4 + len..];
    }
    out
}

#[tokio::test]
async fn connector_python_completes_queries_prepared_statements_init_db_and_ping() {
    let probe = std::process::Command::new("python3")
        .args(["-c", "import mysql.connector"])
        .output()
        .expect("run python3");
    assert!(
        probe.status.success(),
        "`python3 -c 'import mysql.connector'` failed. This test is the second independent \
         client for the MySQL server's prepared-statement, COM_INIT_DB and COM_PING verbs, so it \
         FAILS rather than skips. Install it with `python3 -m pip install \
         'mysql-connector-python==9.*'`. stderr: {}",
        String::from_utf8_lossy(&probe.stderr)
    );

    let (_state, port) = start_server().await;
    let (relay, streams) =
        crate::helpers::recording_relay::tcp_relay(format!("127.0.0.1:{port}").parse().unwrap())
            .await;

    let out = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/server/mysql/connector_client.py"
            ))
            .arg(relay.port().to_string())
            .output(),
    )
    .await
    .expect("the Connector/Python client did not finish within 120s")
    .expect("run the Connector/Python client");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    println!(
        "--- connector (exit {:?}) ---\n{stdout}\n{stderr}",
        out.status
    );
    assert!(
        out.status.success(),
        "the client failed:\n{stdout}\n{stderr}"
    );
    let got: serde_json::Value =
        serde_json::from_str(stdout.lines().last().unwrap_or("")).expect("client's JSON line");

    assert_eq!(got["pure"], true, "Connector/Python used its C extension");
    assert_eq!(got["columns"], serde_json::json!(["id", "email"]));
    assert_eq!(
        got["rows"],
        serde_json::json!([[1, "alice@example.com"], [2, "bob@example.com"]])
    );
    assert_eq!(
        got["error"],
        serde_json::json!([1146, "42S02", "Table 'netget.missing_table' doesn't exist"])
    );
    // The handler picked the row by the bound value, so these prove the parameters arrived.
    assert_eq!(
        got["prepared_first"],
        serde_json::json!([["bob@example.com"]])
    );
    assert_eq!(
        got["prepared_second"],
        serde_json::json!([["alice@example.com"]])
    );
    assert_eq!(got["ping"], true);

    let sessions = crate::helpers::recording_relay::recorded(&streams);
    assert_eq!(sessions.len(), 1, "expected one session through the relay");
    let to_server: Vec<u8> = sessions[0]
        .iter()
        .filter(|c| c.0)
        .flat_map(|c| c.1.clone())
        .collect();
    let commands = commands_sent(&to_server);
    println!("commands sent: {commands:02x?}");
    for (byte, name) in [
        (0x01, "COM_QUIT"),
        (0x02, "COM_INIT_DB"),
        (0x03, "COM_QUERY"),
        (0x0e, "COM_PING"),
        (0x16, "COM_STMT_PREPARE"),
        (0x17, "COM_STMT_EXECUTE"),
        (0x19, "COM_STMT_CLOSE"),
    ] {
        assert!(
            commands.contains(&byte),
            "Connector/Python never sent {name}; sent {commands:02x?}"
        );
    }

    crate::helpers::recording_relay::replay(
        crate::helpers::pcap_oracle::PcapOracle::tcp("mysql"),
        &sessions[0],
    )
    .assert_clean();
}
