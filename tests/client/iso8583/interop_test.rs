//! NetGet's ISO 8583 acquirer against pyiso8583 on the host side: pyiso8583's `default_ascii`
//! decodes what NetGet sent (a purchase and an echo test, with and without a secondary
//! bitmap) and encodes the responses NetGet raises as events.
//!
//! pyiso8583 is a codec, not an ISO 8583 host, so this is interoperability evidence, not the
//! real-server evidence a Beta client needs. It fails, never skips, without the peer:
//! `python3 tests/server/iso8583/install_peers.py ROOT` prints `NETGET_ISO8583_PYTHON`.
use super::session_test::{start, wait_events};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};

type Lines = tokio::io::Lines<BufReader<tokio::process::ChildStdout>>;

async fn next(lines: &mut Lines) -> Value {
    let line = tokio::time::timeout(Duration::from_secs(30), lines.next_line())
        .await
        .expect("the pyiso8583 host wrote a line")
        .unwrap()
        .expect("the pyiso8583 host is still running");
    serde_json::from_str::<Value>(&line).unwrap()
}

#[tokio::test]
async fn pyiso8583_decodes_what_netget_sends() {
    let python = std::env::var("NETGET_ISO8583_PYTHON").expect(
        "NETGET_ISO8583_PYTHON must name the Python from tests/server/iso8583/install_peers.py \
         (pyiso8583 4.0.1); this evidence never skips",
    );
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/server/iso8583/peer.py");
    let mut child = tokio::process::Command::new(python)
        .arg(script)
        .args(["server", "4-byte-ascii"])
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("run the pyiso8583 host");
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let port = next(&mut lines).await["port"].as_u64().unwrap();
    let rule = |pattern: &str, actions: Value| json!({"event_pattern": pattern, "handler": {"type": "static", "actions": actions}});
    let (state, id) = start(
        format!("127.0.0.1:{port}"),
        vec![
            rule(
                "iso8583_connected",
                json!([{"type":"iso8583_send","mti":"0200","fields":{"2":"4111111111111111","3":"000000","4":"000000001000","41":"TERM0001","100":"12345"}}]),
            ),
            json!({"event_pattern":"iso8583_message","handler":{"type":"script","language":"python","code":concat!(
                "import json,sys\n",
                "e=json.load(sys.stdin)['event']\n",
                "a=[{'type':'iso8583_send','mti':'0800','fields':{'70':'301'}}] if e['mti']=='0210' else [{'type':'disconnect'}]\n",
                "print(json.dumps({'actions':a}))\n"
            )}}),
        ],
        json!({"length_header": "4-byte-ascii"}),
    )
    .await;
    let first = next(&mut lines).await;
    assert_eq!(first["received"]["t"], "0200");
    assert_eq!(first["received"]["2"], "4111111111111111");
    assert_eq!(first["received"]["100"], "12345");
    assert_eq!(
        first["received"]["11"], "000001",
        "the trace number NetGet filled in"
    );
    let second = next(&mut lines).await;
    assert_eq!(second["received"]["t"], "0800");
    assert_eq!(second["received"]["70"], "301");
    assert_eq!(second["received"]["11"], "000002");
    let messages = wait_events(&state, id, "iso8583_message", 2).await;
    assert_eq!(messages[0]["mti"], "0210");
    assert_eq!(messages[0]["fields"]["39"], "51");
    assert_eq!(messages[0]["answers"], true);
    assert_eq!(messages[1]["mti"], "0810");
    assert_eq!(messages[1]["fields"]["39"], "00");
    let status = tokio::time::timeout(Duration::from_secs(30), child.wait())
        .await
        .expect("the pyiso8583 host ends when NetGet disconnects")
        .unwrap();
    assert!(status.success());
    state.remove_client(id).await;
}
