//! The NTS client against NetGet's NTS server, for the paths chrony cannot be made to take:
//! an NTS NAK (the client drops its cookies and says so), a key establishment the server
//! refuses (the connect fails), and the handler's rekey after the NAK.
use crate::helpers::in_process::{start_server, try_start_client, InProcessServer};
use serde_json::{json, Value};

struct Pki {
    _dir: tempfile::TempDir,
    cert: String,
    key: String,
}

fn pki() -> Pki {
    let dir = tempfile::tempdir().unwrap();
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, certified.cert.pem()).unwrap();
    std::fs::write(&key, certified.signing_key.serialize_pem()).unwrap();
    Pki {
        cert: cert.display().to_string(),
        key: key.display().to_string(),
        _dir: dir,
    }
}

async fn server(pki: &Pki, handlers: Vec<Value>) -> InProcessServer {
    start_server(
        "nts",
        handlers,
        json!({"cert_path": pki.cert, "key_path": pki.key}),
    )
    .await
}

fn accept() -> Value {
    json!({"event_pattern":"nts_ke_request","handler":{"type":"static","actions":[{"type":"nts_ke_accept","cookies":4}]}})
}

#[tokio::test]
async fn an_nts_nak_empties_the_cookies_and_the_handler_rekeys() {
    let pki = pki();
    let server = server(
        &pki,
        vec![
            accept(),
            json!({"event_pattern":"nts_ntp_request","handler":{"type":"static","actions":[{"type":"nts_nak"}]}}),
        ],
    )
    .await;
    // Query on the first establishment only; rekey on the NAK; stop after the rekey.
    let client = try_start_client(
        "nts",
        &server.addr.to_string(),
        vec![
            json!({"event_pattern":"nts_established","handler":{"type":"script","language":"python",
                "code":"import json,sys\ni=json.load(sys.stdin)\nfirst='queried' not in i.get('client',{}).get('memory','')\nprint(json.dumps({'actions':[{'type':'set_memory','value':'queried'},{'type':'nts_query'}] if first else []}))"}}),
            json!({"event_pattern":"nts_time","handler":{"type":"script","language":"python",
                "code":"import json,sys\ne=json.load(sys.stdin)['event']\nprint(json.dumps({'actions':[{'type':'nts_rekey'}] if e['result']=='nts_nak' else []}))"}}),
        ],
        json!({"ca_cert_path": pki.cert, "server_name": "localhost"}),
    )
    .await
    .expect("connect");
    let time = client.wait_events("nts_time", 1).await;
    assert_eq!(time[0]["result"], "nts_nak");
    assert_eq!(time[0]["ok"], false);
    assert_eq!(time[0]["cookies"], 0, "the NAK cost every cookie");
    let established = client.wait_events("nts_established", 2).await;
    assert_eq!(
        established[1]["cookies"], 4,
        "the rekey brought new cookies"
    );
    assert_eq!(server.events("nts_ke_request").await.len(), 2);
}

#[tokio::test]
async fn a_refused_key_establishment_fails_the_connect() {
    let pki = pki();
    let server = server(
        &pki,
        vec![json!({"event_pattern":"nts_ke_request","handler":{"type":"static","actions":[{"type":"nts_ke_reject"}]}})],
    )
    .await;
    let refused = try_start_client(
        "nts",
        &server.addr.to_string(),
        vec![],
        json!({"ca_cert_path": pki.cert, "server_name": "localhost"}),
    )
    .await;
    assert!(refused.is_err(), "the connect succeeded after a refusal");
    // The control: the same client against an accepting server connects.
    let server = server_accepting(&pki).await;
    try_start_client(
        "nts",
        &server.addr.to_string(),
        vec![json!({"event_pattern":"*","handler":{"type":"static","actions":[]}})],
        json!({"ca_cert_path": pki.cert, "server_name": "localhost"}),
    )
    .await
    .expect("connect to an accepting server");
}

async fn server_accepting(pki: &Pki) -> InProcessServer {
    server(pki, vec![accept()]).await
}
