//! NetGet's SCEP client against NetGet's own SCEP server, for what micromdm's scepserver does
//! not implement (CertPoll, GetCert): a request left pending and polled, a certificate fetched
//! by serial number and an unknown one refused; the generated key handed to the caller with the
//! poll that collects the certificate, not with the pending answer. Not evidence for a rating — both ends are
//! NetGet's message code — but the client's handling of those answers.
use crate::helpers::pki::*;
use netget::state::{client_handles::ClientSendOutcome, AccessLogOwner};
use serde_json::{json, Value};
use std::time::Duration;

const POLICY: &str = r#"import json,os,sys
e=json.load(sys.stdin)['event']
def out(a): print(json.dumps({'actions':[a]})); sys.exit()
if 'serial' in e and 'message_type' not in e:
    path=os.path.join(ISSUED,e['serial']+'.pem')
    if os.path.exists(path): out({'type':'scep_send_certificate','cert_path':path})
    out({'type':'scep_reject','fail_info':'badCertId','text':'no such certificate'})
if e['message_type']=='CertPoll': out({'type':'scep_issue','validity_days':7})
if 'hold' in e['subject']: out({'type':'scep_pending'})
out({'type':'scep_issue','validity_days':20})
"#;

fn quiet() -> Vec<Value> {
    ["scep_connected", "scep_response"]
        .iter()
        .map(|e| json!({"event_pattern": e, "handler": {"type": "static", "actions": []}}))
        .collect()
}

/// The report an injected action returns to its caller.
fn sent(outcome: ClientSendOutcome) -> Value {
    match outcome {
        ClientSendOutcome::Probed { report, .. } => report,
        other => panic!("{other:?}"),
    }
}

fn days(e: &Value) -> i64 {
    let at = |k: &str| {
        chrono::DateTime::parse_from_rfc3339(e["certificate"][k].as_str().unwrap()).unwrap()
    };
    (at("not_after") - at("not_before")).num_days()
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_polled_and_fetched() {
    let dir = tempfile::tempdir().unwrap();
    let issued = dir.path().join("issued");
    std::fs::create_dir(&issued).unwrap();
    let code = POLICY.replace("ISSUED", &format!("{:?}", issued.display().to_string()));
    let state = state();
    let (sid, addr) = server_in(
        &state,
        "scep",
        "",
        vec![json!({"event_pattern": "*", "handler": {"type": "script", "language": "python", "code": code}})],
        json!({}),
    )
    .await;
    let cid = client_in(&state, "scep", addr.to_string(), "", quiet(), json!({}))
        .await
        .unwrap();
    let owner = AccessLogOwner::Client(cid.as_u32());
    let send = |a: Value| state.send_to_client(cid, a, Duration::from_secs(60));

    let held = sent(
        send(json!({"type": "scep_enroll", "subject": "CN=hold-1", "cipher": "des-ede3-cbc"}))
            .await
            .unwrap(),
    );
    assert!(held["private_key_pem"].is_null(), "{held}");
    let pending = logs(&state, owner, "scep_response", 1).await[0]
        .request
        .clone();
    assert_eq!(pending["status"], "pending", "{pending}");
    // Without ca_cert_path the CA is only what GetCACert said: signed by it, not trusted.
    assert_eq!(
        (
            pending["signature"].as_str(),
            pending["ca_trusted"].as_bool()
        ),
        (Some("valid"), Some(false)),
        "{pending}"
    );
    let id = pending["transaction_id"].as_str().unwrap().to_owned();

    let collected = sent(
        send(json!({"type": "scep_poll", "transaction_id": id}))
            .await
            .unwrap(),
    );
    assert!(
        collected["private_key_pem"]
            .as_str()
            .is_some_and(|k| k.contains("BEGIN PRIVATE KEY")),
        "{collected}"
    );
    let polled = logs(&state, owner, "scep_response", 2).await[1]
        .request
        .clone();
    assert_eq!(
        (polled["operation"].as_str(), polled["status"].as_str()),
        (Some("CertPoll"), Some("success")),
        "{polled}"
    );
    assert_eq!(days(&polled), 7);
    assert_eq!(polled["content_cipher"], "aes256-cbc");
    // The transaction is settled: polling it again is refused before anything is sent.
    match send(json!({"type": "scep_poll", "transaction_id": id}))
        .await
        .unwrap()
    {
        ClientSendOutcome::Rejected { error } => {
            assert!(error.contains("no pending request"), "{error}")
        }
        other => panic!("{other:?}"),
    }

    sent(
        send(json!({"type": "scep_enroll", "subject": "CN=fetch-1"}))
            .await
            .unwrap(),
    );
    let enrolled = logs(&state, owner, "scep_response", 3).await[2]
        .request
        .clone();
    assert_eq!(enrolled["status"], "success", "{enrolled}");
    assert_eq!(days(&enrolled), 20);
    let serial = enrolled["certificate"]["serial"]
        .as_str()
        .unwrap()
        .to_owned();
    std::fs::write(
        issued.join(format!("{serial}.pem")),
        enrolled["certificate"]["pem"].as_str().unwrap(),
    )
    .unwrap();

    sent(
        send(json!({"type": "scep_get_cert", "serial": serial}))
            .await
            .unwrap(),
    );
    sent(
        send(json!({"type": "scep_get_cert", "serial": "0badc0de"}))
            .await
            .unwrap(),
    );
    let r = logs(&state, owner, "scep_response", 5).await;
    let fetched = &r[3].request;
    assert_eq!(
        (fetched["operation"].as_str(), fetched["status"].as_str()),
        (Some("GetCert"), Some("success")),
        "{fetched}"
    );
    assert_eq!(fetched["certificate"]["serial"], json!(serial));
    let unknown = &r[4].request;
    assert_eq!(
        (
            unknown["status"].as_str(),
            unknown["fail_info"].as_str(),
            unknown["fail_info_text"].as_str()
        ),
        (
            Some("failure"),
            Some("badCertId"),
            Some("no such certificate")
        ),
        "{unknown}"
    );
    state.remove_client(cid).await;
    state.remove_server(sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_without_a_target_is_refused() {
    let state = state();
    let refused = client_in(&state, "scep", String::new(), "", quiet(), json!({})).await;
    assert!(
        refused.is_err(),
        "a SCEP client with no server address must not start"
    );
}
