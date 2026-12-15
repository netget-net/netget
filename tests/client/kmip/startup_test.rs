//! What the KMIP client refuses before anything is sent, and its Username and Password
//! credential: checked on the wire by NetGet's own KMIP server (which compares the password),
//! never shown in an event, a status line or a startup error. No third-party peer: this is
//! about the client's own handling, not evidence for its rating.
use crate::helpers::pki::*;
use netget::state::AccessLogOwner;
use serde_json::{json, Value};
use std::time::Duration;

const SECRET: &str = "kmip-client-secret-91d2";

fn quiet() -> Vec<Value> {
    ["kmip_connected", "kmip_response"]
        .iter()
        .map(|e| json!({"event_pattern": e, "handler": {"type": "static", "actions": []}}))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn no_target_and_bad_parameters_are_refused_and_mask_the_password() {
    let state = state();
    let error = client_in(&state, "kmip", String::new(), "", quiet(), json!({}))
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("needs the server's address"),
        "{error:#}"
    );
    let error = client_in(
        &state,
        "kmip",
        "127.0.0.1:1".into(),
        "",
        quiet(),
        json!({"kmip_version": "3.0"}),
    )
    .await
    .unwrap_err();
    assert!(format!("{error:#}").contains("kmip_version"), "{error:#}");
    let error = client_in(
        &state,
        "kmip",
        "127.0.0.1:1".into(),
        "",
        quiet(),
        json!({"password": SECRET, "no_such_parameter": 1}),
    )
    .await
    .unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("no_such_parameter"), "{error}");
    assert!(
        !error.contains(SECRET),
        "the password in a startup error: {error}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_credential_reaches_the_server_and_nothing_else() {
    let state = state();
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new(dir.path(), "NetGet KMIP credential test CA");
    let (cert, key) = ca.tls_pair("server", true);
    // NetGet's server answers every Create with a fixed identifier, and refuses a request whose
    // password is not SECRET before the handler is asked.
    let handlers = vec![
        json!({"event_pattern": "kmip_create", "handler": {"type": "static",
        "actions": [{"type": "kmip_created", "unique_identifier": "cred-1"}]}}),
    ];
    let (sid, addr) = server_in(
        &state,
        "kmip",
        "",
        handlers,
        json!({"tls_cert_path": cert, "tls_key_path": key, "username": "agent", "password": SECRET}),
    )
    .await;
    let mut ids = Vec::new();
    let mut lines = Vec::new();
    for password in [SECRET, "wrong"] {
        let (cid, mut rx) = client_with_status(
            &state,
            "kmip",
            addr.to_string(),
            "",
            quiet(),
            json!({"ca_file": ca.path("ca.pem"), "username": "agent", "password": password, "kmip_version": "2.0"}),
        )
        .await
        .unwrap();
        let outcome = state
            .send_to_client(
                cid,
                json!({"type": "kmip_create", "name": "x"}),
                Duration::from_secs(30),
            )
            .await
            .unwrap();
        assert!(
            matches!(
                outcome,
                netget::state::client_handles::ClientSendOutcome::Sent { .. }
            ),
            "{outcome:?}"
        );
        let r = logs(
            &state,
            AccessLogOwner::Client(cid.as_u32()),
            "kmip_response",
            1,
        )
        .await;
        ids.push((cid, r[0].request.clone()));
        state.remove_client(cid).await;
        while let Ok(line) = rx.try_recv() {
            lines.push(line);
        }
    }
    assert_eq!(
        (
            ids[0].1["status"].as_str(),
            ids[0].1["unique_identifier"].as_str()
        ),
        (Some("success"), Some("cred-1")),
        "{}",
        ids[0].1
    );
    assert_eq!(
        (ids[1].1["status"].as_str(), ids[1].1["reason"].as_str()),
        (
            Some("operation_failed"),
            Some("authentication_not_successful")
        ),
        "{}",
        ids[1].1
    );
    for (cid, _) in &ids {
        for entry in state
            .list_access_logs_for(Some(AccessLogOwner::Client(cid.as_u32())), None)
            .await
        {
            let shown = serde_json::to_string(&entry).unwrap();
            assert!(!shown.contains(SECRET), "the password in an event: {shown}");
        }
    }
    for entry in state
        .list_access_logs_for(Some(AccessLogOwner::Server(sid.as_u32())), None)
        .await
    {
        let shown = serde_json::to_string(&entry).unwrap();
        assert!(
            !shown.contains(SECRET),
            "the password in a server event: {shown}"
        );
    }
    assert!(!lines.is_empty(), "the client printed nothing");
    assert!(
        !lines.iter().any(|l| l.contains(SECRET)),
        "the password in NetGet's output: {lines:?}"
    );
    state.remove_server(sid).await;
}
