//! PyKMIP's client, unchanged, against NetGet's KMIP server under the policy in `fixture.rs`.
//! Fails, never skips.
//!
//! | Client | Drives | Checks |
//! |---|---|---|
//! | PyKMIP 0.10.0 `ProxyKmipClient` (Python, independent; `install_peers.py`) | Create, Get, Locate by name and with Maximum Items, Destroy, a Get of an unknown key and a refused Create, over KMIP 1.2 and 2.0 | the identifier, key bytes, algorithm and length PyKMIP decoded, the identifiers it located, the failures it raised with their reasons and messages |
//! | PyKMIP 0.10.0 `KMIPProxy` | Discover Versions and Query | the versions, operations, object types and vendor PyKMIP decoded |
//! | the same, with a Username and Password credential | Create with the right and a wrong password | Authentication Not Successful; the password in no event and no status line |
use super::fixture::*;
use crate::helpers::pki::*;
use netget::state::AccessLogOwner;
use serde_json::{json, Value};
use tokio::sync::mpsc;

fn python() -> String {
    std::env::var("NETGET_PYKMIP_PYTHON").unwrap_or_else(|_| {
        panic!("NETGET_PYKMIP_PYTHON must be set from tests/server/kmip/install_peers.py (PyKMIP 0.10.0); this evidence never skips")
    })
}

/// PyKMIP's client run through `pykmip_client.py`; its JSON report.
async fn pykmip_client(f: &Fixture, version: &str, mode: &str, credential: &[&str]) -> Value {
    let mut args = s(&[
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/server/kmip/pykmip_client.py"
        ),
        &f.addr.port().to_string(),
        &f.ca.dir.display().to_string(),
        version,
        mode,
    ]);
    args.extend(s(credential));
    let (ok, out) = run_command(tokio::process::Command::new(python()), &args, None).await;
    assert!(ok, "PyKMIP's client failed:\n{out}");
    let line = out
        .lines()
        .rev()
        .find(|l| l.starts_with('{'))
        .unwrap_or_else(|| panic!("no report from PyKMIP:\n{out}"));
    serde_json::from_str(line).unwrap()
}

async fn full_session(version: &str) {
    let state = state();
    let f = kmip_server(
        &state,
        "",
        policy(),
        json!({"vendor_identification": "NetGet test vendor"}),
    )
    .await;
    let r = pykmip_client(&f, version, "full", &[]).await;
    assert_eq!(r["uid"], "uid-alpha", "{r}");
    assert_eq!(r["key"], sha256_hex("uid-alpha"), "{r}");
    assert_eq!(
        (r["key_algorithm"].as_str(), r["key_length"].as_u64()),
        (Some("AES"), Some(256)),
        "{r}"
    );
    assert_eq!(r["located"], json!(["uid-alpha"]), "{r}");
    assert_eq!(
        r["located_all"],
        json!(["uid-a", "uid-b"]),
        "Maximum Items 2 of three: {r}"
    );
    assert_eq!(r["destroyed"], true);
    assert_eq!(
        r["missing"],
        json!({"status": "OPERATION_FAILED", "reason": "ITEM_NOT_FOUND", "message": "no such key"}),
        "{r}"
    );
    assert_eq!(
        r["denied"],
        json!({"status": "OPERATION_FAILED", "reason": "PERMISSION_DENIED", "message": "names starting deny are refused"}),
        "{r}"
    );
    assert_eq!(
        r["versions"],
        json!(["2.1", "2.0", "1.4", "1.3", "1.2", "1.1", "1.0"]),
        "{r}"
    );
    assert_eq!(r["query_status"], "SUCCESS", "{r}");
    assert_eq!(
        r["operations"],
        json!([
            "CREATE",
            "DESTROY",
            "DISCOVER_VERSIONS",
            "GET",
            "LOCATE",
            "QUERY"
        ]),
        "{r}"
    );
    assert_eq!(r["object_types"], json!(["SYMMETRIC_KEY"]), "{r}");
    assert_eq!(r["vendor"], "NetGet test vendor", "{r}");

    // What the handler was shown, in the form the version writes it.
    let owner = AccessLogOwner::Server(f.sid.as_u32());
    let created = &logs(&state, owner, "kmip_create", 2).await[0].request;
    assert_eq!(
        (
            created["version"].as_str(),
            created["algorithm"].as_str(),
            created["length"].as_u64(),
            created["object_type"].as_str(),
        ),
        (Some(version), Some("AES"), Some(256), Some("symmetric_key")),
        "{created}"
    );
    assert_eq!(created["names"], json!(["alpha"]), "{created}");
    assert_eq!(
        created["usage_mask"],
        json!(["encrypt", "decrypt"]),
        "{created}"
    );
    assert!(
        created["client_certificate"]
            .as_str()
            .is_some_and(|c| c.contains("CN=client")),
        "{created}"
    );
    let located = logs(&state, owner, "kmip_locate", 2).await;
    assert_eq!(located[0].request["names"], json!(["alpha"]));
    assert_eq!(located[1].request["maximum_items"], 2);
    state.remove_server(f.sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pykmip_client_full_session_over_kmip_1_2() {
    full_session("1.2").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pykmip_client_full_session_over_kmip_2_0() {
    full_session("2.0").await;
}

const SECRET: &str = "kmip-password-6c1f0e";

/// A required Username and Password credential: PyKMIP with the password is served, with a
/// wrong one refused before the handler is asked, and the password appears in no event, no
/// status line and no startup error.
#[tokio::test(flavor = "multi_thread")]
async fn username_password_credential_is_checked_and_never_shown() {
    let state = state();
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new(dir.path(), "NetGet KMIP test CA");
    let (cert, key) = ca.tls_pair("server", true);
    ca.tls_pair("client", false);
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let sid = netget::cli::management::ServerForm {
        protocol: "kmip".into(),
        host: Some("127.0.0.1".into()),
        port: Some(0),
        instruction: Some(String::new()),
        event_handlers: Some(policy()),
        startup_params: Some(json!({
            "tls_cert_path": cert, "tls_key_path": key, "client_ca_path": ca.path("ca.pem"),
            "username": "agent", "password": SECRET,
        })),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .unwrap();
    let addr = loop {
        if let Some(a) = state.get_server(sid).await.and_then(|s| s.local_addr) {
            break a;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    };
    let f = Fixture {
        _dir: dir,
        ca,
        sid,
        addr,
    };
    let served = pykmip_client(&f, "1.4", "create", &["agent", SECRET]).await;
    assert_eq!(served["uid"], "uid-authenticated", "{served}");
    let refused = pykmip_client(&f, "1.4", "create", &["agent", "wrong"]).await;
    assert_eq!(
        refused["create"]["reason"], "AUTHENTICATION_NOT_SUCCESSFUL",
        "{refused}"
    );
    let anonymous = pykmip_client(&f, "1.4", "create", &[]).await;
    assert_eq!(
        anonymous["create"]["reason"], "AUTHENTICATION_NOT_SUCCESSFUL",
        "{anonymous}"
    );

    let owner = AccessLogOwner::Server(sid.as_u32());
    let events = logs(&state, owner, "kmip_create", 1).await;
    assert_eq!(
        events.len(),
        1,
        "only the authenticated Create reached the handler"
    );
    assert_eq!(events[0].request["username"], "agent");
    for entry in state.list_access_logs_for(Some(owner), None).await {
        let shown = serde_json::to_string(&entry).unwrap();
        assert!(
            !shown.contains(SECRET),
            "the password reached an event: {shown}"
        );
    }
    state.remove_server(sid).await;
    let mut lines = Vec::new();
    while let Ok(line) = rx.try_recv() {
        lines.push(line);
    }
    assert!(
        lines
            .iter()
            .any(|l| l.contains("decision=fail_closed_unauthenticated")),
        "the refusals are logged: {lines:?}"
    );
    assert!(
        !lines.iter().any(|l| l.contains(SECRET)),
        "the password appears in NetGet's output: {lines:?}"
    );

    // A startup error names the parameters, and masks the password among them.
    let (tx, _rx) = mpsc::unbounded_channel::<String>();
    let error = netget::cli::management::ServerForm {
        protocol: "kmip".into(),
        host: Some("127.0.0.1".into()),
        port: Some(0),
        instruction: Some(String::new()),
        startup_params: Some(json!({"password": SECRET, "no_such_parameter": 1})),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("no_such_parameter"), "{error}");
    assert!(
        !error.contains(SECRET),
        "the password appears in a startup error: {error}"
    );
}
