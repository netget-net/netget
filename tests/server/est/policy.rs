//! The CA policy the EST suites run under, as a script handler, and a server started with the
//! test CA from `tests/helpers/pki.rs`.
use crate::helpers::pki::*;
use netget::state::{app_state::AppState, ServerId};
use serde_json::{json, Value};
use std::net::SocketAddr;

const POLICY: &str = r#"import json,sys
e=json.load(sys.stdin)['event']
def out(a): print(json.dumps({'actions':[a]})); sys.exit()
names=[s['value'] for s in e['sans']]
if e['operation']=='simplereenroll': out({'type':'est_issue','validity_days':30})
if e.get('username')!='device' or e.get('password')!='s3cret':
    out({'type':'est_reject','reason':'unauthorized','text':'log in as the device'})
if any(n.endswith('.hold.test') for n in names): out({'type':'est_retry','retry_after_secs':7})
if all(n.endswith('.devices.test') for n in names): out({'type':'est_issue'})
out({'type':'est_reject','reason':'forbidden','text':'names under .devices.test only'})
"#;

/// Reenrollment is issued (Rust has checked the certificate); enrollment needs `device` /
/// `s3cret`, names under `.hold.test` are deferred 7 seconds, and only `.devices.test` names
/// are issued.
pub(crate) fn policy() -> Vec<Value> {
    vec![
        json!({"event_pattern": "*", "handler": {"type": "script", "language": "python", "code": POLICY}}),
    ]
}

pub(crate) struct Fixture {
    pub(crate) _dir: tempfile::TempDir,
    pub(crate) ca: Ca,
    pub(crate) ca_pem: String,
    pub(crate) sid: ServerId,
    pub(crate) addr: SocketAddr,
}

/// An EST server whose CA is the test CA, so the TLS certificate it issues itself for
/// 127.0.0.1 is trusted by anything that trusts `ca.pem`.
pub(crate) async fn est_server(
    state: &AppState,
    instruction: &str,
    handlers: Vec<Value>,
    mut params: Value,
) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new(dir.path(), "NetGet EST test CA");
    params["ca_cert_path"] = json!(ca.path("ca.pem"));
    params["ca_key_path"] = json!(ca.write_key());
    let (sid, addr) = server_in(state, "est", instruction, handlers, params).await;
    Fixture {
        ca_pem: std::fs::read_to_string(ca.path("ca.pem")).unwrap(),
        ca,
        sid,
        addr,
        _dir: dir,
    }
}
