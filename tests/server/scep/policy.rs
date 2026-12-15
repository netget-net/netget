//! The CA policy the SCEP suites run under, as a script handler, and a server started with it.
use crate::helpers::pki::*;
use netget::state::{app_state::AppState, ServerId};
use serde_json::{json, Value};
use std::net::SocketAddr;

const POLICY: &str = r#"import json,os,sys
e=json.load(sys.stdin)['event']
def out(a): print(json.dumps({'actions':[a]})); sys.exit()
if 'serial' in e and 'message_type' not in e:
    path=os.path.join(ISSUED,e['serial']+'.pem')
    if e['issuer_is_this_ca'] and os.path.exists(path): out({'type':'scep_send_certificate','cert_path':path})
    out({'type':'scep_reject','fail_info':'badCertId','text':'no such certificate'})
if e['message_type']=='RenewalReq': out({'type':'scep_issue','validity_days':30})
if e['message_type']=='CertPoll': out({'type':'scep_issue','validity_days':7})
if e.get('challenge_password')!='s3cret':
    out({'type':'scep_reject','fail_info':'badRequest','text':'wrong challenge password'})
if 'hold' in e['subject']: out({'type':'scep_pending'})
names=[s['value'] for s in e['sans']]
if all(n.endswith('.devices.test') for n in names): out({'type':'scep_issue'})
out({'type':'scep_reject','fail_info':'badRequest','text':'names under .devices.test only'})
"#;

/// GetCert answers with `<issued>/<serial>.pem` when the test put the certificate there;
/// RenewalReq is issued for 30 days and a polled request for 7; enrollment needs the challenge
/// password `s3cret`, subjects containing `hold` are left pending, and only `.devices.test`
/// names are issued.
pub(crate) fn policy(issued: &std::path::Path) -> Vec<Value> {
    let code = POLICY.replace("ISSUED", &format!("{:?}", issued.display().to_string()));
    vec![
        json!({"event_pattern": "*", "handler": {"type": "script", "language": "python", "code": code}}),
    ]
}

pub(crate) struct Fixture {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) sid: ServerId,
    pub(crate) addr: SocketAddr,
}

impl Fixture {
    pub(crate) fn path(&self, name: &str) -> String {
        self.dir.path().join(name).display().to_string()
    }
    pub(crate) fn issued(&self) -> std::path::PathBuf {
        self.dir.path().join("issued")
    }
    pub(crate) fn url(&self) -> String {
        format!(
            "http://127.0.0.1:{}/cgi-bin/pkiclient.exe",
            self.addr.port()
        )
    }
}

/// A SCEP server under the policy (its RSA CA generated at startup) with `params`.
pub(crate) async fn scep_server(state: &AppState, params: Value) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("issued")).unwrap();
    let handlers = policy(&dir.path().join("issued"));
    let (sid, addr) = server_in(state, "scep", "", handlers, params).await;
    Fixture { dir, sid, addr }
}
