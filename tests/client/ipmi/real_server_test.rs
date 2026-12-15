//! pyghmi's BMC (`pyghmi.ipmi.bmc.Bmc`, OpenStack's pure-Python IPMI stack, its own RMCP+
//! and RAKP code) as the BMC of NetGet's IPMI client, failing rather than skipping when absent.
//! The handler powers the chassis on and reads the status back; the BMC prints every power
//! operation it performs, which is the server's side of the evidence. The control empties the
//! handler's answer: the session is opened (it is the connect) and the BMC powers nothing.
//!
//! pyghmi binds IPv6 loopback: on IPv4 its internal wakeup socket addresses `::ffff:127.0.0.1`
//! on an AF_INET socket and its I/O loop dies. `::1` is still localhost.
//!
//! The Python with pyghmi 1.6.20 is named by `NETGET_IPMI_PYTHON`
//! (`python3 -m venv /tmp/ipmi-venv && /tmp/ipmi-venv/bin/pip install pyghmi==1.6.20`).
use crate::helpers::in_process::try_start_client;
use serde_json::json;
use std::{process::Stdio, time::Duration};
use tokio::io::{AsyncBufReadExt, BufReader};

const BMC: &str = r#"
import sys
import pyghmi.ipmi.bmc as bmc

class B(bmc.Bmc):
    state = 'off'
    def get_power_state(self):
        return self.state
    def power_on(self):
        self.state = 'on'
        print('POWER_ON', flush=True)
    def power_off(self):
        self.state = 'off'
        print('POWER_OFF', flush=True)

b = B({'admin': 's3cret-pass'}, port=int(sys.argv[1]), address='::1')
print('READY', flush=True)
b.listen()
"#;

struct Bmc {
    child: tokio::process::Child,
    lines: tokio::sync::mpsc::UnboundedReceiver<String>,
    port: u16,
    _dir: tempfile::TempDir,
}

async fn bmc() -> Bmc {
    let python = std::env::var("NETGET_IPMI_PYTHON").expect(
        "NETGET_IPMI_PYTHON must name a Python with pyghmi 1.6.20 (see this file's header); \
         this evidence never skips",
    );
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("bmc.py");
    std::fs::write(&script, BMC).unwrap();
    let port = std::net::UdpSocket::bind("[::1]:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut child = tokio::process::Command::new(python)
        .arg("-I")
        .arg(&script)
        .arg(port.to_string())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("the pyghmi BMC started");
    let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
    let (tx, mut lines) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok(Some(line)) = out.next_line().await {
            let _ = tx.send(line);
        }
    });
    let ready = tokio::time::timeout(Duration::from_secs(30), lines.recv())
        .await
        .expect("the BMC came up");
    assert_eq!(ready.as_deref(), Some("READY"));
    Bmc {
        child,
        lines,
        port,
        _dir: dir,
    }
}

fn params() -> serde_json::Value {
    json!({"username": "admin", "password": "s3cret-pass", "cipher_suite": 17})
}

#[tokio::test]
async fn the_client_powers_on_a_pyghmi_bmc() {
    let mut bmc = bmc().await;
    let client = try_start_client(
        "ipmi",
        &format!("[::1]:{}", bmc.port),
        vec![
            json!({"event_pattern":"ipmi_connected","handler":{"type":"static","actions":[
                {"type":"ipmi_chassis_control","operation":"power_up"},
                {"type":"ipmi_get_chassis_status"}]}}),
            json!({"event_pattern":"ipmi_response","handler":{"type":"static","actions":[]}}),
        ],
        params(),
    )
    .await
    .expect("an RMCP+ session with pyghmi");
    let line = tokio::time::timeout(Duration::from_secs(30), bmc.lines.recv())
        .await
        .expect("the BMC acted");
    assert_eq!(line.as_deref(), Some("POWER_ON"), "the BMC's own record");
    let responses = client.wait_events("ipmi_response", 2).await;
    assert_eq!(responses[0]["request"], "ipmi_chassis_control");
    assert_eq!(responses[0]["ok"], true);
    assert_eq!(responses[1]["power_on"], true, "{:?}", responses[1]);
    let _ = bmc.child.start_kill();
}

#[tokio::test]
async fn without_the_handlers_actions_the_bmc_powers_nothing() {
    let mut bmc = bmc().await;
    let client = try_start_client(
        "ipmi",
        &format!("[::1]:{}", bmc.port),
        vec![json!({"event_pattern":"*","handler":{"type":"static","actions":[]}})],
        params(),
    )
    .await
    .expect("an RMCP+ session with pyghmi");
    client.wait_events("ipmi_connected", 1).await;
    // Read the BMC's state back with a third party: ipmitool, not this client.
    let out = tokio::process::Command::new(
        crate::helpers::real_server::find_binary("ipmitool")
            .expect("ipmitool (brew install ipmitool)"),
    )
    .args([
        "-I",
        "lanplus",
        "-H",
        "::1",
        "-p",
        &bmc.port.to_string(),
        "-U",
        "admin",
        "-P",
        "s3cret-pass",
        "-C",
        "17",
        "chassis",
        "power",
        "status",
    ])
    .output()
    .await
    .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("off"), "{text}");
    assert!(bmc.lines.try_recv().is_err(), "the BMC performed something");

    // A wrong password opens no session at all.
    let refused = try_start_client(
        "ipmi",
        &format!("[::1]:{}", bmc.port),
        vec![],
        json!({"username": "admin", "password": "wrong", "cipher_suite": 17}),
    )
    .await;
    assert!(refused.is_err());
}
