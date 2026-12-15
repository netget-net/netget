//! chrony as the NTS server of NetGet's client, failing rather than skipping when absent.
//! chronyd runs unprivileged (`-U -x`: no clock control) as an NTS-KE server with its NTP on a
//! port of its own, so the client has to follow chrony's NTPv4 port negotiation record. The
//! handler asks for the time once; chrony's own counters (`chronyc serverstats` over its
//! command socket) confirm a key establishment and an authenticated NTP request from the
//! server's side. The control empties the handler's answer: the key establishment still
//! happens (it is the connect), but chrony counts no authenticated request.
//!
//! `brew install chrony` / `apt-get install chrony`.
use crate::helpers::in_process::try_start_client;
use serde_json::json;
use std::{net::TcpListener, path::Path, time::Duration};

struct Chrony {
    _child: tokio::process::Child,
    dir: tempfile::TempDir,
    ke_port: u16,
    cert: String,
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn binary(name: &str) -> std::path::PathBuf {
    crate::helpers::real_server::find_binary(name).unwrap_or_else(|| {
        panic!(
            "{name} is required for this test (brew install chrony / apt-get install chrony): \
             chrony is the independent NTS server, and the test fails rather than skipping"
        )
    })
}

async fn chrony() -> Chrony {
    let dir = tempfile::tempdir().unwrap();
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, certified.cert.pem()).unwrap();
    std::fs::write(&key, certified.signing_key.serialize_pem()).unwrap();
    // chronyd insists its command socket's directory is private to its user.
    let run = dir.path().join("run");
    std::fs::create_dir(&run).unwrap();
    std::fs::set_permissions(
        &run,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    let ke_port = free_port();
    let ntp_port = free_port();
    let user = std::env::var("USER").unwrap_or_else(|_| "nobody".into());
    let d = dir.path().display();
    let config = format!(
        "local stratum 8\nport {ntp_port}\nntsport {ke_port}\nntsserverkey {key}\n\
         ntsservercert {cert}\nntsprocesses 0\nallow 127.0.0.1\nbindaddress 127.0.0.1\n\
         bindcmdaddress {d}/run/cmd.sock\ncmdport 0\npidfile {d}/chronyd.pid\n\
         ntsdumpdir {d}\ndriftfile {d}/drift\nuser {user}\n",
        key = key.display(),
        cert = cert.display(),
    );
    let conf = dir.path().join("chrony.conf");
    std::fs::write(&conf, config).unwrap();
    let child = tokio::process::Command::new(binary("chronyd"))
        .args(["-U", "-x", "-d", "-f"])
        .arg(&conf)
        .kill_on_drop(true)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("chronyd started");
    // Ready once chronyc gets an answer: chronyd opens its NTS-KE listener during start-up,
    // before its main loop answers commands. Probing the KE port instead would count as an
    // accepted NTS-KE connection in the statistics the tests assert on.
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if dir.path().join("run/cmd.sock").exists() {
                let out = tokio::process::Command::new(binary("chronyc"))
                    .arg("-h")
                    .arg(socket(dir.path()))
                    .arg("serverstats")
                    .output()
                    .await
                    .expect("chronyc ran");
                if out.status.success()
                    && String::from_utf8_lossy(&out.stdout).contains("NTS-KE connections accepted")
                {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("chronyd listening");
    Chrony {
        _child: child,
        dir,
        ke_port,
        cert: cert.display().to_string(),
    }
}

impl Chrony {
    /// One counter of `chronyc serverstats`.
    async fn stat(&self, name: &str) -> u64 {
        let out = tokio::process::Command::new(binary("chronyc"))
            .arg("-h")
            .arg(socket(self.dir.path()))
            .arg("serverstats")
            .output()
            .await
            .expect("chronyc ran");
        let text = String::from_utf8_lossy(&out.stdout);
        text.lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l.rsplit(':').next())
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or_else(|| panic!("no {name} in chronyc serverstats:\n{text}"))
    }
}

fn socket(dir: &Path) -> String {
    dir.join("run/cmd.sock").display().to_string()
}

fn params(chrony: &Chrony) -> serde_json::Value {
    json!({"ca_cert_path": chrony.cert, "server_name": "localhost"})
}

#[tokio::test]
async fn the_client_queries_chrony_over_nts() {
    let chrony = chrony().await;
    let client = try_start_client(
        "nts",
        &format!("127.0.0.1:{}", chrony.ke_port),
        vec![
            json!({"event_pattern":"nts_established","handler":{"type":"static","actions":[{"type":"nts_query"}]}}),
            json!({"event_pattern":"nts_time","handler":{"type":"static","actions":[]}}),
        ],
        params(&chrony),
    )
    .await
    .expect("NTS key establishment with chrony");
    let established = client.wait_events("nts_established", 1).await;
    assert_eq!(established[0]["cookies"], 8);
    assert_ne!(
        established[0]["ntp_port"], 123,
        "chrony's port negotiation was followed"
    );
    let time = client.wait_events("nts_time", 1).await;
    assert_eq!(time[0]["ok"], true, "{:?}", time[0]);
    assert_eq!(time[0]["stratum"], 8);
    assert!(time[0]["offset_seconds"].as_f64().unwrap().abs() < 2.0);
    assert_eq!(time[0]["cookies"], 8, "the spent cookie was replaced");
    assert_eq!(chrony.stat("NTS-KE connections accepted").await, 1);
    assert_eq!(chrony.stat("Authenticated NTP packets").await, 1);
}

#[tokio::test]
async fn without_the_handlers_query_chrony_sees_no_ntp() {
    let chrony = chrony().await;
    let client = try_start_client(
        "nts",
        &format!("127.0.0.1:{}", chrony.ke_port),
        vec![json!({"event_pattern":"*","handler":{"type":"static","actions":[]}})],
        params(&chrony),
    )
    .await
    .expect("NTS key establishment with chrony");
    client.wait_events("nts_established", 1).await;
    assert_eq!(chrony.stat("NTS-KE connections accepted").await, 1);
    assert_eq!(chrony.stat("Authenticated NTP packets").await, 0);
    assert!(client.events("nts_time").await.is_empty());
}

#[tokio::test]
async fn a_certificate_chrony_does_not_hold_fails_the_connect() {
    let chrony = chrony().await;
    let other = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let path = chrony.dir.path().join("other.pem");
    std::fs::write(&path, other.cert.pem()).unwrap();
    let refused = try_start_client(
        "nts",
        &format!("127.0.0.1:{}", chrony.ke_port),
        vec![],
        json!({"ca_cert_path": path.display().to_string(), "server_name": "localhost"}),
    )
    .await;
    assert!(refused.is_err(), "an untrusted NTS-KE server was accepted");
}
