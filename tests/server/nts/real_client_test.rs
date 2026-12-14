//! chrony as the NTS client of NetGet's server, failing rather than skipping when absent.
//! chronyd (GnuTLS and chrony's own NTS-KE, SIV and cookie code; nothing shared with NetGet)
//! runs in `-Q` mode: it establishes keys over TLS 1.3, follows the NTPv4 port negotiation
//! record to the server's NTP port, sends NTS-authenticated requests, verifies the replies and
//! prints the offset it measured. Without NTS succeeding it measures nothing and says so.
//!
//! `brew install chrony` / `apt-get install chrony`.
use super::support::{self, accepting};
use serde_json::json;
use std::path::PathBuf;
use std::time::Duration;

/// chronyd from PATH or Homebrew's sbin.
pub fn chronyd() -> PathBuf {
    crate::helpers::real_server::find_binary("chronyd").unwrap_or_else(|| {
        panic!(
            "chronyd is required for this test (brew install chrony / apt-get install \
                 chrony): it is the independent NTS client, and the test fails rather than \
                 skipping without it"
        )
    })
}

/// Run `chronyd -Q` with `config`; its output.
pub async fn query(config: &str, dir: &std::path::Path) -> String {
    let conf = dir.join("chrony.conf");
    std::fs::write(&conf, config).unwrap();
    let out = tokio::time::timeout(
        Duration::from_secs(60),
        tokio::process::Command::new(chronyd())
            .args(["-Q", "-t", "20", "-d", "-f"])
            .arg(&conf)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("chronyd finished")
    .expect("chronyd ran");
    String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr)
}

#[tokio::test]
async fn chrony_measures_the_time_over_nts() {
    let server = support::start(accepting(8), json!({})).await;
    let dir = tempfile::tempdir().unwrap();
    let config = format!(
        "server 127.0.0.1 iburst nts ntsport {port} maxsamples 1\n\
         ntstrustedcerts {cert}\n\
         pidfile {dir}/chronyd.pid\n\
         ntsdumpdir {dir}\n",
        port = server.ke.port(),
        cert = server.cert.cert,
        dir = dir.path().display(),
    );
    let output = query(&config, dir.path()).await;
    println!("{output}");
    assert!(
        output.contains("System clock wrong by"),
        "chrony measured no offset over NTS:\n{output}"
    );
    let ke = server.events("nts_ke_request").await;
    assert_eq!(ke.len(), 1, "one key establishment");
    assert!(ke[0]["aead_algorithms"]
        .as_array()
        .unwrap()
        .contains(&json!(15)));
    assert!(
        !server.events("nts_ntp_request").await.is_empty(),
        "chrony's requests were authenticated and answered"
    );
}

#[tokio::test]
async fn chrony_measures_nothing_when_the_handler_refuses_key_establishment() {
    // The control: the same session with the KE refused leaves chrony with no measurement.
    let server = support::start(
        vec![json!({"event_pattern":"nts_ke_request","handler":{"type":"static","actions":[{"type":"nts_ke_reject"}]}})],
        json!({}),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let config = format!(
        "server 127.0.0.1 iburst nts ntsport {port} maxsamples 1\n\
         ntstrustedcerts {cert}\n\
         pidfile {dir}/chronyd.pid\n\
         ntsdumpdir {dir}\n",
        port = server.ke.port(),
        cert = server.cert.cert,
        dir = dir.path().display(),
    );
    let output = query(&config, dir.path()).await;
    assert!(
        !output.contains("System clock wrong by"),
        "chrony measured time although key establishment was refused:\n{output}"
    );
    assert!(!server.events("nts_ke_request").await.is_empty());
    assert!(server.events("nts_ntp_request").await.is_empty());
}
