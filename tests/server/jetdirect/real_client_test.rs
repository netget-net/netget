//! CUPS's `socket` backend, the AppSocket sender every CUPS print queue on `socket://` uses,
//! sending to NetGet's JetDirect port: a plain document, and a PJL-wrapped PostScript job. The
//! backend connects, streams the file, half-closes and waits for the printer to finish; it
//! exits 0 only when the printer closed cleanly. Fails rather than skips when CUPS is absent.
//!
//! This is job reception only: the backend sends no PJL queries of its own (the PJL in the
//! second job is the test's), so no third-party PJL status client is exercised.
use super::wire_test::{events, laserjet, start};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// Where CUPS installs its socket backend: macOS, then Debian and Ubuntu (package `cups`).
const BACKENDS: [&str; 2] = [
    "/usr/libexec/cups/backend/socket",
    "/usr/lib/cups/backend/socket",
];

fn backend() -> PathBuf {
    BACKENDS
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
        .unwrap_or_else(|| {
            panic!(
                "CUPS's socket backend is not installed (looked in {BACKENDS:?}); install the \
                 cups package. This evidence never skips"
            )
        })
}

/// Print `document` with the socket backend as CUPS would, job 1 for user `test`.
async fn print(addr: SocketAddr, document: &[u8]) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("job");
    std::fs::write(&file, document).unwrap();
    let out = tokio::time::timeout(
        Duration::from_secs(90),
        tokio::process::Command::new(backend())
            .args(["1", "test", "netget job", "1", ""])
            .arg(&file)
            .env("DEVICE_URI", format!("socket://127.0.0.1:{}", addr.port()))
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("the socket backend finished")
    .expect("run the socket backend");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "the backend failed:\n{stderr}");
    assert!(stderr.contains("Print file sent"), "{stderr}");
}

#[tokio::test]
async fn cups_sends_a_plain_document() {
    let (state, id, addr) = start(laserjet(), json!({})).await;
    let document = b"Quarterly report\x0cPage two\n";
    print(addr, document).await;
    let jobs = events(&state, id, "jetdirect_job_received", 1).await;
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0]["size"], document.len());
    assert_eq!(jobs[0]["sha256"], hex::encode(Sha256::digest(document)));
    assert_eq!(jobs[0]["form_feeds"], 1);
    assert_eq!(jobs[0]["ended_by"], "end_of_connection");
    assert_eq!(jobs[0]["text"], "Quarterly report\u{c}Page two\n");
}

#[tokio::test]
async fn cups_sends_a_pjl_wrapped_postscript_job() {
    let (state, id, addr) = start(laserjet(), json!({})).await;
    let postscript = b"%!PS-Adobe-3.0\n/Helvetica findfont 20 scalefont setfont\n72 700 moveto (CUPS) show showpage\n";
    let mut job = b"\x1b%-12345X@PJL\r\n@PJL JOB NAME=\"cups-1\"\r\n@PJL SET COPIES=1\r\n@PJL ENTER LANGUAGE=POSTSCRIPT\r\n".to_vec();
    job.extend_from_slice(postscript);
    job.extend_from_slice(b"\x1b%-12345X@PJL EOJ NAME=\"cups-1\"\r\n\x1b%-12345X");
    print(addr, &job).await;
    let jobs = events(&state, id, "jetdirect_job_received", 1).await;
    assert_eq!(jobs.len(), 1, "one job, reported at EOJ: {jobs:?}");
    assert_eq!(jobs[0]["name"], "cups-1");
    assert_eq!(jobs[0]["language"], "POSTSCRIPT");
    assert_eq!(jobs[0]["size"], postscript.len());
    assert_eq!(jobs[0]["sha256"], hex::encode(Sha256::digest(postscript)));
    assert_eq!(jobs[0]["settings"], json!({"COPIES": "1"}));
    assert_eq!(jobs[0]["ended_by"], "eoj");
}
