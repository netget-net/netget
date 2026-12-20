//! Two independent TFTP clients — curl's libcurl TFTP and the system `tftp(1)` (BSD tftp on
//! macOS, tftp-hpa on Linux) — downloading and uploading files through NetGet's TFTP server.
//!
//! Neither shares code with the server or with the other. Both tests fail when their client
//! is absent. NetGet captures the successful sessions across the listening and transfer ports
//! so Wireshark can follow the TID switch and verify the file and ACKs on the wire.
//!
//! # What each client drives, against what the server implements
//!
//! | Packet | curl | `tftp(1)` |
//! |---|---|---|
//! | RRQ, `octet` | three files: whole-file, per-block, refused | `binary` + `get` |
//! | RRQ, `netascii` | - | `ascii` + `get` |
//! | WRQ, `octet` | `--upload-file` | `binary` + `put` |
//! | DATA (server → client) across several blocks, short final block | yes | yes |
//! | DATA, a file of exactly 1024 bytes (empty final block) | - | yes |
//! | ACK (client → server), one per block | yes | yes |
//! | DATA (client → server) / ACK (server → client) | yes | yes |
//! | ERROR 1 (file not found) | yes, curl exits 68 | - |
//!
//! The server implements no RFC 2347 option negotiation and sends no OACK; a client that asked
//! for options must then fall back to RFC 1350's 512-byte blocks, and both clients here do.
//!
//! # What this pass found
//!
//! Neither client failed on a loopback with a fast mock: TFTP's defects are in what happens
//! when a packet is late, repeated or from elsewhere, and in modes, so `retransmit_test.rs`
//! provokes 1, 3, 4 and 6 from raw sockets. 2 is what makes the clients' downloads one model
//! call each rather than one per block, and 5 was found reading the transfer code.
//!
//! 1. **A block was sent once.** The server sent each DATA packet a single time and read one
//!    datagram back; any other datagram — a duplicate ACK, or one from another port — ended
//!    the read with the transfer still registered. Every DATA block is now retransmitted until
//!    acknowledged ([`netget::server::tftp`]'s `await_ack`), an ACK for an earlier block is
//!    ignored (retransmitting on it is the Sorcerer's Apprentice bug), and a datagram from a
//!    stranger is answered `ERROR 5`.
//! 2. **The model had to write the file as hex, a block per call.** `send_tftp_data` took only
//!    `data_hex`, and every ACK cost a model call. `send_tftp_file` takes the whole file as
//!    text and NetGet sends the blocks; `send_tftp_data` takes text too.
//! 3. **`netascii` was not encoded.** RFC 1350 §5 makes a netascii file's lines end in CR LF;
//!    the server sent the bytes the model wrote, so a client in `ascii` mode received bare LFs.
//!    `tftp(1)` passes a bare LF through, so the `ascii` download below succeeds either way;
//!    `retransmit_test.rs` checks the encoding on the wire.
//! 4. **A retransmitted RRQ started a second transfer**, on a second TID, which a client
//!    rejects with ERROR 5 — and a model thinking for a few seconds is exactly when clients
//!    retransmit. A repeat of a request whose transfer is running is now ignored.
//! 5. **Transfer sockets were bound to `0.0.0.0`** whatever address the server was told to
//!    listen on, so a loopback server answered from every interface. They are bound to the
//!    server's own address.
//! 6. **An upload's retransmitted DATA block went to the model again**, and a lost final ACK
//!    was never resent. A duplicate block is now answered with the ACK already sent, and the
//!    transfer dallies after the final block (RFC 1350 §6).
//!
//! Run with:
//!   ./cargo-isolated.sh test --no-default-features --features mcp-stdio,mcp-http,sqlite,terminal-snapshot \
//!       --test server -- server::tftp::real_client_test --test-threads=8

use crate::helpers::E2EResult;
use crate::helpers::{mock_builder::MockLlmBuilder, mock_ollama::MockOllamaServer, pcap_oracle};
use netget::capture::{CaptureOwner, CaptureSpec};
use netget::cli::management::ServerForm;
use netget::server::tftp::BLOCK_SIZE;
use netget::state::{app_state::AppState, server::ConnectionStatus, ServerId};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::time::timeout;

/// A text file of three blocks (512, 512, the rest).
fn boot_menu() -> String {
    let mut text = String::from("DEFAULT linux\nPROMPT 0\nTIMEOUT 50\n");
    let mut n = 0;
    while text.len() < 1300 {
        n += 1;
        text.push_str(&format!(
            "LABEL entry{n:03}\n  KERNEL vmlinuz-{n}\n  APPEND quiet\n"
        ));
    }
    text
}

/// Exactly two blocks, so the transfer must end with an empty third block.
fn exact_two_blocks() -> String {
    let mut text = String::new();
    let mut i = 0;
    while text.len() < 1024 {
        text.push((b'a' + (i % 26) as u8) as char);
        i += 1;
        if i % 63 == 0 {
            text.push('\n');
        }
    }
    text.truncate(1024);
    text
}

/// The uploaded file's blocks, as the model saw them (`data`, the text form).
type Uploads = Arc<Mutex<Vec<(u64, String)>>>;

fn tftp_rules(mock: MockLlmBuilder, uploads: Uploads, expect: &[(&str, usize)]) -> MockLlmBuilder {
    let count = |name: &str| {
        expect
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, c)| *c)
            .unwrap_or(0)
    };
    let menu = boot_menu();
    let block1: String = menu.chars().take(512).collect();
    mock.on_event("tftp_read_request")
        .and_event_data_contains("filename", "pxelinux.cfg/default")
        .respond_with_actions(serde_json::json!([
            {"type": "send_tftp_file", "content": menu}
        ]))
        .expect_calls(count("menu"))
        .and()
        .on_event("tftp_read_request")
        .and_event_data_contains("filename", "exact.txt")
        .respond_with_actions(serde_json::json!([
            {"type": "send_tftp_file", "content": exact_two_blocks()}
        ]))
        .expect_calls(count("exact"))
        .and()
        // The model sends the file itself, a block per call.
        .on_event("tftp_read_request")
        .and_event_data_contains("filename", "blocks.txt")
        .respond_with_actions(serde_json::json!([
            {"type": "send_tftp_data", "block_number": 1, "data": block1}
        ]))
        .expect_calls(count("blocks"))
        .and()
        .on_event("tftp_ack_received")
        .respond_with_actions(serde_json::json!([
            {"type": "send_tftp_data", "block_number": 2, "data": "and that is all.\n"}
        ]))
        .expect_calls(count("blocks"))
        .and()
        .on_event("tftp_read_request")
        .and_event_data_contains("filename", "missing.bin")
        .respond_with_actions(serde_json::json!([
            {"type": "send_tftp_error", "error_code": 1, "error_message": "File not found"}
        ]))
        .expect_calls(count("missing"))
        .and()
        .on_event("tftp_write_request")
        .respond_with_actions(serde_json::json!([{"type": "send_tftp_ack", "block_number": 0}]))
        .expect_calls(count("upload"))
        .and()
        .on_event("tftp_data_block")
        .respond_with_actions_from_event(move |event| {
            let block = event["block_number"].as_u64().unwrap_or(0);
            let data = event["data"].as_str().unwrap_or("<not text>").to_string();
            uploads.lock().unwrap().push((block, data));
            serde_json::json!([{"type": "send_tftp_ack", "block_number": block}])
        })
        .expect_calls(count("upload_blocks"))
        .and()
}

/// The text a client wrote, as one file, from the blocks the model was shown.
fn reassemble(uploads: &Uploads) -> String {
    let mut blocks = uploads.lock().unwrap().clone();
    blocks.sort();
    blocks.into_iter().map(|(_, d)| d).collect()
}

/// An upload of two blocks and a bit.
fn upload_body() -> String {
    (0..30)
        .map(|i| format!("log line {i:02}: everything nominal\n"))
        .collect()
}

async fn require_curl_tftp() -> E2EResult<String> {
    let out = Command::new("curl")
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|e| {
            format!(
                "curl is not available ({e}): this test drives libcurl's TFTP client, one of the \
                 two independent clients TFTP's Beta rating rests on. Install it (`brew install \
                 curl` / `apt-get install -y curl`)."
            )
        })?;
    let version = String::from_utf8_lossy(&out.stdout).to_string();
    let protocols = version
        .lines()
        .find(|l| l.starts_with("Protocols:"))
        .unwrap_or("");
    if !protocols.split_whitespace().any(|p| p == "tftp") {
        return Err(format!("this curl was built without TFTP:\n{version}").into());
    }
    Ok(version.lines().next().unwrap_or("").to_string())
}

struct CapturedTftp {
    state: AppState,
    id: ServerId,
    port: u16,
    mock: MockOllamaServer,
}

impl CapturedTftp {
    async fn wait_for_transfer_close(&self) -> E2EResult<()> {
        timeout(Duration::from_secs(15), async {
            loop {
                let server = self.state.get_server(self.id).await.expect("TFTP server");
                if server
                    .connections
                    .values()
                    .all(|connection| connection.status == ConnectionStatus::Closed)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .map_err(|_| "the completed TFTP transfer was not closed")?;
        Ok(())
    }

    async fn stop_capture(&self) -> E2EResult<()> {
        let capture = self
            .state
            .capture
            .stop(CaptureOwner::Server(self.id))
            .await
            .ok_or("TFTP capture was not running")?;
        assert!(capture.adopted, "{capture:?}");
        assert_eq!(capture.dropped, 0, "{capture:?}");
        Ok(())
    }

    async fn finish(self) -> E2EResult<()> {
        self.mock.wait_for_expectations(30).await;
        let result = self.mock.verify_calls().await;
        self.state.remove_server(self.id).await;
        result
    }
}

async fn start(path: &Path, expect: &[(&str, usize)]) -> E2EResult<(CapturedTftp, Uploads)> {
    let uploads: Uploads = Arc::default();
    let mock =
        MockOllamaServer::start(tftp_rules(MockLlmBuilder::new(), uploads.clone(), expect).build())
            .await?;
    let state = AppState::new_with_options(false, mock.base_url());
    state
        .set_llm_client(netget::llm::OllamaClient::new(mock.base_url()))
        .await;
    let (status, _rx) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "tftp".into(),
        host: Some("127.0.0.1".into()),
        port: Some(0),
        instruction: Some("Serve the boot files and accept the test log.".into()),
        capture: Some(CaptureSpec::Path(path.display().to_string())),
        ..Default::default()
    }
    .create(&state, status)
    .await?;
    let port = state
        .get_server(id)
        .await
        .and_then(|instance| instance.local_addr)
        .expect("TFTP reported a bound port")
        .port();
    Ok((
        CapturedTftp {
            state,
            id,
            port,
            mock,
        },
        uploads,
    ))
}

struct ExpectedTransfer<'a> {
    name: &'a str,
    mode: &'a str,
    upload: bool,
    data: &'a [u8],
}

fn assert_capture(path: &Path, port: u16, transfers: &[ExpectedTransfer<'_>]) -> E2EResult<()> {
    // This file contains only TFTP sockets. Decode both directions on the ephemeral TIDs as
    // well as the request port and check the actual ports independently below.
    const DECODE: &str = "udp.port==0-65535,tftp";
    const BLOCK_PAYLOADS: &str = "tftp.defragment:FALSE";
    let options = ["-o".into(), BLOCK_PAYLOADS.into()];
    let verdicts = pcap_oracle::dissect_file_with(path, Some(DECODE), &options)?;
    let warnings = pcap_oracle::expert_failures(&verdicts);
    assert!(warnings.is_empty(), "{warnings:#?}");
    assert!(!verdicts.is_empty(), "TFTP capture is empty");
    assert!(
        verdicts
            .iter()
            .all(|frame| frame.protocols.split(':').any(|p| p == "tftp")),
        "tshark did not follow every TFTP datagram onto its transfer port: {verdicts:#?}"
    );

    let out = std::process::Command::new("tshark")
        .arg("-r")
        .arg(path)
        .args([
            "-n",
            "-d",
            DECODE,
            "-o",
            BLOCK_PAYLOADS,
            "-T",
            "fields",
            "-E",
            "separator=/t",
            "-e",
            "udp.srcport",
            "-e",
            "udp.dstport",
            "-e",
            "tftp.opcode",
            "-e",
            "tftp.source_file",
            "-e",
            "tftp.destination_file",
            "-e",
            "tftp.type",
            "-e",
            "tftp.block",
            "-e",
            "data.data",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rows = std::str::from_utf8(&out.stdout)?
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), verdicts.len());

    let mut remaining = rows.as_slice();
    for transfer in transfers {
        let is_request = |row: &[&str]| matches!(row[2], "1" | "2");
        let is_this_request = |row: &[&str]| {
            let (opcode, filename) = if transfer.upload {
                ("2", row[4])
            } else {
                ("1", row[3])
            };
            row[2] == opcode && filename == transfer.name
        };
        let request = remaining.first().expect("captured TFTP request");
        assert!(
            is_this_request(request),
            "expected {}: {request:?}",
            transfer.name
        );
        assert_eq!(request[1].parse::<u16>()?, port);
        assert!(
            request[5].eq_ignore_ascii_case(transfer.mode),
            "{request:?}"
        );
        let client_port = request[0];
        let end = remaining
            .iter()
            .position(|row| is_request(row) && !is_this_request(row))
            .unwrap_or(remaining.len());
        let (exchange, rest) = remaining.split_at(end);
        remaining = rest;

        let first_reply = exchange
            .iter()
            .find(|row| !is_request(row))
            .expect("TID reply");
        let tid = first_reply[0];
        assert_ne!(tid.parse::<u16>()?, port);
        assert_eq!(first_reply[1], client_port);
        let (sender, receiver) = if transfer.upload {
            (client_port, tid)
        } else {
            (tid, client_port)
        };
        let mut chunks = transfer.data.chunks(BLOCK_SIZE).collect::<Vec<_>>();
        if transfer.data.len() % BLOCK_SIZE == 0 {
            chunks.push(&[]);
        }
        let mut data_blocks = BTreeSet::new();
        let mut ack_blocks = BTreeSet::new();
        for row in exchange.iter().filter(|row| !is_request(row)) {
            let block = row[6].parse::<usize>()?;
            match row[2] {
                "3" => {
                    assert_eq!((row[0], row[1]), (sender, receiver), "{row:?}");
                    assert!((1..=chunks.len()).contains(&block), "{row:?}");
                    assert_eq!(hex::decode(row[7].replace(':', ""))?, chunks[block - 1]);
                    data_blocks.insert(block);
                }
                "4" => {
                    assert_eq!((row[0], row[1]), (receiver, sender), "{row:?}");
                    ack_blocks.insert(block);
                }
                other => panic!(
                    "unexpected TFTP opcode {other} in transfer {}",
                    transfer.name
                ),
            }
        }
        assert_eq!(data_blocks, (1..=chunks.len()).collect());
        let first_ack = usize::from(!transfer.upload);
        assert_eq!(ack_blocks, (first_ack..=chunks.len()).collect());
    }
    assert!(
        remaining.is_empty(),
        "unexpected TFTP datagrams {remaining:?}"
    );
    Ok(())
}

/// curl: a whole-file download, a model-driven download, a refused one, and an upload.
///
/// LLM calls: menu RRQ + blocks RRQ + 1 ACK + missing RRQ + WRQ + 2 DATA = **7**.
#[tokio::test]
async fn curl_downloads_and_uploads_through_the_tftp_server() -> E2EResult<()> {
    let curl = require_curl_tftp().await?;
    println!("\n=== E2E: {curl} against the TFTP server ===");
    let dir = tempfile::tempdir()?;
    let capture = dir.path().join("curl-tftp.pcap");
    let (server, uploads) = start(
        &capture,
        &[
            ("menu", 1),
            ("blocks", 1),
            ("missing", 1),
            ("upload", 1),
            ("upload_blocks", 2),
        ],
    )
    .await?;
    let port = server.port;

    let curl_tftp = |args: Vec<String>| async move {
        let out = timeout(
            Duration::from_secs(90),
            Command::new("curl")
                .args([
                    "--disable",
                    "--noproxy",
                    "127.0.0.1",
                    "--silent",
                    "--show-error",
                    "--max-time",
                    "60",
                ])
                .args(&args)
                .stdin(Stdio::null())
                .output(),
        )
        .await
        .map_err(|_| format!("curl {args:?} did not finish within 90s"))??;
        println!(
            "  curl {args:?}: exit {}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        E2EResult::Ok(out)
    };

    let out = curl_tftp(vec![format!(
        "tftp://127.0.0.1:{port}/pxelinux.cfg/default"
    )])
    .await?;
    assert!(out.status.success(), "curl's whole-file download failed");
    assert_eq!(String::from_utf8_lossy(&out.stdout), boot_menu());
    server.wait_for_transfer_close().await?;

    let out = curl_tftp(vec![format!("tftp://127.0.0.1:{port}/blocks.txt")]).await?;
    assert!(out.status.success(), "curl's per-block download failed");
    let expected: String = boot_menu().chars().take(512).collect::<String>() + "and that is all.\n";
    assert_eq!(String::from_utf8_lossy(&out.stdout), expected);
    server.wait_for_transfer_close().await?;

    let upload = dir.path().join("boot.log");
    std::fs::write(&upload, upload_body())?;
    let out = curl_tftp(vec![
        "--upload-file".to_string(),
        upload.display().to_string(),
        format!("tftp://127.0.0.1:{port}/boot.log"),
    ])
    .await?;
    assert!(out.status.success(), "curl's upload failed");
    assert_eq!(reassemble(&uploads), upload_body());
    server.wait_for_transfer_close().await?;
    server.stop_capture().await?;
    assert_capture(
        &capture,
        port,
        &[
            ExpectedTransfer {
                name: "pxelinux.cfg/default",
                mode: "octet",
                upload: false,
                data: boot_menu().as_bytes(),
            },
            ExpectedTransfer {
                name: "blocks.txt",
                mode: "octet",
                upload: false,
                data: expected.as_bytes(),
            },
            ExpectedTransfer {
                name: "boot.log",
                mode: "octet",
                upload: true,
                data: upload_body().as_bytes(),
            },
        ],
    )?;

    // 68 is CURLE_TFTP_NOTFOUND: curl read the ERROR packet's code, not a timeout.
    let out = curl_tftp(vec![format!("tftp://127.0.0.1:{port}/missing.bin")]).await?;
    assert_eq!(
        out.status.code(),
        Some(68),
        "curl must report TFTP file-not-found (68), got {:?}",
        out.status
    );

    server.finish().await
}

/// Run one `tftp(1)` session, its commands on stdin, from inside `dir`.
async fn run_tftp(dir: &Path, port: u16, commands: &str) -> E2EResult<()> {
    let mut child = Command::new("tftp")
        .args(["127.0.0.1", &port.to_string()])
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| {
            format!(
                "tftp(1) is not available ({e}): this test drives the system TFTP client, one of \
                 the two independent clients TFTP's Beta rating rests on, and skipping it would \
                 leave that rating resting on curl alone. macOS ships it; on Linux \
                 `apt-get install -y tftp-hpa`."
            )
        })?;
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(commands.as_bytes()).await?;
    drop(stdin);
    let out = timeout(Duration::from_secs(120), child.wait_with_output())
        .await
        .map_err(|_| "tftp(1) did not finish within 120s")??;
    let transcript = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    println!("  tftp {commands:?}:\n{transcript}");
    assert!(out.status.success(), "tftp(1) failed: {transcript}");
    Ok(())
}

/// tftp(1): a netascii download, an octet download ending in an empty block, and an upload.
///
/// LLM calls: 2 RRQ + WRQ + 2 DATA = **5**.
#[tokio::test]
async fn tftp_cli_downloads_and_uploads_through_the_tftp_server() -> E2EResult<()> {
    let dir = tempfile::tempdir()?;
    let capture = dir.path().join("system-tftp.pcap");
    let (server, uploads) = start(
        &capture,
        &[
            ("menu", 1),
            ("exact", 1),
            ("upload", 1),
            ("upload_blocks", 2),
        ],
    )
    .await?;
    let port = server.port;
    println!("\n=== E2E: tftp(1) against the TFTP server on {port} ===");

    std::fs::write(dir.path().join("boot.log"), upload_body())?;

    // netascii: the client turns the wire's CR LF back into its own line ending, so the file
    // it writes is the model's text exactly, and would hold a CR before every LF otherwise.
    run_tftp(
        dir.path(),
        port,
        "ascii\nget pxelinux.cfg/default menu.txt\nquit\n",
    )
    .await?;
    let got = std::fs::read(dir.path().join("menu.txt"))
        .map_err(|e| format!("tftp(1) wrote no menu.txt ({e})"))?;
    assert_eq!(String::from_utf8_lossy(&got), boot_menu());
    server.wait_for_transfer_close().await?;

    run_tftp(dir.path(), port, "binary\nget exact.txt exact.txt\nquit\n").await?;
    let got = std::fs::read(dir.path().join("exact.txt"))
        .map_err(|e| format!("tftp(1) wrote no exact.txt ({e})"))?;
    assert_eq!(String::from_utf8_lossy(&got), exact_two_blocks());
    server.wait_for_transfer_close().await?;

    run_tftp(dir.path(), port, "binary\nput boot.log boot.log\nquit\n").await?;
    server.wait_for_transfer_close().await?;
    assert_eq!(reassemble(&uploads), upload_body());
    server.stop_capture().await?;
    assert_capture(
        &capture,
        port,
        &[
            ExpectedTransfer {
                name: "pxelinux.cfg/default",
                mode: "netascii",
                upload: false,
                data: boot_menu().replace('\n', "\r\n").as_bytes(),
            },
            ExpectedTransfer {
                name: "exact.txt",
                mode: "octet",
                upload: false,
                data: exact_two_blocks().as_bytes(),
            },
            ExpectedTransfer {
                name: "boot.log",
                mode: "octet",
                upload: true,
                data: upload_body().as_bytes(),
            },
        ],
    )?;
    server.finish().await
}
