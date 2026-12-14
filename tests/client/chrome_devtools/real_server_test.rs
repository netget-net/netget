//! NetGet's DevTools client against a real headless Google Chrome, which shares no code with
//! it. The test fails, never skips, without Chrome (NETGET_CHROME names the binary; otherwise
//! the usual install locations are tried).
//!
//! Chrome starts on an OS-assigned debugging port in a profile of its own, with background
//! networking off, and the only page it loads comes from an HTTP server in this test on
//! 127.0.0.1. The handlers' actions are what decide what Chrome does: navigate to that page,
//! read an element the page's own script filled in, and call a method. The assertions are
//! read from Chrome's side - the request the local server received and what Chrome's DOM
//! evaluated to - not from anything the client reported about itself.
use super::session_test::{client, events, wait_events};
use serde_json::{json, Value};
use std::{
    path::PathBuf,
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const PAGE: &str = "<!doctype html><html><head><title>NetGet fixture</title></head><body><p id=\"greeting\"></p><script>document.getElementById('greeting').textContent = 'filled by ' + navigator.userAgent.includes('HeadlessChrome');</script></body></html>";

fn chrome() -> PathBuf {
    std::env::var_os("NETGET_CHROME")
        .map(PathBuf::from)
        .or_else(|| {
            [
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                "/usr/bin/google-chrome",
                "/usr/bin/google-chrome-stable",
                "/usr/bin/chromium",
                "/usr/bin/chromium-browser",
            ]
            .into_iter()
            .map(PathBuf::from)
            .find(|path| path.exists())
        })
        .expect(
            "Google Chrome or Chromium is required for this test: install it or set NETGET_CHROME",
        )
}

/// A one-page HTTP server that records each request line it is sent.
async fn fixture() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut chunk = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut chunk).await {
                        Ok(n) if n > 0 => head.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let line = String::from_utf8_lossy(&head)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string();
                log.lock().unwrap().push(line.clone());
                let (status, body) = if line.starts_with("GET /page ") {
                    ("200 OK", PAGE)
                } else {
                    ("404 Not Found", "")
                };
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

#[tokio::test]
async fn netget_drives_a_real_headless_chrome() {
    let profile = tempfile::tempdir().unwrap();
    let mut browser = tokio::process::Command::new(chrome())
        .args([
            "--headless=new",
            "--remote-debugging-port=0",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-gpu",
            "--disable-extensions",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--metrics-recording-only",
            "--mute-audio",
        ])
        .arg(format!("--user-data-dir={}", profile.path().display()))
        // Ubuntu 24.04 forbids the unprivileged user namespaces Chrome's sandbox needs.
        .args(cfg!(target_os = "linux").then_some("--no-sandbox"))
        .arg("about:blank")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("start Chrome");
    // Chrome writes the port it chose to DevToolsActivePort once it listens.
    let active = profile.path().join("DevToolsActivePort");
    let port = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Some(port) = std::fs::read_to_string(&active).ok().and_then(|text| {
                text.lines()
                    .next()
                    .and_then(|l| l.trim().parse::<u16>().ok())
            }) {
                break port;
            }
            if let Ok(Some(status)) = browser.try_wait() {
                panic!("Chrome exited before listening: {status}");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("Chrome never wrote DevToolsActivePort");

    let (site, requests) = fixture().await;
    let page = format!("http://127.0.0.1:{site}/page");
    let rule = |event: &str, actions: Value| json!({"event_pattern": event, "handler": {"type": "static", "actions": actions}});
    let handlers = vec![
        rule(
            "cdp_connected",
            json!([{"type": "cdp_navigate", "url": page}]),
        ),
        rule(
            "cdp_navigated",
            json!([
                {"type": "cdp_evaluate", "expression": "document.getElementById('greeting').textContent"},
                {"type": "cdp_evaluate", "expression": "Promise.resolve(6 * 7)"},
                {"type": "cdp_evaluate", "expression": "missing.property"},
                {"type": "cdp_call", "method": "Page.getNavigationHistory"}
            ]),
        ),
        rule("*", json!([])),
    ];
    let (state, id) = client(format!("127.0.0.1:{port}"), None, handlers)
        .await
        .unwrap();

    let connected = wait_events(&state, id, "cdp_connected", 1).await;
    assert!(
        connected[0]["product"]
            .as_str()
            .unwrap()
            .starts_with("Chrome/"),
        "{}",
        connected[0]
    );
    assert_eq!(connected[0]["protocol_version"], "1.3");
    let navigated = wait_events(&state, id, "cdp_navigated", 1).await;
    assert_eq!(
        navigated[0],
        json!({"url": page, "ok": true, "title": "NetGet fixture"})
    );
    let evaluated = wait_events(&state, id, "cdp_evaluated", 3).await;
    assert_eq!(
        evaluated[0]["value"], "filled by true",
        "the page's own script ran in Chrome: {}",
        evaluated[0]
    );
    assert_eq!(evaluated[1]["value"], 42, "the promise was awaited");
    assert!(
        evaluated[2]["exception"]
            .as_str()
            .is_some_and(|e| e.contains("ReferenceError")),
        "{}",
        evaluated[2]
    );
    let history = wait_events(&state, id, "cdp_call_result", 1).await;
    let entries = history[0]["result"]["entries"].as_array().unwrap();
    assert_eq!(entries.last().unwrap()["url"], page.as_str());
    // Chrome itself fetched the page the handler named.
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.starts_with("GET /page HTTP/1.1")),
        "{:?}",
        requests.lock().unwrap()
    );
    assert!(events(&state, id, "cdp_navigated").await.len() == 1);
    state.remove_client(id).await;
    let _ = browser.kill().await;
}
