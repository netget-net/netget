//! `--access-log-file` and `--metrics-port`: the two process-wide observability flags, applied
//! the same way by every way of running (dashboard, `--mcp` / `--mcp-http`, the
//! non-interactive runs).
//!
//! Both read shared state only — the access log (`src/state/access_log_file.rs`) and
//! [`crate::state::metrics`] — so no protocol is involved and none stores anything.
//!
//! The metrics endpoint is deliberately small: one `GET /metrics` (or `HEAD`) per connection,
//! the request head read with a byte cap and a deadline, at most
//! [`MAX_CONCURRENT_SCRAPES`] connections at once (the next is closed unanswered), and the
//! answer is [`crate::state::metrics::render_prometheus`] over every live instance. It binds
//! `127.0.0.1` unless `--metrics-host` says otherwise.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result};

use crate::state::AppState;

/// Largest request head the endpoint reads before answering 431.
pub const MAX_REQUEST_HEAD_BYTES: usize = 8 * 1024;

/// How long a scraper has to send its request head.
pub const REQUEST_HEAD_TIMEOUT: Duration = Duration::from_secs(5);

/// Connections served at once; one more is closed unanswered.
pub const MAX_CONCURRENT_SCRAPES: usize = 16;

/// Apply `--access-log-file` and `--metrics-port` to a freshly built state. Fails when the file
/// cannot be opened or the port cannot be bound, so a flag the operator gave is never quietly
/// ignored.
pub async fn apply(args: &super::Args, state: &AppState) -> Result<()> {
    if let Some(path) = &args.access_log_file {
        let file = crate::state::access_log_file::AccessLogFile::open(
            path,
            args.access_log_max_bytes,
            args.access_log_keep,
        )?;
        state.set_access_log_file(file)?;
        tracing::info!("Writing the access log to {}", path.display());
    }
    if let Some(port) = args.metrics_port {
        let addr = serve_metrics(state.clone(), &args.metrics_host, port).await?;
        tracing::info!("Serving metrics on http://{addr}/metrics");
    }
    Ok(())
}

/// Bind the metrics endpoint and serve it for the life of the process. Returns the bound
/// address (the real port when `port` is 0), which is also recorded on the state for
/// `--ready-file` and `get_status`.
pub async fn serve_metrics(state: AppState, host: &str, port: u16) -> Result<SocketAddr> {
    let ip: std::net::IpAddr = if host.eq_ignore_ascii_case("localhost") {
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    } else {
        host.parse()
            .with_context(|| format!("--metrics-host {host:?} is not an IP address"))?
    };
    let listener = tokio::net::TcpListener::bind(SocketAddr::new(ip, port))
        .await
        .with_context(|| format!("cannot serve metrics on {ip}:{port}"))?;
    let addr = listener.local_addr()?;
    state.set_metrics_endpoint(addr)?;
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SCRAPES));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let state = state.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = answer_scrape(stream, &state).await;
            });
        }
    });
    Ok(addr)
}

/// The status line and body for one request head.
pub async fn respond(head: &[u8], state: &AppState) -> (&'static str, String) {
    let text = String::from_utf8_lossy(head);
    let mut words = text.lines().next().unwrap_or("").split_whitespace();
    let (method, target) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
    let path = target.split('?').next().unwrap_or("");
    match (method, path) {
        ("GET" | "HEAD", "/metrics") => {
            let snapshots = crate::state::metrics::snapshot(state, None).await;
            (
                "200 OK",
                crate::state::metrics::render_prometheus(
                    &snapshots,
                    state.access_log_file_dropped(),
                ),
            )
        }
        ("GET" | "HEAD", _) => ("404 Not Found", "Only /metrics is served here.\n".into()),
        _ => (
            "405 Method Not Allowed",
            "Only GET /metrics is served here.\n".into(),
        ),
    }
}

async fn answer_scrape(mut stream: tokio::net::TcpStream, state: &AppState) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut head = Vec::with_capacity(512);
    let mut buf = [0u8; 1024];
    // `Some(true)`: a whole head within the cap; `Some(false)`: the head passed the cap;
    // `None`: the peer went quiet or away first.
    let within_cap = tokio::time::timeout(REQUEST_HEAD_TIMEOUT, async {
        loop {
            if let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                return Some(end + 4 <= MAX_REQUEST_HEAD_BYTES);
            }
            if head.len() > MAX_REQUEST_HEAD_BYTES {
                return Some(false);
            }
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => head.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await
    .ok()
    .flatten();
    let (status, body) = if within_cap == Some(true) {
        respond(&head, state).await
    } else if within_cap == Some(false) {
        (
            "431 Request Header Fields Too Large",
            "Request head too large.\n".to_string(),
        )
    } else {
        return Ok(());
    };
    let is_head = head.starts_with(b"HEAD ");
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        if is_head { "" } else { body.as_str() }
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}
