//! A NetGet server started in-process on 127.0.0.1 with an unreachable model, its status log
//! collected, and its raised events read back from the access log.
//!
//! A handler-less event therefore goes to a model that cannot answer, which is how the
//! fail-closed paths are reached without a mock.
// Only the `server` and `client` binaries use this; the other groups compile it unused.
#![allow(dead_code)]
use netget::cli::management::ServerForm;
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use serde_json::Value;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::mpsc;

pub struct InProcessServer {
    pub state: AppState,
    pub id: ServerId,
    /// The bound address, with the host 127.0.0.1.
    pub addr: SocketAddr,
    pub logs: Arc<Mutex<Vec<String>>>,
}

pub async fn try_start_server(
    protocol: &str,
    handlers: Vec<Value>,
    params: Value,
) -> Result<InProcessServer, String> {
    try_start_server_on(protocol, 0, handlers, params).await
}

/// [`try_start_server`] on a given port of 127.0.0.1, for a peer that cannot be told one.
pub async fn try_start_server_on(
    protocol: &str,
    port: u16,
    handlers: Vec<Value>,
    params: Value,
) -> Result<InProcessServer, String> {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    state
        .set_llm_client(netget::llm::OllamaClient::new("http://127.0.0.1:1"))
        .await;
    let (tx, logs) = collect_status();
    let id = ServerForm {
        protocol: protocol.into(),
        port: Some(port),
        host: Some("127.0.0.1".into()),
        instruction: Some(format!("Serve {protocol}")),
        startup_params: Some(params),
        event_handlers: Some(handlers),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .map_err(|e| format!("{e:#}"))?;
    let addr = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match state.get_server(id).await {
                Some(server) if server.local_addr.is_some() => {
                    break Ok(server.local_addr.unwrap())
                }
                Some(server) if format!("{:?}", server.status).contains("Error") => {
                    break Err(format!("{:?}", server.status))
                }
                _ => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .map_err(|_| "the server never bound a port".to_string())??;
    Ok(InProcessServer {
        state,
        id,
        addr: SocketAddr::from(([127, 0, 0, 1], addr.port())),
        logs,
    })
}

/// A status channel whose lines are kept for the test to read.
fn collect_status() -> (mpsc::UnboundedSender<String>, Arc<Mutex<Vec<String>>>) {
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let logs = Arc::new(Mutex::new(Vec::new()));
    let sink = logs.clone();
    tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            sink.lock().unwrap().push(line);
        }
    });
    (tx, logs)
}

/// Wait until a status line contains `needle`; return it.
async fn wait_line(logs: &Arc<Mutex<Vec<String>>>, needle: &str) -> String {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(line) = logs.lock().unwrap().iter().find(|l| l.contains(needle)) {
                break line.clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "no status line with {needle:?}: {:#?}",
            logs.lock().unwrap()
        )
    })
}

pub async fn start_server(protocol: &str, handlers: Vec<Value>, params: Value) -> InProcessServer {
    try_start_server(protocol, handlers, params)
        .await
        .unwrap_or_else(|e| panic!("start the {protocol} server: {e}"))
}

impl InProcessServer {
    pub fn has_log(&self, needle: &str) -> bool {
        self.logs.lock().unwrap().iter().any(|l| l.contains(needle))
    }

    /// Wait until a status line contains `needle`; return it.
    pub async fn log_line(&self, needle: &str) -> String {
        wait_line(&self.logs, needle).await
    }

    /// The events of one type the server raised, in arrival order.
    pub async fn events(&self, kind: &str) -> Vec<Value> {
        self.state
            .list_access_logs_for(Some(AccessLogOwner::Server(self.id.as_u32())), None)
            .await
            .into_iter()
            .rev()
            .filter(|entry| entry.event_type == kind)
            .map(|entry| entry.request)
            .collect()
    }

    /// Wait until the server has raised `count` events of one type.
    pub async fn wait_events(&self, kind: &str, count: usize) -> Vec<Value> {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let found = self.events(kind).await;
                if found.len() >= count {
                    break found;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the server never raised {count} {kind} event(s)"))
    }
}

pub struct InProcessClient {
    pub state: AppState,
    pub id: netget::state::ClientId,
    pub logs: Arc<Mutex<Vec<String>>>,
}

/// A NetGet client started in-process against `remote`, with an unreachable model; returns
/// once it has connected (or with its error).
pub async fn try_start_client(
    protocol: &str,
    remote: &str,
    handlers: Vec<Value>,
    params: Value,
) -> Result<InProcessClient, String> {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, logs) = collect_status();
    let id = netget::cli::management::ClientForm {
        protocol: protocol.into(),
        remote_addr: Some(remote.into()),
        instruction: Some(format!("Use {protocol}")),
        startup_params: Some(params),
        event_handlers: Some(handlers),
        ..Default::default()
    }
    .create(
        &state,
        netget::llm::OllamaClient::new("http://127.0.0.1:1"),
        tx,
    )
    .await
    .map_err(|e| format!("{e:#}"))?;
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if state.has_client_handle(id).await {
                return Ok(());
            }
            let status = format!("{:?}", state.get_client(id).await.map(|c| c.status));
            if status.contains("Error") {
                return Err(status);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| "the client never connected".to_string())??;
    Ok(InProcessClient { state, id, logs })
}

impl InProcessClient {
    /// Wait until a status line contains `needle`; return it.
    pub async fn log_line(&self, needle: &str) -> String {
        wait_line(&self.logs, needle).await
    }

    /// The events of one type the client raised, in arrival order.
    pub async fn events(&self, kind: &str) -> Vec<Value> {
        self.state
            .list_access_logs_for(Some(AccessLogOwner::Client(self.id.as_u32())), None)
            .await
            .into_iter()
            .rev()
            .filter(|entry| entry.event_type == kind)
            .map(|entry| entry.request)
            .collect()
    }

    /// Wait until the client has raised `count` events of one type.
    pub async fn wait_events(&self, kind: &str, count: usize) -> Vec<Value> {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let found = self.events(kind).await;
                if found.len() >= count {
                    break found;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the client never raised {count} {kind} event(s)"))
    }
}
