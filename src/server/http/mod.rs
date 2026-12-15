//! HTTP server implementation using hyper
pub mod actions;
pub mod upstream;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::sync::mpsc;
use tracing::{debug, error, info};

use crate::llm::action_helper::call_llm;
use crate::llm::ollama_client::OllamaClient;
use crate::logging::emit::Log;
use crate::protocol::Event;
use crate::server::connection::ConnectionId;
use crate::server::HttpProtocol;
use crate::state::app_state::AppState;
use actions::HTTP_REQUEST_EVENT;

/// How long a peer that has connected and produced nothing may hold a slot.
///
/// HTTP is client-speaks-first: the server says nothing until a request line arrives, so a peer
/// that has completed the TCP handshake and sent no byte has asked nothing and negotiated
/// nothing. That state carries no protocol yet, which is why this number is the same across
/// netget's HTTP-shaped servers while the idle bound below is not. Apache's `mod_reqtimeout`
/// gives the request header 20s and nginx's `client_header_timeout` 60s; 30s sits between the
/// two deployed norms.
///
/// hyper's own `header_read_timeout` is **not** this bound: its 30-second default is inert
/// unless `http1::Builder::timer` is also set, which nothing here does — hyper downgrades a
/// defaulted duration to `None` when no timer is present and applies no deadline at all.
const FIRST_BYTE_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// How long a connection with nothing outstanding may sit idle between requests.
///
/// nginx's `keepalive_timeout` default, and this is the one server in the family where copying
/// it needs no further argument: a netget HTTP server's clients are whatever the operator points
/// at it — a browser, `curl`, a generated SDK — so the number the deployed web is already tuned
/// against is the right one. Apache's `KeepAliveTimeout` of 5s is the other end of the range and
/// is tuned for a front-end serving far more connections than this one admits.
///
/// A request still being answered is not silence: the watchdog reads
/// [`ConnectionActivity`](crate::server::accept_bounded::ConnectionActivity), which reports a
/// connection with work in flight — a model round-trip, or an event a `manual` rule parked for a
/// human at the dashboard (`src/state/intercepts.rs`, 300s by default) — as not idle at all. So
/// an answer that takes longer than this bound can never close the connection it is an answer
/// for, which is the `.connectionless()`/TFTP lesson read in reverse.
const IDLE_BETWEEN_REQUESTS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(75);

/// The largest request body this server reads; one byte more is refused `413` before any model
/// call.
///
/// The shared HTTP family bound (`http_common::MAX_REQUEST_BODY_BYTES`, 8 MiB). The body reaches
/// the model as text, and bytes that are not UTF-8 become U+FFFD
/// (`http_common::LOSSY_TEXT_EXPANSION` bytes each), so the event of a binary body is up to
/// three times the body. Every event must fit the shared JSON budget (`MAX_INTERPOLATION_BYTES`)
/// or the call fails closed with a `500`; the assertions below hold the worst-case event of a
/// body at this bound, with the largest request head hyper admits
/// (`http_common::REQUEST_HEAD_ALLOWANCE`), inside that budget.
pub const MAX_BODY_BYTES: usize = crate::server::http_common::MAX_REQUEST_BODY_BYTES;

const LOSSY_TEXT_EXPANSION: usize = crate::server::http_common::handler::LOSSY_TEXT_EXPANSION;
const REQUEST_HEAD_ALLOWANCE: usize = crate::server::http_common::handler::REQUEST_HEAD_ALLOWANCE;
const _: () = assert!(
    LOSSY_TEXT_EXPANSION * MAX_BODY_BYTES + REQUEST_HEAD_ALLOWANCE
        <= crate::scripting::event_handler::MAX_INTERPOLATION_BYTES,
    "http::MAX_BODY_BYTES admits a body whose event the shared JSON budget refuses"
);
// After an `h2c` upgrade the request is answered by `http2::h2_server`, whose event carries the
// body the same way and whose per-connection budget bounds one request's body.
const _: () = assert!(
    LOSSY_TEXT_EXPANSION * crate::server::http2::h2_server::CONNECTION_BODY_BUDGET_BYTES
        + REQUEST_HEAD_ALLOWANCE
        <= crate::scripting::event_handler::MAX_INTERPOLATION_BYTES,
    "an h2c request body the HTTP/2 budget admits makes an event the shared JSON budget refuses"
);

/// Concurrent connections this server admits.
///
/// Below the shared `DEFAULT_MAX_CONNECTIONS` of 256 on purpose: each admitted connection may
/// buffer one body of up to [`MAX_BODY_BYTES`], or after an `h2c` upgrade the HTTP/2
/// connection budget (`http2::h2_server::CONNECTION_BODY_BUDGET_BYTES`, 8 MiB), which is the
/// largest per-connection cost in netget's HTTP family, and the cap is what turns that per-connection
/// bound into a total one. 128 holds the buffered bodies to the same ~1 GiB ceiling the 4 MiB
/// and 64 KiB servers reach at 256.
///
/// The event built from a body comes on top of its buffer and is held until it is answered,
/// including while it waits for the model: about three times a binary body, so up to ~24 MiB
/// at the bound. With every connection holding a worst-case request that is about 4 GiB
/// across the cap, which is the cost of letting every body the bound admits reach a handler.
///
/// It is not a throughput knob, and it is deliberately not configurable: a bound decided by
/// configuration is a bound an attacker can ask you to raise.
const MAX_CONNECTIONS: usize = 128;

/// What a peer over [`MAX_CONNECTIONS`] is told before the socket closes.
///
/// `503 Service Unavailable` with a `Retry-After`, written directly onto the socket because the
/// peer has not sent a request line for hyper to answer. Fixed bytes: nothing derived from an
/// error reaches the wire (see `crate::utils::wire_failure`).
const CONNECTION_CAP_REFUSAL: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\n\
    Content-Length: 0\r\nRetry-After: 5\r\nConnection: close\r\n\r\n";

/// HTTP server that delegates request handling to LLM
pub struct HttpServer;

impl HttpServer {
    /// Spawn the HTTP server with integrated LLM actions
    pub async fn spawn_with_llm_actions(
        listen_addr: SocketAddr,
        llm_client: OllamaClient,
        app_state: Arc<AppState>,
        status_tx: mpsc::UnboundedSender<String>,
        server_id: crate::state::ServerId,
        tls_config: Option<Arc<rustls::ServerConfig>>,
    ) -> anyhow::Result<SocketAddr> {
        let listener =
            crate::server::socket_helpers::create_reusable_tcp_listener(listen_addr).await?;
        let local_addr = listener.local_addr()?;

        let protocol_name = if tls_config.is_some() {
            "HTTPS"
        } else {
            "HTTP"
        };
        Log::new(Some(&status_tx)).info(format!(
            "{} server listening on {}",
            protocol_name, local_addr
        ));

        let protocol = Arc::new(HttpProtocol::new());

        // Build the per-server request filter once, at startup: path regexes
        // compile once for the life of the server, and a bad rule is reported
        // while the caller is still watching the start_server result rather than
        // on the first connection.
        let filter = Arc::new(
            crate::server::http_common::handler::RequestFilter::from_startup_params(
                app_state
                    .get_server(server_id)
                    .await
                    .and_then(|s| s.startup_params)
                    .as_ref(),
            ),
        );
        // Filter parsing is fail-open: a bad rule is dropped, not fatal, so every
        // request would silently reach the LLM. Make that visible in the TUI/MCP
        // status stream, not just in netget.log.
        let filter_log = Log::new(Some(&status_tx));
        for warning in filter.warnings() {
            filter_log.error(format!("HTTP request_filter: {}", warning));
        }

        // Create TLS acceptor if TLS is enabled
        let tls_acceptor = tls_config.map(|config| tokio_rustls::TlsAcceptor::from(config));

        // Spawn server loop
        let task_registrar = app_state.clone();
        let limiter = crate::server::accept_bounded::ConnectionLimiter::new(MAX_CONNECTIONS);
        let accept_handle = tokio::spawn(async move {
            loop {
                match crate::server::accept_bounded::accept_bounded(
                    &listener,
                    &limiter,
                    CONNECTION_CAP_REFUSAL,
                    "HTTP",
                    Some(&status_tx),
                )
                .await
                {
                    Ok((stream, remote_addr, permit)) => {
                        let connection_id =
                            ConnectionId::new(app_state.get_next_unified_id().await);
                        let local_addr_conn = stream.local_addr().unwrap_or(local_addr);
                        info!(
                            "Accepted {} connection {} from {}",
                            protocol_name, connection_id, remote_addr
                        );

                        // Add connection to ServerInstance
                        use crate::state::server::{
                            ConnectionState as ServerConnectionState, ConnectionStatus,
                            ProtocolConnectionInfo,
                        };
                        let now = crate::utils::clock::Instant::now();
                        let conn_state = ServerConnectionState {
                            id: connection_id,
                            remote_addr,
                            local_addr: local_addr_conn,
                            bytes_sent: 0,
                            bytes_received: 0,
                            packets_sent: 0,
                            packets_received: 0,
                            last_activity: now,
                            status: ConnectionStatus::Active,
                            status_changed_at: now,
                            protocol_info: ProtocolConnectionInfo::new(serde_json::json!({
                                "recent_requests": []
                            })),
                        };
                        app_state
                            .add_connection_to_server(server_id, conn_state)
                            .await;
                        let _ = status_tx.send("__UPDATE_UI__".to_string());

                        let llm_client_clone = llm_client.clone();
                        let app_state_clone = app_state.clone();
                        let status_tx_clone = status_tx.clone();
                        let protocol_clone = protocol.clone();
                        let tls_acceptor_clone = tls_acceptor.clone();
                        let filter_clone = filter.clone();

                        // Spawn a task to handle this connection
                        // Tracked, not detached: stop_server must abort this task too.
                        let task_owner = app_state.clone();
                        task_owner
                            .spawn_server_task(server_id, async move {
                                // First-byte bound, before hyper sees the socket.
                                //
                                // hyper owns every read once `serve_connection` starts, and a
                                // deadline on those reads would be wrong here rather than merely
                                // awkward: hyper keeps polling the connection for more input
                                // while a request is being answered, so such a deadline would
                                // fire in the middle of a model round-trip. `peek` waits for data
                                // without consuming it, so the request line is still there for
                                // hyper afterwards, and it bounds exactly the case that needs
                                // bounding - a peer that has connected and sent nothing at all.
                                let spoke = matches!(
                                    tokio::time::timeout(
                                        FIRST_BYTE_READ_TIMEOUT,
                                        stream.peek(&mut [0u8; 1]),
                                    )
                                    .await,
                                    Ok(Ok(n)) if n > 0
                                );

                                if !spoke {
                                    Log::new(Some(&status_tx_clone)).debug(format!(
                                        "{} peer {} sent nothing for {}s; closing before any \
                                         request",
                                        protocol_name,
                                        remote_addr,
                                        FIRST_BYTE_READ_TIMEOUT.as_secs()
                                    ));
                                    app_state_clone
                                        .close_connection_on_server(server_id, connection_id)
                                        .await;
                                    let _ = status_tx_clone.send("__UPDATE_UI__".to_string());
                                    return;
                                }

                                // From here the socket is read and written only through the
                                // capture wrapper (`src/capture/`). The peek above consumed
                                // nothing, so the request is still all there to be recorded.
                                // Under TLS the wrapper sits beneath it and records the
                                // ciphertext, as a capture on the wire would.
                                let stream = crate::capture::tcp::CapturedStream::server(
                                    &app_state_clone,
                                    server_id,
                                    stream,
                                );
                                // A rule's transport faults act on the same wrapper
                                // (`src/faults/`); under TLS they count and cut ciphertext.
                                let stream = stream.with_fault_slot(
                                    &app_state_clone,
                                    server_id,
                                    connection_id,
                                );

                                // Survives this task: an h2c upgrade moves the connection to a
                                // separate task, and the slot must stay taken while it runs.
                                let permit = std::sync::Arc::new(permit);

                                // Tracks whether this connection is answering anything, so the
                                // idle watchdog in `serve_connection` cannot close a connection
                                // whose answer is still being composed.
                                let activity = std::sync::Arc::new(
                                    crate::server::accept_bounded::ConnectionActivity::new(),
                                );

                                // Perform TLS handshake if TLS is enabled
                                if let Some(acceptor) = tls_acceptor_clone {
                                    match acceptor.accept(stream).await {
                                        Ok(tls_stream) => {
                                            Log::new(Some(&status_tx_clone)).debug(format!(
                                                "{} TLS handshake complete with {}",
                                                protocol_name, remote_addr
                                            ));
                                            let io = TokioIo::new(tls_stream);
                                            Self::serve_connection(
                                                io,
                                                connection_id,
                                                server_id,
                                                llm_client_clone,
                                                app_state_clone.clone(),
                                                status_tx_clone.clone(),
                                                protocol_clone,
                                                filter_clone,
                                                activity,
                                                permit,
                                            )
                                            .await;
                                        }
                                        Err(e) => {
                                            Log::new(Some(&status_tx_clone)).warn(format!(
                                                "{} TLS handshake failed: {}",
                                                protocol_name, e
                                            ));
                                        }
                                    }
                                } else {
                                    // No TLS, use plain TCP
                                    let io = TokioIo::new(stream);
                                    Self::serve_connection(
                                        io,
                                        connection_id,
                                        server_id,
                                        llm_client_clone,
                                        app_state_clone.clone(),
                                        status_tx_clone.clone(),
                                        protocol_clone,
                                        filter_clone,
                                        activity,
                                        permit,
                                    )
                                    .await;
                                }

                                // Mark connection as closed
                                app_state_clone
                                    .close_connection_on_server(server_id, connection_id)
                                    .await;
                                Log::new(Some(&status_tx_clone)).info(format!(
                                    "{} connection {connection_id} closed",
                                    protocol_name
                                ));
                                let _ = status_tx_clone.send("__UPDATE_UI__".to_string());
                            })
                            .await;
                    }
                    Err(e) => {
                        Log::new(Some(&status_tx))
                            .error(format!("Failed to accept HTTP connection: {}", e));
                        break;
                    }
                }
            }
        });

        task_registrar
            .register_server_task(server_id, accept_handle)
            .await;

        Ok(local_addr)
    }

    /// Serve an HTTP connection (helper function to avoid code duplication)
    #[allow(clippy::too_many_arguments)]
    async fn serve_connection<T>(
        io: TokioIo<T>,
        connection_id: ConnectionId,
        server_id: crate::state::ServerId,
        llm_client: OllamaClient,
        app_state: Arc<AppState>,
        status_tx: mpsc::UnboundedSender<String>,
        protocol: Arc<HttpProtocol>,
        filter: Arc<crate::server::http_common::handler::RequestFilter>,
        activity: Arc<crate::server::accept_bounded::ConnectionActivity>,
        permit: Arc<crate::server::accept_bounded::ConnectionPermit>,
    ) where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        // Clone for service closure
        let status_for_service = status_tx.clone();
        let app_state_for_service = app_state.clone();
        let activity_for_service = Arc::clone(&activity);

        // The request filter is built once per server in spawn_with_llm_actions.
        // Create a service that handles requests with LLM
        let service = service_fn(move |req: Request<Incoming>| {
            let llm_clone = llm_client.clone();
            let state_clone = app_state_for_service.clone();
            let status_clone = status_for_service.clone();
            let protocol_clone = protocol.clone();
            let filter_clone = filter.clone();
            let activity = Arc::clone(&activity_for_service);
            // Kept alive for the whole request, and cloned into an h2c upgrade if one happens,
            // so the connection cap counts this peer for as long as it is really here.
            let permit_clone = Arc::clone(&permit);
            async move {
                // Held for the whole request, so an answer waiting on the model — or parked for
                // a human by a `manual` rule — reads as work in flight rather than as silence.
                let _busy = activity.busy();
                handle_http_request_with_llm_actions(
                    req,
                    connection_id,
                    server_id,
                    llm_clone,
                    state_clone,
                    status_clone,
                    protocol_clone,
                    filter_clone,
                    permit_clone,
                )
                .await
            }
        });

        // Serve HTTP/1 on this connection with upgrade support, bounded on idle time.
        let conn = http1::Builder::new()
            .serve_connection(io, service)
            .with_upgrades();
        tokio::pin!(conn);
        tokio::select! {
            result = &mut conn => {
                if let Err(err) = result {
                    error!("Error serving HTTP connection: {:?}", err);
                }
            }
            _ = crate::server::accept_bounded::watch_idle(
                Arc::clone(&activity),
                IDLE_BETWEEN_REQUESTS_TIMEOUT,
            ) => {
                debug!(
                    "HTTP connection {} idle for {}s; closing",
                    connection_id,
                    IDLE_BETWEEN_REQUESTS_TIMEOUT.as_secs()
                );
            }
        }
    }
}

/// Handle a single HTTP request, recording per-connection statistics around it.
///
/// This wrapper exists because the counters have to be maintained on *every*
/// exit path, including the ones that never reach the model (h2c upgrade,
/// request filter rejection). Two consumers depend on them:
///
/// - `ServerInstance::cleanup_old_connections` (`src/state/server.rs`) drops any
///   connection whose `last_activity` is older than 10s, and both the TUI and
///   the MCP loop call it on a timer. Without a refresh per request, a keep-alive
///   connection is evicted from the state map 10s after it opens while it is
///   still serving traffic, and every later stat update and the eventual
///   `close_connection_on_server` silently target a connection that is gone.
/// - Connection-scoped scheduled tasks put these counters and the idle time
///   straight into the model's prompt (`src/llm/prompt.rs`), which is what an
///   idle-timeout or rate-limiting instruction is supposed to reason about.
///
/// Semantics, matching the other hyper-based servers (see `oauth2`): a "packet"
/// is one HTTP message, and the byte counts are **message bodies only** —
/// request/status line and headers are not counted, since hyper has already
/// parsed them away by the time we see the request.
#[allow(clippy::too_many_arguments)]
async fn handle_http_request_with_llm_actions(
    req: Request<Incoming>,
    connection_id: ConnectionId,
    server_id: crate::state::ServerId,
    llm_client: OllamaClient,
    app_state: Arc<AppState>,
    status_tx: mpsc::UnboundedSender<String>,
    protocol: Arc<HttpProtocol>,
    filter: Arc<crate::server::http_common::handler::RequestFilter>,
    connection_permit: Arc<crate::server::accept_bounded::ConnectionPermit>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let started = crate::utils::clock::Instant::now();
    info!(
        server_id = server_id.as_u32(),
        connection_id = connection_id.as_u32(),
        stage = "request_received",
        "HTTP request lifecycle"
    );
    // Count the inbound message before doing anything else, so a request that is
    // filtered out or upgraded still refreshes last_activity.
    app_state
        .update_connection_stats(server_id, connection_id, None, None, Some(1), None)
        .await;

    let response = handle_http_request_inner(
        req,
        connection_id,
        server_id,
        llm_client,
        app_state.clone(),
        status_tx,
        protocol,
        filter,
        connection_permit,
    )
    .await;

    let bytes_sent = response
        .as_ref()
        .ok()
        .and_then(|resp| {
            use hyper::body::Body;
            resp.body().size_hint().exact()
        })
        .unwrap_or(0);
    app_state
        .update_connection_stats(
            server_id,
            connection_id,
            None,
            Some(bytes_sent),
            None,
            Some(1),
        )
        .await;

    info!(
        server_id = server_id.as_u32(),
        connection_id = connection_id.as_u32(),
        stage = "response_ready",
        elapsed_ms = started.elapsed().as_millis() as u64,
        "HTTP request lifecycle"
    );
    response
}

#[allow(clippy::too_many_arguments)]
async fn handle_http_request_inner(
    req: Request<Incoming>,
    connection_id: ConnectionId,
    server_id: crate::state::ServerId,
    llm_client: OllamaClient,
    app_state: Arc<AppState>,
    status_tx: mpsc::UnboundedSender<String>,
    protocol: Arc<HttpProtocol>,
    filter: Arc<crate::server::http_common::handler::RequestFilter>,
    // Only the h2c upgrade below needs this: the
    // upgraded connection outlives the HTTP/1 task that accepted it, so without carrying the
    // permit across, an upgrade would quietly hand the slot back while the peer was still on it.
    connection_permit: Arc<crate::server::accept_bounded::ConnectionPermit>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    // Check for an HTTP/2 upgrade request (h2c)
    let wants_h2c = req
        .headers()
        .get(hyper::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("h2c"));
    if wants_h2c {
        Log::new(Some(&status_tx)).info(format!(
            "HTTP/2 upgrade (h2c) requested on connection {}",
            connection_id
        ));

        // Check for HTTP2-Settings header (required for h2c upgrade)
        if req.headers().get("HTTP2-Settings").is_none() {
            // Refused by the protocol before any model call.
            Log::new(Some(&status_tx)).warn(format!(
                "HTTP h2c upgrade on connection {} decision=protocol_error: no \
                 HTTP2-Settings header (no LLM call)",
                connection_id
            ));
            let response = Response::builder()
                .status(400) // Bad Request
                .body(Full::new(Bytes::from(
                    "HTTP/2 upgrade requires HTTP2-Settings header",
                )))
                .unwrap();
            return Ok(response);
        }

        // The request that asked for the upgrade is stream 1 of the new connection and is
        // answered over HTTP/2 (RFC 7540 §3.2). It is handed to the h2 server as a HEADERS
        // frame replayed after the client's preface; see `h2c_stream_one`. Where that frame
        // cannot be built — the request has a body, or a header block too big for one frame —
        // the upgrade is declined and the request answered over HTTP/1.1, which the RFC allows
        // and every client that offers h2c handles.
        if let Some(stream_one) = h2c_stream_one(&req) {
            return Ok(upgrade_to_h2c(
                req,
                stream_one,
                connection_id,
                server_id,
                &llm_client,
                &app_state,
                &status_tx,
                &protocol,
                &filter,
                &connection_permit,
            )
            .await);
        }
        Log::new(Some(&status_tx)).info(format!(
            "HTTP h2c upgrade on connection {} declined (the request carries a body or its \
             headers do not fit one HTTP/2 frame); answering over HTTP/1.1",
            connection_id
        ));
    }

    // Use shared request extraction logic. A body over the shared cap is refused with
    // 413 here rather than being truncated: a truncated body handed to the model looks
    // exactly like a complete one, and the model would answer a request it never saw.
    let request_data = match crate::server::http_common::handler::extract_request_data_within(
        req,
        "HTTP",
        &status_tx,
        MAX_BODY_BYTES,
    )
    .await
    {
        Ok(data) => data,
        Err(too_large) => {
            return Ok(
                crate::server::http_common::handler::build_payload_too_large_response(
                    &too_large, "HTTP", &status_tx,
                ),
            );
        }
    };

    // The body is the only part of the request whose byte count survives hyper's
    // parsing; the packet counter was already incremented by the caller.
    if !request_data.body_bytes.is_empty() {
        app_state
            .update_connection_stats(
                server_id,
                connection_id,
                Some(request_data.body_bytes.len() as u64),
                None,
                None,
                None,
            )
            .await;
    }

    let (path, _) = split_request_target(&request_data.uri);

    // Apply the per-server request filter: only forward matching requests to the
    // LLM; everything else gets the configured auto-response (default 404) with
    // no LLM call. With no filter configured this is a no-op (pass-through).
    if !filter.is_pass_through() && !filter.allows(&request_data, &path) {
        let resp = filter.rejection();
        // The server's own request_filter refused this, not the model, and no LLM call was
        // made. Its own token so it is never read as the model having answered.
        Log::new(Some(&status_tx)).info(format!(
            "HTTP {} {} decision=refused_by_filter -> {} (no LLM call)",
            request_data.method,
            path,
            resp.status().as_u16()
        ));
        return Ok(resp);
    }

    let event = Event::new(&HTTP_REQUEST_EVENT, request_event_data(&request_data));

    // Call LLM to generate HTTP response
    match call_llm(
        &llm_client,
        &app_state,
        server_id,
        Some(connection_id),
        &event,
        protocol.as_ref(),
    )
    .await
    {
        Ok(execution_result) => {
            debug!("LLM HTTP response received");

            // Display messages
            let decision = execution_result.answer_decision();
            for msg in execution_result.messages {
                let _ = status_tx.send(msg);
            }

            // `build_response` decides this protocol's terminal outcome, and it decides it
            // silently. It lives in `src/server/http_common/handler.rs`, so the tag is applied
            // here at the call site instead.
            //
            // `produced_http_response` is `build_response`'s own predicate, exported so this
            // line cannot drift from the bytes that actually go out: a tag claiming the model
            // answered while the peer received the fallback would be worse than no tag. When
            // it is false the model produced no usable `send_http_response`, and the peer gets
            // the configured `default_response` if there is one — a deliberate answer the
            // operator wrote for this case — and otherwise a `500`: nothing answered the
            // request, so nothing may claim it succeeded.
            let produced_response = crate::server::http_common::handler::produced_http_response(
                &execution_result.protocol_results,
            );
            let failure_summary = execution_result
                .failures
                .iter()
                .map(|f| format!("{}: {}", f.action, f.error))
                .collect::<Vec<_>>()
                .join("; ");
            let has_default_response = filter.default_response_parts().is_some();
            let subject = format!(
                "HTTP {} {} (connection {})",
                request_data.method, request_data.uri, connection_id
            );
            let log = Log::new(Some(&status_tx));
            if produced_response {
                // `rule_answer` / `cache_answer` when a rule or a memoised answer replied.
                log.info(format!("{} decision={}", subject, decision));
            } else if !failure_summary.is_empty() {
                if has_default_response {
                    log.error(format!(
                        "{} decision=model_bad_action fallback=default_response: the model \
                         answered but its action(s) could not be executed ({}), so the server's \
                         configured default_response was sent",
                        subject, failure_summary
                    ));
                } else {
                    log.error(format!(
                        "{} decision=fail_closed_bad_action -> 500: the model answered but its \
                         action(s) could not be executed ({}) and no default_response is \
                         configured",
                        subject, failure_summary
                    ));
                }
            } else if has_default_response {
                log.warn(format!(
                    "{} decision=model_silent fallback=default_response: the model produced no \
                     send_http_response, so the server's configured default_response was sent",
                    subject
                ));
            } else {
                log.warn(format!(
                    "{} decision=fail_closed_no_action -> 500: the model produced no \
                     send_http_response and no default_response is configured",
                    subject
                ));
            }

            // Use shared response building logic
            crate::server::http_common::handler::build_response(
                execution_result.protocol_results,
                "HTTP",
                &request_data.method,
                &request_data.uri,
                &status_tx,
                filter.default_response_parts(),
            )
        }
        Err(e) => {
            // Use shared error response building
            crate::server::http_common::handler::build_error_response(
                e,
                "HTTP",
                &request_data.method,
                &request_data.uri,
                &status_tx,
            )
        }
    }
}

/// A request target split at the first `?` into the path and the raw query string, if any.
pub fn split_request_target(uri: &str) -> (String, Option<String>) {
    match uri.split_once('?') {
        Some((path, query)) => (path.to_string(), Some(query.to_string())),
        None => (uri.to_string(), None),
    }
}

/// The data of the `http_request` event for one request: everything the model is told about
/// what the peer sent.
///
/// Request bodies are the peer's and need not be UTF-8. Action and event rules forbid handing
/// the model raw bytes or base64, so the body is always lossily decoded text, and a body that
/// was not UTF-8 is flagged (`body_is_binary`) rather than silently mangled into U+FFFD. The
/// query is parsed as `application/x-www-form-urlencoded` (`+` is a space, `%2B` a plus) and
/// also kept raw as `query_string`.
///
/// Public so `fuzz/fuzz_targets/http_request.rs` can drive it behind hyper's parser.
pub fn request_event_data(
    request_data: &crate::server::http_common::handler::RequestData,
) -> serde_json::Value {
    let (path, query_string) = split_request_target(&request_data.uri);
    let query = crate::server::http_common::handler::parse_query(query_string.as_deref());
    let body_is_binary = std::str::from_utf8(&request_data.body_bytes).is_err();
    let body_text = String::from_utf8_lossy(&request_data.body_bytes);
    let mut event_data = serde_json::json!({
        "method": request_data.method,
        "path": path,
        "query": query,
        "headers": request_data.headers,
        "body": body_text.as_ref(),
        "body_bytes": request_data.body_bytes.len()
    });
    if body_is_binary {
        event_data["body_is_binary"] = serde_json::Value::Bool(true);
    }
    if let Some(qs) = query_string {
        event_data["query_string"] = serde_json::Value::String(qs);
    }
    event_data
}

/// The largest HTTP/2 frame payload every peer must accept (RFC 7540 §4.2), and so the
/// largest header block [`h2c_stream_one`] will put in its one HEADERS frame.
const H2_MIN_MAX_FRAME_BYTES: usize = 16_384;

/// The HTTP/2 client connection preface (RFC 7540 §3.5).
const H2_CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// The request that carried `Upgrade: h2c`, as the HTTP/2 HEADERS frame that opens stream 1.
///
/// RFC 7540 §3.2: the upgrade request is stream 1 of the new connection, half-closed from the
/// client, and its response is sent over HTTP/2. `h2`'s server cannot adopt a stream it did not
/// see opened, so this frame is replayed to it after the client's preface
/// ([`h2c_with_stream_one`]): to `h2` the client opened stream 1 itself, and the client's own
/// frames on stream 1 — curl sends a WINDOW_UPDATE — are then legal rather than a protocol
/// error on an idle stream. The header block uses HPACK's literal-without-indexing form only,
/// which leaves the decoder's dynamic table exactly as the client's encoder expects it.
///
/// `None` when the request cannot be carried this way: it has a body (stream 1 would need DATA
/// frames inside a flow-control window), or its header block does not fit one frame. The caller
/// then declines the upgrade and answers over HTTP/1.1.
pub fn h2c_stream_one<B>(req: &Request<B>) -> Option<Vec<u8>> {
    use hyper::header::{CONTENT_LENGTH, TRANSFER_ENCODING};
    let headers = req.headers();
    let has_body = headers.contains_key(TRANSFER_ENCODING)
        || headers
            .get(CONTENT_LENGTH)
            .is_some_and(|v| v.as_bytes() != b"0");
    if has_body {
        return None;
    }

    // Connection-specific headers are malformed in HTTP/2 (RFC 7540 §8.1.2.2), and `Host`
    // becomes `:authority`.
    let mut hop_by_hop: Vec<String> = [
        "connection",
        "upgrade",
        "http2-settings",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "host",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for value in headers.get_all(hyper::header::CONNECTION) {
        if let Ok(value) = value.to_str() {
            hop_by_hop.extend(value.split(',').map(|t| t.trim().to_ascii_lowercase()));
        }
    }

    let authority = headers
        .get(hyper::header::HOST)
        .map(|h| h.as_bytes().to_vec())
        .or_else(|| {
            req.uri()
                .authority()
                .map(|a| a.as_str().as_bytes().to_vec())
        });
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .filter(|p| !p.is_empty())
        .unwrap_or("/");

    let mut block = Vec::new();
    hpack_literal(&mut block, b":method", req.method().as_str().as_bytes());
    hpack_literal(&mut block, b":scheme", b"http");
    hpack_literal(&mut block, b":path", path.as_bytes());
    if let Some(authority) = authority {
        hpack_literal(&mut block, b":authority", &authority);
    }
    for (name, value) in headers {
        let name = name.as_str();
        if hop_by_hop.iter().any(|h| h == name) {
            continue;
        }
        if name == "te" && value.as_bytes() != b"trailers" {
            continue;
        }
        hpack_literal(&mut block, name.as_bytes(), value.as_bytes());
    }
    if block.len() > H2_MIN_MAX_FRAME_BYTES {
        return None;
    }

    let mut frame = Vec::with_capacity(9 + block.len());
    frame.extend_from_slice(&(block.len() as u32).to_be_bytes()[1..]);
    frame.push(0x1); // HEADERS
    frame.push(0x1 | 0x4); // END_STREAM | END_HEADERS
    frame.extend_from_slice(&1u32.to_be_bytes()); // stream 1
    frame.extend_from_slice(&block);
    Some(frame)
}

/// One HPACK "literal header field without indexing — new name" (RFC 7541 §6.2.2), with both
/// strings sent raw rather than Huffman-coded.
fn hpack_literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    out.push(0x00);
    hpack_string(out, name);
    hpack_string(out, value);
}

fn hpack_string(out: &mut Vec<u8>, s: &[u8]) {
    // H bit clear, 7-bit prefix length (RFC 7541 §5.1, §5.2).
    let mut len = s.len();
    if len < 0x7f {
        out.push(len as u8);
    } else {
        out.push(0x7f);
        len -= 0x7f;
        while len >= 0x80 {
            out.push((len % 0x80) as u8 | 0x80);
            len /= 0x80;
        }
        out.push(len as u8);
    }
    out.extend_from_slice(s);
}

/// Read the client's connection preface and its first SETTINGS frame from an upgraded
/// connection, and return the connection with those bytes — followed by `stream_one` — put back
/// in front of everything it sends next. The h2 server reads the preface, the SETTINGS, and then
/// stream 1's HEADERS as if the client had sent them in that order.
async fn h2c_with_stream_one<T>(mut io: T, stream_one: Vec<u8>) -> std::io::Result<Prefixed<T>>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt;
    let bad = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_string());

    let mut prefix = vec![0u8; H2_CLIENT_PREFACE.len() + 9];
    io.read_exact(&mut prefix).await?;
    if &prefix[..H2_CLIENT_PREFACE.len()] != H2_CLIENT_PREFACE {
        return Err(bad(
            "the upgraded client did not send the HTTP/2 connection preface",
        ));
    }
    let header = &prefix[H2_CLIENT_PREFACE.len()..];
    let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
    if header[3] != 0x4 {
        return Err(bad("the client's first HTTP/2 frame was not SETTINGS"));
    }
    // SETTINGS is six bytes per setting, and RFC 7540 defines six of them; anything near the
    // minimum frame size is not a SETTINGS frame a client would send.
    if length > H2_MIN_MAX_FRAME_BYTES {
        return Err(bad(
            "the client's SETTINGS frame is larger than any peer accepts",
        ));
    }
    let start = prefix.len();
    prefix.resize(start + length, 0);
    io.read_exact(&mut prefix[start..]).await?;
    prefix.extend_from_slice(&stream_one);
    Ok(Prefixed {
        prefix,
        pos: 0,
        inner: io,
    })
}

/// A connection with some bytes put back in front of what it reads next.
struct Prefixed<T> {
    prefix: Vec<u8>,
    pos: usize,
    inner: T,
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Prefixed<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            if self.pos == self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Prefixed<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Answer an `Upgrade: h2c` request with `101` and serve the connection as HTTP/2 from then on,
/// starting with the upgrade request itself as stream 1 (`stream_one`, from [`h2c_stream_one`]).
#[allow(clippy::too_many_arguments)]
async fn upgrade_to_h2c(
    req: Request<Incoming>,
    stream_one: Vec<u8>,
    connection_id: ConnectionId,
    server_id: crate::state::ServerId,
    llm_client: &OllamaClient,
    app_state: &Arc<AppState>,
    status_tx: &mpsc::UnboundedSender<String>,
    protocol: &Arc<HttpProtocol>,
    filter: &Arc<crate::server::http_common::handler::RequestFilter>,
    connection_permit: &Arc<crate::server::accept_bounded::ConnectionPermit>,
) -> Response<Full<Bytes>> {
    let llm_clone = llm_client.clone();
    let app_state_clone = app_state.clone();
    let status_tx_clone = status_tx.clone();
    let protocol_clone = protocol.clone();
    let filter_clone = filter.clone();
    // The upgraded connection outlives the HTTP/1 task, so it carries the connection-cap slot
    // with it.
    let permit_clone = Arc::clone(connection_permit);

    // Tracked, not detached: stop_server must abort this task too.
    app_state
        .spawn_server_task(server_id, async move {
            let _permit = permit_clone;
            let upgraded = match hyper::upgrade::on(req).await {
                Ok(upgraded) => upgraded,
                Err(e) => {
                    Log::new(Some(&status_tx_clone)).warn(format!("HTTP/2 upgrade failed: {}", e));
                    return;
                }
            };
            Log::new(Some(&status_tx_clone))
                .info(format!("Upgraded connection {} to HTTP/2", connection_id));
            let io = match h2c_with_stream_one(TokioIo::new(upgraded), stream_one).await {
                Ok(io) => io,
                Err(e) => {
                    Log::new(Some(&status_tx_clone)).warn(format!(
                        "HTTP/2 upgrade on connection {} abandoned: {}",
                        connection_id, e
                    ));
                    return;
                }
            };
            if let Err(e) = handle_upgraded_h2c_connection(
                io,
                connection_id,
                server_id,
                llm_clone,
                app_state_clone,
                status_tx_clone,
                protocol_clone,
                filter_clone,
            )
            .await
            {
                error!("Error handling upgraded h2c connection: {}", e);
            }
        })
        .await;

    Response::builder()
        .status(101)
        .header(hyper::header::UPGRADE, "h2c")
        .header(hyper::header::CONNECTION, "Upgrade")
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

/// Handle an upgraded h2c connection (only available with http2 feature)
#[allow(clippy::too_many_arguments)]
async fn handle_upgraded_h2c_connection<T>(
    io: T,
    connection_id: ConnectionId,
    server_id: crate::state::ServerId,
    llm_client: OllamaClient,
    app_state: Arc<AppState>,
    status_tx: mpsc::UnboundedSender<String>,
    _protocol: Arc<HttpProtocol>,
    filter: Arc<crate::server::http_common::handler::RequestFilter>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use crate::server::Http2Protocol;

    info!("Starting h2c connection for {}", connection_id);

    // Perform h2 server handshake
    // The same SETTINGS as a prior-knowledge HTTP/2 connection: stream count, windows, frame
    // and header-list sizes, and one body budget shared by the connection's streams.
    let mut h2_conn = crate::server::http2::h2_server::bounded_h2_builder()
        .handshake(io)
        .await?;
    let body_budget = crate::server::http2::h2_server::BodyBudget::new();

    let protocol = Arc::new(Http2Protocol::new());

    // The upgraded connection gets the same idle bound as the HTTP/1 one it came from:
    // reaching h2c costs one request, after which an unbounded peer could hold the stream — and
    // the slot it carried across — indefinitely.
    let activity = Arc::new(crate::server::accept_bounded::ConnectionActivity::new());

    // Accept requests on the h2 connection
    loop {
        let accepted = tokio::select! {
            accepted = h2_conn.accept() => accepted,
            _ = crate::server::accept_bounded::watch_idle(
                Arc::clone(&activity),
                IDLE_BETWEEN_REQUESTS_TIMEOUT,
            ) => {
                debug!(
                    "H2C connection {} idle for {}s; closing",
                    connection_id,
                    IDLE_BETWEEN_REQUESTS_TIMEOUT.as_secs()
                );
                break;
            }
        };
        match accepted {
            Some(result) => {
                let (request, send_response) = result?;

                let llm_clone = llm_client.clone();
                let app_state_clone = app_state.clone();
                let status_tx_clone = status_tx.clone();
                let protocol_clone = protocol.clone();
                let filter_clone = filter.clone();
                let activity_clone = Arc::clone(&activity);
                let stream_budget = body_budget.clone();

                // Spawn task to handle this HTTP/2 request
                // Tracked, not detached: stop_server must abort this task too.
                let task_owner = app_state.clone();
                task_owner
                    .spawn_server_task(server_id, async move {
                        // In flight for the whole request, so a model round-trip or a parked
                        // `manual` event reads as work rather than as an idle connection.
                        let _busy = activity_clone.busy();
                        if let Err(e) = crate::server::http2::h2_server::handle_h2_request(
                            request,
                            send_response,
                            connection_id,
                            server_id,
                            llm_clone,
                            app_state_clone,
                            status_tx_clone,
                            protocol_clone,
                            filter_clone,
                            stream_budget,
                        )
                        .await
                        {
                            error!("Error handling h2c request: {}", e);
                        }
                    })
                    .await;
            }
            None => {
                // Connection closed
                info!("H2C connection {} closed", connection_id);
                break;
            }
        }
    }

    Ok(())
}
