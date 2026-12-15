//! Forwarding an `http_request` to a real HTTP server for an `upstream` rule
//! (`crate::llm::upstream`), and translating its response into `send_http_response`.
//!
//! The translation is exact or it is refused: `send_http_response` carries a status, one value
//! per header name and a UTF-8 body, so a binary body, a header the real server sent twice
//! that cannot be folded into one (`Set-Cookie`), or a body over the cap is an error and the
//! request fails closed. What is dropped on purpose, because it describes one exchange and not
//! the answer: the hop-by-hop headers, `Content-Length` (hyper writes its own) and `Date`
//! (hyper writes its own; a recorded one would make every answer differ from the last).
//!
//! The request is sent as the client sent it — method, path, query, body, headers — less the
//! hop-by-hop headers, `Host` (the upstream's own is sent), `Content-Length` (recomputed) and
//! `Accept-Encoding` (identity is asked for, so the body arrives as text). Redirects are passed
//! through, never followed, and no proxy is used.

use serde_json::{json, Map, Value};

use crate::llm::upstream::UpstreamTarget;

/// The largest upstream response body recorded; the request cap's size, so a recorded answer
/// is never bigger than what the server accepts.
pub const MAX_UPSTREAM_BODY_BYTES: usize = crate::server::http_common::MAX_REQUEST_BODY_BYTES;

/// Request headers that describe the hop to NetGet, not the request.
const REQUEST_HEADERS_NOT_FORWARDED: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "accept-encoding",
];

/// Response headers that describe one exchange, not the answer.
const RESPONSE_HEADERS_NOT_RECORDED: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "date",
];

/// The process's one client for upstream HTTP servers: no redirects followed, no proxy, no
/// automatic decompression (the crate's gzip feature is off, and identity is asked for).
#[cfg(not(target_arch = "wasm32"))]
fn client() -> &'static reqwest::Client {
    static CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    });
    &CLIENT
}

/// The URL to send an `http_request` event to at `upstream`.
pub fn upstream_url(upstream: &UpstreamTarget, event: &Value) -> anyhow::Result<String> {
    let path = event
        .get("path")
        .and_then(Value::as_str)
        .filter(|p| p.starts_with('/'))
        .ok_or_else(|| anyhow::anyhow!("the request has no path to forward"))?;
    let base = if upstream.address.contains("://") {
        upstream.address.trim_end_matches('/').to_string()
    } else {
        format!("http://{}", upstream.host_port())
    };
    let query = event
        .get("query_string")
        .and_then(Value::as_str)
        .filter(|q| !q.is_empty())
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    Ok(format!("{base}{path}{query}"))
}

/// Forward one `http_request` event and translate the answer.
#[cfg(not(target_arch = "wasm32"))]
pub async fn forward(upstream: &UpstreamTarget, event: &Value) -> anyhow::Result<Vec<Value>> {
    if event.get("body_is_binary").and_then(Value::as_bool) == Some(true) {
        anyhow::bail!(
            "the request body is not UTF-8, and the event holds only a lossy decoding of it, \
             so it cannot be forwarded as sent"
        );
    }
    let method = event
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("the request has no method"))?;
    let method = reqwest::Method::from_bytes(method.as_bytes())
        .map_err(|_| anyhow::anyhow!("'{method}' is not an HTTP method"))?;
    let url = upstream_url(upstream, event)?;
    let mut request = client()
        .request(method, &url)
        .timeout(upstream.timeout)
        .header("accept-encoding", "identity");
    if let Some(headers) = event.get("headers").and_then(Value::as_object) {
        for (name, value) in headers {
            let lower = name.to_ascii_lowercase();
            if REQUEST_HEADERS_NOT_FORWARDED.contains(&lower.as_str()) {
                continue;
            }
            if let Some(value) = value.as_str() {
                request = request.header(name.as_str(), value);
            }
        }
    }
    let body = event.get("body").and_then(Value::as_str).unwrap_or("");
    if !body.is_empty() {
        request = request.body(body.to_string());
    }
    let response = request.send().await?;
    let status = response.status().as_u16();
    let headers = response_headers(response.headers())?;
    if let Some(declared) = response.content_length() {
        if declared > MAX_UPSTREAM_BODY_BYTES as u64 {
            anyhow::bail!(
                "the response declares a {declared}-byte body, over the \
                 {MAX_UPSTREAM_BODY_BYTES}-byte cap"
            );
        }
    }
    let mut response = response;
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len() + chunk.len() > MAX_UPSTREAM_BODY_BYTES {
            anyhow::bail!("the response body exceeds the {MAX_UPSTREAM_BODY_BYTES}-byte cap");
        }
        bytes.extend_from_slice(&chunk);
    }
    let body = String::from_utf8(bytes).map_err(|_| {
        anyhow::anyhow!(
            "the response body is not UTF-8 text, which send_http_response cannot carry"
        )
    })?;
    let mut action = json!({
        "type": "send_http_response",
        "status": status,
        "body": body,
    });
    if !headers.is_empty() {
        action["headers"] = Value::Object(headers);
    }
    Ok(vec![action])
}

#[cfg(target_arch = "wasm32")]
pub async fn forward(_upstream: &UpstreamTarget, _event: &Value) -> anyhow::Result<Vec<Value>> {
    anyhow::bail!("the browser build cannot open a connection to a real HTTP server")
}

/// The response's headers as `send_http_response` carries them: one string per name. A name
/// the real server repeated is folded into one comma-separated value, as RFC 9110 allows for
/// list-valued fields, except `Set-Cookie`, which may not be folded and is refused.
#[cfg(not(target_arch = "wasm32"))]
fn response_headers(headers: &reqwest::header::HeaderMap) -> anyhow::Result<Map<String, Value>> {
    let mut out = Map::new();
    for name in headers.keys() {
        let lower = name.as_str().to_ascii_lowercase();
        if RESPONSE_HEADERS_NOT_RECORDED.contains(&lower.as_str()) {
            continue;
        }
        let mut values = Vec::new();
        for value in headers.get_all(name) {
            values.push(
                value
                    .to_str()
                    .map_err(|_| anyhow::anyhow!("response header '{name}' is not text"))?,
            );
        }
        if values.len() > 1 && lower == "set-cookie" {
            anyhow::bail!(
                "the response sets {} cookies, and send_http_response can send Set-Cookie once",
                values.len()
            );
        }
        out.insert(name.as_str().to_string(), Value::String(values.join(", ")));
    }
    Ok(out)
}
