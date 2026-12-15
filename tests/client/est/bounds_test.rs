//! The EST client's bounds, against a test-written HTTPS server that answers every request with
//! one fixed body (the client cannot tell it from an EST server until it reads the answer):
//!
//! - `MAX_RESPONSE`: a body of exactly the bound is read (and refused for what it holds), one
//!   byte more is refused for its size;
//! - the depth screen (`scep::message::MAX_DEPTH`) before any typed decode: `MAX_DEPTH` nested
//!   SEQUENCEs pass it (and are refused as not a ContentInfo), one more is refused for depth, and
//!   a 3 000-level bomb is refused without the process dying;
//! - a client given no server address refuses to start.
use crate::helpers::pki::*;
use netget::client::est::MAX_RESPONSE;
use netget::server::scep::message::MAX_DEPTH;
use netget::state::{client_handles::ClientSendOutcome, AccessLogOwner};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// An HTTPS listener on 127.0.0.1 whose certificate the test CA issued; every request gets
/// `body` with status 200. Returns its address and the CA file.
async fn fixed_body_server(dir: &std::path::Path, body: Vec<u8>) -> (String, String) {
    let ca = Ca::new(dir, "EST bounds CA");
    let (cert, key) = ca.tls_pair("bounds", true);
    let chain: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut std::fs::read(cert).unwrap().as_slice())
            .collect::<Result<_, _>>()
            .unwrap();
    let key = rustls_pemfile::private_key(&mut std::fs::read(key).unwrap().as_slice())
        .unwrap()
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let body = Arc::new(body);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let body = body.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                // The request head; these requests carry no body.
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && head.len() < 16 * 1024 {
                    match tls.read(&mut byte).await {
                        Ok(1) => head.push(byte[0]),
                        _ => return,
                    }
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/pkcs7-mime; smime-type=certs-only\r\nContent-Transfer-Encoding: base64\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(reply.as_bytes()).await;
                let _ = tls.write_all(&body).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (addr.to_string(), ca.path("ca.pem"))
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = value.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend([0x81, n as u8]);
    } else if n < 0x10000 {
        out.extend([0x82, (n >> 8) as u8, n as u8]);
    } else {
        out.extend([0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(value);
    out
}

/// `levels` SEQUENCEs, each holding the next, built from the inside out.
fn nested(levels: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..levels {
        out = tlv(0x30, &out);
    }
    out
}

fn b64(der: &[u8]) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .encode(der)
        .into_bytes()
}

/// Fetch /cacerts from a server answering `body`; the est_response event data.
async fn cacerts_answer(body: Vec<u8>) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let (addr, ca) = fixed_body_server(dir.path(), body).await;
    let state = state();
    let cid = client_in(
        &state,
        "est",
        addr,
        "",
        vec![json!({"event_pattern": "*", "handler": {"type": "static", "actions": []}})],
        json!({"ca_file": ca}),
    )
    .await
    .unwrap();
    let outcome = state
        .send_to_client(
            cid,
            json!({"type": "est_get_cacerts"}),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    assert!(
        matches!(outcome, ClientSendOutcome::Probed { .. }),
        "{outcome:?}"
    );
    let owner = AccessLogOwner::Client(cid.as_u32());
    let data = logs(&state, owner, "est_response", 1).await[0]
        .request
        .clone();
    state.remove_client(cid).await;
    data
}

fn error(data: &Value) -> String {
    assert_eq!(data["status"], "no_response", "{data}");
    data["error"].as_str().unwrap_or_default().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn response_size_bound_from_both_sides() {
    // 'A' is base64 for zero bits: the body decodes, and is then refused for what it holds.
    let at = error(&cacerts_answer(vec![b'A'; MAX_RESPONSE]).await);
    assert!(!at.contains("response over"), "{at}");
    assert!(at.contains("not a ContentInfo"), "{at}");
    let over = error(&cacerts_answer(vec![b'A'; MAX_RESPONSE + 1]).await);
    assert!(over.contains("response over"), "{over}");
}

#[tokio::test(flavor = "multi_thread")]
async fn nesting_depth_bound_from_both_sides() {
    let at = error(&cacerts_answer(b64(&nested(MAX_DEPTH))).await);
    assert!(!at.contains("nested deeper"), "{at}");
    assert!(at.contains("not a ContentInfo"), "{at}");
    let over = error(&cacerts_answer(b64(&nested(MAX_DEPTH + 1))).await);
    assert!(over.contains("nested deeper"), "{over}");
    // A bomb well inside the size bound: refused by the screen, and the process is still here.
    let bomb = nested(3_000);
    assert!(b64(&bomb).len() < MAX_RESPONSE);
    let refused = error(&cacerts_answer(b64(&bomb)).await);
    assert!(refused.contains("nested deeper"), "{refused}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_without_a_server_refuses_to_start() {
    let state = state();
    let refused = client_in(&state, "est", String::new(), "", vec![], json!({})).await;
    assert!(refused.is_err(), "an EST client started without a server");
}
