//! The HTTP server's inbound path, in the order a connection meets it: hyper's HTTP/1
//! connection (request line, headers, `Content-Length` and chunked bodies, pipelining), then
//! NetGet's own code — `http::h2c_stream_one` on every request (the HEADERS frame an
//! `Upgrade: h2c` request becomes), `http_common::extract_request_data_within` (the body,
//! bounded by `http::MAX_BODY_BYTES`) and `http::request_event_data` (path, query and body as the model
//! sees them).
//!
//! The input is everything the peer sends on one connection. It is served by the vendored
//! hyper the server runs, over an in-memory socket that reports end-of-file after the input and
//! swallows the responses, on a current-thread runtime, so every input runs to completion.
//!
//! Asserted: nothing panics; no event reports a body over the bound; the event's
//! `body_bytes` agrees with its body; and every h2c HEADERS frame is one well-formed frame —
//! its length field is its payload's length, the payload fits the smallest frame every HTTP/2
//! peer accepts, and it opens stream 1 with END_STREAM and END_HEADERS.
//!
//! One thing on this path recurses: `extract_request_data` parses every UTF-8 body with
//! `serde_json` to pretty-print it on a trace line, and serde_json's own 128-level recursion
//! limit is the only depth bound there. The 100 000-deep JSON body in the corpus drives that
//! limit on every run. The query is parsed flat and the headers not at all; the 10 000-deep
//! bracketed query key and the 8 000-deep header value are there for the day either changes.

#![no_main]

use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use libfuzzer_sys::fuzz_target;
use netget::server::http::MAX_BODY_BYTES;
use netget::server::http_common::extract_request_data_within;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A socket that yields the input once, then end-of-file, and accepts any write.
struct Wire {
    input: Vec<u8>,
    pos: usize,
}

impl AsyncRead for Wire {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let n = (self.input.len() - self.pos).min(buf.remaining());
        let start = self.pos;
        buf.put_slice(&self.input[start..start + n]);
        self.pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn check_stream_one(frame: &[u8]) {
    assert!(frame.len() >= 9, "an h2c frame shorter than its header");
    let length = u32::from_be_bytes([0, frame[0], frame[1], frame[2]]) as usize;
    assert_eq!(
        length,
        frame.len() - 9,
        "the length field is not the payload's length"
    );
    assert!(
        length <= 16_384,
        "a HEADERS frame larger than every peer must accept"
    );
    assert_eq!(frame[3], 0x1, "not a HEADERS frame");
    assert_eq!(frame[4], 0x5, "not END_STREAM | END_HEADERS");
    assert_eq!(&frame[5..9], &[0, 0, 0, 1], "not stream 1");
}

async fn answer(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    if let Some(frame) = netget::server::http::h2c_stream_one(&req) {
        check_stream_one(&frame);
    }
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    if let Ok(request) = extract_request_data_within(req, "HTTP", &tx, MAX_BODY_BYTES).await {
        assert!(request.body_bytes.len() <= MAX_BODY_BYTES);
        let event = netget::server::http::request_event_data(&request);
        assert_eq!(
            event["body_bytes"].as_u64(),
            Some(request.body_bytes.len() as u64)
        );
        assert!(event["path"].is_string());
    }
    Ok(Response::new(Full::new(Bytes::from_static(b"ok"))))
}

fuzz_target!(|input: &[u8]| {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let io = TokioIo::new(Wire {
            input: input.to_vec(),
            pos: 0,
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(io, hyper::service::service_fn(answer))
            .await;
    });
});
