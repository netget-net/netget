//! FTPS. Explicit mode (RFC 4217): `AUTH TLS` turns the control connection into TLS in place,
//! and after `PBSZ 0` and `PROT P` every data connection is TLS as well. Implicit mode
//! (`implicit_tls`): the control connection is TLS from its first byte and data connections
//! start protected. `CCC` (RFC 4217 §5) closes the control connection's TLS session and leaves
//! the socket open in clear text ([`clear_control`]).
//!
//! The server is always the TLS server, on the data connections too, whichever end opened them
//! (RFC 4217 §7). rustls does the TLS; this module holds the stream type both connections use
//! and the server's certificate: `cert_path`/`key_path`, or a self-signed one generated at
//! startup for `localhost`, `127.0.0.1` and `::1`.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{anyhow, Context as _, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, WriteHalf};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;

/// How a server does FTPS, resolved from its startup parameters.
#[derive(Clone)]
pub struct TlsSettings {
    /// The certificate both the control and the data connections present.
    pub config: Arc<ServerConfig>,
    /// `require_tls`: nothing but a few discovery commands before `AUTH TLS`, no transfer
    /// without `PROT P`, and no `CCC`.
    pub require_tls: bool,
    /// `implicit_tls`: the control connection is TLS from the first byte.
    pub implicit: bool,
    /// `allow_ccc`: `CCC` may return the control connection to clear text.
    pub allow_ccc: bool,
}

/// A control or data connection, before or after TLS.
pub enum MaybeTls {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl MaybeTls {
    pub fn is_tls(&self) -> bool {
        matches!(self, MaybeTls::Tls(_))
    }
}

impl AsyncRead for MaybeTls {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            MaybeTls::Plain(s) => Pin::new(s).poll_read(cx, buf),
            MaybeTls::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeTls {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            MaybeTls::Plain(s) => Pin::new(s).poll_write(cx, buf),
            MaybeTls::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            MaybeTls::Plain(s) => Pin::new(s).poll_flush(cx),
            MaybeTls::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            MaybeTls::Plain(s) => Pin::new(s).poll_shutdown(cx),
            MaybeTls::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// The control connection's write half, shared with the dashboard's peer task.
///
/// `AUTH TLS` has to take the half out, rejoin it with the read half and wrap the socket in
/// TLS, so the half sits in an `Option`: while it is out (only for the length of the
/// handshake, under the lock) a write fails rather than reaching the socket in the clear.
pub struct ControlWriter(pub Option<WriteHalf<MaybeTls>>);

fn taken() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::NotConnected,
        "the FTP control connection is being upgraded to TLS",
    )
}

impl AsyncWrite for ControlWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut().0.as_mut() {
            Some(w) => Pin::new(w).poll_write(cx, buf),
            None => Poll::Ready(Err(taken())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut().0.as_mut() {
            Some(w) => Pin::new(w).poll_flush(cx),
            None => Poll::Ready(Err(taken())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut().0.as_mut() {
            Some(w) => Pin::new(w).poll_shutdown(cx),
            None => Poll::Ready(Err(taken())),
        }
    }
}

/// The names the generated certificate is valid for: what a client on this machine dials.
const GENERATED_NAMES: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

/// The server's TLS configuration: the PEM files the operator named, or a self-signed
/// certificate for this machine's loopback names.
pub fn server_config(cert_path: Option<&str>, key_path: Option<&str>) -> Result<Arc<ServerConfig>> {
    match (cert_path, key_path) {
        (Some(cert), Some(key)) => {
            crate::server::tls_cert_manager::load_tls_config_from_files(cert, key)
        }
        (None, None) => generated(),
        _ => Err(anyhow!(
            "cert_path and key_path must be given together (or neither, for a generated \
             self-signed certificate)"
        )),
    }
}

fn generated() -> Result<Arc<ServerConfig>> {
    // `ServerConfig::builder()` needs a process-level provider, which an in-process caller
    // may not have installed.
    let _ = rustls::crypto::ring::default_provider().install_default();
    // rcgen reads a name that parses as an address as an IP SAN, the rest as DNS names.
    let certified = rcgen::generate_simple_self_signed(
        GENERATED_NAMES
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>(),
    )
    .context("generating the FTPS self-signed certificate")?;
    let key = PrivateKeyDer::try_from(certified.signing_key.serialize_der())
        .map_err(|e| anyhow!("the generated FTPS key did not parse: {e}"))?;
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certified.cert.der().to_vec())],
            key,
        )
        .context("building the FTPS TLS configuration")?;
    Ok(Arc::new(config))
}

/// The longest TLS record a peer may send while the server waits for its `close_notify`: the
/// 2^14 bytes of plaintext a record may carry, plus the 2048 bytes RFC 8446 §5.2 allows for
/// expansion.
const MAX_TLS_RECORD: usize = 16384 + 2048;

/// How many bytes of TLS records the server reads after its own `close_notify` while waiting for
/// the client's. A client that has just been told `200` to its `CCC` has nothing to send but
/// that alert; one that keeps sending records is not clearing the connection.
pub const MAX_BEFORE_CLOSE_NOTIFY: usize = 64 * 1024;

/// How `CCC`'s TLS shutdown ended.
pub enum Cleared {
    /// The TLS session is over and the socket is clear text. `leftover` is what the client sent
    /// after its `close_notify` (or, with `close_notify: false`, after the server's, sending
    /// none of its own): the start of its next clear-text command.
    Clear {
        tcp: TcpStream,
        leftover: Vec<u8>,
        close_notify: bool,
    },
    /// The client closed the connection.
    Closed,
    /// Nothing that ends the session arrived within the deadline.
    TimedOut,
    /// A record that did not decrypt, one too long to be TLS, or records and no `close_notify`.
    Failed(String),
}

/// `CCC` (RFC 4217 §5), once its `200` has gone out inside TLS: send `close_notify`, read the
/// client's, and hand back the bare socket.
///
/// RFC 4217 §5 has the server "shut down the TLS session on the socket and leave it open". The
/// client's `close_notify` has to be read through rustls, because a TLS 1.3 alert is encrypted
/// and looks like any other record; but rustls must not be handed the clear text that follows
/// it, which it would read as a corrupt record. So the socket is read here and fed to rustls one
/// whole record at a time, by the record header's length, and whatever follows the
/// `close_notify` is returned as clear text. A client that sends no `close_notify` of its own
/// (curl's default `--ftp-ssl-ccc-mode passive` "will not reply to the shutdown from the
/// server") is recognised by its next byte: a TLS record starts with a content type from 20 to
/// 24, an FTP command with a letter.
///
/// `deadline` bounds the whole wait.
pub async fn clear_control(tls: TlsStream<TcpStream>, deadline: Duration) -> Cleared {
    let (mut tcp, mut conn) = tls.into_inner();
    conn.send_close_notify();
    let mut alert = Vec::new();
    while conn.wants_write() {
        if let Err(e) = conn.write_tls(&mut alert) {
            return Cleared::Failed(format!("encoding close_notify: {e}"));
        }
    }
    let until = tokio::time::Instant::now() + deadline;
    match tokio::time::timeout_at(until, async {
        tcp.write_all(&alert).await?;
        tcp.flush().await
    })
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Cleared::Failed(format!("sending close_notify: {e}")),
        Err(_) => return Cleared::TimedOut,
    }

    let mut buf: Vec<u8> = Vec::new();
    let mut consumed = 0usize;
    loop {
        if let Some(&first) = buf.first() {
            if !(20..=24).contains(&first) {
                return Cleared::Clear {
                    tcp,
                    leftover: buf,
                    close_notify: false,
                };
            }
            if buf.len() >= 5 {
                let len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                if len > MAX_TLS_RECORD {
                    return Cleared::Failed(format!("a {len}-byte TLS record"));
                }
                if buf.len() >= 5 + len {
                    let mut record: &[u8] = &buf[..5 + len];
                    while !record.is_empty() {
                        if let Err(e) = conn.read_tls(&mut record) {
                            return Cleared::Failed(format!("reading a TLS record: {e}"));
                        }
                    }
                    let state = match conn.process_new_packets() {
                        Ok(state) => state,
                        Err(e) => return Cleared::Failed(format!("a TLS record: {e}")),
                    };
                    // Application data after the server's 200 has no command it could belong
                    // to; it goes with the session.
                    let mut sink = [0u8; 4096];
                    let mut unread = state.plaintext_bytes_to_read();
                    while unread > 0 {
                        match std::io::Read::read(&mut conn.reader(), &mut sink) {
                            Ok(n) if n > 0 => unread = unread.saturating_sub(n),
                            _ => break,
                        }
                    }
                    buf.drain(..5 + len);
                    if state.peer_has_closed() {
                        return Cleared::Clear {
                            tcp,
                            leftover: buf,
                            close_notify: true,
                        };
                    }
                    consumed += 5 + len;
                    if consumed > MAX_BEFORE_CLOSE_NOTIFY {
                        return Cleared::Failed(format!(
                            "{consumed} bytes of TLS records and no close_notify"
                        ));
                    }
                    continue;
                }
            }
        }
        let mut chunk = [0u8; 4096];
        match tokio::time::timeout_at(until, tcp.read(&mut chunk)).await {
            Err(_) => return Cleared::TimedOut,
            Ok(Ok(0)) => return Cleared::Closed,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(e)) => return Cleared::Failed(format!("reading: {e}")),
        }
    }
}
