//! The SFTP subsystem's packet-length bound, enforced beneath russh-sftp.
//!
//! russh-sftp 2.1's `read_packet` is `read_u32`, then `vec![0; length]`, then `read_exact`: the
//! peer's 4-byte length decides the allocation, with nothing in between. `FF FF FF FF` asked for
//! 4 GiB; on a host that refuses the allocation the process aborts (an allocation failure is not
//! a panic), and on one that grants it lazily the subsystem waits for 4 GiB that never come.
//!
//! [`SftpLengthGuard`] sits between the SSH channel and russh-sftp and tracks the framing as the
//! bytes pass: every SFTP packet is a 4-byte big-endian length and that many bytes. A length
//! over [`super::MAX_SFTP_PACKET_BYTES`] is never handed on. The read fails with
//! `UnexpectedEof` instead — the one error russh-sftp's loop stops on (any other it logs and
//! retries forever) — and the guard fires its one-shot so the server closes the channel, which
//! is what OpenSSH's `sftp-server` does with a bad message length.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;

use super::MAX_SFTP_PACKET_BYTES;

/// An SFTP byte stream whose packet lengths are checked before anything reads them.
pub struct SftpLengthGuard<S> {
    inner: S,
    /// The length header being assembled, and how many of its bytes have passed.
    header: [u8; 4],
    header_have: usize,
    /// Payload bytes of the current packet still to pass.
    remaining: usize,
    /// Fired once, when a length is refused. Dropped unsent otherwise.
    refused: Option<oneshot::Sender<()>>,
    tripped: bool,
}

impl<S> SftpLengthGuard<S> {
    /// The guard, and the receiver that resolves `Ok` if and when it refuses a length.
    pub fn new(inner: S) -> (Self, oneshot::Receiver<()>) {
        let (tx, rx) = oneshot::channel();
        (
            Self {
                inner,
                header: [0; 4],
                header_have: 0,
                remaining: 0,
                refused: Some(tx),
                tripped: false,
            },
            rx,
        )
    }

    /// Advance the framing over bytes about to be handed on; `false` when one of them completes
    /// a length past the bound.
    fn scan(&mut self, mut bytes: &[u8]) -> bool {
        while !bytes.is_empty() {
            if self.remaining > 0 {
                let n = self.remaining.min(bytes.len());
                self.remaining -= n;
                bytes = &bytes[n..];
                continue;
            }
            self.header[self.header_have] = bytes[0];
            self.header_have += 1;
            bytes = &bytes[1..];
            if self.header_have == 4 {
                self.header_have = 0;
                let length = u32::from_be_bytes(self.header) as usize;
                if length > MAX_SFTP_PACKET_BYTES {
                    return false;
                }
                self.remaining = length;
            }
        }
        true
    }

    fn refuse(&mut self) -> io::Error {
        self.tripped = true;
        if let Some(tx) = self.refused.take() {
            let _ = tx.send(());
        }
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "SFTP packet length over the bound",
        )
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SftpLengthGuard<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.tripped {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "SFTP subsystem ended after an oversized packet",
            )));
        }
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let fresh = buf.filled()[before..].to_vec();
                if self.scan(&fresh) {
                    Poll::Ready(Ok(()))
                } else {
                    // Nothing of this read is handed on: the length that tripped is in it.
                    buf.set_filled(before);
                    Poll::Ready(Err(self.refuse()))
                }
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SftpLengthGuard<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
