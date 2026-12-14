//! `--access-log-file`: every access-log entry as one JSON line in a file, redacted and
//! size-capped with rotation.
//!
//! The in-memory access log keeps the last 1000 entries for MCP and the dashboard; this is the
//! durable copy an operator greps, ships or replays later. It is opt-in, written from
//! `AppState::record_access_log_inner` (shared code — no protocol writes anything), and three
//! things hold for every line:
//!
//! - **Redacted.** The request and the response go through
//!   [`crate::utils::redact::redact_sensitive`], so a credential-named field (`password`,
//!   `api_key`, `authorization`, …) is written as `<redacted>` at any depth, and the JSON is
//!   passed through [`crate::utils::sanitize::json_text`] so DEL and C1 controls a peer sent
//!   are written as `\u` escapes rather than raw bytes a `tail -f` would paint.
//! - **Never in the way.** Lines go over a bounded channel ([`QUEUE_LINES`]) to a writer
//!   thread; recording never blocks or does I/O on the event path. A line that finds the
//!   queue full is dropped and counted ([`AccessLogFile::dropped`], exported as
//!   `netget_access_log_file_dropped_lines_total`).
//! - **Bounded on disk.** When the next line would take the file past `max_bytes`, the file
//!   is rotated: `<path>.1` … `<path>.<keep>` shift up by one, the oldest is deleted, and a
//!   fresh file starts. With `keep` 0 the file is truncated instead. A single line larger
//!   than `max_bytes` is still written, alone in its file.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::Arc;

use anyhow::{Context, Result};

use crate::state::app_state::AccessLogEntry;

/// Lines that may wait for the writer before new ones are dropped.
pub const QUEUE_LINES: usize = 4096;

/// The default size at which the file is rotated (`--access-log-max-bytes`).
pub const DEFAULT_MAX_BYTES: u64 = 10 * 1024 * 1024;

/// The default number of rotated files kept beside the live one (`--access-log-keep`).
pub const DEFAULT_KEEP: usize = 3;

/// An open access-log file: the sending half of the writer thread's queue.
pub struct AccessLogFile {
    path: PathBuf,
    tx: SyncSender<String>,
    dropped: Arc<AtomicU64>,
}

impl std::fmt::Debug for AccessLogFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessLogFile")
            .field("path", &self.path)
            .finish()
    }
}

/// One entry as the line written to the file, redacted, without the trailing newline.
pub fn line_for(entry: &AccessLogEntry) -> String {
    let mut redacted = entry.clone();
    redacted.request = crate::utils::redact::redact_sensitive(&entry.request);
    redacted.response = entry
        .response
        .iter()
        .map(crate::utils::redact::redact_sensitive)
        .collect();
    let json = serde_json::to_string(&redacted).unwrap_or_else(|e| {
        serde_json::json!({"id": entry.id, "error": format!("unserialisable entry: {e}")})
            .to_string()
    });
    crate::utils::sanitize::json_text(&json)
}

impl AccessLogFile {
    /// Open (append to) `path`, creating it and its directory, and start the writer thread.
    /// Fails at once when the file cannot be opened, so a bad path stops startup instead of
    /// losing every line quietly.
    pub fn open(path: &Path, max_bytes: u64, keep: usize) -> Result<Self> {
        if cfg!(target_arch = "wasm32") {
            anyhow::bail!("--access-log-file needs a filesystem, which the browser build has not");
        }
        anyhow::ensure!(max_bytes > 0, "--access-log-max-bytes must be at least 1");
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("create the directory of {}", path.display()))?;
        }
        let file = open_append(path)?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        let (tx, rx) = sync_channel::<String>(QUEUE_LINES);
        let mut writer = Writer {
            path: path.to_path_buf(),
            file,
            size,
            max_bytes,
            keep,
        };
        std::thread::Builder::new()
            .name("netget-access-log".to_string())
            .spawn(move || {
                // Ends when every sender is gone: the AppState that owned it was dropped.
                while let Ok(line) = rx.recv() {
                    if let Err(e) = writer.write_line(&line) {
                        tracing::error!(
                            "access-log file {}: {e:#}; this line is lost",
                            writer.path.display()
                        );
                    }
                }
            })
            .context("start the access-log writer thread")?;
        Ok(Self {
            path: path.to_path_buf(),
            tx,
            dropped: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Queue one entry. Never blocks: a full queue drops the line and counts it.
    pub fn record(&self, entry: &AccessLogEntry) {
        match self.tx.try_send(line_for(entry)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Lines dropped because the writer had fallen [`QUEUE_LINES`] behind.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

fn open_append(path: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("open access-log file {}", path.display()))
}

struct Writer {
    path: PathBuf,
    file: std::fs::File,
    size: u64,
    max_bytes: u64,
    keep: usize,
}

impl Writer {
    fn write_line(&mut self, line: &str) -> Result<()> {
        let len = line.len() as u64 + 1;
        if self.size > 0 && self.size + len > self.max_bytes {
            self.rotate()?;
        }
        self.file.write_all(line.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.file.flush()?;
        self.size += len;
        Ok(())
    }

    fn rotated(&self, n: usize) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(format!(".{n}"));
        PathBuf::from(name)
    }

    fn rotate(&mut self) -> Result<()> {
        if self.keep == 0 {
            self.file = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&self.path)
                .with_context(|| format!("truncate {}", self.path.display()))?;
            // Writes after a truncate through an append handle would land at the old offset
            // on some platforms; reopen for appending.
            self.file = open_append(&self.path)?;
            self.size = 0;
            return Ok(());
        }
        let _ = std::fs::remove_file(self.rotated(self.keep));
        for n in (1..self.keep).rev() {
            let from = self.rotated(n);
            if from.exists() {
                std::fs::rename(&from, self.rotated(n + 1))
                    .with_context(|| format!("rotate {}", from.display()))?;
            }
        }
        std::fs::rename(&self.path, self.rotated(1))
            .with_context(|| format!("rotate {}", self.path.display()))?;
        self.file = open_append(&self.path)?;
        self.size = 0;
        Ok(())
    }
}
