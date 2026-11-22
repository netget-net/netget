//! NetGet wrapper for E2E testing
//!
//! This module provides an extended wrapper around NetGet for testing,
//! with methods to control the process and extract information.

use anyhow::{Context, Result};
use regex::Regex;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

pub(crate) use crate::helpers::child_guard;

/// Information about a created server
#[derive(Debug, Clone)]
pub struct ServerInfo {
    pub id: u32,
    pub protocol: String,
    pub port: u16,
}

/// Extended NetGet wrapper for E2E testing
pub struct NetGetWrapper {
    process: Option<Child>,
    stdin: Option<tokio::process::ChildStdin>,
    output_buffer: Arc<Mutex<String>>,
    binary_path: PathBuf,
    script_path: Option<PathBuf>,
    stdout_reader_handle: Option<tokio::task::JoinHandle<()>>,
    stderr_reader_handle: Option<tokio::task::JoinHandle<()>>,
    /// OS-level tie so the child dies with this test binary even when `Drop`
    /// never runs — a `SIGKILL`, an abort, an interrupted run. See
    /// `tests/helpers/child_guard.rs`.
    death_tie: Option<child_guard::DeathTie>,
}

impl NetGetWrapper {
    /// Create a new NetGet wrapper
    pub fn new() -> Self {
        // Use cargo's env variable to get the actual binary path
        let binary_path = PathBuf::from(env!("CARGO_BIN_EXE_netget"));
        Self::with_binary(binary_path)
    }

    /// Create with specific binary path
    pub fn with_binary(binary_path: PathBuf) -> Self {
        Self {
            process: None,
            stdin: None,
            output_buffer: Arc::new(Mutex::new(String::new())),
            binary_path,
            script_path: None,
            stdout_reader_handle: None,
            stderr_reader_handle: None,
            death_tie: None,
        }
    }

    /// Run an inert script as the shell's input, without executing the writable
    /// script inode. Linux can refuse that inode with ETXTBSY during fixture setup.
    pub fn with_script(script_path: PathBuf) -> Self {
        let mut wrapper = Self::with_binary(PathBuf::from("/bin/sh"));
        wrapper.script_path = Some(script_path);
        wrapper
    }

    /// Start NetGet with specified model and features
    pub async fn start(&mut self, model: &str, features: Vec<&str>) -> Result<()> {
        if self.process.is_some() {
            anyhow::bail!("NetGet already started");
        }

        // Build command
        let mut cmd = Command::new(&self.binary_path);
        if let Some(script_path) = &self.script_path {
            cmd.arg(script_path);
        }
        cmd.arg("--model").arg(model);

        // Add feature flags
        for feature in features {
            cmd.arg(feature);
        }

        // Add test-specific flags

        // Setup pipes
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .process_group(0);

        // Start process
        let child = cmd
            .spawn()
            .with_context(|| format!("Failed to start NetGet binary at {:?}", self.binary_path))?;

        let (mut child, tie) = protect_child(child, child_guard::arm_death_tie).await?;
        self.death_tie = Some(tie);

        // Take stdin
        self.stdin = child.stdin.take();

        // Start output reader tasks
        if let Some(stdout) = child.stdout.take() {
            let buffer = self.output_buffer.clone();
            self.stdout_reader_handle = Some(tokio::spawn(async move {
                let reader = BufReader::new(stdout);
                let mut lines = reader.lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let mut buf = buffer.lock().await;
                    buf.push_str(&line);
                    buf.push('\n');
                }
            }));
        }

        if let Some(stderr) = child.stderr.take() {
            let buffer = self.output_buffer.clone();
            self.stderr_reader_handle = Some(tokio::spawn(async move {
                let reader = BufReader::new(stderr);
                let mut lines = reader.lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let mut buf = buffer.lock().await;
                    buf.push_str("[STDERR] ");
                    buf.push_str(&line);
                    buf.push('\n');
                }
            }));
        }

        self.process = Some(child);

        // Wait for startup
        tokio::time::sleep(Duration::from_secs(2)).await;

        Ok(())
    }

    /// Send user input to NetGet
    pub async fn send_user_input(&mut self, input: &str) -> Result<()> {
        let stdin = self
            .stdin
            .as_mut()
            .context("NetGet not started or stdin not available")?;

        stdin
            .write_all(input.as_bytes())
            .await
            .context("Failed to write to stdin")?;

        if !input.ends_with('\n') {
            stdin
                .write_all(b"\n")
                .await
                .context("Failed to write newline")?;
        }

        stdin.flush().await.context("Failed to flush stdin")?;

        Ok(())
    }

    /// Create a server with the given prompt and wait for it to start
    pub async fn create_server(&mut self, prompt: &str) -> Result<ServerInfo> {
        // Clear output buffer
        {
            let mut buf = self.output_buffer.lock().await;
            buf.clear();
        }

        // Send prompt
        self.send_user_input(prompt).await?;

        // Wait for server creation message
        let start_time = std::time::Instant::now();
        let timeout = Duration::from_secs(30);

        while start_time.elapsed() < timeout {
            tokio::time::sleep(Duration::from_millis(500)).await;

            let output = self.get_output().await;

            // Look for server creation pattern
            // Example: "Server #1: HTTP server started on port 8080"
            let re = Regex::new(r"Server #(\d+):\s*(\w+).*port\s+(\d+)")?;
            if let Some(caps) = re.captures(&output) {
                let id = caps[1].parse()?;
                let protocol = caps[2].to_string();
                let port = caps[3].parse()?;

                return Ok(ServerInfo { id, protocol, port });
            }

            // Also check for simpler pattern
            // Example: "Started HTTP on 0.0.0.0:8080"
            let re2 = Regex::new(r"Started\s+(\w+)\s+on\s+.*:(\d+)")?;
            if let Some(caps) = re2.captures(&output) {
                let protocol = caps[1].to_string();
                let port = caps[2].parse()?;

                return Ok(ServerInfo {
                    id: 1, // Assume first server
                    protocol,
                    port,
                });
            }
        }

        anyhow::bail!("Server creation timed out or not detected in output")
    }

    /// Get the current output buffer
    pub async fn get_output(&self) -> String {
        self.output_buffer.lock().await.clone()
    }

    /// Clear the output buffer
    pub async fn clear_output(&self) {
        self.output_buffer.lock().await.clear();
    }

    /// Wait for specific text to appear in output
    pub async fn wait_for_output(&self, text: &str, timeout: Duration) -> Result<()> {
        let start_time = std::time::Instant::now();

        while start_time.elapsed() < timeout {
            let output = self.get_output().await;
            if output.contains(text) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        anyhow::bail!("Timeout waiting for output: {}", text)
    }

    /// Check if NetGet process is still running
    pub fn is_running(&mut self) -> bool {
        if let Some(ref mut process) = self.process {
            match process.try_wait() {
                Ok(None) => true,
                Ok(Some(_)) => {
                    // try_wait reaps: do not retain an armed numeric PID after
                    // the kernel is free to reuse it for an unrelated process.
                    if let Some(mut tie) = self.death_tie.take() {
                        tie.disarm();
                    }
                    false
                }
                Err(_) => false,
            }
        } else {
            false
        }
    }

    /// Stop NetGet gracefully
    pub async fn stop(&mut self) -> Result<()> {
        // Keep the child in self across every await. Cancelling stop must not
        // detach its only owner while leaving this wrapper alive.
        if let Some(process) = self.process.as_mut() {
            let stdin = self.stdin.take();
            let graceful = async {
                if let Some(mut stdin) = stdin {
                    let _ = stdin.write_all(b"exit\n").await;
                    let _ = stdin.flush().await;
                }
                process.wait().await
            };
            match tokio::time::timeout(Duration::from_secs(1), graceful).await {
                Ok(result) => {
                    result.context("Failed to reap NetGet process")?;
                }
                Err(_) => {
                    signal_owned_process(process);
                    tokio::time::timeout(Duration::from_secs(2), process.wait())
                        .await
                        .context("Timed out reaping NetGet after termination")?
                        .context("Failed to reap NetGet process")?;
                }
            }
        }
        self.process.take();

        // Released only once the process has been waited for.
        if let Some(mut tie) = self.death_tie.take() {
            tie.disarm();
        }

        // Abort background reader tasks
        if let Some(handle) = self.stdout_reader_handle.take() {
            handle.abort();
        }
        if let Some(handle) = self.stderr_reader_handle.take() {
            handle.abort();
        }

        Ok(())
    }

    /// Get server port by ID from output
    pub async fn get_server_port(&self, server_id: u32) -> Option<u16> {
        let output = self.get_output().await;
        let pattern = format!(r"Server #{}:.*port\s+(\d+)", server_id);
        let re = Regex::new(&pattern).ok()?;

        re.captures(&output).and_then(|caps| caps[1].parse().ok())
    }

    /// Send a command and wait for completion
    pub async fn execute_command(&mut self, command: &str, wait_time: Duration) -> Result<String> {
        self.clear_output().await;
        self.send_user_input(command).await?;
        tokio::time::sleep(wait_time).await;
        Ok(self.get_output().await)
    }
}

impl Drop for NetGetWrapper {
    fn drop(&mut self) {
        // Abort background reader tasks to prevent hanging
        if let Some(handle) = self.stdout_reader_handle.take() {
            handle.abort();
        }
        if let Some(handle) = self.stderr_reader_handle.take() {
            handle.abort();
        }

        let mut tie = self.death_tie.take();
        if let Some(mut process) = self.process.take() {
            if matches!(process.try_wait(), Ok(Some(_))) {
                if let Some(tie) = tie.as_mut() {
                    tie.disarm();
                }
                return;
            }
            signal_owned_process(&mut process);
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(async move {
                    if matches!(
                        tokio::time::timeout(Duration::from_secs(2), process.wait()).await,
                        Ok(Ok(_))
                    ) {
                        if let Some(tie) = tie.as_mut() {
                            tie.disarm();
                        }
                    }
                    // On failure/cancellation the armed tie remains a backstop.
                });
            }
            // With no runtime, kill_on_drop and the armed OS tie still clean up.
        } else if let Some(tie) = tie.as_mut() {
            tie.disarm();
        }
    }
}

fn signal_owned_process(child: &mut Child) {
    // This wrapper creates a private process group at spawn, so no unrelated
    // process shares its group. A reaped child's id is None and never signalled.
    if let Some(pid) = child.id() {
        unsafe { libc::killpg(pid as libc::pid_t, libc::SIGKILL) };
        let _ = child.start_kill();
    }
}

async fn protect_child(
    mut child: Child,
    arm: impl FnOnce(u32) -> Option<child_guard::DeathTie>,
) -> Result<(Child, child_guard::DeathTie)> {
    let pid = child.id().context("Spawned child has no process ID")?;
    if let Some(tie) = arm(pid) {
        return Ok((child, tie));
    }
    signal_owned_process(&mut child);
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    anyhow::bail!("Failed to arm parent-death cleanup for child {pid}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_server_info() {
        let info = ServerInfo {
            id: 1,
            protocol: "HTTP".to_string(),
            port: 8080,
        };
        assert_eq!(info.id, 1);
        assert_eq!(info.port, 8080);
    }

    #[tokio::test]
    async fn failed_death_tie_arming_kills_and_reaps_child() {
        let child = Command::new("/bin/sleep")
            .arg("600")
            .kill_on_drop(true)
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        let result = protect_child(child, |_| None).await;
        assert!(result.is_err());
        assert_ne!(
            unsafe { libc::kill(pid as libc::pid_t, 0) },
            0,
            "failure to arm cannot leave a live or unreaped child"
        );
    }
}
