//! Android Debug Bridge host side: connects straight to a device's adbd over TCP (not to a
//! local adb server), authenticates with an RSA key when the device asks, and then opens one
//! stream per action - a shell command or a sync request - reporting each result as an event.
pub mod actions;

use crate::client::llm_budget::call_llm_for_client_batch;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event, EventType};
use crate::server::adb::keys;
use crate::server::adb::wire::{self, Message};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::{AccessLogOwner, ClientStatus};
pub use actions::AdbClientProtocol;
use anyhow::{bail, ensure, Context, Result};
use rsa::pkcs8::DecodePrivateKey;
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};

/// How long a device's owner has to approve a key it has not seen.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);
/// Output kept from one shell command.
pub const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
/// Entries read from one directory listing.
pub const MAX_LIST_ENTRIES: usize = 4096;
/// The comment sent with the public key: what the device shows next to the fingerprint.
const KEY_COMMENT: &str = "netget@netget";

/// One open stream: the two ids, and what the device has written that is not yet consumed.
struct Stream {
    local: u32,
    remote: u32,
    inbox: Vec<u8>,
    /// The device said OKAY to the last WRTE.
    acknowledged: bool,
    closed: bool,
}

struct Link<R, W> {
    reader: R,
    writer: W,
    checksums: bool,
    /// The largest payload the device accepts.
    max_out: usize,
    next_local: u32,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Link<R, W> {
    async fn send(&mut self, command: u32, arg0: u32, arg1: u32, data: &[u8]) -> Result<usize> {
        let bytes = Message::new(command, arg0, arg1, data).encode(self.checksums);
        tokio::time::timeout(wire::IO_TIMEOUT, self.writer.write_all(&bytes))
            .await
            .context("ADB write deadline")??;
        Ok(bytes.len())
    }

    async fn receive(&mut self, deadline: Duration) -> Result<Message> {
        wire::read_message(
            &mut self.reader,
            deadline,
            wire::MAX_PAYLOAD,
            self.checksums,
        )
        .await?
        .context("the device closed the connection")
    }

    /// Open a stream to a service. `None` when the device refuses it.
    async fn open(&mut self, service: &str) -> Result<Option<Stream>> {
        let local = self.next_local;
        self.next_local = self.next_local.checked_add(1).unwrap_or(1).max(1);
        let mut name = service.as_bytes().to_vec();
        name.push(0);
        ensure!(
            name.len() <= self.max_out,
            "service name exceeds the device's payload size"
        );
        self.send(wire::A_OPEN, local, 0, &name).await?;
        loop {
            let message = self.receive(wire::IO_TIMEOUT).await?;
            match message.command {
                wire::A_OKAY if message.arg1 == local => {
                    return Ok(Some(Stream {
                        local,
                        remote: message.arg0,
                        inbox: Vec::new(),
                        acknowledged: true,
                        closed: false,
                    }))
                }
                wire::A_CLSE if message.arg1 == local => return Ok(None),
                // Leftovers of a stream this side has already closed.
                wire::A_OKAY | wire::A_CLSE | wire::A_WRTE => {}
                _ => bail!("{} while opening a stream", message.name()),
            }
        }
    }

    /// Take one message off the wire and apply it to the stream.
    async fn step(&mut self, stream: &mut Stream, limit: usize) -> Result<()> {
        let message = self.receive(wire::IO_TIMEOUT).await?;
        match message.command {
            wire::A_WRTE if message.arg1 == stream.local => {
                ensure!(
                    stream.inbox.len() + message.data.len() <= limit,
                    "the device sent more than {limit} bytes"
                );
                stream.inbox.extend_from_slice(&message.data);
                self.send(wire::A_OKAY, stream.local, stream.remote, &[])
                    .await?;
            }
            wire::A_OKAY if message.arg1 == stream.local => stream.acknowledged = true,
            wire::A_CLSE if message.arg1 == stream.local => stream.closed = true,
            wire::A_WRTE | wire::A_OKAY | wire::A_CLSE => {}
            _ => bail!("{} inside a stream", message.name()),
        }
        Ok(())
    }

    /// Write to the stream in payloads the device accepts, each acknowledged before the next.
    async fn write(&mut self, stream: &mut Stream, data: &[u8], limit: usize) -> Result<()> {
        for chunk in data.chunks(self.max_out) {
            ensure!(!stream.closed, "the device closed the stream");
            stream.acknowledged = false;
            self.send(wire::A_WRTE, stream.local, stream.remote, chunk)
                .await?;
            while !stream.acknowledged && !stream.closed {
                self.step(stream, limit).await?;
            }
        }
        Ok(())
    }

    /// Wait until the stream holds `count` unconsumed bytes, and take them.
    async fn take(&mut self, stream: &mut Stream, count: usize, limit: usize) -> Result<Vec<u8>> {
        while stream.inbox.len() < count {
            ensure!(!stream.closed, "the device closed the stream mid-reply");
            self.step(stream, limit).await?;
        }
        Ok(stream.inbox.drain(..count).collect())
    }

    /// Everything the device writes until it closes the stream.
    async fn read_to_close(&mut self, stream: &mut Stream, limit: usize) -> Result<Vec<u8>> {
        while !stream.closed {
            self.step(stream, limit).await?;
        }
        Ok(std::mem::take(&mut stream.inbox))
    }

    /// Close this side of the stream: the request to close when the device has not, the
    /// answer to its close when it has, as the adb host sends both.
    async fn close(&mut self, stream: &Stream) -> Result<()> {
        self.send(wire::A_CLSE, stream.local, stream.remote, &[])
            .await?;
        Ok(())
    }
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn stat_fields(target: &mut Value, mode: u32, size: u32, mtime: u32) {
    target["kind"] = json!(wire::type_name(mode));
    target["size"] = json!(size);
    target["permissions"] = json!(format!("{:o}", mode & 0o7777));
    target["mtime"] = json!(mtime);
}

/// Text when the bytes are UTF-8, hex otherwise.
fn encoded(bytes: Vec<u8>) -> (String, &'static str) {
    match String::from_utf8(bytes) {
        Ok(text) => (text, "utf8"),
        Err(binary) => (hex::encode(binary.as_bytes()), "hex"),
    }
}

/// What one request came to: the event to raise.
type Outcome = (&'static EventType, Value);

fn refused(request: &str, path: Option<&str>, message: &str) -> Outcome {
    let mut result = json!({"request": request, "ok": false, "message": crate::utils::sanitize::line_field(message)});
    if let Some(path) = path {
        result["path"] = json!(path);
    }
    (&*actions::RESULT_EVENT, result)
}

/// Run one action on its own stream. `Err` means the connection is no longer usable.
async fn perform<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    link: &mut Link<R, W>,
    shell_v2: bool,
    name: &str,
    action: &Value,
) -> Result<Outcome> {
    if name == "adb_shell" {
        let command = actions::command(action)?;
        let service = if shell_v2 {
            format!("shell,v2,raw:{command}")
        } else {
            format!("shell:{command}")
        };
        let Some(mut stream) = link.open(&service).await? else {
            return Ok(refused(name, None, "the device refused to run the command"));
        };
        let mut raw = link.read_to_close(&mut stream, MAX_OUTPUT_BYTES).await?;
        link.close(&stream).await?;
        let mut result = json!({"command": command});
        if shell_v2 {
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            while let Some((id, data)) = wire::take_shell_packet(&mut raw, MAX_OUTPUT_BYTES)? {
                match id {
                    wire::SHELL_STDOUT => stdout.extend(data),
                    wire::SHELL_STDERR => stderr.extend(data),
                    wire::SHELL_EXIT => {
                        result["exit_code"] = json!(data.first().copied().unwrap_or(0))
                    }
                    _ => {}
                }
            }
            result["stdout"] = json!(String::from_utf8_lossy(&stdout));
            result["stderr"] = json!(String::from_utf8_lossy(&stderr));
        } else {
            result["stdout"] = json!(String::from_utf8_lossy(&raw));
        }
        return Ok((&*actions::SHELL_RESULT_EVENT, result));
    }

    let path = actions::path(action)?;
    let Some(mut stream) = link.open("sync:").await? else {
        return Ok(refused(
            name,
            Some(&path),
            "the device refused the sync service",
        ));
    };
    let limit = actions::MAX_FILE_BYTES + wire::MAX_PAYLOAD;
    let outcome = match name {
        "adb_stat" => {
            link.write(
                &mut stream,
                &wire::sync_body(b"STAT", path.as_bytes()),
                limit,
            )
            .await?;
            let reply = link.take(&mut stream, 16, limit).await?;
            ensure!(&reply[..4] == b"STAT", "unexpected reply to STAT");
            let mode = word(&reply, 4);
            let mut result = json!({"path": path, "exists": mode != 0});
            if mode != 0 {
                stat_fields(&mut result, mode, word(&reply, 8), word(&reply, 12));
            }
            (&*actions::STAT_RESULT_EVENT, result)
        }
        "adb_list" => {
            link.write(
                &mut stream,
                &wire::sync_body(b"LIST", path.as_bytes()),
                limit,
            )
            .await?;
            let mut entries = Vec::new();
            loop {
                let header = link.take(&mut stream, 20, limit).await?;
                if &header[..4] == b"DONE" {
                    break;
                }
                ensure!(&header[..4] == b"DENT", "unexpected reply to LIST");
                let length = word(&header, 16) as usize;
                ensure!(
                    length <= wire::SYNC_PATH_MAX,
                    "directory entry name too long"
                );
                let name = link.take(&mut stream, length, limit).await?;
                ensure!(
                    entries.len() < MAX_LIST_ENTRIES,
                    "more than {MAX_LIST_ENTRIES} entries"
                );
                let mut entry = json!({"name": crate::utils::sanitize::line_field(&String::from_utf8_lossy(&name))});
                stat_fields(
                    &mut entry,
                    word(&header, 4),
                    word(&header, 8),
                    word(&header, 12),
                );
                entries.push(entry);
            }
            (
                &*actions::DIRECTORY_EVENT,
                json!({"path": path, "entries": entries}),
            )
        }
        "adb_pull" => {
            link.write(
                &mut stream,
                &wire::sync_body(b"RECV", path.as_bytes()),
                limit,
            )
            .await?;
            let mut content = Vec::new();
            loop {
                let header = link.take(&mut stream, 8, limit).await?;
                let length = word(&header, 4) as usize;
                match &header[..4] {
                    b"DONE" => {
                        let (data, encoding) = encoded(std::mem::take(&mut content));
                        let size = if encoding == "hex" {
                            data.len() / 2
                        } else {
                            data.len()
                        };
                        break (
                            &*actions::FILE_EVENT,
                            json!({"path": path, "size": size, "data": data, "encoding": encoding}),
                        );
                    }
                    b"DATA" => {
                        ensure!(length <= wire::SYNC_DATA_MAX, "DATA chunk too long");
                        ensure!(
                            content.len() + length <= actions::MAX_FILE_BYTES,
                            "the file exceeds {} bytes",
                            actions::MAX_FILE_BYTES
                        );
                        content.extend(link.take(&mut stream, length, limit).await?);
                    }
                    b"FAIL" => {
                        ensure!(length <= wire::SYNC_PATH_MAX, "FAIL message too long");
                        let message = link.take(&mut stream, length, limit).await?;
                        break refused(name, Some(&path), &String::from_utf8_lossy(&message));
                    }
                    _ => bail!("unexpected reply to RECV"),
                }
            }
        }
        "adb_push" => {
            let (data, permissions) = actions::push(action)?;
            let mut request = wire::sync_body(
                b"SEND",
                format!("{path},{}", 0o100000 | permissions).as_bytes(),
            );
            for chunk in data.chunks(wire::SYNC_DATA_MAX) {
                request.extend(wire::sync_body(b"DATA", chunk));
            }
            let mtime = crate::utils::clock::SystemTime::now()
                .duration_since(crate::utils::clock::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as u32);
            request.extend(wire::sync_value(b"DONE", mtime));
            link.write(&mut stream, &request, limit).await?;
            let header = link.take(&mut stream, 8, limit).await?;
            match &header[..4] {
                b"OKAY" => (
                    &*actions::RESULT_EVENT,
                    json!({"request": name, "path": path, "ok": true}),
                ),
                b"FAIL" => {
                    let length = word(&header, 4) as usize;
                    ensure!(length <= wire::SYNC_PATH_MAX, "FAIL message too long");
                    let message = link.take(&mut stream, length, limit).await?;
                    refused(name, Some(&path), &String::from_utf8_lossy(&message))
                }
                _ => bail!("unexpected reply to SEND"),
            }
        }
        other => bail!("{other} is not a request"),
    };
    if !stream.closed {
        // QUIT ends the sync session; the device then closes the stream.
        let _ = link
            .write(&mut stream, &wire::sync_value(b"QUIT", 0), limit)
            .await;
    }
    link.close(&stream).await?;
    Ok(outcome)
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    let key_path = ctx
        .startup_params
        .as_ref()
        .map(|p| p.get_optional_string("private_key_path"))
        .transpose()?
        .flatten();
    let key = match &key_path {
        Some(path) => {
            let pem = tokio::fs::read_to_string(path)
                .await
                .with_context(|| format!("cannot read private_key_path {path}"))?;
            Some(
                rsa::RsaPrivateKey::from_pkcs8_pem(&pem)
                    .ok()
                    .context("private_key_path does not hold a PKCS#8 RSA private key in PEM")?,
            )
        }
        None => None,
    };
    let stream = tokio::time::timeout(wire::IO_TIMEOUT, TcpStream::connect(&ctx.remote_addr))
        .await
        .context("ADB connect deadline")??;
    let local = stream.local_addr()?;
    let (reader, writer) = tokio::io::split(stream);
    let mut link = Link {
        reader,
        writer,
        checksums: true,
        max_out: wire::MAX_PAYLOAD_LEGACY,
        next_local: 1,
    };
    link.send(
        wire::A_CNXN,
        wire::VERSION,
        wire::MAX_PAYLOAD as u32,
        b"host::features=shell_v2",
    )
    .await?;
    let mut tokens = 0;
    let mut deadline = wire::IO_TIMEOUT;
    let hello = loop {
        let message =
            wire::read_message(&mut link.reader, deadline, wire::MAX_PAYLOAD_LEGACY, false)
                .await?
                .context("the device closed the connection during the handshake")?;
        match (message.command, message.arg0) {
            (wire::A_CNXN, _) => break message,
            (wire::A_AUTH, wire::AUTH_TOKEN) => {
                let key = key.as_ref().context(
                    "the device requires authentication; set private_key_path to an adb key it trusts",
                )?;
                ensure!(
                    message.data.len() == wire::TOKEN_SIZE,
                    "AUTH token of the wrong size"
                );
                tokens += 1;
                match tokens {
                    1 => {
                        let signature = keys::sign(key, &message.data)?;
                        link.send(wire::A_AUTH, wire::AUTH_SIGNATURE, 0, &signature)
                            .await?;
                    }
                    // The signature was not accepted: offer the public key, and give the
                    // device's owner time to approve it.
                    2 => {
                        let public = keys::encode_public(key, KEY_COMMENT)?;
                        link.send(wire::A_AUTH, wire::AUTH_RSAPUBLICKEY, 0, &public)
                            .await?;
                        deadline = APPROVAL_TIMEOUT;
                    }
                    _ => bail!("the device rejected the key"),
                }
            }
            _ => bail!("{} during the handshake", message.name()),
        }
    };
    link.checksums = hello.arg0 < wire::VERSION;
    link.max_out = (hello.arg1 as usize).clamp(wire::MAX_PAYLOAD_LEGACY, wire::MAX_PAYLOAD);
    let properties = wire::parse_banner(&hello.data);
    let property = |key: &str| {
        properties
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| crate::utils::sanitize::token(v, 128))
    };
    ensure!(
        property("type").as_deref() == Some("device"),
        "the peer is not a device in the connected state"
    );
    let features: Vec<String> = property("features")
        .unwrap_or_default()
        .split(',')
        .filter(|f| !f.is_empty())
        .take(64)
        .map(str::to_string)
        .collect();
    let shell_v2 = features.iter().any(|f| f == "shell_v2");
    let mut connected = json!({
        "remote_addr": ctx.remote_addr,
        "features": features,
        "authenticated": tokens > 0,
    });
    for (field, key) in [
        ("product", "ro.product.name"),
        ("model", "ro.product.model"),
        ("device", "ro.product.device"),
    ] {
        if let Some(value) = property(key) {
            connected[field] = json!(value);
        }
    }

    ctx.state
        .update_client_status(ctx.client_id, ClientStatus::Connected)
        .await;
    let external =
        crate::client::command_support::register_command_channel(&ctx.state, ctx.client_id).await;
    let (internal_tx, internal_rx) = mpsc::channel::<Value>(16);
    let (event_tx, mut event_rx) = mpsc::channel::<Event>(16);
    event_tx.try_send(Event::new(&actions::CONNECTED_EVENT, connected))?;
    let events_ctx = ctx.clone();
    let dispatcher = tokio::spawn(async move {
        let protocol = AdbClientProtocol;
        while let Some(first) = event_rx.recv().await {
            // The session keeps running the model's earlier actions (and injected ones) while
            // this call is out, so their results queue here. With batching on, everything
            // already waiting is answered in one call; with it off, one result per call.
            let mut events = vec![first];
            if events_ctx
                .state
                .client_conversation_settings(events_ctx.client_id)
                .await
                .is_some_and(|(_, batching)| batching)
            {
                while events.len() < crate::protocol::metadata::MAX_BATCH_EVENTS {
                    match event_rx.try_recv() {
                        Ok(event) => events.push(event),
                        Err(_) => break,
                    }
                }
            }
            let instruction = events_ctx
                .state
                .get_instruction_for_client(events_ctx.client_id)
                .await
                .unwrap_or_default();
            let memory = events_ctx
                .state
                .get_memory_for_client(events_ctx.client_id)
                .await
                .unwrap_or_default();
            match call_llm_for_client_batch(
                &events_ctx.llm_client,
                &events_ctx.state,
                events_ctx.client_id.to_string(),
                &instruction,
                &memory,
                &events,
                &protocol,
                &events_ctx.status_tx,
            )
            .await
            {
                Ok(result) => {
                    if let Some(memory) = result.memory_updates {
                        events_ctx
                            .state
                            .set_memory_for_client(events_ctx.client_id, memory)
                            .await;
                    }
                    for action in result.actions {
                        if internal_tx.send(action).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    Log::new(Some(&events_ctx.status_tx)).warn(format!("ADB client handler: {e}"))
                }
            }
        }
    });
    let dispatcher_abort = dispatcher.abort_handle();
    ctx.state
        .register_client_task(ctx.client_id, dispatcher)
        .await;
    let session_ctx = ctx.clone();
    let task = tokio::spawn(async move {
        let result = session(
            &session_ctx,
            &mut link,
            shell_v2,
            external,
            internal_rx,
            event_tx,
        )
        .await;
        if result.is_err() {
            dispatcher_abort.abort();
        }
        let status = match result {
            Ok(()) => ClientStatus::Disconnected,
            Err(e) => {
                Log::new(Some(&session_ctx.status_tx)).warn(format!("ADB client ended: {e}"));
                ClientStatus::Error(e.to_string())
            }
        };
        session_ctx
            .state
            .update_client_status(session_ctx.client_id, status)
            .await;
        session_ctx
            .state
            .remove_client_handle(session_ctx.client_id)
            .await;
        let _ = session_ctx.status_tx.send("__UPDATE_UI__".into());
    });
    ctx.state.register_client_task(ctx.client_id, task).await;
    Ok(local)
}

fn answer(injected: &mut Option<ClientCommand>, outcome: Result<ClientSendOutcome>) {
    if let Some(command) = injected.take() {
        crate::client::command_support::reply(command, outcome);
    }
}

async fn session<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    ctx: &ConnectContext,
    link: &mut Link<R, W>,
    shell_v2: bool,
    mut external: mpsc::Receiver<ClientCommand>,
    mut internal: mpsc::Receiver<Value>,
    events: mpsc::Sender<Event>,
) -> Result<()> {
    loop {
        let (action, mut injected) = tokio::select! {
            command = external.recv() => match command {
                Some(c) => (c.action.clone(), Some(c)),
                None => return Ok(()),
            },
            action = internal.recv() => match action {
                Some(a) => (a, None),
                None => return Ok(()),
            },
        };
        let name = match AdbClientProtocol.execute_action(action.clone()) {
            Ok(ClientActionResult::Disconnect) => {
                let _ = link.writer.shutdown().await;
                answer(&mut injected, Ok(ClientSendOutcome::Disconnected));
                return Ok(());
            }
            Ok(ClientActionResult::Custom { name, .. }) => name,
            Ok(_) => continue,
            Err(e) => {
                answer(
                    &mut injected,
                    Ok(ClientSendOutcome::Rejected {
                        error: e.to_string(),
                    }),
                );
                continue;
            }
        };
        if injected.is_some() {
            // The content of a pushed file is the action's business, not the log's.
            let mut logged = action.clone();
            if let Some(data) = logged.get_mut("data") {
                *data = json!(format!("({} bytes)", data.as_str().map_or(0, str::len)));
            }
            ctx.state
                .record_access_log(
                    AccessLogOwner::Client(ctx.client_id.as_u32()),
                    "ADB",
                    None,
                    "injected_action",
                    logged,
                    vec![],
                )
                .await;
        }
        let result = perform(link, shell_v2, &name, &action).await;
        match &result {
            Ok(_) => answer(
                &mut injected,
                Ok(ClientSendOutcome::Executed {
                    detail: format!("{name} answered"),
                }),
            ),
            Err(e) => answer(&mut injected, Err(anyhow::anyhow!(e.to_string()))),
        }
        let (event, data) = result?;
        events
            .try_send(Event::new(event, data))
            .context("ADB event queue full; consumer stalled")?;
    }
}
