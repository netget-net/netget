//! ISO 8583 acquirer: frames each message the model sends with the server's codec, reads the
//! host's messages and raises each as an event (sensitive elements masked), matched to the
//! request it answers by field 11.
pub mod actions;

use crate::client::llm_budget::call_llm_for_client;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event};
use crate::server::iso8583::codec::{self, Frame};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::ClientStatus;
pub use actions::Iso8583ClientProtocol;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::mpsc,
};

/// Requests awaiting a reply, by trace number.
pub const MAX_OUTSTANDING: usize = 64;

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    let framing = crate::server::iso8583::framing(ctx.startup_params.as_ref())?;
    let stream = tokio::time::timeout(codec::IO_TIMEOUT, TcpStream::connect(&ctx.remote_addr))
        .await
        .context("ISO 8583 connect deadline")??;
    let local = stream.local_addr()?;
    ctx.state
        .update_client_status(ctx.client_id, ClientStatus::Connected)
        .await;
    let external =
        crate::client::command_support::register_command_channel(&ctx.state, ctx.client_id).await;
    let (internal_tx, internal_rx) = mpsc::channel::<Value>(16);
    let (event_tx, mut event_rx) = mpsc::channel::<Event>(16);
    event_tx.try_send(Event::new(
        &actions::CONNECTED_EVENT,
        json!({"remote_addr": ctx.remote_addr, "spec": codec::SPEC, "length_header": framing.header.name()}),
    ))?;
    let events_ctx = ctx.clone();
    let dispatcher = tokio::spawn(async move {
        let protocol = Iso8583ClientProtocol;
        while let Some(event) = event_rx.recv().await {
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
            match call_llm_for_client(
                &events_ctx.llm_client,
                &events_ctx.state,
                events_ctx.client_id.to_string(),
                &instruction,
                &memory,
                Some(&event),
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
                    // The session sends these; what the host answers comes back here.
                    for action in result.actions {
                        if internal_tx.send(action).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => Log::new(Some(&events_ctx.status_tx))
                    .warn(format!("ISO 8583 client handler: {e}")),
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
            stream,
            framing,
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
                Log::new(Some(&session_ctx.status_tx)).warn(format!("ISO 8583 client ended: {e}"));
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

fn answer(command: Option<ClientCommand>, outcome: Result<ClientSendOutcome>) {
    if let Some(command) = command {
        crate::client::command_support::reply(command, outcome);
    }
}

async fn session(
    ctx: &ConnectContext,
    stream: TcpStream,
    framing: crate::server::iso8583::Framing,
    mut external: mpsc::Receiver<ClientCommand>,
    mut internal: mpsc::Receiver<Value>,
    events: mpsc::Sender<Event>,
) -> Result<()> {
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    let mut outstanding: BTreeSet<String> = BTreeSet::new();
    let mut next_stan: u32 = 1;
    loop {
        let (action, command) = tokio::select! {
            command = external.recv() => match command {
                Some(c) => (c.action.clone(), Some(c)),
                None => return Ok(()),
            },
            action = internal.recv() => match action {
                Some(a) => (a, None),
                None => return Ok(()),
            },
            // fill_buf is cancel-safe; the frame is read once its first byte has arrived.
            ready = tokio::io::AsyncBufReadExt::fill_buf(&mut reader) => {
                if ready?.is_empty() {
                    return Ok(());
                }
                let frame = codec::read_frame(&mut reader, framing.header, framing.max, codec::IO_TIMEOUT).await?;
                let body = match frame {
                    Frame::End => return Ok(()),
                    Frame::TooLong(n) => anyhow::bail!("the host announced a message of {n} bytes, over {}", framing.max),
                    Frame::Message(body) => body,
                };
                let message = codec::decode(&body, framing.bitmap)
                    .map_err(|e| anyhow::anyhow!("the host sent an undecodable message: {e}"))?;
                let answers = message
                    .fields
                    .get(&11)
                    .is_some_and(|stan| outstanding.remove(stan));
                let mut data = codec::event_data(&message);
                data["answers"] = json!(answers);
                events
                    .try_send(Event::new(&actions::MESSAGE_EVENT, data))
                    .context("ISO 8583 event queue full; consumer stalled")?;
                continue;
            }
        };
        let mut message = match Iso8583ClientProtocol.execute_action(action) {
            Ok(ClientActionResult::Disconnect) => {
                let closed = writer.shutdown().await;
                answer(
                    command,
                    closed
                        .map(|_| ClientSendOutcome::Disconnected)
                        .map_err(Into::into),
                );
                return Ok(());
            }
            Ok(ClientActionResult::Custom { data, .. }) => {
                match actions::message_from_action(&data) {
                    Ok(message) => message,
                    Err(e) => {
                        answer(
                            command,
                            Ok(ClientSendOutcome::Rejected {
                                error: e.to_string(),
                            }),
                        );
                        continue;
                    }
                }
            }
            Ok(_) => {
                answer(
                    command,
                    Ok(ClientSendOutcome::Rejected {
                        error: "unsupported ISO 8583 client action".into(),
                    }),
                );
                continue;
            }
            Err(e) => {
                answer(
                    command,
                    Ok(ClientSendOutcome::Rejected {
                        error: e.to_string(),
                    }),
                );
                continue;
            }
        };
        let is_request = codec::response_mti(&message.mti).is_some();
        if is_request && !message.fields.contains_key(&11) {
            message.fields.insert(11, format!("{:06}", next_stan));
            next_stan = next_stan % 999_999 + 1;
        }
        let bytes = codec::encode(&message, framing.bitmap)
            .and_then(|body| codec::frame(&body, framing.header))
            .and_then(|bytes| {
                anyhow::ensure!(
                    bytes.len() <= framing.max + 4,
                    "the message exceeds max_message_bytes"
                );
                Ok(bytes)
            });
        let bytes = match bytes {
            Ok(bytes) => bytes,
            Err(e) => {
                answer(
                    command,
                    Ok(ClientSendOutcome::Rejected {
                        error: e.to_string(),
                    }),
                );
                continue;
            }
        };
        let written = tokio::time::timeout(codec::IO_TIMEOUT, writer.write_all(&bytes))
            .await
            .context("ISO 8583 write deadline")
            .and_then(|r| r.map_err(Into::into));
        match &written {
            Ok(()) => answer(
                command,
                Ok(ClientSendOutcome::Sent {
                    bytes_sent: bytes.len(),
                }),
            ),
            Err(e) => answer(command, Err(anyhow::anyhow!(e.to_string()))),
        }
        written?;
        if is_request {
            if let Some(stan) = message.fields.get(&11) {
                if outstanding.len() < MAX_OUTSTANDING {
                    outstanding.insert(stan.clone());
                }
            }
        }
        Log::new(Some(&ctx.status_tx)).debug(format!(
            "ISO 8583 client -> {} ({} bytes)",
            message.mti,
            bytes.len()
        ));
    }
}
