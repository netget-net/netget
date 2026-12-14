//! The dashboard's `[ send ]` path on an SMB client: `AppState::send_to_client` injects an
//! action from outside the client's own tasks and it is carried out against the live
//! libsmbclient handle.
//!
//! Zero LLM calls: the client's LLM points at an unreachable URL (`http://127.0.0.1:1`), so its
//! `smb_client_connected` call fails and the loop must tolerate that — which is part of what
//! this verifies, because the command channel is registered *before* that call and must work
//! while a `*` -> manual rule has it parked.
//!
//! `pavao::SmbClient::new` only builds a libsmbclient context; the first real network round trip
//! happens on the first operation. So this test points the client at a port where nothing is
//! listening and asserts the honest outcome: SMB never reports `Sent` (libsmbclient owns and may
//! sign the transport, so NetGet never sees a wire byte count), and an operation libsmbclient
//! failed is returned to the injecting caller as an error (`SMB operation failed: …`), never as
//! `Executed` — the client's own access-log entry for the injection records the action, path
//! included, beside that error.
//!
//! Run with:
//!   ./cargo-isolated.sh test --test client -- client::smb::command_channel_test:: --test-threads=100

#![cfg(all(unix, feature = "libsmbclient"))]

use std::time::Duration;

use netget::cli::management::ClientForm;
use netget::state::app_state::AppState;
use netget::state::client_handles::ClientSendOutcome;
use netget::state::{AccessLogOwner, ClientId};
use tokio::sync::mpsc;

async fn new_state() -> AppState {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    state
        .set_llm_client(netget::llm::OllamaClient::new(
            "http://127.0.0.1:1".to_string(),
        ))
        .await;
    state
}

async fn wait_for_client_handle(state: &AppState, id: ClientId) {
    for _ in 0..1_000 {
        if state.has_client_handle(id).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!(
        "SMB client #{} never registered a command handle",
        id.as_u32()
    );
}

#[tokio::test]
async fn injected_smb_action_reaches_the_libsmbclient_handle() {
    let state = new_state().await;
    let (tx, _rx) = mpsc::unbounded_channel();

    // 127.0.0.1 with no SMB server: creating the client context succeeds, the first
    // operation is what fails, which is exactly the split this test wants.
    let created = ClientForm {
        protocol: "smb".to_string(),
        remote_addr: Some("127.0.0.1".to_string()),
        instruction: Some("test client".to_string()),
        startup_params: Some(serde_json::json!({ "username": "guest", "password": "" })),
        ..Default::default()
    }
    .create(
        &state,
        netget::llm::OllamaClient::new("http://127.0.0.1:1".to_string()),
        tx.clone(),
    )
    .await;

    let client_id = match created {
        Ok(id) => id,
        Err(e) => {
            // libsmbclient refused to initialise at all (no smb.conf, no /usr/lib support).
            // The only thing that can still be asserted is rule 3: a client that never
            // finished connecting must not be left offering [ send ].
            for client in state.get_all_clients().await {
                assert!(
                    !state.has_client_handle(client.id).await,
                    "client #{} left a stale command handle after a failed connect",
                    client.id.as_u32()
                );
            }
            eprintln!("SMB context could not be created here, injection half skipped: {e:#}");
            return;
        }
    };

    // The regression guard for "register the channel before the connected-event LLM call".
    wait_for_client_handle(&state, client_id).await;

    // An unknown verb must be reported as a rejection, never swallowed.
    let outcome = state
        .send_to_client(
            client_id,
            serde_json::json!({"type": "no_such_smb_verb"}),
            Duration::from_secs(10),
        )
        .await
        .expect("send_to_client");
    match &outcome {
        ClientSendOutcome::Rejected { error } => assert!(
            error.contains("no_such_smb_verb"),
            "the rejection must name the verb, got {error:?}"
        ),
        other => panic!("expected Rejected{{..}}, got {other:?}"),
    }

    // A real verb goes all the way to libsmbclient. Nothing serves SMB there, so the operation
    // fails, and a failed operation is the caller's error - never Executed, never Sent, and
    // never silence. The message is the one the share operation's failure path writes, not one
    // of `send_to_client`'s own (no handle, loop closed, busy, timed out), so the action ran
    // against the handle.
    let outcome = state
        .send_to_client(
            client_id,
            serde_json::json!({"type": "list_directory", "path": "smb://127.0.0.1/dashboard-marker"}),
            Duration::from_secs(30),
        )
        .await;
    match &outcome {
        Err(e) => assert!(
            e.to_string().starts_with("SMB operation failed: "),
            "the error must be the share operation's failure, got {e:#}"
        ),
        Ok(other) => panic!("a failed SMB operation must be an error, got {other:?}"),
    }

    // The injection's access-log entry carries the action (with its path) and that error.
    let owner = AccessLogOwner::Client(client_id.as_u32());
    let mut recorded = false;
    for _ in 0..1_000 {
        recorded = state
            .list_access_logs_for(Some(owner), None)
            .await
            .iter()
            .map(|entry| serde_json::to_string(entry).unwrap_or_default())
            .any(|entry| {
                entry.contains("injected_action")
                    && entry.contains("dashboard-marker")
                    && entry.contains("SMB operation failed")
            });
        if recorded {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        recorded,
        "no injected_action entry records list_directory's path beside its failure"
    );

    // An injected disconnect drops the handle, so a later [ send ] fails fast.
    let outcome = state
        .send_to_client(
            client_id,
            serde_json::json!({"type": "disconnect"}),
            Duration::from_secs(10),
        )
        .await
        .expect("send_to_client disconnect");
    assert!(
        matches!(outcome, ClientSendOutcome::Disconnected),
        "expected Disconnected, got {outcome:?}"
    );
    for _ in 0..1_000 {
        if !state.has_client_handle(client_id).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("client should have no command handle after an injected disconnect");
}
