//! NetGet's PPPoE host against NetGet's own access concentrator, in-process over the udp
//! transport, with a mocked model driving the host. This is the mocked e2e; the evidence that
//! the host interoperates is `real_server_test.rs` (rp-pppoe's pppoe-server).
//!
//! LLM budget: three calls (offers → dial, session up → echo, echo reply → terminate). The
//! access concentrator decides by static rules and makes none.

use netget::llm::actions::client_trait::Client;
use netget::llm::actions::protocol_trait::{Protocol, Server};
use netget::llm::OllamaClient;
use netget::protocol::{ConnectContext, SpawnContext, StartupParams};
use netget::server::pppoe::actions::PppoeProtocol;
use netget::state::app_state::AppState;
use netget::state::server::ServerInstance;
use netget::state::{ClientId, ClientInstance, ServerId};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

use crate::helpers::common::E2EResult;
use crate::helpers::mock_builder::MockLlmBuilder;
use crate::helpers::mock_ollama::MockOllamaServer;

pub struct Lines(pub UnboundedReceiver<String>, pub Vec<String>);

impl Lines {
    pub async fn wait_for(&mut self, needle: &str, secs: u64) -> Option<String> {
        if let Some(l) = self.1.iter().find(|l| l.contains(needle)) {
            return Some(l.clone());
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(line)) =
                tokio::time::timeout(Duration::from_millis(200), self.0.recv()).await
            {
                self.1.push(line.clone());
                if line.contains(needle) {
                    return Some(line);
                }
            }
        }
        println!("lines while waiting for {needle:?}: {:#?}", self.1);
        None
    }
}

/// Start NetGet's PPPoE client in-process, dialling `remote` over the udp transport.
pub async fn start_client(
    remote: String,
    instruction: &str,
    params: Value,
    llm_url: &str,
) -> E2EResult<(Arc<AppState>, ClientId, Lines)> {
    let state = Arc::new(AppState::new());
    state.set_ollama_model(Some("mock-model".to_string())).await;
    let client_id = state
        .add_client(ClientInstance::new(
            ClientId::new(0),
            remote.clone(),
            "PPPoE".to_string(),
            instruction.to_string(),
        ))
        .await;
    let protocol = netget::client::pppoe::PppoeClientProtocol::new();
    let (status_tx, status_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut ctx = ConnectContext::new(
        remote,
        OllamaClient::new(llm_url),
        state.clone(),
        status_tx,
        client_id,
    );
    ctx.startup_params = Some(StartupParams::new(
        params,
        protocol.get_startup_parameters(),
    )?);
    protocol.connect(ctx).await?;
    Ok((state, client_id, Lines(status_rx, Vec::new())))
}

async fn start_concentrator() -> E2EResult<(std::net::SocketAddr, Arc<AppState>, Lines)> {
    let state = Arc::new(AppState::new());
    let server_id = state
        .add_server(ServerInstance::new(
            ServerId::new(0),
            0,
            "PPPoE".into(),
            String::new(),
        ))
        .await;
    let h = |p: &str, a: Value| json!({"event_pattern": p, "handler": {"type": "static", "actions": a}});
    let rules = vec![
        h(
            "pppoe_padi",
            json!([{"type": "offer_pppoe_service", "service_names": ["internet"], "ac_name": "bras-1"}]),
        ),
        h("pppoe_padr", json!([{"type": "accept_pppoe_session"}])),
        h(
            "pppoe_auth_request",
            json!([{"type": "authenticate_peer", "secret": "s3cret"}]),
        ),
        h(
            "pppoe_ipcp_request",
            json!([{"type": "assign_ip_address", "address": "10.64.0.2", "primary_dns": "192.0.2.53"}]),
        ),
    ];
    let config = netget::events::handler::EventHandler::parse_event_handlers(rules)?;
    state
        .with_server_mut(server_id, |s| s.event_handler_config = Some(config))
        .await;
    let protocol = PppoeProtocol::new();
    let params = StartupParams::new(
        json!({"transport": "udp", "auth": "chap"}),
        protocol.get_startup_parameters(),
    )?;
    let (status_tx, status_rx) = tokio::sync::mpsc::unbounded_channel();
    #[allow(deprecated)]
    let ctx = SpawnContext {
        listen_addr: "127.0.0.1:0".parse()?,
        mac_address: None,
        interface: None,
        host: Some("127.0.0.1".to_string()),
        port: Some(0),
        llm_client: OllamaClient::new("http://127.0.0.1:1"),
        state: state.clone(),
        status_tx,
        server_id,
        startup_params: Some(params),
    };
    let addr = protocol.spawn(ctx).await?;
    Ok((addr, state, Lines(status_rx, Vec::new())))
}

/// The host dials the access concentrator the model picks, authenticates with CHAP, gets
/// 10.64.0.2, sends the Echo-Request the model asks for, and terminates when the model says
/// so — each step observed from the concentrator's side.
#[tokio::test]
async fn the_host_dials_authenticates_and_hangs_up_as_the_model_says() -> E2EResult<()> {
    let (addr, _server_state, mut server) = start_concentrator().await?;
    let mock = MockLlmBuilder::new()
        .on_event("pppoe_offers_received")
        .respond_with_actions_from_event(|e| {
            match e["offers"]
                .as_array()
                .and_then(|o| o.iter().find(|o| o["ac_name"] == "bras-1"))
            {
                Some(o) => json!([{"type": "choose_access_concentrator", "index": o["index"]}]),
                None => json!([{"type": "disconnect"}]),
            }
        })
        .expect_calls(1)
        .and()
        .on_event("pppoe_session_up")
        .respond_with_actions_from_event(|e| {
            if e["local_ip"] == "10.64.0.2" && e["primary_dns"] == "192.0.2.53" {
                json!([{"type": "send_lcp_echo_request", "data": "ping"}])
            } else {
                json!([{"type": "disconnect"}])
            }
        })
        .expect_calls(1)
        .and()
        .on_event("pppoe_echo_reply")
        .respond_with_actions(json!([{"type": "terminate_pppoe_session", "reason": "done"}]))
        .expect_calls(1)
        .and()
        .build();
    let mock = MockOllamaServer::start(mock).await?;
    let (_state, _id, mut client) = start_client(
        addr.to_string(),
        "Dial bras-1, ping once, then hang up.",
        json!({"transport": "udp", "username": "alice", "password": "s3cret", "service_name": "internet"}),
        &mock.base_url(),
    )
    .await?;

    assert!(server.wait_for("decision=model_admit", 30).await.is_some());
    assert!(server
        .wait_for("IPCP open, peer 10.64.0.2", 10)
        .await
        .is_some());
    assert!(client
        .wait_for("session up, address 10.64.0.2", 10)
        .await
        .is_some());
    assert!(client.wait_for("LCP Echo-Reply", 10).await.is_some());
    assert!(server
        .wait_for("ended: LCP: the peer sent Terminate-Request", 15)
        .await
        .is_some());
    assert!(client.wait_for("ended:", 10).await.is_some());

    mock.wait_for_expectations(30).await;
    mock.verify_calls().await?;
    Ok(())
}

/// No answer to the offers dials nothing: the concentrator never sees a PADR.
#[tokio::test]
async fn without_a_choice_the_host_dials_nothing() -> E2EResult<()> {
    let (addr, _server_state, mut server) = start_concentrator().await?;
    let mock = MockLlmBuilder::new()
        .on_event("pppoe_offers_received")
        .respond_with_actions(json!([]))
        .expect_calls(1)
        .and()
        .build();
    let mock = MockOllamaServer::start(mock).await?;
    let (_state, _id, mut client) = start_client(
        addr.to_string(),
        "Dial nothing.",
        json!({"transport": "udp", "username": "alice", "password": "s3cret"}),
        &mock.base_url(),
    )
    .await?;
    assert!(client
        .wait_for("decision=fail_closed_no_action", 20)
        .await
        .is_some());
    assert!(server.wait_for("decision=model_offer", 1).await.is_some());
    assert!(
        server.wait_for("PADS", 1).await.is_none(),
        "no PADR may have been sent"
    );
    mock.wait_for_expectations(30).await;
    mock.verify_calls().await?;
    Ok(())
}
