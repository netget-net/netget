use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, ParameterDefinition,
};
use crate::protocol::{ConnectContext, EventType};
use crate::server::iso8583::{
    actions::{action, framing_parameters, parameter},
    codec,
};
use crate::state::app_state::AppState;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct Iso8583ClientProtocol;
impl Iso8583ClientProtocol {
    pub fn new() -> Self {
        Self
    }
}

fn send_action() -> ActionDefinition {
    action(
        "iso8583_send",
        "Send a message to the host: a request (0100 authorisation, 0200 financial, 0400 reversal, 0800 network management, ...) or a response to one the host sent. Field 11 (the trace number) is filled in when left out, and the host's answer arrives as an iso8583_message event carrying the same trace number.",
        vec![
            parameter("mti", "string", "Message type indicator, four digits", true),
            parameter(
                "fields",
                "object",
                "Elements, field number to value as a string in the element's own format: 2 card number (digits), 3 processing code (6 digits), 4 amount in minor units (12 digits), 7 transmission time MMDDhhmmss, 11 trace number (6 digits), 12 hhmmss, 13 MMDD, 41 terminal id (8 characters), 42 merchant id (15 characters), 49 currency (3 digits), 70 network code (3 digits); binary elements (52, 64, 128) as hex digits",
                true,
            ),
        ],
        json!({"type":"iso8583_send","mti":"0200","fields":{"2":"4111111111111111","3":"000000","4":"000000001000","41":"TERM0001","49":"978"}}),
    )
}

fn disconnect_action() -> ActionDefinition {
    action(
        "disconnect",
        "Close the connection to the host",
        vec![],
        json!({"type":"disconnect"}),
    )
}

fn actions() -> Vec<ActionDefinition> {
    vec![send_action(), disconnect_action()]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "iso8583_connected",
        "Connected to the ISO 8583 host: send a request",
        send_action().example.clone(),
    )
    .with_parameters(vec![
        parameter(
            "remote_addr",
            "string",
            "The ISO 8583 host's address as host:port, the one this client connected to",
            true,
        ),
        parameter("spec", "string", "The element table spoken", true),
        parameter(
            "length_header",
            "string",
            "2-byte-binary or 4-byte-ascii",
            true,
        ),
    ])
    .with_actions(actions())
});

pub static MESSAGE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "iso8583_message",
        "The host sent a message: usually the response to a request (field 39 is its response code, 00 approved), sometimes a request of its own (an 0800 echo test) that expects an answer. The card number is shown as its first six and last four digits; track data, the expiry date and the PIN block are withheld.",
        disconnect_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("mti", "string", "Message type indicator", true),
        parameter("fields", "object", "The message's elements, field number to value; sensitive ones masked", true),
        parameter("stan", "string", "Trace number (field 11), when present", false),
        parameter("answers", "boolean", "Whether it carries the trace number of a request this client sent and is still waiting on", true),
        parameter("pan_bin", "string", "First six digits of the card number, when present", false),
        parameter("pan_last4", "string", "Last four digits of the card number, when present", false),
    ])
    .with_actions(actions())
});

/// The message an `iso8583_send` action describes, checked, without a trace number filled in.
pub fn message_from_action(v: &Value) -> Result<codec::Message> {
    let mti = v["mti"].as_str().context("mti must be a string")?;
    ensure!(codec::valid_mti(mti), "mti must be four digits");
    let fields = codec::fields_from_action(&v["fields"], &[1, 65])?;
    ensure!(
        !fields.is_empty() || mti.as_bytes()[1] == b'8',
        "a message needs elements"
    );
    Ok(codec::Message {
        mti: mti.to_string(),
        fields,
    })
}

impl Protocol for Iso8583ClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "ISO 8583"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>ISO8583"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "iso8583",
            "iso 8583",
            "card payment",
            "acquirer",
            "payment terminal",
            "authorization request",
        ]
    }
    fn description(&self) -> &'static str {
        "ISO 8583 acquirer: sends authorisation, financial, reversal and network-management messages to a card-payment host and reads its responses"
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        actions()
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![CONNECTED_EVENT.clone(), MESSAGE_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        framing_parameters()
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .implementation("Tokio TCP ISO 8583:1987 acquirer on the iso8583-1987-ascii element table (pyiso8583's default_ascii), 2-byte binary or 4-byte ASCII length header, hex or binary bitmaps; the server's codec")
            .llm_control("Which messages to send and their elements, in answer to each message the host sends")
            .e2e_testing("tests/client/iso8583: a hand-written host fixture (responses, a host-initiated 0800, malformed and over-long replies, injected actions), pyiso8583 as an independent codec on the host side, and a mocked-model session. No ISO 8583 host implementation (jPOS) is exercised")
            .notes("Field 11 is filled with the next trace number when an action leaves it out; a reply is matched to its request by field 11. Messages are raised as events with the card number masked and track data, expiry and PIN block withheld. No MAC, no key exchange, no EBCDIC or BCD variants. A reply announcing more than max_message_bytes ends the session.")
            .max_inbound_bytes(codec::DEFAULT_MAX_MESSAGE_BYTES)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Connect to the ISO 8583 host at localhost:8583 and send a 10.00 EUR purchase"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"iso8583","remote_addr":"127.0.0.1:8583","instruction":"Send one 0200 purchase of 10.00 EUR on card 4111111111111111 from terminal TERM0001, then disconnect when it is answered","startup_params":{"length_header":"2-byte-binary"}});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"iso8583_connected","handler":{"type":"static","actions":[{"type":"iso8583_send","mti":"0800","fields":{"70":"301"}}]}},
            {"event_pattern":"iso8583_message","handler":{"type":"static","actions":[{"type":"disconnect"}]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][0]["handler"] = json!({"type":"script","language":"python","code":"respond([{'type':'iso8583_send','mti':'0200','fields':{'2':'4111111111111111','3':'000000','4':'000000001000','41':'TERM0001','49':'978'}}])"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Client for Iso8583ClientProtocol {
    fn connect(
        &self,
        ctx: ConnectContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::connect(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ClientActionResult> {
        match v["type"].as_str() {
            Some("iso8583_send") => {
                message_from_action(&v)?;
                Ok(ClientActionResult::Custom {
                    name: "iso8583_send".into(),
                    data: v,
                })
            }
            Some("disconnect") => Ok(ClientActionResult::Disconnect),
            _ => bail!("Unknown ISO 8583 client action"),
        }
    }
}
