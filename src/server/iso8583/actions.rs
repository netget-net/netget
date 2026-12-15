use super::codec;
use crate::llm::actions::{
    protocol_trait::{ActionResult, Protocol, Server},
    ActionDefinition, Parameter, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{EventType, SpawnContext};
use crate::state::app_state::AppState;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct Iso8583Protocol;
impl Iso8583Protocol {
    pub fn new() -> Self {
        Self
    }
}

pub fn parameter(name: &str, kind: &str, description: &str, required: bool) -> Parameter {
    Parameter {
        name: name.into(),
        type_hint: kind.into(),
        description: description.into(),
        required,
    }
}

pub fn action(
    name: &str,
    description: &str,
    parameters: Vec<Parameter>,
    example: Value,
) -> ActionDefinition {
    let log_template = match name {
        "iso8583_respond" => LogTemplate::new().with_info("-> ISO 8583 response {fields}"),
        "iso8583_send" => LogTemplate::new().with_info("-> ISO 8583 {mti}"),
        _ => LogTemplate::new().with_debug(format!("-> ISO 8583 {name}")),
    };
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(log_template),
    }
}

/// Elements a response may not set: the bitmaps, and the cardholder secrets the handler never
/// sees in full. The PAN is echoed from the request by NetGet itself.
pub const RESPONSE_REFUSED: [usize; 9] = [1, 65, 2, 14, 34, 35, 36, 45, 52];

/// Request elements copied into the response unless the handler sets them, as an issuer or
/// switch echoes them for the acquirer to match the reply.
pub const ECHOED: [usize; 13] = [2, 3, 4, 7, 11, 12, 13, 32, 37, 41, 42, 49, 70];

fn respond_action() -> ActionDefinition {
    action(
        "iso8583_respond",
        "Answer the request. Field 39 is the response code: 00 approved, 05 do not honour, 51 insufficient funds, 54 expired card, 55 incorrect PIN, 14 invalid card number, 61 over the withdrawal limit, 91 issuer unavailable, 96 system malfunction. The response MTI is the request's with its function digit raised (0100 -> 0110, 0200 -> 0210, 0400 -> 0410), and fields 2, 3, 4, 7, 11, 12, 13, 32, 37, 41, 42, 49 and 70 are copied from the request unless given here.",
        vec![parameter(
            "fields",
            "object",
            "Response elements, field number to value as a string of the element's own format: 39 (response code, two characters) is required; 38 (authorisation code, 6 characters), 54 (additional amounts), 44 or 48 (free text) as needed. Fields 2, 14, 34, 35, 36, 45 and 52 cannot be set",
            true,
        )],
        json!({"type":"iso8583_respond","fields":{"39":"00","38":"A1B2C3"}}),
    )
}

pub static REQUEST_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "iso8583_request",
        "An acquirer sent a request or advice (authorisation 0100, financial 0200, reversal 0400/0420, ...). Decide the response code and any elements to return. The card number is shown as its first six and last four digits; track data, the expiry date and the PIN block are withheld.",
        respond_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("mti", "string", "Message type indicator, such as 0100 or 0200", true),
        parameter("fields", "object", "The request's elements, field number to value; sensitive ones masked", true),
        parameter("stan", "string", "System trace audit number (field 11), when present", false),
        parameter("pan_bin", "string", "First six digits of the card number (the issuer prefix), when present", false),
        parameter("pan_last4", "string", "Last four digits of the card number, when present", false),
    ])
    .with_actions(vec![respond_action()])
});

/// The response elements of an `iso8583_respond` action, checked.
pub fn response_fields(v: &Value) -> Result<std::collections::BTreeMap<usize, String>> {
    let fields = codec::fields_from_action(&v["fields"], &RESPONSE_REFUSED)?;
    ensure!(
        fields.contains_key(&39),
        "a response needs field 39, the response code"
    );
    Ok(fields)
}

fn startup(name: &str, description: &str, example: Value, default: Value) -> ParameterDefinition {
    ParameterDefinition {
        name: name.into(),
        type_hint: if default.is_number() {
            "number"
        } else {
            "string"
        }
        .into(),
        description: description.into(),
        required: false,
        example,
        default: Some(default),
    }
}

/// The startup parameters the server and the client share.
pub fn framing_parameters() -> Vec<ParameterDefinition> {
    vec![
        startup(
            "spec",
            "Data-element table: iso8583-1987-ascii (ISO 8583:1987 with every element in ASCII, binary elements as hex digits, as pyiso8583's default_ascii)",
            json!("iso8583-1987-ascii"),
            json!(codec::SPEC),
        ),
        startup(
            "length_header",
            "How each message's length is announced: 2-byte-binary (big-endian, header excluded) or 4-byte-ascii (four digits)",
            json!("2-byte-binary"),
            json!(super::DEFAULT_LENGTH_HEADER),
        ),
        startup(
            "bitmap_encoding",
            "How bitmaps are written: hex (16 ASCII hex digits each) or binary (8 bytes each)",
            json!("hex"),
            json!(super::DEFAULT_BITMAP_ENCODING),
        ),
        startup(
            "max_message_bytes",
            "Largest message accepted, length header excluded (64..=65535, and at most 9999 with 4-byte-ascii). A longer announced length closes the connection unread",
            json!(4096),
            json!(codec::DEFAULT_MAX_MESSAGE_BYTES),
        ),
    ]
}

impl Protocol for Iso8583Protocol {
    fn protocol_name(&self) -> &'static str {
        "ISO 8583"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>ISO8583"
    }
    fn description(&self) -> &'static str {
        "ISO 8583 card-payment host (issuer or switch): answers authorisation, financial, reversal and network-management messages over a length-prefixed TCP stream"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "iso8583",
            "iso 8583",
            "card payment",
            "payment switch",
            "authorization host",
            "issuer",
            "atm host",
            "pos host",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![respond_action()]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![REQUEST_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        let mut params = framing_parameters();
        params.push(ParameterDefinition {
            name: "idle_timeout_secs".into(),
            type_hint: "number".into(),
            description:
                "Seconds an acquirer may stay silent before its connection is closed (1..=86400)"
                    .into(),
            required: false,
            example: json!(300),
            default: Some(json!(super::IDLE_TIMEOUT.as_secs())),
        });
        params
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .no_connect_hint("ISO 8583 has no standard command-line client: acquirers and test tools embed a library (jPOS, pyiso8583) that frames each message behind the length header their network uses")
            .implementation("ISO 8583:1987 over Tokio TCP, hand-written codec: the iso8583-1987-ascii element table (pyiso8583's default_ascii: ASCII MTI, hex or binary primary and secondary bitmaps, fixed, LLVAR and LLLVAR elements, binary elements as hex digits), behind a 2-byte binary or 4-byte ASCII length header. Every element is checked against its length and character class; field 65 (tertiary bitmap) is refused")
            .llm_control("The response code and returned elements for every request or advice (0100, 0200, 0400, 0420, ...); the response MTI and the echoed elements are NetGet's")
            .e2e_testing("tests/server/iso8583: hand-encoded frames (primary and secondary bitmaps, both length headers, both bitmap encodings, the message and element bounds, masking, format errors, fail-closed codes) and a mocked-model e2e; pyiso8583 as an independent codec for interop. No ISO 8583 implementation with its own channel (jPOS) is exercised")
            .notes("No registered port: every network assigns its own, so a port must be given. 0800 network management (sign-on 001, sign-off 002, echo 301) is answered 0810 with 39=00 by NetGet without a model call. A message whose MTI is readable but whose body is not is answered with 39=30 (format error); one whose MTI is not readable closes the connection. A response arriving at the server is logged and ignored. On handler failure the response carries 39=91 (issuer or switch inoperative) when the backend is saturated and 96 (system malfunction) otherwise, never 00. The card number, expiry date, track data and PIN block never reach the handler or the log in full. No MAC verification, no key exchange, no EBCDIC or BCD variants.")
            .request_only("The host answers each request the acquirer sends; it never speaks first")
            .answers_on_failure()
            .max_inbound_bytes(codec::DEFAULT_MAX_MESSAGE_BYTES)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            // Each request owes its response; requests on one connection are answered in turn.
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "ISO 8583 issuer on port 8583 that approves purchases up to 100.00 and declines larger ones with 51"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"iso8583","port":8583,"instruction":"Approve purchases (field 4) up to 000000010000 with an authorisation code; decline larger ones with 51","startup_params":{"length_header":"2-byte-binary","bitmap_encoding":"hex"}});
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([{"event_pattern":"iso8583_request","handler":{"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\namount=int(e['fields'].get('4','0'))\nf={'39':'00','38':'A1B2C3'} if amount<=10000 else {'39':'51'}\nprint(json.dumps({'actions':[{'type':'iso8583_respond','fields':f}]}))"}}]);
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"iso8583_request","handler":{"type":"static","actions":[{"type":"iso8583_respond","fields":{"39":"05"}}]}}
        ]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Server for Iso8583Protocol {
    fn spawn(
        &self,
        ctx: SpawnContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::spawn(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ActionResult> {
        let name = v["type"].as_str().unwrap_or_default().to_string();
        match name.as_str() {
            "iso8583_respond" => {
                response_fields(&v).context("iso8583_respond")?;
            }
            _ => bail!("Unknown ISO 8583 server action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}
