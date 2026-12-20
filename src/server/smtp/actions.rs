//! SMTP protocol actions implementation

use crate::llm::actions::{
    protocol_trait::{ActionResult, Protocol, Server},
    ActionDefinition, Parameter,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::EventType;
use crate::state::app_state::AppState;
use anyhow::{Context, Result};
use serde_json::json;
use std::sync::LazyLock;
use tracing::debug;

/// SMTP protocol action handler
pub struct SmtpProtocol;

/// A field that goes into a one-line reply, refused if it holds CR or LF.
///
/// A line break inside `message` is response splitting: `"OK\r\n250 2.1.5 Recipient ok"`
/// puts a second reply on the wire, which the client reads as the answer to its *next* command,
/// and every reply after it is one step late. An error, not a rewrite: the executor's refusal
/// is answered 451 like any other answer that produced no reply.
fn one_line<'a>(field: &str, value: &'a str) -> Result<&'a str> {
    if value.contains(['\r', '\n']) {
        anyhow::bail!("'{field}' must be one line: it contains CR or LF");
    }
    Ok(value)
}

impl SmtpProtocol {
    pub fn new() -> Self {
        Self
    }

    fn execute_send_smtp_greeting(&self, action: serde_json::Value) -> Result<ActionResult> {
        let hostname = one_line(
            "hostname",
            action
                .get("hostname")
                .and_then(|v| v.as_str())
                .unwrap_or("localhost"),
        )?;

        let message = one_line(
            "message",
            action
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("ESMTP Service Ready"),
        )?;

        let response = format!("220 {} {}\r\n", hostname, message);

        debug!("SMTP sending greeting: {}", response.trim());
        Ok(ActionResult::Output(response.as_bytes().to_vec()))
    }

    fn execute_send_smtp_ok(&self, action: serde_json::Value) -> Result<ActionResult> {
        let message = one_line(
            "message",
            action
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("OK"),
        )?;

        let response = format!("250 {}\r\n", message);

        debug!("SMTP sending OK: {}", message);
        Ok(ActionResult::Output(response.as_bytes().to_vec()))
    }

    fn execute_send_smtp_start_data(&self, _action: serde_json::Value) -> Result<ActionResult> {
        let response = "354 Start mail input; end with <CRLF>.<CRLF>\r\n";

        debug!("SMTP sending start data");
        Ok(ActionResult::Output(response.as_bytes().to_vec()))
    }

    fn execute_send_smtp_error(&self, action: serde_json::Value) -> Result<ActionResult> {
        let code = action.get("code").and_then(|v| v.as_u64()).unwrap_or(500);
        // An error is a 4xx or a 5xx (RFC 5321 §4.2.1). A 2xx here would be an acceptance
        // written by the action that exists to refuse.
        if !(400..=599).contains(&code) {
            anyhow::bail!("send_smtp_error 'code' must be 400-599, got {code}");
        }

        let message = one_line(
            "message",
            action
                .get("message")
                .and_then(|v| v.as_str())
                .context("Missing 'message' parameter")?,
        )?;

        let response = format!("{} {}\r\n", code, message);

        debug!("SMTP sending error {}: {}", code, message);
        Ok(ActionResult::Output(response.as_bytes().to_vec()))
    }

    fn execute_send_smtp_quit(&self, action: serde_json::Value) -> Result<ActionResult> {
        let hostname = one_line(
            "hostname",
            action
                .get("hostname")
                .and_then(|v| v.as_str())
                .unwrap_or("localhost"),
        )?;

        let response = format!("221 {} closing connection\r\n", hostname);

        debug!("SMTP sending QUIT response");
        Ok(ActionResult::Output(response.as_bytes().to_vec()))
    }

    fn execute_send_smtp_message(&self, action: serde_json::Value) -> Result<ActionResult> {
        let message = action
            .get("message")
            .and_then(|v| v.as_str())
            .context("Missing 'message' parameter")?;

        // Exactly one CRLF at the end, whichever ending the model wrote. A bare "\n" used to
        // become a lone "\r", so the client never saw the end of the reply line.
        let formatted = format!("{}\r\n", message.trim_end_matches(['\r', '\n']));

        debug!("SMTP sending custom message: {}", formatted.trim());
        Ok(ActionResult::Output(formatted.as_bytes().to_vec()))
    }
}

// Implement Protocol trait (common functionality)
impl Protocol for SmtpProtocol {
    fn get_startup_parameters(&self) -> Vec<crate::llm::actions::ParameterDefinition> {
        use crate::llm::actions::ParameterDefinition;
        vec![
                ParameterDefinition {
                    name: "enable_tls".to_string(),
                    type_hint: "boolean".to_string(),
                    description: "Enable SMTPS (implicit TLS) mode (default: false)".to_string(),
                    required: false,
                    example: json!(true),
                    default: None,
                },
                ParameterDefinition {
                    name: "cert_path".to_string(),
                    type_hint: "string".to_string(),
                    description: "Path to the SMTPS server certificate or chain in PEM format. Requires enable_tls and key_path.".to_string(),
                    required: false,
                    example: json!("/path/to/cert.pem"),
                    default: None,
                },
                ParameterDefinition {
                    name: "key_path".to_string(),
                    type_hint: "string".to_string(),
                    description: "Path to the SMTPS server's private key in PEM format. Requires enable_tls and cert_path.".to_string(),
                    required: false,
                    example: json!("/path/to/key.pem"),
                    default: None,
                },
                ParameterDefinition {
                    name: "tls_common_name".to_string(),
                    type_hint: "string".to_string(),
                    description: "TLS certificate Common Name (CN) (default: 'netget-smtp-server')".to_string(),
                    required: false,
                    example: json!("mail.example.com"),
                    default: None,
                },
                ParameterDefinition {
                    name: "tls_san_dns_names".to_string(),
                    type_hint: "array".to_string(),
                    description: "TLS certificate Subject Alternative Names (DNS names) (default: ['localhost', '*.local'])".to_string(),
                    required: false,
                    example: json!(["mail.example.com", "localhost", "*.example.com"]),
                    default: None,
                },
                ParameterDefinition {
                    name: "tls_validity_days".to_string(),
                    type_hint: "integer".to_string(),
                    description: "TLS certificate validity period in days (default: 365)".to_string(),
                    required: false,
                    example: json!(365),
                    default: None,
                },
                ParameterDefinition {
                    name: "tls_organization".to_string(),
                    type_hint: "string".to_string(),
                    description: "TLS certificate Organization (O) (default: 'NetGet')".to_string(),
                    required: false,
                    example: json!("Example Corp"),
                    default: None,
                },
                ParameterDefinition {
                    name: "tls_organizational_unit".to_string(),
                    type_hint: "string".to_string(),
                    description: "TLS certificate Organizational Unit (OU) (default: 'SMTP Server')".to_string(),
                    required: false,
                    example: json!("IT Department"),
                    default: None,
                },
                ParameterDefinition {
                    name: "tls_handshake_timeout_secs".to_string(),
                    type_hint: "number".to_string(),
                    description: "With enable_tls: seconds a connected peer has to complete \
                                  its TLS handshake before the server closes the connection \
                                  with nothing written (default: 60)"
                        .to_string(),
                    required: false,
                    example: json!(60),
                    default: Some(json!(
                        crate::server::smtp::TLS_HANDSHAKE_TIMEOUT.as_secs()
                    )),
                },
            ]
    }
    fn get_async_actions(&self, _state: &AppState) -> Vec<ActionDefinition> {
        // SMTP doesn't need async actions for now
        Vec::new()
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![
            send_smtp_greeting_action(),
            send_smtp_ok_action(),
            send_smtp_start_data_action(),
            send_smtp_error_action(),
            send_smtp_quit_action(),
            send_smtp_message_action(),
            wait_for_more_action(),
            close_connection_action(),
        ]
    }
    fn protocol_name(&self) -> &'static str {
        "SMTP"
    }
    fn get_event_types(&self) -> Vec<EventType> {
        get_smtp_event_types()
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>SMTP"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec!["smtp", "mail", "email"]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::{
            DevelopmentState, PrivilegeRequirement, ProtocolMetadataV2,
        };

        ProtocolMetadataV2::builder()
            .connect_hint("swaks --server {host} --port {port} --to user@example.com")
            .state(DevelopmentState::Beta)
            .implementation(
                "Manual line-based parsing with tokio, optional implicit TLS via rustls",
            )
            .llm_control("All SMTP commands + responses")
            .e2e_testing(
                "Two independent clients complete mail transactions in \
                 tests/server/smtp/real_client_test.rs, failing rather than skipping when \
                 absent: python3's stdlib smtplib (HELO, EHLO, NOOP, VRFY, multiline EXPN, HELP, \
                 MAIL with SIZE, accepted and refused RCPT, a dot-stuffed folded UTF-8 message, \
                 RSET, a MAIL refused for its size, QUIT) and curl's libcurl SMTP (EHLO, MAIL \
                 with SIZE, two RCPTs, an uploaded message, QUIT). The pcap oracle reads both \
                 plaintext sessions. smtplib also delivers over implicit TLS with certificate \
                 verification. The pcap oracle requires SMTP inside that test's TLS session. \
                 Raw-socket tests cover end-of-data, SIZE and failure replies.",
            )
            .privilege_requirement(PrivilegeRequirement::PrivilegedPort(25))
            .well_known_port(25)
            .notes(
                "Accepts mail without storing it. The model receives one event for the whole \
                 message (headers, body, size) at its terminating '.'. NetGet answers HELO \
                 and EHLO directly (SIZE 10485760, 8BITMIME). AUTH and STARTTLS are unsupported. \
                 PIPELINING is unadvertised. Beta covers the tested SMTP and SMTPS transactions.",
            )
            .max_inbound_bytes(crate::server::smtp::MAX_LINE_BYTES)
            .history(crate::protocol::metadata::HistoryMode::Last(
                crate::protocol::metadata::SESSION_HISTORY_ENTRIES,
            ))
            // Pipelined MAIL/RCPT/RSET runs (ended by DATA, QUIT, NOOP, VRFY, EXPN or HELP)
            // that arrive during a call are answered in one; an answer without exactly one
            // reply per command is replaced by a 451 for each. DATA bodies, EHLO and AUTH are
            // never batched. See `smtp_batch_role` and `SmtpSession::answer_batch`.
            .batching(crate::protocol::metadata::BatchingMode::On)
            .build()
    }
    fn description(&self) -> &'static str {
        "SMTP/SMTPS mail server"
    }
    fn example_prompt(&self) -> &'static str {
        "Start an SMTP mail server on port 25 (or 'Start an SMTPS mail server on port 465 with TLS enabled')"
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        use crate::llm::actions::StartupExamples;
        // Deterministic SMTP state machine: standard replies for each command
        // verb. Reads the event from stdin and switches on event_type_id. EHLO and
        // HELO never reach a handler: NetGet answers them itself.
        let script = r#"import json, sys
data = json.load(sys.stdin)
event = data["event"]
if data["event_type_id"] == "smtp_command":
    cmd = event.get("command", "").upper()
    if cmd == "CONNECTION_ESTABLISHED":
        actions = [{"type": "send_smtp_greeting", "hostname": "mail.example.com"}]
    elif cmd.startswith("MAIL FROM"):
        actions = [{"type": "send_smtp_ok", "message": "Sender OK"}]
    elif cmd.startswith("RCPT TO"):
        actions = [{"type": "send_smtp_ok", "message": "Recipient OK"}]
    elif cmd == "DATA":
        actions = [{"type": "send_smtp_start_data"}]
    elif cmd == "QUIT":
        actions = [{"type": "send_smtp_quit"}]
    else:
        actions = [{"type": "send_smtp_ok"}]
else:
    actions = []
print(json.dumps({"actions": actions}))"#;

        StartupExamples::new(
            // LLM mode: policy decisions per recipient — real reasoning.
            json!({
                "type": "open_server",
                "port": 25,
                "base_stack": "smtp",
                "instruction": "Act as the SMTP server for example.com: complete the SMTP handshake, accept mail only for recipients @example.com and reject any other recipient with a 550 error, and note the subject line of each accepted message."
            }),
            // Script mode: standard SMTP flow with fixed replies, no LLM call.
            json!({
                "type": "open_server",
                "port": 25,
                "base_stack": "smtp",
                "event_handlers": [{
                    "event_pattern": "smtp_command",
                    "handler": {
                        "type": "script",
                        "language": "python",
                        "code": script
                    }
                }]
            }),
            // Static handler example
            json!({
                "type": "open_server",
                "port": 25,
                "base_stack": "smtp",
                "event_handlers": [{
                    "event_pattern": "smtp_command",
                    "handler": {
                        "type": "static",
                        "actions": [{
                            "type": "send_smtp_ok",
                            "message": "OK"
                        }]
                    }
                }]
            }),
        )
    }
}

// Implement Server trait (server-specific functionality)
impl Server for SmtpProtocol {
    /// `enable_tls` is implicit TLS (SMTPS), not STARTTLS.
    fn connect_hint(
        &self,
        startup_params: Option<&serde_json::Value>,
    ) -> crate::protocol::metadata::ConnectHint {
        use crate::protocol::{connect_hint::param_bool, metadata::ConnectHint};
        if param_bool(startup_params, "enable_tls") == Some(true) {
            ConnectHint::Command(
                "swaks --server {host} --port {port} --tls-on-connect --to user@example.com",
            )
        } else {
            self.metadata().connect_hint
        }
    }

    fn spawn(
        &self,
        ctx: crate::protocol::SpawnContext,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = anyhow::Result<std::net::SocketAddr>> + Send>,
    > {
        Box::pin(async move {
            use crate::server::smtp::SmtpServer;

            let tls_config = if let Some(ref params) = ctx.startup_params {
                let enable_tls = params.get_optional_bool("enable_tls")?.unwrap_or(false);
                let cert_path = params.get_optional_string("cert_path")?;
                let key_path = params.get_optional_string("key_path")?;
                anyhow::ensure!(
                    enable_tls || (cert_path.is_none() && key_path.is_none()),
                    "SMTP cert_path and key_path require enable_tls"
                );
                if enable_tls {
                    let common_name = params.get_optional_string("tls_common_name")?;
                    let san_dns_names =
                        params.get_optional_array("tls_san_dns_names")?.map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str())
                                .map(|s| s.to_string())
                                .collect::<Vec<_>>()
                        });
                    let validity_days = params.get_optional_i64("tls_validity_days")?;
                    let organization = params.get_optional_string("tls_organization")?;
                    let organizational_unit =
                        params.get_optional_string("tls_organizational_unit")?;

                    // Fail the spawn rather than falling back to plain text. Logging the error
                    // and returning None handed a caller who explicitly asked for SMTPS a
                    // cleartext mail port that reported itself as Running.
                    Some(
                        crate::server::tls_cert_manager::create_tls_config(
                            cert_path.as_deref(),
                            key_path.as_deref(),
                            common_name,
                            san_dns_names,
                            validity_days,
                            organization,
                            organizational_unit,
                        )
                        .context("configure SMTPS certificate")?,
                    )
                } else {
                    None
                }
            } else {
                None
            };

            let tls_handshake_timeout = ctx
                .startup_params
                .as_ref()
                .map(|p| p.get_optional_u64("tls_handshake_timeout_secs"))
                .transpose()?
                .flatten()
                .map(std::time::Duration::from_secs)
                .unwrap_or(crate::server::smtp::TLS_HANDSHAKE_TIMEOUT);

            SmtpServer::spawn_with_llm_actions(
                ctx.legacy_listen_addr(),
                ctx.llm_client,
                ctx.state,
                ctx.status_tx,
                ctx.server_id,
                tls_config,
                tls_handshake_timeout,
            )
            .await
        })
    }
    fn execute_action(&self, action: serde_json::Value) -> Result<ActionResult> {
        let action_type = action
            .get("type")
            .and_then(|v| v.as_str())
            .context("Missing 'type' field in action")?;

        match action_type {
            "send_smtp_greeting" => self.execute_send_smtp_greeting(action),
            "send_smtp_ok" => self.execute_send_smtp_ok(action),
            "send_smtp_start_data" => self.execute_send_smtp_start_data(action),
            "send_smtp_error" => self.execute_send_smtp_error(action),
            "send_smtp_quit" => self.execute_send_smtp_quit(action),
            "send_smtp_message" => self.execute_send_smtp_message(action),
            "wait_for_more" => Ok(ActionResult::WaitForMore),
            "close_connection" => Ok(ActionResult::CloseConnection),
            _ => Err(anyhow::anyhow!("Unknown SMTP action: {}", action_type)),
        }
    }
}

// Action definitions

fn send_smtp_greeting_action() -> ActionDefinition {
    ActionDefinition {
        name: "send_smtp_greeting".to_string(),
        description: "The 220 banner, sent once when a client connects (the \
                      CONNECTION_ESTABLISHED event) and never in answer to a command. The \
                      line is '220 <hostname> <message>'. When your instruction names a \
                      banner, that text goes in message, word for word."
            .to_string(),
        parameters: vec![
            Parameter {
                name: "hostname".to_string(),
                type_hint: "string".to_string(),
                description: "Server hostname (default: localhost)".to_string(),
                required: false,
            },
            Parameter {
                name: "message".to_string(),
                type_hint: "string".to_string(),
                description: "Banner text after the hostname: the banner your instruction \
                              gives, verbatim (default: 'ESMTP Service Ready')"
                    .to_string(),
                required: false,
            },
        ],
        example: json!({
            "type": "send_smtp_greeting",
            "hostname": "mx.example.invalid",
            "message": "ESMTP"
        }),
        log_template: Some(
            LogTemplate::new()
                .with_info("-> SMTP 220 {hostname}")
                .with_debug("SMTP send_smtp_greeting: {hostname}"),
        ),
    }
}

fn send_smtp_ok_action() -> ActionDefinition {
    ActionDefinition {
        name: "send_smtp_ok".to_string(),
        description: "A 250 reply: accepts a MAIL FROM sender, a RCPT TO recipient, the \
                      end of a message ('.'), RSET or NOOP. Never the answer to \
                      CONNECTION_ESTABLISHED - that is send_smtp_greeting."
            .to_string(),
        parameters: vec![Parameter {
            name: "message".to_string(),
            type_hint: "string".to_string(),
            description: "OK message (default: 'OK')".to_string(),
            required: false,
        }],
        example: json!({
            "type": "send_smtp_ok",
            "message": "Requested mail action okay, completed"
        }),
        log_template: Some(
            LogTemplate::new()
                .with_info("-> SMTP 250 {message}")
                .with_debug("SMTP send_smtp_ok: {message}"),
        ),
    }
}

fn send_smtp_start_data_action() -> ActionDefinition {
    ActionDefinition {
        name: "send_smtp_start_data".to_string(),
        description: "Send SMTP start data response (354)".to_string(),
        parameters: vec![],
        example: json!({
            "type": "send_smtp_start_data"
        }),
        log_template: Some(
            LogTemplate::new()
                .with_info("-> SMTP 354 Start data")
                .with_debug("SMTP send_smtp_start_data"),
        ),
    }
}

fn send_smtp_error_action() -> ActionDefinition {
    ActionDefinition {
        name: "send_smtp_error".to_string(),
        description: "A 4xx/5xx refusal. 550 refuses a recipient (RCPT TO) or sender \
                      (MAIL FROM) the instruction does not accept; 500 is an unrecognised \
                      command."
            .to_string(),
        parameters: vec![
            Parameter {
                name: "code".to_string(),
                type_hint: "number".to_string(),
                description: "SMTP error code, 400-599 (e.g., 550, 500; default 500); anything else is refused".to_string(),
                required: false,
            },
            Parameter {
                name: "message".to_string(),
                type_hint: "string".to_string(),
                description: "Error message".to_string(),
                required: true,
            },
        ],
        example: json!({
            "type": "send_smtp_error",
            "code": 550,
            "message": "Mailbox unavailable"
        }),
        log_template: Some(
            LogTemplate::new()
                .with_info("-> SMTP {code} {message}")
                .with_debug("SMTP send_smtp_error: {code} {message}"),
        ),
    }
}

fn send_smtp_quit_action() -> ActionDefinition {
    ActionDefinition {
        name: "send_smtp_quit".to_string(),
        description: "Send SMTP QUIT response (221) and prepare to close".to_string(),
        parameters: vec![Parameter {
            name: "hostname".to_string(),
            type_hint: "string".to_string(),
            description: "Server hostname (default: localhost)".to_string(),
            required: false,
        }],
        example: json!({
            "type": "send_smtp_quit",
            "hostname": "mail.example.com"
        }),
        log_template: Some(
            LogTemplate::new()
                .with_info("-> SMTP 221 closing")
                .with_debug("SMTP send_smtp_quit: {hostname}"),
        ),
    }
}

fn send_smtp_message_action() -> ActionDefinition {
    ActionDefinition {
        name: "send_smtp_message".to_string(),
        description: "Send a custom SMTP message (raw)".to_string(),
        parameters: vec![Parameter {
            name: "message".to_string(),
            type_hint: "string".to_string(),
            description: "SMTP message (will auto-add \\r\\n if not present)".to_string(),
            required: true,
        }],
        example: json!({
            "type": "send_smtp_message",
            "message": "250 2.1.0 Sender OK"
        }),
        log_template: Some(
            LogTemplate::new()
                .with_info("-> SMTP {message}")
                .with_debug("SMTP send_smtp_message: {message}"),
        ),
    }
}

fn wait_for_more_action() -> ActionDefinition {
    ActionDefinition {
        name: "wait_for_more".to_string(),
        description: "Wait for more data before responding".to_string(),
        parameters: vec![],
        example: json!({
            "type": "wait_for_more"
        }),
        log_template: Some(LogTemplate::new().with_debug("SMTP waiting for more data")),
    }
}

fn close_connection_action() -> ActionDefinition {
    ActionDefinition {
        name: "close_connection".to_string(),
        description: "Close the SMTP connection".to_string(),
        parameters: vec![],
        example: json!({
            "type": "close_connection"
        }),
        log_template: Some(
            LogTemplate::new()
                .with_info("SMTP connection closed")
                .with_debug("SMTP close_connection"),
        ),
    }
}

// ============================================================================
// SMTP Action Constants
// ============================================================================

pub static SEND_SMTP_GREETING_ACTION: LazyLock<ActionDefinition> =
    LazyLock::new(|| send_smtp_greeting_action());
pub static SEND_SMTP_OK_ACTION: LazyLock<ActionDefinition> =
    LazyLock::new(|| send_smtp_ok_action());
pub static SEND_SMTP_START_DATA_ACTION: LazyLock<ActionDefinition> =
    LazyLock::new(|| send_smtp_start_data_action());
pub static SEND_SMTP_ERROR_ACTION: LazyLock<ActionDefinition> =
    LazyLock::new(|| send_smtp_error_action());
pub static SEND_SMTP_QUIT_ACTION: LazyLock<ActionDefinition> =
    LazyLock::new(|| send_smtp_quit_action());
pub static SEND_SMTP_MESSAGE_ACTION: LazyLock<ActionDefinition> =
    LazyLock::new(|| send_smtp_message_action());
pub static WAIT_FOR_MORE_ACTION: LazyLock<ActionDefinition> =
    LazyLock::new(|| wait_for_more_action());
pub static CLOSE_CONNECTION_ACTION: LazyLock<ActionDefinition> =
    LazyLock::new(|| close_connection_action());

// ============================================================================
// SMTP Event Type Constants
// ============================================================================

/// SMTP command event - triggered when client sends an SMTP command
pub static SMTP_COMMAND_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "smtp_command",
        "SMTP command line received from client. The synthetic command \
         'CONNECTION_ESTABLISHED' is delivered once when a client connects and is answered \
         with send_smtp_greeting; no later command is. EHLO and HELO are answered by NetGet \
         and never reach you. Each command gets exactly one reply, and answer_with names the \
         action for this one. After DATA, NetGet reads the message itself and raises one event \
         for all of it, with command '.', the header fields in headers and the text in body; \
         that event gets the one reply the client waits for (send_smtp_ok to accept, \
         send_smtp_error to refuse)",
        json!({"type": "send_smtp_ok", "message": "2.1.0 Sender OK"}),
    )
    .with_parameters(vec![
        Parameter {
            name: "command".to_string(),
            type_hint: "string".to_string(),
            description: "The SMTP command received (e.g. 'MAIL FROM:<sender@example.com>'), \
                          or 'CONNECTION_ESTABLISHED' on a new connection"
                .to_string(),
            required: true,
        },
        Parameter {
            name: "verb".to_string(),
            type_hint: "string".to_string(),
            description: "The command's verb upper-cased (MAIL, RCPT, NOOP, ...); clients send \
                          either case"
                .to_string(),
            required: false,
        },
        Parameter {
            name: "answer_with".to_string(),
            type_hint: "string".to_string(),
            description: "Which action answers this command, and with which reply code".to_string(),
            required: false,
        },
        Parameter {
            name: "address".to_string(),
            type_hint: "string".to_string(),
            description: "MAIL FROM / RCPT TO only: the mailbox inside the angle brackets"
                .to_string(),
            required: false,
        },
        Parameter {
            name: "domain".to_string(),
            type_hint: "string".to_string(),
            description: "MAIL FROM / RCPT TO only: the part of the address after '@'".to_string(),
            required: false,
        },
        Parameter {
            name: "headers".to_string(),
            type_hint: "object".to_string(),
            description: "The message ('.' only): its header fields by lower-case name \
                          (subject, from, to, ...), each the first occurrence, unfolded"
                .to_string(),
            required: false,
        },
        Parameter {
            name: "body".to_string(),
            type_hint: "string".to_string(),
            description: "The message ('.' only): the text after the header, dot-unstuffed; \
                          cut at 16 KiB, when body_truncated is true"
                .to_string(),
            required: false,
        },
        Parameter {
            name: "body_truncated".to_string(),
            type_hint: "boolean".to_string(),
            description: "The message ('.' only): present and true when body was cut".to_string(),
            required: false,
        },
        Parameter {
            name: "message_bytes".to_string(),
            type_hint: "number".to_string(),
            description: "The message ('.' only): its size in octets as received".to_string(),
            required: false,
        },
    ])
    .with_actions(vec![
        SEND_SMTP_GREETING_ACTION.clone(),
        SEND_SMTP_OK_ACTION.clone(),
        SEND_SMTP_START_DATA_ACTION.clone(),
        SEND_SMTP_ERROR_ACTION.clone(),
        SEND_SMTP_QUIT_ACTION.clone(),
        SEND_SMTP_MESSAGE_ACTION.clone(),
        WAIT_FOR_MORE_ACTION.clone(),
        CLOSE_CONNECTION_ACTION.clone(),
    ])
    .with_log_template(
        LogTemplate::new()
            .with_info("SMTP: {command}")
            .with_debug("SMTP command: {command}")
            .with_trace("SMTP: {json_pretty(.)}"),
    )
});

/// Get SMTP event types
pub fn get_smtp_event_types() -> Vec<EventType> {
    vec![SMTP_COMMAND_EVENT.clone()]
}
