use super::codec::{self, AuthAlg};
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
pub struct IpmiProtocol;
impl IpmiProtocol {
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

fn action(
    name: &str,
    description: &str,
    parameters: Vec<Parameter>,
    example: Value,
) -> ActionDefinition {
    let log_template = match name {
        // The password is the only parameter of interest and it must not be logged.
        "ipmi_accept_session" => {
            LogTemplate::new().with_info("-> IPMI session accepted up to {max_privilege}")
        }
        "ipmi_reject_session" => LogTemplate::new().with_info("-> IPMI session refused: {reason}"),
        "ipmi_response" => LogTemplate::new()
            .with_info("-> IPMI completion {completion_code}")
            .with_debug("-> IPMI response data {preview(data,40)}"),
        "ipmi_chassis_status" => {
            LogTemplate::new().with_info("-> IPMI chassis power_on={power_on}")
        }
        _ => LogTemplate::new().with_info(format!("-> IPMI {name}")),
    };
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(log_template),
    }
}

pub fn accept_session_action() -> ActionDefinition {
    action(
        "ipmi_accept_session",
        "Let this user open an RMCP+ session. The password is the user's IPMI password: the BMC proves it knows it in RAKP 2 and checks the console's proof in RAKP 3, so a console with a different password is refused there.",
        vec![
            parameter("password", "string", "The user's password, at most 20 bytes", true),
            parameter("max_privilege", "string", "Highest privilege the session may reach: user, operator or administrator (default administrator). A console asking for more is refused", false),
        ],
        json!({"type":"ipmi_accept_session","password":"changeme","max_privilege":"administrator"}),
    )
}

pub fn reject_session_action() -> ActionDefinition {
    action(
        "ipmi_reject_session",
        "Refuse the session in RAKP 2",
        vec![parameter(
            "reason",
            "string",
            "unauthorized_name (no such user, the default), unauthorized_role (the privilege asked for is not allowed) or insufficient_resources",
            false,
        )],
        json!({"type":"ipmi_reject_session","reason":"unauthorized_name"}),
    )
}

pub fn response_action() -> ActionDefinition {
    action(
        "ipmi_response",
        "Answer the command with a completion code and response data. Completion 0 is success; common errors are 0xC1 (193, invalid command), 0xCC (204, invalid data field), 0xD4 (212, insufficient privilege), 0xD5 (213, not supported in present state).",
        vec![
            parameter("completion_code", "number", "Completion code 0-255. Default 0 (success)", false),
            parameter("data", "string", "Response data after the completion code, in the given encoding; empty for none (at most 240 bytes)", false),
            parameter("encoding", "string", "hex (two digits per byte, the default) or utf8", false),
        ],
        json!({"type":"ipmi_response","completion_code":0,"data":"","encoding":"hex"}),
    )
}

pub fn device_id_action() -> ActionDefinition {
    action(
        "ipmi_device_id",
        "Answer Get Device ID (what `ipmitool mc info` prints) from named fields",
        vec![
            parameter("device_id", "number", "Device ID 0-255. Default 32", false),
            parameter(
                "device_revision",
                "number",
                "Device revision 0-15. Default 1",
                false,
            ),
            parameter(
                "firmware_major",
                "number",
                "Firmware major revision 0-127. Default 1",
                false,
            ),
            parameter(
                "firmware_minor",
                "number",
                "Firmware minor revision 0-99. Default 0",
                false,
            ),
            parameter(
                "manufacturer_id",
                "number",
                "IANA enterprise number of the manufacturer, 0-1048575. Default 0",
                false,
            ),
            parameter(
                "product_id",
                "number",
                "Product ID 0-65535. Default 0",
                false,
            ),
            parameter(
                "provides_sdrs",
                "boolean",
                "Whether the device provides SDRs. Default false",
                false,
            ),
        ],
        json!({"type":"ipmi_device_id","device_id":32,"firmware_major":2,"firmware_minor":41,"manufacturer_id":674,"product_id":256}),
    )
}

pub fn chassis_status_action() -> ActionDefinition {
    action(
        "ipmi_chassis_status",
        "Answer Get Chassis Status (what `ipmitool chassis status` and `chassis power status` print) from named fields",
        vec![
            parameter("power_on", "boolean", "Whether system power is on", true),
            parameter("power_restore_policy", "string", "always_off, previous or always_on (default always_off)", false),
            parameter("power_fault", "boolean", "Main power fault. Default false", false),
            parameter("intrusion", "boolean", "Chassis intrusion active. Default false", false),
            parameter("drive_fault", "boolean", "Drive fault. Default false", false),
            parameter("cooling_fault", "boolean", "Cooling or fan fault. Default false", false),
        ],
        json!({"type":"ipmi_chassis_status","power_on":true,"power_restore_policy":"previous"}),
    )
}

fn command_actions() -> Vec<ActionDefinition> {
    vec![
        response_action(),
        device_id_action(),
        chassis_status_action(),
    ]
}

pub static SESSION_REQUEST_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "ipmi_session_request",
        "A remote console (ipmitool, FreeIPMI, a management controller) asks to open an authenticated RMCP+ session as a user. Accept with that user's password, or refuse.",
        json!({"type":"ipmi_accept_session","password":"changeme","max_privilege":"administrator"}),
    )
    .with_parameters(vec![
        parameter("username", "string", "User name the console logs in as; empty for the anonymous user", true),
        parameter("requested_privilege", "string", "Privilege it asks for: callback, user, operator, administrator, oem or highest_available", true),
        parameter("name_only_lookup", "boolean", "True when the user is looked up by name alone, false when by name and privilege", true),
        parameter("authentication", "string", "Negotiated authentication algorithm: rakp_hmac_sha1 or rakp_hmac_sha256", true),
        parameter("integrity", "string", "Negotiated integrity algorithm: hmac_sha1_96 or hmac_sha256_128", true),
        parameter("confidentiality", "string", "aes_cbc_128 or none", true),
    ])
    .with_actions(vec![accept_session_action(), reject_session_action()])
});

pub static COMMAND_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "ipmi_command",
        "An authenticated console sent an IPMI command. Session handling (channel capabilities, cipher suites, privilege level, close session) is answered by NetGet; everything else comes here.",
        json!({"type":"ipmi_chassis_status","power_on":true}),
    )
    .with_parameters(vec![
        parameter("netfn", "number", "Network function of the request (0 chassis, 4 sensor/event, 6 app, 10 storage, 12 transport)", true),
        parameter("netfn_name", "string", "The network function's name", true),
        parameter("command", "number", "Command number within the network function", true),
        parameter("command_name", "string", "The command's name when it is a standard one (get_device_id, get_chassis_status, chassis_control, get_sensor_reading, ...), otherwise unknown", true),
        parameter("data", "string", "Request data bytes, two hex digits each; empty when the command has none", true),
        parameter("encoding", "string", "Always hex: the encoding of data", true),
        parameter("operation", "string", "For chassis_control: power_down, power_up, power_cycle, hard_reset, pulse_diagnostic_interrupt or soft_shutdown", false),
        parameter("username", "string", "User the session belongs to", true),
        parameter("privilege", "string", "The session's current privilege level", true),
    ])
    .with_actions(command_actions())
});

/// The name of an algorithm set, for the session request event.
pub fn algorithm_names(alg: AuthAlg, encrypt: bool) -> (&'static str, &'static str, &'static str) {
    (
        alg.auth_name(),
        alg.integrity_name(),
        if encrypt { "aes_cbc_128" } else { "none" },
    )
}

fn number(v: &Value, name: &str, max: u64, default: u64) -> Result<u64> {
    match &v[name] {
        Value::Null => Ok(default),
        value => {
            let n = value
                .as_u64()
                .with_context(|| format!("{name} must be a non-negative number"))?;
            ensure!(n <= max, "{name} must be at most {max}");
            Ok(n)
        }
    }
}

fn flag(v: &Value, name: &str) -> Result<bool> {
    match &v[name] {
        Value::Null => Ok(false),
        Value::Bool(b) => Ok(*b),
        _ => bail!("{name} must be true or false"),
    }
}

/// The completion code and response data a command answer stands for.
pub fn command_reply(name: &str, v: &Value) -> Result<(u8, Vec<u8>)> {
    match name {
        "ipmi_response" => {
            let completion = number(v, "completion_code", 255, 0)? as u8;
            let data = codec::action_bytes(v["data"].as_str(), v["encoding"].as_str())?;
            Ok((completion, data))
        }
        "ipmi_device_id" => {
            let minor = number(v, "firmware_minor", 99, 0)?;
            let manufacturer = number(v, "manufacturer_id", 0xf_ffff, 0)? as u32;
            let product = number(v, "product_id", 0xffff, 0)? as u16;
            let mut data = vec![
                number(v, "device_id", 255, 32)? as u8,
                number(v, "device_revision", 15, 1)? as u8
                    | if flag(v, "provides_sdrs")? { 0x80 } else { 0 },
                number(v, "firmware_major", 127, 1)? as u8,
                (((minor / 10) << 4) | (minor % 10)) as u8,
                // IPMI version 2.0, a chassis device.
                0x02,
                0x80,
            ];
            data.extend_from_slice(&manufacturer.to_le_bytes()[..3]);
            data.extend_from_slice(&product.to_le_bytes());
            Ok((codec::cc::OK, data))
        }
        "ipmi_chassis_status" => {
            ensure!(v["power_on"].is_boolean(), "power_on must be true or false");
            let policy = v["power_restore_policy"].as_str().unwrap_or("always_off");
            let policy = codec::RESTORE_POLICIES
                .iter()
                .position(|p| *p == policy)
                .with_context(|| {
                    format!(
                        "power_restore_policy must be one of {}",
                        codec::RESTORE_POLICIES.join(", ")
                    )
                })? as u8;
            let power = u8::from(flag(v, "power_on")?)
                | if flag(v, "power_fault")? { 0x08 } else { 0 }
                | policy << 5;
            let misc = u8::from(flag(v, "intrusion")?)
                | if flag(v, "drive_fault")? { 0x04 } else { 0 }
                | if flag(v, "cooling_fault")? { 0x08 } else { 0 };
            Ok((codec::cc::OK, vec![power, 0x00, misc]))
        }
        _ => bail!("{name} does not answer a command"),
    }
}

/// The password and highest privilege an `ipmi_accept_session` grants.
pub fn accepted_session(v: &Value) -> Result<(Vec<u8>, u8)> {
    let password = v["password"]
        .as_str()
        .context("password must be a string")?;
    ensure!(
        password.len() <= codec::MAX_PASSWORD,
        "password must be at most {} bytes",
        codec::MAX_PASSWORD
    );
    let privilege = v["max_privilege"].as_str().unwrap_or("administrator");
    let level = match privilege {
        "user" | "operator" | "administrator" => codec::privilege_level(privilege).unwrap(),
        _ => bail!("max_privilege must be user, operator or administrator"),
    };
    Ok((password.as_bytes().to_vec(), level))
}

/// The RAKP 2 status an `ipmi_reject_session` sends.
pub fn rejection_status(v: &Value) -> Result<u8> {
    Ok(match v["reason"].as_str().unwrap_or("unauthorized_name") {
        "unauthorized_name" => codec::rakp_status::UNAUTHORIZED_NAME,
        "unauthorized_role" => codec::rakp_status::UNAUTHORIZED_ROLE,
        "insufficient_resources" => codec::rakp_status::INSUFFICIENT_RESOURCES,
        other => bail!(
            "reason must be unauthorized_name, unauthorized_role or insufficient_resources, not {other}"
        ),
    })
}

impl Protocol for IpmiProtocol {
    fn protocol_name(&self) -> &'static str {
        "IPMI"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>UDP>RMCP>IPMI"
    }
    fn description(&self) -> &'static str {
        "IPMI over LAN baseboard management controller (RMCP+ / IPMI v2.0): authenticated sessions, chassis power and device queries answered by the handler"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "ipmi",
            "rmcp",
            "rmcp+",
            "baseboard management",
            "ipmitool",
            "lanplus",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        let mut actions = vec![accept_session_action(), reject_session_action()];
        actions.extend(command_actions());
        actions
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![SESSION_REQUEST_EVENT.clone(), COMMAND_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "session_timeout_secs".into(),
                type_hint: "number".into(),
                description: "Seconds a session may stay silent before the BMC drops it (1..=3600)".into(),
                required: false,
                example: json!(60),
                default: Some(json!(super::SESSION_TIMEOUT.as_secs())),
            },
            ParameterDefinition {
                name: "max_sessions".into(),
                type_hint: "number".into(),
                description: "Sessions (open or being established) the BMC holds at once; one more is refused with insufficient resources (1..=256)".into(),
                required: false,
                example: json!(8),
                default: Some(json!(super::MAX_SESSIONS)),
            },
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Beta)
            .privilege_requirement(PrivilegeRequirement::PrivilegedPort(623))
            .well_known_udp_port(623)
            // ipmitool's default cipher suite (17) is one the server negotiates; the user and
            // password are whichever the handler accepts (these are the ones its example uses).
            .connect_hint("ipmitool -I lanplus -H {host} -p {port} -U admin -P changeme mc info")
            // A failed session decision is RAKP 2 with a refusal status; a failed command is
            // its completion code (C0h node busy when overloaded, FFh otherwise).
            .answers_on_failure()
            .max_inbound_bytes(super::codec::MAX_DATAGRAM)
            .implementation("RMCP, ASF presence ping and IPMI v2.0 RMCP+ over Tokio UDP, hand-written: Get Channel Authentication Capabilities, Get Channel Cipher Suites, Open Session, RAKP 1-4 with RAKP-HMAC-SHA1 and RAKP-HMAC-SHA256, HMAC-SHA1-96 / HMAC-SHA256-128 integrity and AES-CBC-128 confidentiality (cipher suites 2, 3, 16 and 17), session sequence windows, Set Session Privilege Level and Close Session")
            .llm_control("Which users may open a session and with which password and privilege, and the answer to every other IPMI command (device id, chassis status and power control, sensors, SEL, FRU, raw commands)")
            .e2e_testing("tests/server/ipmi: raw RMCP for ping, channel capabilities, Open Session refusals and the bounds; ipmitool (lanplus, suites 2, 3 and 17) and FreeIPMI (bmc-info, ipmi-chassis) as independent real consoles running device id, chassis status and chassis power on, plus a wrong password and a refused user; a mocked-model e2e with ipmitool")
            .notes("IPMI v1.5 sessions (ipmitool -I lan) are not supported: Get Session Challenge is answered 'invalid command'. Unauthenticated (integrity none) cipher suites are refused, so suites 0 and 1 are never negotiated. No Serial-over-LAN, no OEM payloads, no BMC key (K_G is the user's key). The RAKP 2 code reveals an HMAC of the password to anyone who names a valid user, as on every RMCP+ BMC. Sessions are dropped after session_timeout_secs of silence.")
            .request_only("A BMC answers each request; it never speaks to a console first")
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            // Every request owes its own response with its own sequence number.
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "IPMI BMC on port 623 for user admin with password changeme; the server is powered on"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"ipmi","port":623,"instruction":"A Dell server BMC. User admin, password changeme, may be administrator. The host is powered on until someone powers it off."});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"ipmi_session_request","handler":{"type":"static","actions":[{"type":"ipmi_accept_session","password":"changeme","max_privilege":"administrator"}]}},
            {"event_pattern":"ipmi_command","handler":{"type":"static","actions":[{"type":"ipmi_chassis_status","power_on":true}]}}
        ]);
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([
            {"event_pattern":"ipmi_session_request","handler":{"type":"static","actions":[{"type":"ipmi_accept_session","password":"changeme"}]}},
            {"event_pattern":"ipmi_command","handler":{"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\nc=e['command_name']\nif c=='get_device_id': a={'type':'ipmi_device_id','manufacturer_id':674}\nelif c=='get_chassis_status': a={'type':'ipmi_chassis_status','power_on':True}\nelif c=='chassis_control': a={'type':'ipmi_response','completion_code':0}\nelse: a={'type':'ipmi_response','completion_code':193}\nprint(json.dumps({'actions':[a]}))"}}
        ]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Network Management"
    }
}

impl Server for IpmiProtocol {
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
            "ipmi_accept_session" => {
                accepted_session(&v)?;
            }
            "ipmi_reject_session" => {
                rejection_status(&v)?;
            }
            "ipmi_response" | "ipmi_device_id" | "ipmi_chassis_status" => {
                command_reply(&name, &v)?;
            }
            _ => bail!("Unknown IPMI action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}
