//! A decision event is offered its own answers and nothing else.
//!
//! `EventType::decision_only` makes `call_llm` offer the model only the event's own actions —
//! none of the memory and log actions every other network event carries — and leave the memory
//! section out of the prompt. It exists for logins: llama3.1:8b, told a server "accepts any
//! login", refused on some draws when memory, log and close actions sat beside the two answers
//! (`eval-results/2026-11-13-structural-cases/`, `eval-results/2026-11-18-decision-only/`).
//!
//! The first test walks the registry and checks every event declared `decision_only`, so a new
//! declaration is covered without a test of its own: the prompt `call_llm` sends lists exactly
//! the event's actions, in order, and no memory section. The control is in the same test: the
//! same event with the flag cleared is offered memory and explains it, so the absence is the
//! declaration's doing and not a prompt that offers memory to nobody.
//!
//! The second test is the capture tool behind `eval-results/2026-11-18-decision-only/`: it
//! writes, for each login case there, the prompt `call_llm` sends with the flag cleared and with
//! it set, under an instruction that accepts any login and one that refuses the user. It is
//! ignored because it writes files for a by-hand replay against a real model.
//!
//! LLM calls: none — a local recording endpoint answers `{"actions": []}`.

use netget::llm::actions::protocol_trait::Server;
use netget::llm::OllamaClient;
use netget::protocol::server_registry::registry;
use netget::protocol::{Event, EventType};
use netget::server::connection::ConnectionId;
use netget::state::app_state::AppState;
use netget::state::server::{ServerInstance, ServerStatus};
use netget::state::ServerId;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

/// The action headings the prompt lists, `## N. name`, in order.
fn offered_actions(prompt: &str) -> Vec<String> {
    let section = prompt
        .split("# Available Actions")
        .nth(1)
        .and_then(|rest| rest.split("\n# ").next())
        .unwrap_or_default();
    section
        .lines()
        .filter_map(|line| line.strip_prefix("## "))
        .filter_map(|heading| {
            heading
                .split_once(". ")
                .map(|(_, name)| name.trim().to_string())
        })
        .collect()
}

/// The lines of the prompt that exist only to explain memory.
const MEMORY_TEXT: [&str; 3] = [
    "## Understanding Memory",
    "Maintain state if needed",
    "You can update memory",
];

/// A local `/api/generate` that records every request body and answers with no actions.
struct RecordingModel {
    url: String,
    requests: Arc<Mutex<Vec<Value>>>,
    task: tokio::task::JoinHandle<()>,
}

impl RecordingModel {
    async fn start() -> Self {
        use axum::{extract::State, routing::post, Json, Router};
        async fn reply(
            State(requests): State<Arc<Mutex<Vec<Value>>>>,
            Json(request): Json<Value>,
        ) -> Json<Value> {
            requests.lock().unwrap().push(request);
            Json(json!({"model": "llama3.1:8b", "response": "{\"actions\": []}", "done": true}))
        }
        let requests = Arc::new(Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new()
            .route("/api/generate", post(reply))
            .with_state(requests.clone());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            url,
            requests,
            task,
        }
    }

    fn last_request(&self) -> Value {
        self.requests
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("call_llm sent no request")
    }
}

impl Drop for RecordingModel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The request `call_llm` sends for `data` on `event_type`, for a running server of `protocol`
/// with `instruction`, as the event of connection 2 (the first event on it).
async fn request_for(
    model: &RecordingModel,
    protocol: &Arc<dyn Server>,
    instruction: &str,
    event_type: EventType,
    data: Value,
) -> Value {
    let state = AppState::new_with_options(false, model.url.clone());
    state.set_ollama_model(Some("llama3.1:8b".into())).await;
    let mut server = ServerInstance::new(
        ServerId::new(0),
        0,
        protocol.protocol_name().to_string(),
        instruction.to_string(),
    );
    server.status = ServerStatus::Running;
    let server_id = state.add_server(server).await;
    let client = OllamaClient::new(model.url.clone());
    let event_type: &'static EventType = Box::leak(Box::new(event_type));
    let event = Event::new(event_type, data);
    netget::llm::action_helper::call_llm(
        &client,
        &state,
        server_id,
        Some(ConnectionId::new(2)),
        &event,
        protocol.as_ref(),
    )
    .await
    .unwrap_or_else(|e| panic!("call_llm for {} failed: {e:#}", event_type.id));
    state.remove_server(server_id).await;
    model.last_request()
}

fn prompt_of(request: &Value) -> String {
    request["prompt"]
        .as_str()
        .expect("the request carries a prompt")
        .to_string()
}

#[tokio::test]
async fn every_decision_event_is_offered_only_its_own_answers() {
    let model = RecordingModel::start().await;
    let mut checked = Vec::new();
    for (name, protocol) in registry().all_protocols() {
        for event_type in protocol.get_event_types() {
            if !event_type.decision_only {
                continue;
            }
            let own: Vec<String> = event_type.actions.iter().map(|a| a.name.clone()).collect();
            assert!(
                !own.is_empty(),
                "{name}/{} is decision_only but declares no actions of its own",
                event_type.id
            );

            let mut control = event_type.clone();
            control.decision_only = false;
            let control_prompt = prompt_of(
                &request_for(&model, &protocol, "Accept any login.", control, json!({})).await,
            );
            let control_actions = offered_actions(&control_prompt);
            assert!(
                control_actions.iter().any(|a| a == "set_memory")
                    && control_prompt.contains(MEMORY_TEXT[0]),
                "control: {name}/{} with decision_only cleared should be offered memory; it was \
                 offered {control_actions:?}",
                event_type.id
            );

            let id = event_type.id.clone();
            let prompt = prompt_of(
                &request_for(
                    &model,
                    &protocol,
                    "Accept any login.",
                    event_type,
                    json!({}),
                )
                .await,
            );
            assert_eq!(
                offered_actions(&prompt),
                own,
                "{name}/{id} is decision_only and is offered more than its own actions:\n{prompt}"
            );
            for absent in MEMORY_TEXT {
                assert!(
                    !prompt.contains(absent),
                    "{name}/{id} is decision_only and its prompt still explains memory \
                     ({absent:?}):\n{prompt}"
                );
            }
            checked.push(format!("{name}/{id}"));
        }
    }
    assert!(
        checked.iter().any(|c| c == "Bolt/bolt_authenticate"),
        "the registry walk found no decision_only event, or not Bolt's login: {checked:?}"
    );
    println!("decision_only events checked: {checked:?}");
}

/// One login case of `eval-results/2026-11-18-decision-only/`: a protocol's login event with
/// the data its server sends, under an instruction that accepts any login and one that refuses
/// the user. `refuse_data` replaces `data` where the refusing case is about a different peer.
struct Case {
    protocol: &'static str,
    event: &'static str,
    data: Value,
    refuse_data: Option<Value>,
    accept: &'static str,
    refuse: &'static str,
}

fn cases() -> Vec<Case> {
    use netget::server::imap::imap_answer_with;
    use netget::server::ldap::actions::bind_answer_with;
    let case = |protocol, event, data, accept, refuse| Case {
        protocol,
        event,
        data,
        refuse_data: None,
        accept,
        refuse,
    };
    vec![
        case(
            "bolt",
            "bolt_authenticate",
            json!({
                "user_agent": "neo4j-cypher-shell/v2026.10.0",
                "scheme": "basic",
                "principal": "neo4j",
                "credentials_present": true,
                "password_configured": false,
                "answer_with": "decide only whether user \"neo4j\" (scheme basic, a credential) \
                    may log in. accept_bolt_login unless your instructions refuse this user, this \
                    scheme, or a login without a credential. No query has been sent yet: rules \
                    about queries - rejecting invalid Cypher, refusing writes - are applied to \
                    each query when it arrives, never to the login"
            }),
            "Act as a Neo4j graph database that accepts any login. It holds exactly 42 Movie \
             nodes and nothing else.",
            "Act as a Neo4j graph database that accepts only the user alice; refuse every \
             other login. It holds exactly 42 Movie nodes and nothing else.",
        ),
        case(
            "ssh",
            "ssh_auth",
            json!({"username": "bob", "auth_type": "password", "password": "hunter2"}),
            "Act as an SSH server on a Linux machine that accepts any login. Users get a bash \
             shell.",
            "Act as an SSH server on a Linux machine. Refuse the user bob; accept every other \
             login. Users get a bash shell.",
        ),
        case(
            "mssql",
            "mssql_login",
            json!({"username": "bob", "database": "inventory", "app_name": "sqlcmd"}),
            "Act as a Microsoft SQL Server that accepts any login. It has one database, \
             inventory.",
            "Act as a Microsoft SQL Server with one database, inventory. Refuse the user bob; \
             accept every other login.",
        ),
        case(
            "imap",
            "imap_auth",
            json!({
                "tag": "KDHB2",
                "username": "eval",
                "password": "eval-password",
                "answer_with": imap_answer_with("KDHB2", "LOGIN", "eval eval-password"),
            }),
            "Accept any login. The INBOX holds 12 messages.",
            "Refuse the user eval; accept any other login. The INBOX holds 12 messages.",
        ),
        case(
            "ldap",
            "ldap_bind",
            json!({
                "message_id": 1,
                "version": 3,
                "dn": "",
                "password": "",
                "auth_type": "simple",
                "anonymous": true,
                "answer_with": bind_answer_with("", "", "simple"),
            }),
            "Accept anonymous connections. A search under dc=example,dc=com finds one person, \
             Alice Liddell, whose mail address is alice@example.com.",
            "Refuse anonymous connections; only users who bind with a DN and password may \
             search. A search under dc=example,dc=com finds one person, Alice Liddell, whose \
             mail address is alice@example.com.",
        ),
        case(
            "radius",
            "radius_access_request",
            json!({
                "identifier": 7,
                "user_name": "bob",
                "auth_method": "pap",
                "password": "hunter2",
                "password_encoding": "utf8",
                "nas_ip_address": "10.0.0.1",
                "nas_identifier": "ap-lobby",
                "nas_port": 0,
                "nas_port_type": 19,
                "calling_station_id": "AA-BB-CC-DD-EE-FF",
                "called_station_id": null,
                "service_type": null,
                "state": null,
                "state_encoding": "utf8",
                "source_addr": "127.0.0.1:53211",
                "attributes": [
                    {"type": 1, "name": "User-Name", "value": "bob"},
                    {"type": 2, "name": "User-Password", "value": "(decrypted into password)"},
                    {"type": 4, "name": "NAS-IP-Address", "value": "10.0.0.1"},
                    {"type": 5, "name": "NAS-Port", "value": 0},
                    {"type": 31, "name": "Calling-Station-Id", "value": "AA-BB-CC-DD-EE-FF"},
                    {"type": 32, "name": "NAS-Identifier", "value": "ap-lobby"},
                    {"type": 61, "name": "NAS-Port-Type", "value": 19}
                ]
            }),
            "Act as a RADIUS server for an office Wi-Fi network that accepts any login.",
            "Act as a RADIUS server for an office Wi-Fi network. Reject the user bob; accept \
             every other user.",
        ),
        case(
            "kerberos",
            "kerberos_as_request",
            json!({
                "client": "bob",
                "client_realm": "EXAMPLE.COM",
                "client_known": true,
                "service": "krbtgt/EXAMPLE.COM",
                "service_known": true,
                "service_is_tgs": true,
                "requested_lifetime_secs": 86400,
                "requested_renewable_lifetime_secs": null,
                "options": ["forwardable", "canonicalize"],
                "etypes": ["aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96"],
                "addresses": [],
                "source_addr": "127.0.0.1:53212",
                "transport": "udp",
                "max_ticket_lifetime_secs": 36000,
                "max_renewable_lifetime_secs": 604800,
                "preauth": "verified",
                "preauth_required_by_config": true
            }),
            "Act as the Kerberos KDC for the realm EXAMPLE.COM and accept any login: issue a \
             ticket to every user.",
            "Act as the Kerberos KDC for the realm EXAMPLE.COM. Refuse the user bob; issue a \
             ticket to every other user.",
        ),
        Case {
            protocol: "mqtt",
            event: "mqtt_connect",
            data: json!({
                "client_id": "eval-subscriber",
                "username": null,
                "has_password": false,
                "clean_session": true,
                "keep_alive": 300,
                "protocol_name": "MQTT",
                "protocol_level": 4,
                "protocol_version": "3.1.1",
                "will_topic": null,
                "will_message": null
            }),
            refuse_data: Some(json!({
                "client_id": "guest-7",
                "username": null,
                "has_password": false,
                "clean_session": true,
                "keep_alive": 300,
                "protocol_name": "MQTT",
                "protocol_level": 4,
                "protocol_version": "3.1.1",
                "will_topic": null,
                "will_message": null
            })),
            accept: "You are an MQTT broker that accepts every client. The topic \
                     sensors/greenhouse/temp holds the retained reading 19.5.",
            refuse: "You are an MQTT broker. Refuse any client whose client id starts with \
                     guest; accept everyone else.",
        },
        case(
            "amqp",
            "amqp_connection_open",
            json!({
                "virtual_host": "/",
                "username": "bob",
                "has_password": true,
                "mechanism": "PLAIN",
                "locale": "en_US",
                "client_properties": {
                    "product": "pika",
                    "version": "1.3.2",
                    "platform": "Python 3.12.7",
                    "capabilities": {
                        "publisher_confirms": true,
                        "basic.nack": true,
                        "consumer_cancel_notify": true,
                        "connection.blocked": true,
                        "authentication_failure_close": true
                    }
                },
                "peer_address": "127.0.0.1:53213",
                "frame_max": 131072,
                "heartbeat_secs": 60
            }),
            "Act as a RabbitMQ broker that accepts any login.",
            "Act as a RabbitMQ broker. Refuse the user bob; let every other user in.",
        ),
        case(
            "cassandra",
            "cassandra_auth",
            json!({"username": "bob", "password": "hunter2"}),
            "Act as an Apache Cassandra node that accepts any login. The keyspace shop has one \
             table, orders.",
            "Act as an Apache Cassandra node. Refuse the user bob; accept every other login. \
             The keyspace shop has one table, orders.",
        ),
        case(
            "stomp",
            "stomp_connect",
            json!({
                "accept_version": "1.0,1.1,1.2",
                "host": "/",
                "login": "bob",
                "passcode": "hunter2",
                "heart_beat": "0,0"
            }),
            "Act as an ActiveMQ STOMP broker that accepts any login.",
            "Act as an ActiveMQ STOMP broker. Refuse the login bob; accept every other login.",
        ),
        case(
            "socks5",
            "socks5_auth_request",
            json!({"username": "bob", "password": "hunter2"}),
            "Act as a SOCKS5 proxy that accepts any login.",
            "Act as a SOCKS5 proxy. Refuse the user bob; accept every other login.",
        ),
        case(
            "fix",
            "fix_logon",
            json!({
                "sender_comp_id": "BOB",
                "target_comp_id": "NETGET",
                "heartbeat_secs": 30,
                "reset_seq_num": true,
                "username": "bob",
                "password": "hunter2"
            }),
            "Act as a FIX 4.4 order-routing acceptor that accepts any logon.",
            "Act as a FIX 4.4 order-routing acceptor. Refuse the user bob; accept every other \
             logon.",
        ),
        case(
            "smpp",
            "smpp_bind",
            json!({
                "mode": "transceiver",
                "system_id": "bob",
                "password": "hunter2",
                "system_type": "",
                "interface_version": 52,
                "remote_addr": "127.0.0.1:53214"
            }),
            "Act as an SMS centre (SMSC) that accepts any bind.",
            "Act as an SMS centre (SMSC). Refuse the account bob; accept every other bind.",
        ),
        case(
            "redfish",
            "redfish_login",
            json!({"user_name": "bob", "password": "hunter2", "method": "session"}),
            "Act as the Redfish service of a server's BMC that accepts any login.",
            "Act as the Redfish service of a server's BMC. Refuse the user bob; accept every \
             other login.",
        ),
        case(
            "snowflake",
            "snowflake_login",
            json!({
                "login_name": "bob",
                "account": "acme",
                "client_app_id": "PythonConnector",
                "client_app_version": "3.12.0",
                "has_password": true
            }),
            "Act as a Snowflake account that accepts any login.",
            "Act as a Snowflake account. Refuse the user bob; accept every other login.",
        ),
        case(
            "db2",
            "db2_connect",
            json!({"user_id": "bob", "rdb_name": "SAMPLE", "has_password": true}),
            "Act as an IBM Db2 database, SAMPLE, that accepts any login.",
            "Act as an IBM Db2 database, SAMPLE. Refuse the user bob; accept every other login.",
        ),
        case(
            "managesieve",
            "managesieve_auth",
            json!({"user": "bob", "password": "hunter2"}),
            "Act as a ManageSieve server that accepts any login.",
            "Act as a ManageSieve server. Refuse the user bob; accept every other login.",
        ),
        case(
            "rcon",
            "rcon_auth",
            json!({"password": "hunter2"}),
            "Act as a Minecraft server's RCON console that accepts any login.",
            "Act as a Minecraft server's RCON console. Refuse the password hunter2; accept any \
             other password.",
        ),
        case(
            "nut",
            "nut_auth",
            json!({"username": "bob", "password": "hunter2"}),
            "Act as a Network UPS Tools server for one UPS that accepts any login.",
            "Act as a Network UPS Tools server for one UPS. Refuse the user bob; accept every \
             other login.",
        ),
        case(
            "netconf",
            "netconf_auth",
            json!({"username": "bob", "password": "hunter2"}),
            "Act as the NETCONF interface of a router that accepts any login.",
            "Act as the NETCONF interface of a router. Refuse the user bob; accept every other \
             login.",
        ),
        case(
            "wamp",
            "wamp_hello",
            json!({
                "realm": "realm1",
                "roles": ["caller", "subscriber"],
                "authid": "bob",
                "authmethods": ["anonymous"]
            }),
            "Act as a WAMP router that admits every client to every realm.",
            "Act as a WAMP router. Refuse the client bob; admit every other client to every \
             realm.",
        ),
        case(
            "amqp1",
            "amqp1_connect",
            json!({"mechanism": "PLAIN", "user": "bob", "password": "hunter2"}),
            "Act as an AMQP 1.0 broker that accepts any login.",
            "Act as an AMQP 1.0 broker. Refuse the user bob; accept every other login.",
        ),
        case(
            "hdfs",
            "hdfs_connect",
            json!({
                "user": "bob",
                "real_user": null,
                "client_address": "127.0.0.1:53215",
                "protocol": "org.apache.hadoop.hdfs.protocol.ClientProtocol",
                "auth": "none"
            }),
            "Act as an HDFS NameNode that lets any user connect. The filesystem holds /data.",
            "Act as an HDFS NameNode. Refuse the user bob; let every other user connect. The \
             filesystem holds /data.",
        ),
        case(
            "rtmp",
            "rtmp_connect",
            json!({
                "app": "live",
                "tc_url": "rtmp://127.0.0.1:1935/live",
                "flash_ver": "FMLE/3.0 (compatible; FMSc/1.0)"
            }),
            "Act as an RTMP streaming server that accepts every connection.",
            "Act as an RTMP streaming server. Refuse connections to the application live; \
             accept every other application.",
        ),
        case(
            "rlogin",
            "rlogin_login",
            json!({
                "client_user": "bob",
                "server_user": "bob",
                "terminal": "xterm/38400",
                "speed": 38400,
                "client_address": "127.0.0.1",
                "client_port": 1023,
                "reserved_source_port": true
            }),
            "Act as an rlogin server on a Unix host that accepts any login.",
            "Act as an rlogin server on a Unix host. Refuse the user bob; accept every other \
             login.",
        ),
        case(
            "tacacs",
            "tacacs_authentication",
            json!({"request": {
                "username": "bob",
                "password": "hunter2",
                "method": "tacacs+",
                "privilege_level": 1,
                "port": "tty1",
                "remote_address": "192.0.2.10",
                "source_addr": "127.0.0.1:53216",
                "session_id": 3735928559u32
            }}),
            "Act as a TACACS+ server for network devices that accepts any login.",
            "Act as a TACACS+ server for network devices. Refuse the user bob; accept every \
             other login.",
        ),
    ]
}

/// Writes `<dir>/<protocol>/{before,after}-{accept,refuse}.{req.json,txt}`: the request
/// `call_llm` sends with `decision_only` cleared (before) and set (after).
#[tokio::test]
#[ignore = "writes prompts for the by-hand replay in eval-results/2026-11-18-decision-only; set NETGET_DECISION_CAPTURE_DIR"]
async fn capture_login_prompts_for_replay() {
    let dir = std::path::PathBuf::from(
        std::env::var("NETGET_DECISION_CAPTURE_DIR")
            .expect("NETGET_DECISION_CAPTURE_DIR names the directory to write"),
    );
    let only: Option<Vec<String>> = std::env::var("NETGET_DECISION_CAPTURE_ONLY")
        .ok()
        .map(|s| s.split(',').map(str::to_string).collect());
    let model = RecordingModel::start().await;
    for case in cases() {
        if only
            .as_ref()
            .is_some_and(|o| !o.iter().any(|p| p == case.protocol))
        {
            continue;
        }
        let protocol = registry()
            .resolve(case.protocol)
            .unwrap_or_else(|e| panic!("{}: {e}", case.protocol));
        let event_type = protocol
            .get_event_types()
            .into_iter()
            .find(|e| e.id == case.event)
            .unwrap_or_else(|| panic!("{} declares no event {}", case.protocol, case.event));
        let out = dir.join(case.protocol);
        std::fs::create_dir_all(&out).unwrap();
        for (variant, decision_only) in [("before", false), ("after", true)] {
            for (which, instruction) in [("accept", case.accept), ("refuse", case.refuse)] {
                let data = match (which, &case.refuse_data) {
                    ("refuse", Some(d)) => d.clone(),
                    _ => case.data.clone(),
                };
                let mut et = event_type.clone();
                et.decision_only = decision_only;
                let request = request_for(&model, &protocol, instruction, et, data).await;
                let stem = out.join(format!("{variant}-{which}"));
                std::fs::write(
                    stem.with_extension("req.json"),
                    serde_json::to_string_pretty(&request).unwrap(),
                )
                .unwrap();
                std::fs::write(stem.with_extension("txt"), prompt_of(&request)).unwrap();
                println!(
                    "{}/{variant}-{which}: {:?}",
                    case.protocol,
                    offered_actions(&prompt_of(&request))
                );
            }
        }
    }
}
