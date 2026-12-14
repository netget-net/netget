//! The debug adapter from a raw socket: sequence numbers and correlation, `initialize` and
//! the `initialized` event in each of its three modes, a whole session answered by a script
//! handler, the handler's refusal, silence, wrong and unparsable answers, no handler at all,
//! unsupported commands, events pushed from outside, and the bounds.
//!
//! The peer frames and parses by hand rather than through `utils::content_length`, so the
//! adapter's codec is read by something other than itself.
use netget::cli::management::ServerForm;
use netget::state::client_handles::ClientSendOutcome;
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};

/// The debuggee every DAP adapter test runs: `add(a, b)` stopped at line 3, one thread, two
/// frames, a list variable with children, and a step to line 4. It answers from the event's
/// own fields, so what a debugger reads back shows what the adapter told the handler.
pub const DAP_SCRIPT: &str = r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
def out(*a): print(json.dumps({'actions':list(a)}))
if t=='dap_launch':
  if e['program'].endswith('missing.py'): out({'type':'dap_error','message':'no such program: '+e['program']})
  elif e['program'].endswith('silent.py'): out()
  else: out({'type':'dap_ok'},{'type':'dap_output','category':'console','output':'launching '+e['program']+'\n'})
elif t=='dap_set_breakpoints':
  out({'type':'dap_breakpoints_result','breakpoints':[{'line':l,'verified':l in (3,4),'message':None if l in (3,4) else 'no code on line '+str(l)} for l in e['lines']]})
elif t=='dap_configuration_done':
  hit=[b['id'] for b in e['breakpoints'] if b['line']==3]
  if hit: out({'type':'dap_stopped','reason':'breakpoint','thread_id':1,'hit_breakpoint_ids':hit})
  else: out({'type':'dap_output','category':'stdout','output':'sum is 42\n'},{'type':'dap_exited','exit_code':0},{'type':'dap_terminated'})
elif t=='dap_threads':
  out({'type':'dap_threads_result','threads':[{'id':1,'name':'MainThread'}]})
elif t=='dap_stack_trace':
  src=e['breakpoints'][0]['source_path'] if e['breakpoints'] else e['program']
  line=4 if e['stop_reason']=='step' else 3
  frames=[{'id':1,'name':'add','source_path':src,'line':line},{'id':2,'name':'<module>','source_path':src,'line':6}]
  out({'type':'dap_stack_trace_result','frames':frames[:e['levels'] or 2],'total_frames':2})
elif t=='dap_scopes':
  out({'type':'dap_scopes_result','scopes':[{'name':'Locals','variables_reference':100},{'name':'Globals','variables_reference':200,'expensive':True}]})
elif t=='dap_variables':
  v={100:[{'name':'a','value':2,'type':'int'},{'name':'items','value':'[1, 2]','type':'list','variables_reference':101}],101:[{'name':'0','value':'1','type':'int'},{'name':'1','value':'2','type':'int'}]}.get(e['variables_reference'])
  out({'type':'dap_variables_result','variables':v} if v is not None else {'type':'dap_error','message':'nothing behind '+str(e['variables_reference'])})
elif t=='dap_evaluate':
  x=e['expression']
  if x=='a + b': out({'type':'dap_evaluate_result','result':'42','value_type':'int'})
  elif x.startswith('boom'): out({'type':'dap_error','message':'NameError: boom'})
  elif x=='silence': out()
  elif x=='wrong': out({'type':'dap_threads_result','threads':[]})
  elif x=='broken': out({'type':'dap_evaluate_result','result':{'not':'a value'}})
  elif x=='half': out({'type':'dap_evaluate_result','result':'1'},{'type':'dap_stopped'})
  else: out({'type':'dap_evaluate_result','result':x})
elif t=='dap_execution':
  if e['command'] in ('next','stepIn','stepOut'): out({'type':'dap_stopped','reason':'step','thread_id':e['thread_id']})
  elif e['command']=='pause': out({'type':'dap_stopped','reason':'pause','thread_id':e['thread_id']})
  else: out({'type':'dap_output','category':'stdout','output':'sum is 42\n'},{'type':'dap_exited','exit_code':0},{'type':'dap_terminated'})
else: out()
"#;

pub fn handlers() -> Vec<Value> {
    vec![
        json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":DAP_SCRIPT}}),
    ]
}

pub async fn start(handlers: Vec<Value>, params: Value) -> (AppState, ServerId, SocketAddr) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    state
        .set_llm_client(netget::llm::OllamaClient::new("http://127.0.0.1:1"))
        .await;
    let (tx, _) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "dap".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("Be a debug adapter".into()),
        startup_params: Some(params),
        event_handlers: Some(handlers),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .unwrap();
    let addr = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(a) = state.get_server(id).await.and_then(|s| s.local_addr) {
                break a;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    (state, id, SocketAddr::from(([127, 0, 0, 1], addr.port())))
}

/// Every event the handler was asked about whose record contains `needle`.
pub async fn handler_events(state: &AppState, id: ServerId, needle: &str) -> Vec<String> {
    state
        .list_access_logs_for(Some(AccessLogOwner::Server(id.as_u32())), None)
        .await
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .filter(|e| e.contains(needle))
        .collect()
}

/// A hand-written DAP peer that checks the adapter's sequence numbers as it reads.
pub struct Peer {
    stream: TcpStream,
    buffer: Vec<u8>,
    seq: i64,
    /// The last `seq` the adapter used: each must be one more.
    adapter_seq: i64,
}

impl Peer {
    pub async fn connect(addr: SocketAddr) -> Self {
        Self {
            stream: TcpStream::connect(addr).await.unwrap(),
            buffer: Vec::new(),
            seq: 0,
            adapter_seq: 0,
        }
    }

    pub async fn raw(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).await.unwrap();
    }

    pub fn frame(message: &Value) -> Vec<u8> {
        let body = message.to_string();
        format!("Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    /// Send a request without waiting; returns its `seq`.
    pub async fn ask(&mut self, command: &str, arguments: Value) -> i64 {
        self.seq += 1;
        let mut message = json!({"seq": self.seq, "type": "request", "command": command});
        if !arguments.is_null() {
            message["arguments"] = arguments;
        }
        self.raw(&Self::frame(&message)).await;
        self.seq
    }

    /// The next message, or `None` when the adapter closed the connection.
    pub async fn next(&mut self) -> Option<Value> {
        let message = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Some(end) = self.buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8(self.buffer[..end].to_vec()).unwrap();
                    let length: usize = head
                        .split("\r\n")
                        .find_map(|line| line.strip_prefix("Content-Length: "))
                        .expect("a Content-Length header")
                        .parse()
                        .unwrap();
                    if self.buffer.len() >= end + 4 + length {
                        let body: Vec<u8> = self.buffer.drain(..end + 4 + length).collect();
                        return Some(serde_json::from_slice::<Value>(&body[end + 4..]).unwrap());
                    }
                }
                let mut chunk = [0u8; 8192];
                match self.stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => return None,
                    Ok(n) => self.buffer.extend_from_slice(&chunk[..n]),
                }
            }
        })
        .await
        .expect("the adapter neither answered nor closed within 30s")?;
        assert_eq!(
            message["seq"].as_i64(),
            Some(self.adapter_seq + 1),
            "the adapter's seq must count up by one: {message}"
        );
        self.adapter_seq += 1;
        Some(message)
    }

    /// The response to request `seq`, and the events that came before it.
    pub async fn response(&mut self, seq: i64) -> (Value, Vec<Value>) {
        let mut events = Vec::new();
        loop {
            let message = self
                .next()
                .await
                .expect("connection closed before the response");
            if message["type"] == "response" && message["request_seq"] == seq {
                return (message, events);
            }
            events.push(message);
        }
    }

    pub async fn call(&mut self, command: &str, arguments: Value) -> Value {
        let seq = self.ask(command, arguments).await;
        let (response, _) = self.response(seq).await;
        assert_eq!(response["command"], command, "{response}");
        response
    }

    /// The next event named `name`, skipping others.
    pub async fn event(&mut self, name: &str) -> Value {
        loop {
            let message = self
                .next()
                .await
                .expect("connection closed before the event");
            if message["type"] == "event" && message["event"] == name {
                return message.get("body").cloned().unwrap_or(Value::Null);
            }
        }
    }

    pub async fn initialize(&mut self) -> Value {
        self.call(
            "initialize",
            json!({"clientID":"raw-peer","adapterID":"netget","linesStartAt1":true,"columnsStartAt1":true,"pathFormat":"path"}),
        )
        .await
    }
}

/// The failure text of a response, which DAP puts in `body.error.format`.
fn failure(response: &Value) -> (bool, &str) {
    (
        response["success"].as_bool().unwrap(),
        response["body"]["error"]["format"].as_str().unwrap_or(""),
    )
}

const PROGRAM: &str = "/work/main.py";

#[tokio::test]
async fn a_whole_session_with_sequencing() {
    let (state, id, addr) = start(handlers(), json!({})).await;
    let mut peer = Peer::connect(addr).await;

    // Nothing but initialize is answered first.
    let early = peer.call("threads", Value::Null).await;
    assert_eq!(failure(&early), (false, "initialize first"), "{early}");

    let seq = peer
        .ask(
            "initialize",
            json!({"clientID":"raw-peer","adapterID":"netget","linesStartAt1":true,"columnsStartAt1":true}),
        )
        .await;
    let (init, before) = peer.response(seq).await;
    assert!(before.is_empty(), "{before:?}");
    assert_eq!(
        (init["success"].clone(), init["body"].clone()),
        (
            json!(true),
            json!({"supportsConfigurationDoneRequest": true})
        )
    );
    // The default mode: initialized straight after the response.
    assert_eq!(peer.event("initialized").await, Value::Null);
    let again = peer.initialize().await;
    assert_eq!(failure(&again), (false, "already initialized"));

    // Breakpoints: a line the handler binds, one it does not, one it never mentions — each
    // reported in the order asked, with an id Rust gave it and the source it is in.
    let set = peer
        .call(
            "setBreakpoints",
            json!({"source":{"path":PROGRAM,"name":"main.py"},"breakpoints":[{"line":3},{"line":9,"condition":"x > 1"}]}),
        )
        .await;
    assert_eq!(
        set["body"]["breakpoints"],
        json!([
            {"id":1,"line":3,"verified":true,"source":{"path":PROGRAM}},
            {"id":2,"line":9,"verified":false,"message":"no code on line 9","source":{"path":PROGRAM}}
        ])
    );
    let seen = handler_events(&state, id, "dap_set_breakpoints").await;
    assert!(seen[0].contains(r#""condition":"x > 1""#), "{seen:?}");

    // Launch: the success response, then the handler's output event.
    let seq = peer
        .ask(
            "launch",
            json!({"program":PROGRAM,"args":["--fast"],"stopOnEntry":false}),
        )
        .await;
    let (launch, _) = peer.response(seq).await;
    assert_eq!(launch["success"], true, "{launch}");
    assert_eq!(
        peer.event("output").await,
        json!({"category":"console","output":"launching /work/main.py\n"})
    );

    // configurationDone answers success, then the stop the handler said happened.
    let done = peer.call("configurationDone", Value::Null).await;
    assert_eq!(done["success"], true);
    assert_eq!(
        peer.event("stopped").await,
        json!({"reason":"breakpoint","threadId":1,"allThreadsStopped":true,"hitBreakpointIds":[1]})
    );

    let threads = peer.call("threads", Value::Null).await;
    assert_eq!(
        threads["body"],
        json!({"threads":[{"id":1,"name":"MainThread"}]})
    );
    assert!(
        handler_events(&state, id, r#""stopped_thread_id":1"#)
            .await
            .len()
            == 1
    );
    let trace = peer
        .call(
            "stackTrace",
            json!({"threadId":1,"startFrame":0,"levels":20}),
        )
        .await;
    assert_eq!(
        trace["body"],
        json!({"stackFrames":[
            {"id":1,"name":"add","line":3,"column":1,"source":{"path":PROGRAM,"name":"main.py"}},
            {"id":2,"name":"<module>","line":6,"column":1,"source":{"path":PROGRAM,"name":"main.py"}}],
            "totalFrames":2})
    );
    let scopes = peer.call("scopes", json!({"frameId":1})).await;
    assert_eq!(
        scopes["body"]["scopes"],
        json!([{"name":"Locals","variablesReference":100,"expensive":false},
               {"name":"Globals","variablesReference":200,"expensive":true}])
    );
    let variables = peer
        .call("variables", json!({"variablesReference":100}))
        .await;
    assert_eq!(
        variables["body"]["variables"],
        json!([{"name":"a","value":"2","type":"int","variablesReference":0},
               {"name":"items","value":"[1, 2]","type":"list","variablesReference":101}])
    );
    let children = peer
        .call("variables", json!({"variablesReference":101}))
        .await;
    assert_eq!(children["body"]["variables"][1]["value"], "2");
    let missing = peer
        .call("variables", json!({"variablesReference":7}))
        .await;
    assert_eq!(failure(&missing), (false, "nothing behind 7"));
    let value = peer
        .call(
            "evaluate",
            json!({"expression":"a + b","frameId":1,"context":"repl"}),
        )
        .await;
    assert_eq!(
        value["body"],
        json!({"result":"42","type":"int","variablesReference":0})
    );

    // A step: success, then the stop; the stack the handler gives is told why it stopped.
    let next = peer.call("next", json!({"threadId":1})).await;
    assert_eq!(next["success"], true);
    assert_eq!(peer.event("stopped").await["reason"], "step");
    let trace = peer
        .call("stackTrace", json!({"threadId":1,"levels":1}))
        .await;
    assert_eq!(trace["body"]["stackFrames"][0]["line"], 4, "{trace}");
    assert_eq!(trace["body"]["stackFrames"].as_array().unwrap().len(), 1);

    // Continue to the end: success (all threads), output, exited, terminated, in that order.
    let seq = peer.ask("continue", json!({"threadId":1})).await;
    let (cont, _) = peer.response(seq).await;
    assert_eq!(cont["body"], json!({"allThreadsContinued":true}));
    let mut ending = Vec::new();
    for _ in 0..3 {
        let event = peer.next().await.unwrap();
        ending.push((
            event["event"].clone(),
            event.get("body").cloned().unwrap_or(Value::Null),
        ));
    }
    assert_eq!(
        ending,
        [
            (
                json!("output"),
                json!({"category":"stdout","output":"sum is 42\n"})
            ),
            (json!("exited"), json!({"exitCode":0})),
            (json!("terminated"), Value::Null),
        ]
    );
    // The debuggee is running again as far as the handler is told.
    peer.call("threads", Value::Null).await;
    assert_eq!(
        handler_events(&state, id, r#""stopped_thread_id":0"#)
            .await
            .len(),
        1
    );

    // Unsupported commands and malformed arguments are refused by Rust.
    let unsupported = peer.call("restartFrame", json!({"frameId":1})).await;
    assert_eq!(failure(&unsupported), (false, "unsupported command"));
    let bad = peer.call("stackTrace", json!({})).await;
    assert_eq!(failure(&bad), (false, "threadId is required"));
    // Exception breakpoints are accepted without the handler: none are offered.
    assert_eq!(
        peer.call("setExceptionBreakpoints", json!({"filters":[]}))
            .await["success"],
        true
    );

    let bye = peer
        .call("disconnect", json!({"terminateDebuggee":true}))
        .await;
    assert_eq!(bye["success"], true);
    assert_eq!(peer.next().await, None, "disconnect closes the connection");
    state.remove_server(id).await;
}

#[tokio::test]
async fn handler_outcomes_and_failure_categories() {
    let (state, id, addr) = start(handlers(), json!({})).await;
    let mut peer = Peer::connect(addr).await;
    peer.initialize().await;

    // The handler's refusal is its message; a launch refused sends no initialized-after-launch.
    let refused = peer
        .call("launch", json!({"program":"/work/missing.py"}))
        .await;
    assert_eq!(
        failure(&refused),
        (false, "no such program: /work/missing.py")
    );
    // No action at all is a failure, never a success.
    let silent = peer
        .call("launch", json!({"program":"/work/silent.py"}))
        .await;
    assert_eq!(failure(&silent), (false, "request could not be processed"));
    for expression in ["silence", "wrong", "broken", "half"] {
        let response = peer
            .call("evaluate", json!({"expression":expression}))
            .await;
        assert_eq!(
            failure(&response),
            (false, "request could not be processed"),
            "{expression}: {response}"
        );
        assert!(response["body"].get("result").is_none(), "{response}");
    }
    // `half` answered with an event that does not check: nothing of it was sent.
    assert_eq!(
        peer.call("evaluate", json!({"expression":"x"})).await["body"]["result"],
        "x"
    );
    state.remove_server(id).await;

    // No handler, and a model that cannot be reached: a failure naming a category, nothing of
    // the backend's error, and the connection still answering.
    let (state, id, addr) = start(vec![], json!({})).await;
    let mut peer = Peer::connect(addr).await;
    peer.initialize().await;
    let failed = peer.call("threads", Value::Null).await;
    assert_eq!(failure(&failed), (false, "request could not be processed"));
    assert_eq!(failed["body"]["error"]["id"], 1002);
    let wire = failed.to_string();
    assert!(
        !wire.contains("127.0.0.1:1") && !wire.contains("LLM"),
        "{wire}"
    );
    assert_eq!(peer.call("disconnect", Value::Null).await["success"], true);
    state.remove_server(id).await;
}

#[tokio::test]
async fn initialized_after_launch_or_by_the_handler() {
    // after_launch: the event follows the launch response, as debugpy does it.
    let (state, id, addr) = start(handlers(), json!({"initialized_event":"after_launch","capabilities":{"supportsConditionalBreakpoints":true}})).await;
    let mut peer = Peer::connect(addr).await;
    let init = peer.initialize().await;
    assert_eq!(
        init["body"],
        json!({"supportsConfigurationDoneRequest":true,"supportsConditionalBreakpoints":true})
    );
    let seq = peer.ask("launch", json!({"program":PROGRAM})).await;
    let (launch, before) = peer.response(seq).await;
    assert!(launch["success"] == true && before.is_empty(), "{before:?}");
    let next = peer.next().await.unwrap();
    assert_eq!(next["event"], "initialized", "{next}");
    state.remove_server(id).await;

    // manual: only the handler sends it, here pushed from outside.
    let (state, id, addr) = start(handlers(), json!({"initialized_event":"manual"})).await;
    let mut peer = Peer::connect(addr).await;
    let connection = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(c) = state
                .get_server(id)
                .await
                .and_then(|s| s.connections.keys().next().copied())
            {
                if state.has_peer_handle(id, c.as_u32()).await {
                    break c.as_u32();
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let send = |action: Value| state.send_to_peer(id, connection, action, Duration::from_secs(10));
    let early = send(json!({"type":"dap_output","output":"too soon"}))
        .await
        .unwrap();
    assert!(
        matches!(early, ClientSendOutcome::Rejected { .. }),
        "{early:?}"
    );
    peer.initialize().await;
    let seq = peer.ask("launch", json!({"program":PROGRAM})).await;
    peer.response(seq).await;
    peer.event("output").await;
    let sent = send(json!({"type":"dap_initialized"})).await.unwrap();
    assert!(matches!(sent, ClientSendOutcome::Sent { .. }), "{sent:?}");
    assert_eq!(peer.next().await.unwrap()["event"], "initialized");
    // Any event the handler could raise can be pushed, and a bad one is refused.
    let sent = send(json!({"type":"dap_stopped","reason":"pause","thread_id":3}))
        .await
        .unwrap();
    assert!(matches!(sent, ClientSendOutcome::Sent { .. }), "{sent:?}");
    assert_eq!(peer.next().await.unwrap()["body"]["threadId"], 3);
    for bad in [
        json!({"type":"dap_stopped"}),
        json!({"type":"dap_output","output":"x","category":"telemetry"}),
        json!({"type":"dap_threads_result","threads":[]}),
    ] {
        let refused = send(bad.clone()).await;
        assert!(
            !matches!(refused, Ok(ClientSendOutcome::Sent { .. })),
            "{bad}: {refused:?}"
        );
    }
    let closed = send(json!({"type":"close_connection"})).await.unwrap();
    assert!(
        matches!(closed, ClientSendOutcome::Disconnected),
        "{closed:?}"
    );
    assert_eq!(peer.next().await, None);
    state.remove_server(id).await;
}

/// Connect, initialize and take the `initialized` event that follows.
async fn ready(addr: SocketAddr) -> Peer {
    let mut peer = Peer::connect(addr).await;
    peer.initialize().await;
    peer.event("initialized").await;
    peer
}

#[tokio::test]
async fn bounds_and_malformed_messages() {
    let (state, id, addr) = start(handlers(), json!({"idle_timeout_secs": 1})).await;

    // A body one byte past the bound is refused from its header and the connection closed:
    // DAP has no response for a message that is not a request.
    let mut peer = ready(addr).await;
    let over = netget::server::dap::wire::MAX_MESSAGE_BYTES + 1;
    peer.raw(format!("Content-Length: {over}\r\n\r\n").as_bytes())
        .await;
    assert_eq!(peer.next().await, None);

    // Exactly the bound is read: an evaluate whose expression pads it out.
    let mut peer = ready(addr).await;
    let envelope =
        json!({"seq":2,"type":"request","command":"evaluate","arguments":{"expression":""}})
            .to_string();
    let padding = netget::server::dap::wire::MAX_MESSAGE_BYTES - envelope.len();
    let body = envelope.replace(
        "\"expression\":\"\"",
        &format!("\"expression\":\"{}\"", "y".repeat(padding)),
    );
    assert_eq!(body.len(), netget::server::dap::wire::MAX_MESSAGE_BYTES);
    peer.raw(format!("Content-Length: {}\r\n\r\n{body}", body.len()).as_bytes())
        .await;
    let (answer, _) = peer.response(2).await;
    assert_eq!(
        answer["success"], true,
        "the event carries the first 4 KiB of it"
    );
    assert_eq!(answer["body"]["result"].as_str().unwrap().len(), 4096);

    // A header that never ends, JSON that is no DAP message, and a non-JSON body each close it.
    for bytes in [
        format!("X-Padding: {}", "a".repeat(4096)).into_bytes(),
        Peer::frame(&json!({"seq":2,"type":"request"})),
        Peer::frame(&json!({"seq":2,"type":"notification","command":"x"})),
        b"Content-Length: 5\r\n\r\n{nope".to_vec(),
    ] {
        let mut peer = ready(addr).await;
        peer.raw(&bytes).await;
        assert_eq!(
            peer.next().await,
            None,
            "{}",
            String::from_utf8_lossy(&bytes[..40.min(bytes.len())])
        );
    }

    // Silent for the idle time: closed.
    let mut peer = Peer::connect(addr).await;
    peer.initialize().await;
    let started = std::time::Instant::now();
    assert_eq!(peer.next().await.unwrap()["event"], "initialized");
    assert_eq!(peer.next().await, None);
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "{:?}",
        started.elapsed()
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn startup_parameters_are_checked() {
    for (params, needle) in [
        (
            json!({"initialized_event": "eventually"}),
            "initialized_event",
        ),
        (json!({"idle_timeout_secs": 0}), "idle_timeout_secs"),
        (
            json!({"capabilities": {"bogus": true}}),
            "not a DAP capability",
        ),
    ] {
        let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
        let (tx, _) = mpsc::unbounded_channel();
        let created = ServerForm {
            protocol: "dap".into(),
            port: Some(0),
            host: Some("127.0.0.1".into()),
            instruction: Some(String::new()),
            startup_params: Some(params.clone()),
            ..Default::default()
        }
        .create(&state, tx)
        .await;
        let error = match created {
            Err(e) => format!("{e:#}"),
            Ok(id) => tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if let Some(netget::state::server::ServerStatus::Error(e)) =
                        state.get_server(id).await.map(|s| s.status)
                    {
                        break e;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{params} was accepted")),
        };
        assert!(error.contains(needle), "{params}: {error}");
    }
}
