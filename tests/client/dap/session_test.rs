//! The DAP client against NetGet's own debug adapter, whose script invents a small debuggee:
//! the handshake and the capabilities it reports, every request command with the whole
//! `dap_response` compared, the adapter's events, a refusal, the actions refused locally,
//! `disconnect`; and a whole session driven by the handler alone.
use netget::{
    cli::management::{ClientForm, ServerForm},
    state::{
        app_state::AppState, client_handles::ClientSendOutcome, AccessLogOwner, ClientId,
        ClientStatus, ServerId,
    },
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::sync::mpsc;

/// The debuggee: `add(a, b)` stopped at line 3 of the program, one thread, a step to line 4,
/// and the program's end on continue.
const ADAPTER_SCRIPT: &str = r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
def out(*a): print(json.dumps({'actions':list(a)}))
if t=='dap_set_breakpoints':
  out({'type':'dap_breakpoints_result','breakpoints':[{'line':l,'verified':l==3,'message':None if l==3 else 'no code on line '+str(l)} for l in e['lines']]})
elif t=='dap_configuration_done':
  out({'type':'dap_stopped','reason':'breakpoint','thread_id':1,'hit_breakpoint_ids':[b['id'] for b in e['breakpoints'] if b['line']==3]})
elif t=='dap_threads': out({'type':'dap_threads_result','threads':[{'id':1,'name':'MainThread'}]})
elif t=='dap_stack_trace':
  out({'type':'dap_stack_trace_result','frames':[{'id':1,'name':'add','source_path':e['program'],'line':4 if e['stop_reason']=='step' else 3},{'id':2,'name':'<module>','source_path':e['program'],'line':6}]})
elif t=='dap_scopes': out({'type':'dap_scopes_result','scopes':[{'name':'Locals','variables_reference':100}]})
elif t=='dap_variables': out({'type':'dap_variables_result','variables':[{'name':'a','value':2,'type':'int'},{'name':'items','value':'[1, 2]','type':'list','variables_reference':101}]})
elif t=='dap_evaluate':
  x=e['expression']
  out({'type':'dap_error','message':'NameError: boom'} if x=='boom' else {'type':'dap_evaluate_result','result':'42' if x=='a + b' else x,'value_type':'int'})
elif t=='dap_execution':
  if e['command']=='next': out({'type':'dap_stopped','reason':'step','thread_id':e['thread_id']})
  else: out({'type':'dap_output','category':'stdout','output':'sum is 42\n'},{'type':'dap_exited','exit_code':3},{'type':'dap_terminated'})
else: out({'type':'dap_ok'})
"#;

const PROGRAM: &str = "/work/main.py";

async fn netget_adapter() -> (AppState, ServerId, String) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, _) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "dap".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("Be a debug adapter".into()),
        startup_params: Some(json!({"capabilities": {"supportsConditionalBreakpoints": true}})),
        event_handlers: Some(vec![json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":ADAPTER_SCRIPT}})]),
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
    (state, id, format!("127.0.0.1:{}", addr.port()))
}

/// A client whose every event is answered by `handlers` (none of them the model).
pub async fn client_with(
    remote: String,
    handlers: Vec<Value>,
    params: Value,
) -> (AppState, ClientId) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, _) = mpsc::unbounded_channel();
    let id = ClientForm {
        protocol: "dap".into(),
        remote_addr: Some(remote),
        instruction: Some("Drive the debug adapter".into()),
        startup_params: Some(params),
        event_handlers: Some(handlers),
        ..Default::default()
    }
    .create(
        &state,
        netget::llm::OllamaClient::new("http://127.0.0.1:1"),
        tx,
    )
    .await
    .unwrap();
    // The handle appears once the handshake is done. A client whose handlers end the session
    // straight away may already be gone again by the time this looks.
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let ended = matches!(
                state.get_client(id).await.map(|c| c.status),
                Some(ClientStatus::Disconnected | ClientStatus::Error(_))
            );
            if ended || state.has_client_handle(id).await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the client never finished its handshake");
    (state, id)
}

/// A client that answers no event by itself: the test sends every action.
pub async fn client(remote: String, params: Value) -> (AppState, ClientId) {
    client_with(
        remote,
        vec![json!({"event_pattern":"*","handler":{"type":"static","actions":[]}})],
        params,
    )
    .await
}

pub async fn send(state: &AppState, id: ClientId, action: Value) -> ClientSendOutcome {
    state
        .send_to_client(id, action, Duration::from_secs(60))
        .await
        .unwrap()
}

/// Send a `dap_request` through the client and return the `dap_response` it produced.
pub async fn request(state: &AppState, id: ClientId, mut action: Value) -> Value {
    action["type"] = json!("dap_request");
    match send(state, id, action.clone()).await {
        ClientSendOutcome::Executed { detail } => serde_json::from_str(&detail).unwrap(),
        other => panic!("{action}: {other:?}"),
    }
}

/// The first event recorded for the client whose JSON contains every needle.
pub async fn wait_event(state: &AppState, id: ClientId, needles: &[&str]) -> Value {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(found) = state
                .list_access_logs_for(Some(AccessLogOwner::Client(id.as_u32())), None)
                .await
                .iter()
                .map(|e| serde_json::to_value(e).unwrap())
                .find(|e| {
                    let text = e.to_string();
                    needles.iter().all(|n| text.contains(n))
                })
            {
                break found;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no client event containing {needles:?}"))
}

pub async fn wait_status(state: &AppState, id: ClientId, wanted: ClientStatus) {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if state.get_client(id).await.map(|c| c.status) == Some(wanted.clone()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the client never became {wanted:?}"));
}

async fn adapter_saw(state: &AppState, id: ServerId, needle: &str) -> bool {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if state
                .list_access_logs_for(Some(AccessLogOwner::Server(id.as_u32())), None)
                .await
                .iter()
                .any(|e| serde_json::to_string(e).unwrap().contains(needle))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok()
}

#[tokio::test]
async fn every_command_against_netget() {
    let (adapter_state, adapter_id, addr) = netget_adapter().await;
    let (state, id) = client(
        addr,
        json!({"adapter_id": "netget-test", "client_id": "session-test"}),
    )
    .await;

    let connected = wait_event(&state, id, &["dap_connected"]).await.to_string();
    assert!(
        connected
            .contains(r#""features":["conditional_breakpoints","configuration_done_request"]"#),
        "{connected}"
    );
    wait_event(&state, id, &["dap_session", r#""state":"initialized""#]).await;

    let launch = request(&state, id, json!({"command":"launch","program":PROGRAM,"args":["-v"],"options":{"console":"internalConsole"}})).await;
    assert_eq!(launch, json!({"command":"launch","ok":true}));
    // The adapter's launch event shows the arguments, and initialize's ids as configured.
    for needle in [
        r#""args":["-v"]"#,
        r#""client_id":"session-test""#,
        r#""adapter_id":"netget-test""#,
    ] {
        assert!(
            adapter_saw(&adapter_state, adapter_id, needle).await,
            "{needle}"
        );
    }

    let set = request(
        &state,
        id,
        json!({"command":"set_breakpoints","source_path":PROGRAM,"lines":[3, 9]}),
    )
    .await;
    assert_eq!(
        set,
        json!({"command":"set_breakpoints","ok":true,"total":2,"breakpoints":[
            {"id":1,"line":3,"verified":true,"message":""},
            {"id":2,"line":9,"verified":false,"message":"no code on line 9"}]})
    );
    let done = request(&state, id, json!({"command":"configuration_done"})).await;
    assert_eq!(done["ok"], true);
    let stopped = wait_event(&state, id, &["dap_stopped", r#""reason":"breakpoint""#])
        .await
        .to_string();
    assert!(
        stopped.contains(r#""thread_id":1"#) && stopped.contains(r#""hit_breakpoint_ids":[1]"#),
        "{stopped}"
    );

    let threads = request(&state, id, json!({"command":"threads"})).await;
    assert_eq!(threads["threads"], json!([{"id":1,"name":"MainThread"}]));
    let trace = request(&state, id, json!({"command":"stack_trace","thread_id":1})).await;
    assert_eq!(
        trace,
        json!({"command":"stack_trace","ok":true,"total":2,"frames":[
            {"id":1,"name":"add","source_path":PROGRAM,"line":3,"column":1},
            {"id":2,"name":"<module>","source_path":PROGRAM,"line":6,"column":1}]})
    );
    let scopes = request(&state, id, json!({"command":"scopes","frame_id":1})).await;
    assert_eq!(
        scopes["scopes"],
        json!([{"name":"Locals","variables_reference":100,"expensive":false}])
    );
    let variables = request(
        &state,
        id,
        json!({"command":"variables","variables_reference":100}),
    )
    .await;
    assert_eq!(
        variables["variables"][1],
        json!({"name":"items","value":"[1, 2]","type":"list","variables_reference":101})
    );
    let value = request(
        &state,
        id,
        json!({"command":"evaluate","expression":"a + b","frame_id":1}),
    )
    .await;
    assert_eq!(
        value,
        json!({"command":"evaluate","ok":true,"result":"42","value_type":"int","variables_reference":0})
    );
    assert!(adapter_saw(&adapter_state, adapter_id, r#""context":"repl""#).await);
    let refused = request(
        &state,
        id,
        json!({"command":"evaluate","expression":"boom"}),
    )
    .await;
    assert_eq!(
        refused,
        json!({"command":"evaluate","ok":false,"message":"NameError: boom"})
    );

    let next = request(&state, id, json!({"command":"next","thread_id":1})).await;
    assert_eq!(next["ok"], true);
    wait_event(&state, id, &["dap_stopped", r#""reason":"step""#]).await;
    let trace = request(
        &state,
        id,
        json!({"command":"stack_trace","thread_id":1,"levels":1}),
    )
    .await;
    assert_eq!(trace["frames"][0]["line"], 4, "{trace}");

    let cont = request(&state, id, json!({"command":"continue","thread_id":1})).await;
    assert_eq!(cont["ok"], true);
    wait_event(
        &state,
        id,
        &[
            "dap_output",
            r#""output":"sum is 42\n""#,
            r#""category":"stdout""#,
        ],
    )
    .await;
    wait_event(
        &state,
        id,
        &["dap_session", r#""state":"exited""#, r#""exit_code":3"#],
    )
    .await;
    wait_event(&state, id, &["dap_session", r#""state":"terminated""#]).await;

    // What the client refuses before anything is written.
    for bad in [
        json!({"type":"dap_request","command":"stack_trace"}),
        json!({"type":"dap_request","command":"set_breakpoints","source_path":PROGRAM}),
        json!({"type":"dap_request","command":"evaluate"}),
        json!({"type":"dap_request","command":"reverse_continue","thread_id":1}),
        json!({"type":"dap_request","command":"launch","args":"not a list"}),
    ] {
        let refused = send(&state, id, bad.clone()).await;
        assert!(
            matches!(refused, ClientSendOutcome::Rejected { .. }),
            "{bad}: {refused:?}"
        );
    }

    let gone = send(
        &state,
        id,
        json!({"type":"disconnect","terminate_debuggee":true}),
    )
    .await;
    assert!(matches!(gone, ClientSendOutcome::Disconnected), "{gone:?}");
    wait_status(&state, id, ClientStatus::Disconnected).await;
    state.remove_client(id).await;
    adapter_state.remove_server(adapter_id).await;
}

#[tokio::test]
async fn the_handler_drives_a_whole_session() {
    let (adapter_state, adapter_id, addr) = netget_adapter().await;
    // Each step is the handler's answer to the event before it: launch on connect, configure
    // once initialized, at the stop ask for the stack, evaluate the innermost frame's name,
    // continue, and disconnect when the session ends.
    let script = r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
P='/work/main.py'
if t=='dap_connected': a=[{'type':'dap_request','command':'launch','program':P}]
elif t=='dap_session' and e['state']=='initialized': a=[{'type':'dap_request','command':'set_breakpoints','source_path':P,'lines':[3]},{'type':'dap_request','command':'configuration_done'}]
elif t=='dap_stopped': a=[{'type':'dap_request','command':'stack_trace','thread_id':e['thread_id']}]
elif t=='dap_response' and e['command']=='stack_trace': a=[{'type':'dap_request','command':'evaluate','expression':'frame:'+e['frames'][0]['name']+':'+str(e['frames'][0]['line'])}]
elif t=='dap_response' and e['command']=='evaluate': a=[{'type':'dap_request','command':'continue','thread_id':1}]
elif t=='dap_session' and e['state']=='terminated': a=[{'type':'disconnect'}]
else: a=[]
print(json.dumps({'actions':a}))"#;
    let (state, id) = client_with(
        addr,
        vec![json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":script}})],
        json!({}),
    )
    .await;
    wait_status(&state, id, ClientStatus::Disconnected).await;
    // The expression carries a frame only the stack trace's answer supplied.
    assert!(
        adapter_saw(&adapter_state, adapter_id, r#""expression":"frame:add:3""#).await,
        "the chain reached the adapter"
    );
    state.remove_client(id).await;
    adapter_state.remove_server(adapter_id).await;
}
