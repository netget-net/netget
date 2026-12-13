//! The LSP client against NetGet's own server: the handshake, document sync with versions
//! kept by Rust, every request kind and the flat fields its answer becomes, an error answer,
//! diagnostics and a server message as events, the local bounds, and the handler's actions
//! followed as a chain.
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

/// A language server that answers from the event: enough of one for each result shape.
const SERVER_SCRIPT: &str = r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
def out(*a): print(json.dumps({'actions':list(a)}))
w=e.get('word','')
if t=='lsp_diagnostics':
  d=[{'line':n,'character':l.index('TODO'),'end_character':l.index('TODO')+4,'severity':'warning','message':'TODO found','code':7} for n,l in enumerate(e['text'].split('\n')) if 'TODO' in l]
  out({'type':'lsp_publish_diagnostics','diagnostics':d})
elif t=='lsp_hover':
  if w=='refuse': out({'type':'lsp_error','message':'nothing to say','code':'invalid_params'})
  elif w=='shout': out({'type':'lsp_hover_result','contents':'loud'},{'type':'lsp_show_message','level':'warning','message':'you hovered shout'})
  elif not w: out({'type':'lsp_no_result'})
  else: out({'type':'lsp_hover_result','contents':'hover:'+w+':'+str(e['line'])})
elif t=='lsp_completion':
  out({'type':'lsp_completion_result','items':[{'label':w+'_one','kind':'method','detail':'first','insert_text':w+'_one()'},'plain'],'is_incomplete':True})
elif t in ('lsp_definition','lsp_references'):
  out({'type':'lsp_locations_result','locations':[{'line':0,'character':4,'end_character':9},{'uri':'file:///other.py','line':2,'character':1}][:2 if t=='lsp_references' else 1]})
elif t=='lsp_document_symbol':
  out({'type':'lsp_symbols_result','symbols':[{'name':'greet','kind':'function','line':0,'end_line':1,'children':[{'name':'name','kind':'variable','line':0,'character':10,'end_character':14}]}]})
elif t=='lsp_formatting':
  out({'type':'lsp_formatting_result','edits':[{'line':0,'character':0,'end_character':3,'new_text':'DEF'*e['tab_size']}]})
elif t=='lsp_code_action':
  out({'type':'lsp_code_actions_result','actions':[{'title':'Fix '+str(e['line'])+'-'+str(e['end_line']),'kind':'quickfix','edits':[{'line':1,'character':0,'new_text':'# fixed\n'}]}]})
elif t=='lsp_rename':
  out({'type':'lsp_rename_result','edits':[{'line':0,'character':4,'end_character':9,'new_text':e['new_name']},{'uri':'file:///other.py','line':3,'character':0,'end_character':5,'new_text':e['new_name']}]})
else: out()
"#;

pub const URI: &str = "file:///work/example.py";
const TEXT: &str = "def greet(name):\n    return name  # TODO\nrefuse shout\n";

async fn netget_server(params: Value) -> (AppState, ServerId, String) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, _) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "lsp".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("Be a language server".into()),
        startup_params: Some(params),
        event_handlers: Some(vec![json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":SERVER_SCRIPT}})]),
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
        protocol: "lsp".into(),
        remote_addr: Some(remote),
        instruction: Some("Drive the language server".into()),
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
pub async fn client(remote: String) -> (AppState, ClientId) {
    client_with(
        remote,
        vec![json!({"event_pattern":"*","handler":{"type":"static","actions":[]}})],
        json!({}),
    )
    .await
}

pub async fn send(state: &AppState, id: ClientId, action: Value) -> ClientSendOutcome {
    state
        .send_to_client(id, action, Duration::from_secs(60))
        .await
        .unwrap()
}

/// Send an `lsp_request` through the client and return the `lsp_response` it produced.
pub async fn request(state: &AppState, id: ClientId, mut action: Value) -> Value {
    action["type"] = json!("lsp_request");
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
    tokio::time::timeout(Duration::from_secs(30), async {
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

async fn server_saw(state: &AppState, id: ServerId, needle: &str) -> bool {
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

fn at(request: &str, line: u32, character: u32) -> Value {
    json!({"request": request, "uri": URI, "line": line, "character": character})
}

#[tokio::test]
async fn sync_requests_and_events_against_netget() {
    let (server_state, server_id, addr) = netget_server(json!({"server_name": "session-ls"})).await;
    let (state, id) = client(addr).await;

    // The handshake happened in Rust; the connected event says what the server offers.
    let connected = wait_event(&state, id, &["lsp_connected"]).await.to_string();
    assert!(
        connected.contains(r#""server_name":"session-ls""#),
        "{connected}"
    );
    assert!(
        connected.contains(r#""features":["hover","completion","definition","references","document_symbol","formatting","code_action","rename"]"#),
        "{connected}"
    );

    // Opening a document sends its text; the server's diagnostics come back as an event.
    let opened = send(
        &state,
        id,
        json!({"type":"lsp_open_document","uri":URI,"language_id":"python","text":TEXT}),
    )
    .await;
    assert!(
        matches!(opened, ClientSendOutcome::Sent { .. }),
        "{opened:?}"
    );
    let diagnostics = wait_event(&state, id, &["lsp_diagnostics", "TODO found"])
        .await
        .to_string();
    for field in [
        r#""uri":"file:///work/example.py""#,
        r#""version":1"#,
        r#""total":1"#,
        r#""line":1"#,
        r#""character":19"#,
        r#""end_character":23"#,
        r#""severity":"warning""#,
        r#""code":"7""#,
        r#""source":"session-ls""#,
    ] {
        assert!(diagnostics.contains(field), "{field}: {diagnostics}");
    }

    let hover = request(&state, id, at("hover", 0, 5)).await;
    assert_eq!(
        hover,
        json!({"request":"hover","uri":URI,"line":0,"character":5,"ok":true,"found":true,"contents":"hover:greet:0"})
    );
    // Two requests in flight are matched to their own answers.
    let (a, b) = tokio::join!(
        request(&state, id, at("hover", 1, 13)),
        request(&state, id, at("completion", 0, 6))
    );
    assert_eq!(a["contents"], "hover:name:1", "{a}");
    assert_eq!(
        b,
        json!({"request":"completion","uri":URI,"line":0,"character":6,"ok":true,"found":true,"total":2,"is_incomplete":true,
               "items":[{"label":"greet_one","kind":"method","detail":"first","insert_text":"greet_one()"},
                        {"label":"plain","kind":"","detail":"","insert_text":""}]})
    );
    // Nothing found, and the server's own refusal.
    let nothing = request(&state, id, at("hover", 3, 0)).await;
    assert_eq!(
        (
            nothing["ok"].clone(),
            nothing["found"].clone(),
            nothing["contents"].clone()
        ),
        (json!(true), json!(false), json!(""))
    );
    let refused = request(&state, id, at("hover", 2, 1)).await;
    assert_eq!(
        refused,
        json!({"request":"hover","uri":URI,"line":2,"character":1,"ok":false,"error_code":-32602,"error_message":"nothing to say"})
    );

    let definition = request(&state, id, at("definition", 0, 5)).await;
    assert_eq!(
        definition["locations"],
        json!([{"uri":URI,"line":0,"character":4,"end_line":0,"end_character":9}])
    );
    let references = request(&state, id, at("references", 0, 5)).await;
    assert_eq!(references["total"], 2);
    assert_eq!(
        references["locations"][1],
        json!({"uri":"file:///other.py","line":2,"character":1,"end_line":2,"end_character":1})
    );
    assert!(server_saw(&server_state, server_id, r#""include_declaration":true"#).await);

    let symbols = request(&state, id, json!({"request":"document_symbol","uri":URI})).await;
    assert_eq!(
        symbols["symbols"],
        json!([
            {"name":"greet","kind":"function","container":"","line":0,"character":0,"end_line":1,"end_character":0},
            {"name":"name","kind":"variable","container":"greet","line":0,"character":10,"end_line":0,"end_character":14}
        ])
    );
    let formatting = request(
        &state,
        id,
        json!({"request":"formatting","uri":URI,"tab_size":2}),
    )
    .await;
    assert_eq!(
        formatting["edits"],
        json!([{"line":0,"character":0,"end_line":0,"end_character":3,"new_text":"DEFDEF"}])
    );
    let actions = request(&state, id, json!({"request":"code_action","uri":URI,"line":1,"character":4,"end_line":2,"end_character":0})).await;
    assert_eq!(
        actions["code_actions"],
        json!([{"title":"Fix 1-2","kind":"quickfix","edits":[{"uri":URI,"line":1,"character":0,"end_line":1,"end_character":0,"new_text":"# fixed\n"}]}])
    );
    let mut rename = at("rename", 0, 5);
    rename["new_name"] = json!("salute");
    let rename = request(&state, id, rename).await;
    assert_eq!(rename["total"], 2, "{rename}");
    let mut edits = rename["edits"].as_array().unwrap().clone();
    edits.sort_by_key(|e| e["uri"].as_str().unwrap().to_string());
    assert_eq!(
        edits,
        [
            json!({"uri":"file:///other.py","line":3,"character":0,"end_line":3,"end_character":5,"new_text":"salute"}),
            json!({"uri":URI,"line":0,"character":4,"end_line":0,"end_character":9,"new_text":"salute"})
        ]
    );

    // A notification the server pushes beside an answer is its own event.
    let loud = request(&state, id, at("hover", 2, 8)).await;
    assert_eq!(loud["contents"], "loud");
    let message = wait_event(&state, id, &["lsp_server_message"])
        .await
        .to_string();
    assert!(
        message.contains(r#""level":"warning""#)
            && message.contains(r#""message":"you hovered shout""#),
        "{message}"
    );

    // A change replaces the text under the next version number.
    let changed = send(
        &state,
        id,
        json!({"type":"lsp_change_document","uri":URI,"text":"clean = 1\n"}),
    )
    .await;
    assert!(
        matches!(changed, ClientSendOutcome::Sent { .. }),
        "{changed:?}"
    );
    let cleared = wait_event(&state, id, &["lsp_diagnostics", r#""version":2"#])
        .await
        .to_string();
    assert!(cleared.contains(r#""total":0"#), "{cleared}");
    assert_eq!(
        request(&state, id, at("hover", 0, 1)).await["contents"],
        "hover:clean:0"
    );

    // What the client refuses before anything is written.
    for bad in [
        json!({"type":"lsp_request","request":"hover","uri":URI}),
        json!({"type":"lsp_request","request":"telepathy","uri":URI,"line":0,"character":0}),
        json!({"type":"lsp_request","request":"rename","uri":URI,"line":0,"character":0}),
        json!({"type":"lsp_change_document","uri":"file:///never-opened","text":"x"}),
        json!({"type":"lsp_close_document","uri":"file:///never-opened"}),
        json!({"type":"lsp_open_document","uri":URI,"language_id":"python","text":7}),
    ] {
        let refused = send(&state, id, bad.clone()).await;
        assert!(
            matches!(refused, ClientSendOutcome::Rejected { .. }),
            "{bad}: {refused:?}"
        );
    }
    let closed = send(&state, id, json!({"type":"lsp_close_document","uri":URI})).await;
    assert!(
        matches!(closed, ClientSendOutcome::Sent { .. }),
        "{closed:?}"
    );
    assert_eq!(
        request(&state, id, at("hover", 0, 1)).await["found"],
        false,
        "the server forgot the closed document"
    );

    // disconnect is shutdown and exit, and the client ends Disconnected, not in error.
    let gone = send(&state, id, json!({"type":"disconnect"})).await;
    assert!(matches!(gone, ClientSendOutcome::Disconnected), "{gone:?}");
    wait_status(&state, id, ClientStatus::Disconnected).await;
    state.remove_client(id).await;
    server_state.remove_server(server_id).await;
}

#[tokio::test]
async fn the_handlers_actions_are_followed_as_a_chain() {
    let (server_state, server_id, addr) =
        netget_server(json!({"features": ["hover", "rename", "diagnostics"]})).await;
    // connected -> open; diagnostics -> hover where the diagnostic is; hover -> rename;
    // rename -> disconnect. Each step is the handler's answer to the event before it.
    let script = r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
U='file:///work/example.py'
if t=='lsp_connected': a=[{'type':'lsp_open_document','uri':U,'language_id':'python','text':'def greet(name):\n    return name  # TODO\n'}]
elif t=='lsp_diagnostics': a=[{'type':'lsp_request','request':'hover','uri':U,'line':0,'character':e['diagnostics'][0]['line']+4}]
elif t=='lsp_response' and e['request']=='hover': a=[{'type':'lsp_request','request':'rename','uri':U,'line':0,'character':5,'new_name':e['contents'].split(':')[1]+'_renamed'}]
elif t=='lsp_response': a=[{'type':'disconnect'}]
else: a=[]
print(json.dumps({'actions':a}))"#;
    let (state, id) = client_with(
        addr,
        vec![json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":script}})],
        json!({"client_name": "chain-test", "root_uri": "file:///work"}),
    )
    .await;
    wait_status(&state, id, ClientStatus::Disconnected).await;
    // The rename the server was asked for carries a name only the hover's answer supplied.
    assert!(
        server_saw(&server_state, server_id, r#""new_name":"greet_renamed""#).await,
        "the chain reached the server"
    );
    let rename = wait_event(&state, id, &["lsp_response", r#""request":"rename""#])
        .await
        .to_string();
    assert!(rename.contains(r#""new_text":"greet_renamed""#), "{rename}");
    state.remove_client(id).await;
    server_state.remove_server(server_id).await;
}

#[tokio::test]
async fn a_peer_that_is_no_language_server_fails_the_connect() {
    // A listener that accepts and says nothing useful: the handshake, not the socket, is
    // what makes a client connected.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        while let Ok((mut socket, _)) = listener.accept().await {
            let _ = socket.write_all(b"220 not a language server\r\n").await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, _) = mpsc::unbounded_channel();
    let created = ClientForm {
        protocol: "lsp".into(),
        remote_addr: Some(addr.to_string()),
        instruction: Some(String::new()),
        ..Default::default()
    }
    .create(
        &state,
        netget::llm::OllamaClient::new("http://127.0.0.1:1"),
        tx,
    )
    .await;
    let failed = match created {
        Err(e) => format!("{e:#}"),
        Ok(id) => tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                if let Some(ClientStatus::Error(e)) = state.get_client(id).await.map(|c| c.status) {
                    break e;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the client neither failed nor reported an error"),
    };
    assert!(
        failed.contains("initialize") || failed.contains("header"),
        "{failed}"
    );
}
