//! The LSP server from a raw socket: the lifecycle Rust owns, document sync into the text
//! cache, every language feature answered by a script handler, the two notifications pushed
//! from inside and outside a request, read-ahead (a cancelled request, a superseded change),
//! and each bound and fail-closed path.
//!
//! The peer here frames and parses by hand rather than through `utils::content_length`, so
//! the server's codec is read by something other than itself.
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

/// The handler every LSP server test runs. It answers from the event's own fields, so what a
/// client reads back shows which line, word and text the server put in front of the handler.
pub const LSP_SCRIPT: &str = r#"import json,re,sys,time
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
def out(*a): print(json.dumps({'actions':list(a)}))
def spots(w):
  return [(c['line'],m.start()) for c in e['context'] for m in re.finditer(r'\b'+re.escape(w)+r'\b',c['text'])] if w else []
w=e.get('word','')
if t=='lsp_initialize':
  out({'type':'lsp_initialize_result','features':['hover','diagnostics'],'server_name':'scripted-ls','server_version':'9.9','completion_trigger_characters':['.']})
elif t=='lsp_diagnostics':
  d=[{'line':n,'character':l.index('TODO'),'end_character':l.index('TODO')+4,'severity':'warning','message':'TODO found ('+e['reason']+')','code':'T100'} for n,l in enumerate(e['text'].split('\n')) if 'TODO' in l]
  d+=[{'line':n,'message':'FIXME on this line'} for n,l in enumerate(e['text'].split('\n')) if 'FIXME' in l]
  out({'type':'lsp_publish_diagnostics','diagnostics':d})
elif t=='lsp_hover':
  if w=='slow':
    time.sleep(0.6); out({'type':'lsp_hover_result','contents':'slow answer'})
  elif w=='refuse': out({'type':'lsp_error','message':'no hover for refuse'})
  elif w=='silent': out()
  elif w=='wrong': out({'type':'lsp_completion_result','items':[]})
  elif w=='broken': out({'type':'lsp_hover_result','contents':7})
  elif w=='notify': out({'type':'lsp_hover_result','contents':'see the message'},{'type':'lsp_show_message','level':'warning','message':'hovered notify'})
  elif not w: out({'type':'lsp_no_result'})
  else: out({'type':'lsp_hover_result','contents':'**'+w+'** at '+str(e['line'])+':'+str(e['character'])+' in `'+e['line_text'].strip()+'` ('+e['language_id']+')'})
elif t=='lsp_completion':
  p=re.search(r'\w*$',e['prefix']).group(0)
  out({'type':'lsp_completion_result','items':[{'label':p+'_alpha','kind':'function','detail':'via '+e['trigger_kind'],'documentation':'Completes **'+p+'**','insert_text':p+'_alpha()'},{'label':p+'_beta','kind':'made_up_kind'},p+'_gamma'],'is_incomplete':True})
elif t=='lsp_definition':
  out({'type':'lsp_locations_result','locations':[{'line':l,'character':c,'end_character':c+len(w)} for l,c in spots(w)][:1]})
elif t=='lsp_references':
  s=spots(w)
  out({'type':'lsp_locations_result','locations':[{'line':l,'character':c,'end_character':c+len(w)} for l,c in (s if e['include_declaration'] else s[1:])]})
elif t=='lsp_document_symbol':
  s=[]
  for n,l in enumerate(e['text'].split('\n')):
    m=re.match(r'def (\w+)',l)
    if m: s.append({'name':m.group(1),'kind':'function','line':n,'end_line':n+1,'detail':'function','children':[{'name':'name','kind':'variable','line':n,'character':l.index('(')+1,'end_character':l.index(')')}]})
    m=re.match(r'(\w+) = ',l)
    if m: s.append({'name':m.group(1),'line':n})
  out({'type':'lsp_symbols_result','symbols':s})
elif t=='lsp_formatting':
  out({'type':'lsp_formatting_result','new_text':'\n'.join(l.rstrip().replace('\t',' '*e['tab_size']) for l in e['text'].split('\n'))})
elif t=='lsp_code_action':
  out({'type':'lsp_code_actions_result','actions':[{'title':'Resolve '+d['code']+' ('+d['message']+')','kind':'quickfix','is_preferred':True,'edits':[{'line':d['line'],'character':d['character'],'end_character':d['end_character'],'new_text':'DONE'}]} for d in e['diagnostics']]+[{'title':'Explain the selection','kind':'refactor'}]})
elif t=='lsp_rename':
  out({'type':'lsp_rename_result','edits':[{'line':l,'character':c,'end_character':c+len(w),'new_text':e['new_name']} for l,c in spots(w)]})
else: out()
"#;

pub fn handlers() -> Vec<Value> {
    vec![
        json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":LSP_SCRIPT}}),
    ]
}

pub async fn start(handlers: Vec<Value>, params: Value) -> (AppState, ServerId, SocketAddr) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    state
        .set_llm_client(netget::llm::OllamaClient::new("http://127.0.0.1:1"))
        .await;
    let (tx, _) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "lsp".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("Be a language server".into()),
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

pub const URI: &str = "file:///work/example.py";
pub const TEXT: &str =
    "def greet(name):\n    return \"hello \" + name  # TODO polish\n\nvalue = greet(\"x\")\n";

/// A hand-written LSP peer.
pub struct Peer {
    stream: TcpStream,
    buffer: Vec<u8>,
    next_id: u64,
}

impl Peer {
    pub async fn connect(addr: SocketAddr) -> Self {
        Self {
            stream: TcpStream::connect(addr).await.unwrap(),
            buffer: Vec::new(),
            next_id: 0,
        }
    }

    pub async fn raw(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).await.unwrap();
    }

    pub fn frame(message: &Value) -> Vec<u8> {
        let body = message.to_string();
        format!("Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    pub async fn send(&mut self, message: Value) {
        self.raw(&Self::frame(&message)).await;
    }

    pub async fn notify(&mut self, method: &str, params: Value) {
        self.send(json!({"jsonrpc":"2.0","method":method,"params":params}))
            .await;
    }

    /// Send a request without waiting for its answer.
    pub async fn ask(&mut self, method: &str, params: Value) -> u64 {
        self.next_id += 1;
        self.send(json!({"jsonrpc":"2.0","id":self.next_id,"method":method,"params":params}))
            .await;
        self.next_id
    }

    /// The next message, or `None` when the server closed the connection.
    pub async fn next(&mut self) -> Option<Value> {
        tokio::time::timeout(Duration::from_secs(30), async {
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
                        return Some(serde_json::from_slice(&body[end + 4..]).unwrap());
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
        .expect("the server neither answered nor closed within 30s")
    }

    /// The response to request `id`; notifications that arrive first are returned with it.
    pub async fn response(&mut self, id: u64) -> (Value, Vec<Value>) {
        let mut notes = Vec::new();
        loop {
            let message = self
                .next()
                .await
                .expect("connection closed before the answer");
            if message["id"] == json!(id) && message.get("method").is_none() {
                return (message, notes);
            }
            notes.push(message);
        }
    }

    pub async fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.ask(method, params).await;
        self.response(id).await.0
    }

    /// The next notification named `method`.
    pub async fn notification(&mut self, method: &str) -> Value {
        loop {
            let message = self
                .next()
                .await
                .expect("connection closed before the notification");
            if message["method"] == method {
                return message["params"].clone();
            }
        }
    }

    pub async fn initialize(&mut self) -> Value {
        let answer = self
            .call(
                "initialize",
                json!({"processId":null,"clientInfo":{"name":"raw-peer","version":"1"},"rootUri":"file:///work","capabilities":{}}),
            )
            .await;
        self.notify("initialized", json!({})).await;
        answer
    }

    pub async fn open(&mut self, uri: &str, text: &str) {
        self.notify(
            "textDocument/didOpen",
            json!({"textDocument":{"uri":uri,"languageId":"python","version":1,"text":text}}),
        )
        .await;
    }

    pub async fn hover(&mut self, line: u32, character: u32) -> Value {
        self.call(
            "textDocument/hover",
            json!({"textDocument":{"uri":URI},"position":{"line":line,"character":character}}),
        )
        .await
    }
}

fn range(line: u32, character: u32, end_line: u32, end_character: u32) -> Value {
    json!({"start":{"line":line,"character":character},"end":{"line":end_line,"character":end_character}})
}

#[tokio::test]
async fn lifecycle_sync_and_every_feature() {
    let (state, id, addr) =
        start(handlers(), json!({"completion_trigger_characters": ["."]})).await;
    let mut peer = Peer::connect(addr).await;

    // Before initialize nothing but initialize is answered.
    let early = peer.hover(0, 5).await;
    assert_eq!(early["error"]["code"], -32002, "{early}");
    peer.open(URI, TEXT).await;

    let init = peer.initialize().await;
    let capabilities = &init["result"]["capabilities"];
    assert_eq!(
        capabilities["textDocumentSync"],
        json!({"openClose":true,"change":2}),
        "{init}"
    );
    assert_eq!(capabilities["positionEncoding"], "utf-16");
    for provider in [
        "hoverProvider",
        "definitionProvider",
        "referencesProvider",
        "documentSymbolProvider",
        "documentFormattingProvider",
        "codeActionProvider",
        "renameProvider",
    ] {
        assert_eq!(capabilities[provider], true, "{provider}: {init}");
    }
    assert_eq!(
        capabilities["completionProvider"],
        json!({"triggerCharacters":["."]})
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "netget-lsp");
    let again = peer.call("initialize", json!({"capabilities":{}})).await;
    assert_eq!(again["error"]["code"], -32600, "{again}");

    // The didOpen sent before initialize was dropped: the server holds no text yet.
    let unknown = peer.hover(0, 5).await;
    assert_eq!(unknown["result"], Value::Null, "{unknown}");

    // Opening the document raises lsp_diagnostics, and the handler's answer is published
    // for that URI and version. A diagnostic with no end runs to the end of its line.
    peer.open(URI, TEXT).await;
    let published = peer.notification("textDocument/publishDiagnostics").await;
    assert_eq!(
        published,
        json!({"uri":URI,"version":1,"diagnostics":[{
            "range":range(1,30,1,34),"severity":2,"message":"TODO found (opened)","code":"T100","source":"netget-lsp"}]})
    );

    let hover = peer.hover(3, 9).await;
    assert_eq!(
        hover["result"],
        json!({"contents":{"kind":"markdown","value":"**greet** at 3:9 in `value = greet(\"x\")` (python)"}})
    );
    assert_eq!(
        peer.hover(2, 0).await["result"],
        Value::Null,
        "an empty line has no word"
    );

    let completion = peer
        .call(
            "textDocument/completion",
            json!({"textDocument":{"uri":URI},"position":{"line":3,"character":11},"context":{"triggerKind":1}}),
        )
        .await;
    assert_eq!(
        completion["result"],
        json!({"isIncomplete":true,"items":[
            {"label":"gre_alpha","kind":3,"detail":"via invoked","documentation":{"kind":"markdown","value":"Completes **gre**"},"insertText":"gre_alpha()"},
            {"label":"gre_beta"},
            {"label":"gre_gamma"}]})
    );

    let position = json!({"textDocument":{"uri":URI},"position":{"line":3,"character":9}});
    let definition = peer.call("textDocument/definition", position.clone()).await;
    assert_eq!(
        definition["result"],
        json!([{"uri":URI,"range":range(0,4,0,9)}])
    );
    let mut with_declaration = position.clone();
    with_declaration["context"] = json!({"includeDeclaration":true});
    let references = peer.call("textDocument/references", with_declaration).await;
    assert_eq!(
        references["result"],
        json!([{"uri":URI,"range":range(0,4,0,9)},{"uri":URI,"range":range(3,8,3,13)}])
    );
    let mut without = position.clone();
    without["context"] = json!({"includeDeclaration":false});
    let references = peer.call("textDocument/references", without).await;
    assert_eq!(
        references["result"],
        json!([{"uri":URI,"range":range(3,8,3,13)}])
    );

    // Symbols: a kind by name, a nested child, the selection on the name where the line
    // shows it, and a symbol with no end covering its line.
    let symbols = peer
        .call(
            "textDocument/documentSymbol",
            json!({"textDocument":{"uri":URI}}),
        )
        .await;
    assert_eq!(
        symbols["result"],
        json!([
            {"name":"greet","kind":12,"detail":"function","range":range(0,0,1,0),"selectionRange":range(0,4,0,9),
             "children":[{"name":"name","kind":13,"range":range(0,10,0,14),"selectionRange":range(0,10,0,14)}]},
            {"name":"value","kind":13,"range":range(3,0,3,18),"selectionRange":range(3,0,3,5)}
        ])
    );

    let actions = peer
        .call(
            "textDocument/codeAction",
            json!({"textDocument":{"uri":URI},"range":range(1,30,1,34),
                   "context":{"only":["quickfix"],"diagnostics":[{"range":range(1,30,1,34),"severity":2,"code":"T100","source":"netget-lsp","message":"TODO found (opened)"}]}}),
        )
        .await;
    assert_eq!(
        actions["result"],
        json!([
            {"title":"Resolve T100 (TODO found (opened))","kind":"quickfix","isPreferred":true,
             "edit":{"changes":{URI:[{"range":range(1,30,1,34),"newText":"DONE"}]}}},
            {"title":"Explain the selection","kind":"refactor"}
        ])
    );

    let mut rename = position.clone();
    rename["newName"] = json!("salute");
    let rename = peer.call("textDocument/rename", rename).await;
    assert_eq!(
        rename["result"],
        json!({"changes":{URI:[
            {"range":range(0,4,0,9),"newText":"salute"},
            {"range":range(3,8,3,13),"newText":"salute"}]}})
    );

    // An incremental change. The replacement has a character outside the BMP, so the second
    // change's column 25 is the `n` of `name` only when columns are UTF-16 code units.
    peer.notify(
        "textDocument/didChange",
        json!({"textDocument":{"uri":URI,"version":2},
               "contentChanges":[{"range":range(1,13,1,41),"text":"éllo 😀 \" + name\t  "}]}),
    )
    .await;
    let cleared = peer.notification("textDocument/publishDiagnostics").await;
    assert_eq!(cleared, json!({"uri":URI,"version":2,"diagnostics":[]}));
    peer.notify(
        "textDocument/didChange",
        json!({"textDocument":{"uri":URI,"version":3},
               "contentChanges":[{"range":range(1,25,1,25),"text":"my_"},{"range":range(4,0,4,0),"text":"# FIXME later\r\nlast = 1"}]}),
    )
    .await;
    let fixme = peer.notification("textDocument/publishDiagnostics").await;
    assert_eq!(fixme["version"], 3);
    assert_eq!(
        fixme["diagnostics"],
        json!([{"range":range(4,0,4,13),"severity":1,"message":"FIXME on this line","source":"netget-lsp"}]),
        "a diagnostic with no end runs to the end of its line"
    );
    let hover = peer.hover(1, 26).await;
    assert_eq!(
        hover["result"]["contents"]["value"],
        "**my_name** at 1:26 in `return \"héllo 😀 \" + my_name` (python)"
    );
    // \r\n ends a line: `last` is on line 5.
    let hover = peer.hover(5, 2).await;
    assert_eq!(
        hover["result"]["contents"]["value"],
        "**last** at 5:2 in `last = 1` (python)"
    );

    // Formatting with new_text becomes one edit over the whole document as the server
    // holds it, whose end is the position after the last character.
    let formatted = peer
        .call(
            "textDocument/formatting",
            json!({"textDocument":{"uri":URI},"options":{"tabSize":2,"insertSpaces":true}}),
        )
        .await;
    assert_eq!(
        formatted["result"],
        json!([{"range":range(0,0,5,8),
                "newText":"def greet(name):\n    return \"héllo 😀 \" + my_name\n\nvalue = greet(\"x\")\n# FIXME later\nlast = 1"}])
    );

    // A full-text change replaces everything; closing forgets the document.
    peer.notify(
        "textDocument/didChange",
        json!({"textDocument":{"uri":URI,"version":4},"contentChanges":[{"text":"only = 1\n"}]}),
    )
    .await;
    peer.notification("textDocument/publishDiagnostics").await;
    assert_eq!(
        peer.hover(0, 1).await["result"]["contents"]["value"],
        "**only** at 0:1 in `only = 1` (python)"
    );
    peer.notify("textDocument/didClose", json!({"textDocument":{"uri":URI}}))
        .await;
    assert_eq!(peer.hover(0, 1).await["result"], Value::Null);

    // A request for something this server does not do, and a malformed one.
    let unsupported = peer
        .call(
            "textDocument/semanticTokens/full",
            json!({"textDocument":{"uri":URI}}),
        )
        .await;
    assert_eq!(unsupported["error"]["code"], -32601, "{unsupported}");
    let bad = peer
        .call("textDocument/hover", json!({"textDocument":{"uri":URI}}))
        .await;
    assert_eq!(bad["error"]["code"], -32602, "{bad}");
    peer.raw(b"Content-Length: 9\r\n\r\n{not json").await;
    let parse = peer.next().await.unwrap();
    assert_eq!(
        (parse["error"]["code"].clone(), parse["id"].clone()),
        (json!(-32700), Value::Null)
    );
    peer.send(json!({"id": 77, "method": "textDocument/hover"}))
        .await;
    let invalid = peer.next().await.unwrap();
    assert_eq!(
        (invalid["error"]["code"].clone(), invalid["id"].clone()),
        (json!(-32600), json!(77))
    );

    // shutdown is answered, after it requests are refused, and exit closes the connection.
    assert_eq!(
        peer.call("shutdown", Value::Null).await["result"],
        Value::Null
    );
    let late = peer.hover(0, 1).await;
    assert_eq!(late["error"]["code"], -32600, "{late}");
    peer.notify("exit", Value::Null).await;
    assert_eq!(peer.next().await, None, "exit closes the connection");
    state.remove_server(id).await;
}

#[tokio::test]
async fn handler_outcomes_and_failure_categories() {
    let text = "refuse silent wrong broken notify slow fine\n";
    let (state, id, addr) = start(handlers(), json!({"features": ["hover"]})).await;
    let mut peer = Peer::connect(addr).await;
    let init = peer.initialize().await;
    assert_eq!(init["result"]["capabilities"]["hoverProvider"], true);
    assert!(
        init["result"]["capabilities"]
            .get("completionProvider")
            .is_none(),
        "only the listed features are advertised: {init}"
    );
    peer.open(URI, text).await;

    // The handler's own refusal is its message, as RequestFailed.
    let refused = peer.hover(0, 1).await;
    assert_eq!(
        refused["error"],
        json!({"code":-32803,"message":"no hover for refuse"})
    );
    // No action, the wrong action and an action that does not parse are all errors — never
    // a result — and none carries anything but a category.
    let silent = peer.hover(0, 8).await;
    assert_eq!(silent["error"]["code"], -32803, "{silent}");
    assert_eq!(silent["error"]["message"], "request could not be processed");
    for column in [15, 21] {
        let invalid = peer.hover(0, column).await;
        assert_eq!(invalid["error"]["code"], -32603, "{invalid}");
        assert_eq!(
            invalid["error"]["message"],
            "request could not be processed"
        );
        assert!(invalid.get("result").is_none(), "{invalid}");
    }
    // A notification beside the answer is sent after it.
    let id_notify = peer
        .ask(
            "textDocument/hover",
            json!({"textDocument":{"uri":URI},"position":{"line":0,"character":28}}),
        )
        .await;
    let (answer, before) = peer.response(id_notify).await;
    assert_eq!(answer["result"]["contents"]["value"], "see the message");
    assert!(before.is_empty(), "{before:?}");
    assert_eq!(
        peer.notification("window/showMessage").await,
        json!({"type":2,"message":"hovered notify"})
    );
    // A feature left out of `features` is not offered and not answered; nor does opening a
    // document raise lsp_diagnostics.
    let completion = peer
        .call(
            "textDocument/completion",
            json!({"textDocument":{"uri":URI},"position":{"line":0,"character":1}}),
        )
        .await;
    assert_eq!(completion["error"]["code"], -32601, "{completion}");
    assert!(handler_events(&state, id, "lsp_diagnostics")
        .await
        .is_empty());
    state.remove_server(id).await;

    // No handler at all and a model that cannot be reached: InternalError with the category,
    // and nothing of the backend's error.
    let (state, id, addr) = start(vec![], json!({"features": ["hover", "diagnostics"]})).await;
    let mut peer = Peer::connect(addr).await;
    peer.initialize().await;
    peer.open(URI, text).await;
    let failed = peer.hover(0, 40).await;
    assert_eq!(
        failed["error"],
        json!({"code":-32603,"message":"request could not be processed"}),
        "{failed}"
    );
    let wire = failed.to_string();
    assert!(
        !wire.contains("127.0.0.1:1") && !wire.contains("LLM"),
        "{wire}"
    );
    // The diagnostics event failed too, and a notification has no reply: nothing was
    // published, and the connection is still answering.
    assert_eq!(
        peer.call("shutdown", Value::Null).await["result"],
        Value::Null
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn the_handler_may_choose_the_features_per_connection() {
    let (state, id, addr) = start(handlers(), json!({"ask_on_initialize": true})).await;
    let mut peer = Peer::connect(addr).await;
    let init = peer.initialize().await;
    assert_eq!(
        init["result"],
        json!({"capabilities":{"positionEncoding":"utf-16","textDocumentSync":{"openClose":true,"change":2},"hoverProvider":true},
               "serverInfo":{"name":"scripted-ls","version":"9.9"}})
    );
    assert_eq!(
        handler_events(&state, id, "lsp_initialize").await.len(),
        1,
        "the handler was asked once"
    );
    assert!(handler_events(&state, id, "raw-peer").await.len() == 1);
    peer.open(URI, TEXT).await;
    // Diagnostics are attributed to the name the handler chose.
    let published = peer.notification("textDocument/publishDiagnostics").await;
    assert_eq!(published["diagnostics"][0]["source"], "scripted-ls");
    let definition = peer
        .call(
            "textDocument/definition",
            json!({"textDocument":{"uri":URI},"position":{"line":3,"character":9}}),
        )
        .await;
    assert_eq!(definition["error"]["code"], -32601, "{definition}");
    state.remove_server(id).await;
}

#[tokio::test]
async fn a_cancelled_request_and_a_superseded_change_never_reach_the_handler() {
    let text = "slow fine other\n";
    let (state, id, addr) = start(handlers(), json!({})).await;
    let mut peer = Peer::connect(addr).await;
    peer.initialize().await;
    peer.open(URI, text).await;
    peer.notification("textDocument/publishDiagnostics").await;

    // One write: a slow hover, a hover that is cancelled behind it, and three changes to the
    // same document. While the slow hover is answered the rest is read ahead.
    let position = |character: u32| json!({"textDocument":{"uri":URI},"position":{"line":0,"character":character}});
    let mut burst = Vec::new();
    for message in [
        json!({"jsonrpc":"2.0","id":101,"method":"textDocument/hover","params":position(1)}),
        json!({"jsonrpc":"2.0","id":102,"method":"textDocument/hover","params":position(6)}),
        json!({"jsonrpc":"2.0","method":"$/cancelRequest","params":{"id":102}}),
        json!({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":URI,"version":2},"contentChanges":[{"text":"two TODO\n"}]}}),
        json!({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":URI,"version":3},"contentChanges":[{"text":"three TODO\n"}]}}),
        json!({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":URI,"version":4},"contentChanges":[{"text":"four TODO\n"}]}}),
        json!({"jsonrpc":"2.0","id":103,"method":"textDocument/hover","params":position(1)}),
    ] {
        burst.extend(Peer::frame(&message));
    }
    peer.raw(&burst).await;

    let (slow, _) = peer.response(101).await;
    assert_eq!(slow["result"]["contents"]["value"], "slow answer");
    let (cancelled, _) = peer.response(102).await;
    assert_eq!(cancelled["error"]["code"], -32800, "{cancelled}");
    // Only the last of the three changes is diagnosed, and the hover behind them sees it.
    let (last, notes) = peer.response(103).await;
    assert_eq!(
        last["result"]["contents"]["value"],
        "**four** at 0:1 in `four TODO` (python)"
    );
    let published: Vec<&Value> = notes
        .iter()
        .filter(|n| n["method"] == "textDocument/publishDiagnostics")
        .collect();
    assert_eq!(published.len(), 1, "{notes:?}");
    assert_eq!(published[0]["params"]["version"], 4);

    assert!(
        handler_events(&state, id, "**fine**").await.is_empty(),
        "the cancelled hover was never put to the handler"
    );
    let diagnosed = handler_events(&state, id, "lsp_diagnostics").await;
    assert_eq!(
        diagnosed.len(),
        2,
        "the open and the last change: {diagnosed:?}"
    );
    assert!(diagnosed
        .iter()
        .all(|e| !e.contains("two TODO") && !e.contains("three TODO")));
    state.remove_server(id).await;
}

#[tokio::test]
async fn notifications_pushed_from_outside_and_disconnect() {
    let (state, id, addr) = start(handlers(), json!({"features": ["hover"]})).await;
    let mut peer = Peer::connect(addr).await;
    let connection = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(c) = state
                .get_server(id)
                .await
                .and_then(|s| s.connections.keys().next().copied())
            {
                break c.as_u32();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // The connection is listed when it is accepted; its handle a moment later.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !state.has_peer_handle(id, connection).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the connection never registered a peer handle");
    let send = |action: Value| state.send_to_peer(id, connection, action, Duration::from_secs(10));

    // Not before the editor has initialized.
    let early = send(json!({"type":"lsp_show_message","message":"too soon"}))
        .await
        .unwrap();
    assert!(
        matches!(early, ClientSendOutcome::Rejected { .. }),
        "{early:?}"
    );
    peer.initialize().await;
    peer.open(URI, TEXT).await;
    // A send from outside is handled ahead of the editor's messages still waiting, so it
    // could overtake the didOpen; a round trip makes sure the document is held first.
    peer.hover(0, 5).await;

    let sent = send(json!({"type":"lsp_show_message","level":"error","message":"build failed"}))
        .await
        .unwrap();
    assert!(matches!(sent, ClientSendOutcome::Sent { .. }), "{sent:?}");
    assert_eq!(
        peer.notification("window/showMessage").await,
        json!({"type":1,"message":"build failed"})
    );
    // Diagnostics for the open document carry its version and default to the end of line.
    let sent = send(json!({"type":"lsp_publish_diagnostics","uri":URI,"diagnostics":[{"line":0,"character":4,"severity":"hint","message":"from outside"}]}))
        .await
        .unwrap();
    assert!(matches!(sent, ClientSendOutcome::Sent { .. }), "{sent:?}");
    assert_eq!(
        peer.notification("textDocument/publishDiagnostics").await,
        json!({"uri":URI,"version":1,"diagnostics":[{"range":range(0,4,0,16),"severity":4,"message":"from outside","source":"netget-lsp"}]})
    );
    // Outside a request there is no document to default to, and a bad action is refused.
    for bad in [
        json!({"type":"lsp_publish_diagnostics","diagnostics":[]}),
        json!({"type":"lsp_publish_diagnostics","uri":URI,"diagnostics":[{"message":"no line"}]}),
        json!({"type":"lsp_hover_result","contents":"not a push"}),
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
    assert_eq!(peer.next().await, None, "the server hung up");
    state.remove_server(id).await;
}

/// Connect, initialize, and return the peer.
async fn ready(addr: SocketAddr) -> Peer {
    let mut peer = Peer::connect(addr).await;
    peer.initialize().await;
    peer
}

#[tokio::test]
async fn message_and_header_bounds() {
    let (state, id, addr) = start(handlers(), json!({"features": ["hover"]})).await;

    // A body one byte past the bound is refused from its header: the error is written and
    // the connection closed before any of the body is read.
    let mut peer = ready(addr).await;
    let over = netget::server::lsp::wire::MAX_MESSAGE_BYTES + 1;
    peer.raw(format!("Content-Length: {over}\r\n\r\n").as_bytes())
        .await;
    let refusal = peer.next().await.expect("an error before the close");
    assert_eq!(
        refusal["error"],
        json!({"code":-32600,"message":"message too large"})
    );
    assert_eq!(peer.next().await, None);

    // Exactly the bound is read: a document of spaces inside a valid notification.
    let mut peer = ready(addr).await;
    let envelope = json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///big","languageId":"x","version":1,"text":""}}}).to_string();
    let padding = netget::server::lsp::wire::MAX_MESSAGE_BYTES - envelope.len();
    let body = envelope.replace(
        "\"text\":\"\"",
        &format!("\"text\":\"{}\"", " ".repeat(padding)),
    );
    assert_eq!(body.len(), netget::server::lsp::wire::MAX_MESSAGE_BYTES);
    peer.raw(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes())
        .await;
    peer.raw(body.as_bytes()).await;
    assert_eq!(
        peer.call("shutdown", Value::Null).await["result"],
        Value::Null
    );

    // A header block that never ends is refused at 4096 bytes.
    let mut peer = ready(addr).await;
    peer.raw(format!("X-Padding: {}", "a".repeat(4096)).as_bytes())
        .await;
    let refusal = peer.next().await.expect("an error before the close");
    assert_eq!(refusal["error"]["message"], "malformed header");
    assert_eq!(peer.next().await, None);

    // So are a missing, a repeated and a non-decimal Content-Length.
    for header in [
        "Content-Type: application/vscode-jsonrpc\r\n\r\n",
        "Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
        "Content-Length: +2\r\n\r\n{}",
        "Content-Length: 99999999999999999999999\r\n\r\n",
    ] {
        let mut peer = ready(addr).await;
        peer.raw(header.as_bytes()).await;
        let refusal = peer.next().await.expect("an error before the close");
        assert_eq!(
            refusal["error"]["message"], "malformed header",
            "{header:?}"
        );
        assert_eq!(peer.next().await, None, "{header:?}");
    }

    // Headers are case-insensitive and Content-Type is accepted.
    let mut peer = ready(addr).await;
    let body = json!({"jsonrpc":"2.0","id":9,"method":"shutdown"}).to_string();
    peer.raw(
        format!(
            "content-type: application/vscode-jsonrpc; charset=utf-8\r\nCONTENT-LENGTH: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(peer.next().await.unwrap()["id"], 9);
    assert!(
        handler_events(&state, id, "lsp_").await.is_empty(),
        "no bound reached the handler"
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn document_cache_bounds_and_idle() {
    let (state, id, addr) = start(
        handlers(),
        json!({"features": ["hover"], "max_document_bytes": 64, "max_open_documents": 2, "idle_timeout_secs": 1}),
    )
    .await;
    let mut peer = ready(addr).await;
    let hover = |uri: &str| json!({"textDocument":{"uri":uri},"position":{"line":0,"character":1}});

    // A document at the bound is held; one byte over is not, and its events say so.
    let at_bound = format!("fits{}", " ".repeat(60));
    peer.open("file:///fits", &at_bound).await;
    peer.open("file:///over", &format!("{at_bound} ")).await;
    let held = peer.call("textDocument/hover", hover("file:///fits")).await;
    assert!(
        held["result"]["contents"]["value"]
            .as_str()
            .unwrap()
            .starts_with("**fits**"),
        "{held}"
    );
    assert_eq!(
        peer.call("textDocument/hover", hover("file:///over")).await["result"],
        Value::Null
    );
    let seen = handler_events(&state, id, "file:///over").await;
    assert!(
        seen.iter().any(|e| e.contains(r#""document_known":false"#)),
        "{seen:?}"
    );

    // A change that grows a held document past the bound drops it rather than keeping
    // stale text.
    peer.notify(
        "textDocument/didChange",
        json!({"textDocument":{"uri":"file:///fits","version":2},"contentChanges":[{"range":range(0,0,0,0),"text":"x"}]}),
    )
    .await;
    assert_eq!(
        peer.call("textDocument/hover", hover("file:///fits")).await["result"],
        Value::Null
    );

    // Two documents may be open; the third is not held until one is closed.
    peer.open("file:///a", "aaa").await;
    peer.open("file:///b", "bbb").await;
    peer.open("file:///c", "ccc").await;
    assert_eq!(
        peer.call("textDocument/hover", hover("file:///c")).await["result"],
        Value::Null
    );
    peer.notify(
        "textDocument/didClose",
        json!({"textDocument":{"uri":"file:///a"}}),
    )
    .await;
    peer.open("file:///c", "ccc").await;
    let held = peer.call("textDocument/hover", hover("file:///c")).await;
    assert!(
        held["result"]["contents"]["value"]
            .as_str()
            .unwrap()
            .starts_with("**ccc**"),
        "{held}"
    );

    // Silent for the idle time with nothing owed: the server closes the connection.
    let started = std::time::Instant::now();
    assert_eq!(peer.next().await, None, "an idle connection is closed");
    assert!(
        started.elapsed() >= Duration::from_millis(900)
            && started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn startup_parameters_are_checked() {
    for (params, needle) in [
        (
            json!({"features": ["hover", "telepathy"]}),
            "unknown feature",
        ),
        (json!({"idle_timeout_secs": 0}), "idle_timeout_secs"),
        (
            json!({"max_document_bytes": 99999999}),
            "max_document_bytes",
        ),
        (json!({"max_open_documents": 0}), "max_open_documents"),
        (
            json!({"completion_trigger_characters": ["ab"]}),
            "one character",
        ),
    ] {
        let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
        let (tx, _) = mpsc::unbounded_channel();
        let id = ServerForm {
            protocol: "lsp".into(),
            port: Some(0),
            host: Some("127.0.0.1".into()),
            instruction: Some(String::new()),
            startup_params: Some(params.clone()),
            ..Default::default()
        }
        .create(&state, tx)
        .await;
        let error = match id {
            Err(e) => e.to_string(),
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
