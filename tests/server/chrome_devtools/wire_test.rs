//! The DevTools endpoint over raw HTTP and WebSocket: the discovery endpoints, flatten-mode
//! sessions, the events of a navigation in the order and on the session clients expect,
//! execution contexts across a navigation, evaluation results, the document, methods sent
//! to the handler, the bounds, and the JSON errors a client gets when no handler answers.
use futures::{SinkExt, StreamExt};
use netget::cli::management::ServerForm;
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};
use tokio_tungstenite::{tungstenite::Message, MaybeTlsStream, WebSocketStream};

/// A browser as a script handler: any https page loads titled after its path, a page on
/// fail.test does not resolve, scripts about the title or 1 + 1 have answers, anything that
/// mentions boom throws, and Network.getCookies has one cookie.
pub const BROWSER_SCRIPT: &str = r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
if t=='cdp_navigate':
    u=e['url']
    if 'fail.test' in u: a={'type':'cdp_navigation_failed','error':'net::ERR_NAME_NOT_RESOLVED'}
    else: a={'type':'cdp_navigation','status':404 if u.endswith('/missing') else 200,'title':'Page '+u.rstrip('/').split('/')[-1],'resources':[{'url':u+'app.js','status':200,'type':'Script','mime_type':'text/javascript'}]}
elif t=='cdp_evaluate':
    x=e['expression']
    if 'boom' in x: a={'type':'cdp_exception','message':'Error: boom'}
    elif 'title' in x: a={'type':'cdp_evaluate_result','value':e['title']}
    elif x=='1 + 1': a={'type':'cdp_evaluate_result','value':2}
    elif x=='({a: [1, 2]})': a={'type':'cdp_evaluate_result','value':{'a':[1,2]}}
    elif 'undefined' in x: a={'type':'cdp_evaluate_result','undefined':True}
    elif x.startswith('(a, b) =>'): a={'type':'cdp_evaluate_result','value':e['arguments'][0]+e['arguments'][1]}
    else: a={'type':'cdp_evaluate_result','value':'['+e['world']+'] '+x}
elif t=='cdp_get_document': a={'type':'cdp_document','title':e['title'],'text':'Hello from '+e['url']}
elif t=='cdp_method':
    if e['method']=='Network.getCookies': a={'type':'cdp_result','result':{'cookies':[{'name':'sid','value':'1'}]}}
    else: a={'type':'cdp_error','message':"'"+e['method']+"' wasn't found"}
print(json.dumps({'actions':[a]}))"#;

pub fn handlers() -> Vec<Value> {
    vec![
        json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":BROWSER_SCRIPT}}),
    ]
}

pub async fn start(handlers: Vec<Value>, params: Value) -> (AppState, ServerId, SocketAddr) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    state
        .set_llm_client(netget::llm::OllamaClient::new("http://127.0.0.1:1"))
        .await;
    let (tx, _) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "chrome-devtools".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("Be a headless Chrome".into()),
        startup_params: Some(params),
        event_handlers: Some(handlers),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .expect("start the DevTools endpoint");
    let addr = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(a) = state.get_server(id).await.and_then(|s| s.local_addr) {
                break a;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the endpoint bound a port");
    (state, id, SocketAddr::from(([127, 0, 0, 1], addr.port())))
}

pub async fn server_events(state: &AppState, id: ServerId, kind: &str) -> Vec<Value> {
    state
        .list_access_logs_for(Some(AccessLogOwner::Server(id.as_u32())), None)
        .await
        .into_iter()
        // The log lists newest first; these helpers give arrival order.
        .rev()
        .filter(|entry| entry.event_type == kind)
        .map(|entry| entry.request)
        .collect()
}

/// One HTTP request on its own connection: the status line and the body.
pub async fn http(addr: SocketAddr, method: &str, path: &str) -> (String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut response))
        .await
        .expect("HTTP response deadline")
        .unwrap();
    let text = String::from_utf8(response).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.lines().next().unwrap().to_string(), body.to_string())
}

pub async fn version(addr: SocketAddr) -> Value {
    let (status, body) = http(addr, "GET", "/json/version").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    serde_json::from_str(&body).unwrap()
}

/// A DevTools client speaking JSON by hand.
pub struct Cdp {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next: u64,
    /// Events received while waiting for answers, in order.
    pub events: Vec<Value>,
}

impl Cdp {
    pub async fn connect(url: &str) -> Self {
        let (ws, _) = tokio_tungstenite::connect_async(url)
            .await
            .expect("WebSocket upgrade");
        Self {
            ws,
            next: 0,
            events: Vec::new(),
        }
    }

    pub async fn browser(addr: SocketAddr) -> Self {
        let url = version(addr).await["webSocketDebuggerUrl"]
            .as_str()
            .unwrap()
            .to_string();
        Self::connect(&url).await
    }

    pub async fn raw(&mut self, text: String) {
        self.ws.send(Message::Text(text)).await.unwrap();
    }

    pub async fn next(&mut self) -> Option<Value> {
        let message = tokio::time::timeout(Duration::from_secs(20), self.ws.next())
            .await
            .expect("DevTools message deadline")?;
        match message {
            Ok(Message::Text(text)) => Some(serde_json::from_str(&text).unwrap()),
            Ok(Message::Close(_)) | Err(_) => None,
            Ok(other) => panic!("unexpected frame {other:?}"),
        }
    }

    /// Send a method and return its whole reply, collecting events meanwhile.
    pub async fn call(&mut self, session: Option<&str>, method: &str, params: Value) -> Value {
        self.next += 1;
        let id = self.next;
        let mut message = json!({"id": id, "method": method, "params": params});
        if let Some(session) = session {
            message["sessionId"] = json!(session);
        }
        self.raw(message.to_string()).await;
        loop {
            let reply = self
                .next()
                .await
                .expect("the endpoint closed instead of answering");
            if reply["id"] == id {
                return reply;
            }
            assert!(reply.get("method").is_some(), "{reply}");
            self.events.push(reply);
        }
    }

    pub async fn result(&mut self, session: Option<&str>, method: &str, params: Value) -> Value {
        let reply = self.call(session, method, params).await;
        assert!(reply.get("error").is_none(), "{method}: {reply}");
        reply["result"].clone()
    }

    /// Read events until one named `method` arrives; return every event read.
    pub async fn until(&mut self, method: &str) -> Vec<Value> {
        let mut seen = std::mem::take(&mut self.events);
        while !seen.iter().any(|e| e["method"] == method) {
            seen.push(self.next().await.expect("the endpoint closed"));
        }
        seen
    }

    pub fn methods(events: &[Value]) -> Vec<String> {
        events
            .iter()
            .map(|e| e["method"].as_str().unwrap_or_default().to_string())
            .collect()
    }
}

#[tokio::test]
async fn discovery_endpoints() {
    let (state, id, addr) = start(handlers(), json!({"product":"Chrome/157.0.0.0"})).await;
    let version = version(addr).await;
    assert_eq!(version["Browser"], "Chrome/157.0.0.0");
    assert_eq!(version["Protocol-Version"], "1.3");
    let ws = version["webSocketDebuggerUrl"].as_str().unwrap();
    assert!(
        ws.starts_with(&format!("ws://{addr}/devtools/browser/")),
        "{ws}"
    );
    let (status, body) = http(addr, "GET", "/json/list").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    let list: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(
        (list[0]["type"].as_str(), list[0]["url"].as_str()),
        (Some("page"), Some("about:blank"))
    );
    let page = list[0]["id"].as_str().unwrap().to_string();
    assert_eq!(
        list[0]["webSocketDebuggerUrl"],
        format!("ws://{addr}/devtools/page/{page}")
    );
    assert_eq!(
        http(addr, "GET", "/json").await.1,
        body,
        "/json is /json/list"
    );
    // A new page, loaded through the handler; GET is refused as Chrome refuses it.
    assert_eq!(
        http(addr, "GET", "/json/new?https://a.test/").await.0,
        "HTTP/1.1 405 Method Not Allowed"
    );
    let (status, body) = http(addr, "PUT", "/json/new?https%3A%2F%2Fa.test%2Fhome").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    let created: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (created["url"].as_str(), created["title"].as_str()),
        (Some("https://a.test/home"), Some("Page home"))
    );
    assert_eq!(
        server_events(&state, id, "cdp_navigate").await[0]["url"],
        "https://a.test/home"
    );
    // A page that does not load is not created.
    assert_eq!(
        http(addr, "PUT", "/json/new?https://fail.test/").await.0,
        "HTTP/1.1 500 Internal Server Error"
    );
    let new = created["id"].as_str().unwrap();
    assert_eq!(
        http(addr, "GET", &format!("/json/activate/{new}")).await.0,
        "HTTP/1.1 200 OK"
    );
    assert_eq!(
        http(addr, "GET", &format!("/json/close/{new}")).await.0,
        "HTTP/1.1 200 OK"
    );
    assert_eq!(
        http(addr, "GET", &format!("/json/close/{new}")).await.0,
        "HTTP/1.1 404 Not Found"
    );
    let (status, body) = http(addr, "GET", "/json/protocol").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    let descriptor: Value = serde_json::from_str(&body).unwrap();
    let page = descriptor["domains"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["domain"] == "Page")
        .unwrap();
    assert!(page["commands"]
        .as_array()
        .unwrap()
        .contains(&json!({"name": "navigate"})));
    assert_eq!(
        http(addr, "GET", "/json/unknown").await.0,
        "HTTP/1.1 404 Not Found"
    );
    assert_eq!(
        http(addr, "GET", "/json/version/").await.0,
        "HTTP/1.1 200 OK",
        "Playwright's trailing slash"
    );
    // An upgrade to an id that is not there.
    assert!(
        tokio_tungstenite::connect_async(format!("ws://{addr}/devtools/page/{new}"))
            .await
            .is_err()
    );
    assert!(
        tokio_tungstenite::connect_async(format!("ws://{addr}/devtools/browser/nope"))
            .await
            .is_err()
    );
    state.remove_server(id).await;
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "stop releases the port"
    );
}

#[tokio::test]
async fn a_puppeteer_shaped_session_on_the_browser_endpoint() {
    let (state, id, addr) = start(handlers(), json!({})).await;
    let mut cdp = Cdp::browser(addr).await;
    let version = cdp.result(None, "Browser.getVersion", json!({})).await;
    assert_eq!(
        version["product"], "HeadlessChrome/131.0.6778.85",
        "the default"
    );
    assert_eq!(
        cdp.result(None, "Target.getBrowserContexts", json!({}))
            .await,
        json!({"browserContextIds": []})
    );
    cdp.result(
        None,
        "Target.setDiscoverTargets",
        json!({"discover": true, "filter": [{}]}),
    )
    .await;
    let created = cdp.until("Target.targetCreated").await;
    let page = created[0]["params"]["targetInfo"]["targetId"]
        .as_str()
        .unwrap()
        .to_string();
    // Non-flatten sessions are not offered.
    let refused = cdp
        .call(None, "Target.attachToTarget", json!({"targetId": page}))
        .await;
    assert_eq!(refused["error"]["code"], -32000);
    cdp.result(
        None,
        "Target.setAutoAttach",
        json!({"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true}),
    )
    .await;
    let attached = cdp.until("Target.attachedToTarget").await;
    let attached = attached
        .iter()
        .find(|e| e["method"] == "Target.attachedToTarget")
        .unwrap();
    assert_eq!(attached["params"]["waitingForDebugger"], true);
    assert!(
        attached.get("sessionId").is_none(),
        "announced on the browser session"
    );
    let session = attached["params"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    let s = Some(session.as_str());
    for method in [
        "Runtime.runIfWaitingForDebugger",
        "Network.enable",
        "Page.enable",
        "Log.enable",
        "Performance.enable",
        "Emulation.setDeviceMetricsOverride",
    ] {
        cdp.result(s, method, json!({})).await;
    }
    cdp.result(
        s,
        "Page.setLifecycleEventsEnabled",
        json!({"enabled": true}),
    )
    .await;
    let tree = cdp.result(s, "Page.getFrameTree", json!({})).await;
    assert_eq!(
        (
            tree["frameTree"]["frame"]["id"].as_str(),
            tree["frameTree"]["frame"]["url"].as_str()
        ),
        (Some(page.as_str()), Some("about:blank"))
    );
    cdp.result(s, "Runtime.enable", json!({})).await;
    let contexts = cdp.until("Runtime.executionContextCreated").await;
    let main = contexts
        .iter()
        .find(|e| e["method"] == "Runtime.executionContextCreated")
        .unwrap();
    assert_eq!(
        main["sessionId"],
        session.as_str(),
        "page events carry the session"
    );
    assert_eq!(
        main["params"]["context"]["auxData"],
        json!({"isDefault": true, "type": "default", "frameId": page})
    );
    cdp.result(
        s,
        "Page.addScriptToEvaluateOnNewDocument",
        json!({"source": "//", "worldName": "utility"}),
    )
    .await;
    let world = cdp
        .result(
            s,
            "Page.createIsolatedWorld",
            json!({"frameId": page, "worldName": "utility"}),
        )
        .await;
    let utility = world["executionContextId"].as_u64().unwrap();
    // The world is announced after the answer; take it before the navigation's events.
    let announced = cdp.until("Runtime.executionContextCreated").await;
    assert_eq!(
        announced.last().unwrap()["params"]["context"]["id"].as_u64(),
        Some(utility)
    );

    // A navigation: the answer, then the events, document request first.
    let navigated = cdp
        .result(
            s,
            "Page.navigate",
            json!({"url": "https://example.test/start"}),
        )
        .await;
    let loader = navigated["loaderId"].as_str().unwrap().to_string();
    assert_eq!(navigated["frameId"], page.as_str());
    let events = cdp.until("Page.frameStoppedLoading").await;
    let order = Cdp::methods(&events);
    let at = |name: &str| {
        order
            .iter()
            .position(|m| m == name)
            .unwrap_or_else(|| panic!("no {name}: {order:?}"))
    };
    assert!(at("Page.frameStartedLoading") < at("Network.requestWillBeSent"));
    assert!(at("Network.responseReceived") < at("Page.frameNavigated"));
    assert!(at("Runtime.executionContextsCleared") < at("Page.frameNavigated"));
    assert!(at("Page.frameNavigated") < at("Page.domContentEventFired"));
    assert!(at("Page.domContentEventFired") < at("Page.loadEventFired"));
    let document = events
        .iter()
        .find(|e| e["method"] == "Network.responseReceived")
        .unwrap();
    assert_eq!(
        document["params"]["requestId"],
        loader.as_str(),
        "the document's request id is the loader id"
    );
    assert_eq!(document["params"]["response"]["status"], 200);
    assert_eq!(document["params"]["type"], "Document");
    let script = events
        .iter()
        .filter(|e| e["method"] == "Network.responseReceived")
        .nth(1)
        .unwrap();
    assert_eq!(
        script["params"]["response"]["url"],
        "https://example.test/startapp.js"
    );
    let lifecycle: Vec<&str> = events
        .iter()
        .filter(|e| e["method"] == "Page.lifecycleEvent")
        .map(|e| e["params"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        lifecycle,
        [
            "init",
            "DOMContentLoaded",
            "load",
            "networkAlmostIdle",
            "networkIdle"
        ]
    );
    let new_contexts: Vec<&Value> = events
        .iter()
        .filter(|e| e["method"] == "Runtime.executionContextCreated")
        .collect();
    assert_eq!(
        new_contexts.len(),
        2,
        "the main world and the utility world, recreated"
    );
    let main = new_contexts[0]["params"]["context"]["id"].as_u64().unwrap();
    let utility_after = new_contexts[1]["params"]["context"]["id"].as_u64().unwrap();
    assert_ne!(utility, utility_after);
    assert_eq!(new_contexts[1]["params"]["context"]["name"], "utility");
    assert_eq!(
        events
            .iter()
            .find(|e| e["method"] == "Page.frameNavigated")
            .unwrap()["params"]["frame"]["url"],
        "https://example.test/start"
    );

    // Evaluation, by value and by reference, in each world, and a throw.
    let value = |r: &Value| r["result"].clone();
    assert_eq!(
        value(
            &cdp.result(
                s,
                "Runtime.evaluate",
                json!({"expression": "1 + 1", "returnByValue": true, "contextId": main})
            )
            .await
        ),
        json!({"type": "number", "value": 2, "description": "2"})
    );
    assert_eq!(value(&cdp.result(s, "Runtime.evaluate", json!({"expression": "document.title\n//# sourceURL=pptr:evaluate", "returnByValue": true})).await), json!({"type": "string", "value": "Page start"}));
    assert_eq!(
        value(
            &cdp.result(
                s,
                "Runtime.evaluate",
                json!({"expression": "({a: [1, 2]})", "returnByValue": true})
            )
            .await
        ),
        json!({"type": "object", "value": {"a": [1, 2]}})
    );
    let by_reference = value(
        &cdp.result(
            s,
            "Runtime.evaluate",
            json!({"expression": "({a: [1, 2]})"}),
        )
        .await,
    );
    assert_eq!(
        (
            by_reference["type"].as_str(),
            by_reference["className"].as_str()
        ),
        (Some("object"), Some("Object"))
    );
    assert!(by_reference["objectId"].as_str().is_some());
    assert_eq!(
        value(
            &cdp.result(
                s,
                "Runtime.evaluate",
                json!({"expression": "void undefined"})
            )
            .await
        ),
        json!({"type": "undefined"})
    );
    let in_world = cdp.result(s, "Runtime.callFunctionOn", json!({"functionDeclaration": "() => location.href", "executionContextId": utility_after, "returnByValue": true})).await;
    assert_eq!(value(&in_world)["value"], "[utility] () => location.href");
    let added = cdp.result(s, "Runtime.callFunctionOn", json!({"functionDeclaration": "(a, b) => a + b", "executionContextId": main, "arguments": [{"value": 40}, {"value": 2}], "returnByValue": true})).await;
    assert_eq!(value(&added)["value"], 42);
    let thrown = cdp
        .result(s, "Runtime.evaluate", json!({"expression": "boom()"}))
        .await;
    assert_eq!(
        thrown["exceptionDetails"]["exception"]["description"],
        "Error: boom"
    );
    let stale = cdp
        .call(
            s,
            "Runtime.evaluate",
            json!({"expression": "1 + 1", "contextId": utility}),
        )
        .await;
    assert_eq!(
        stale["error"]["message"],
        "Cannot find context with specified id"
    );
    let evaluations = server_events(&state, id, "cdp_evaluate").await;
    assert_eq!(
        evaluations[1]["expression"], "document.title",
        "the sourceURL line is not shown"
    );
    assert_eq!(evaluations[1]["world"], "main");
    assert_eq!(evaluations[6]["arguments"], json!([40, 2]));

    // The document, a method for the handler, and one it refuses.
    let document = cdp.result(s, "DOM.getDocument", json!({"depth": -1})).await;
    let html = &document["root"]["children"][0];
    assert_eq!(html["nodeName"], "HTML");
    assert_eq!(
        html["children"][0]["children"][0]["children"][0]["nodeValue"],
        "Page start"
    );
    assert_eq!(
        html["children"][1]["children"][0]["nodeValue"],
        "Hello from https://example.test/start"
    );
    assert_eq!(
        cdp.result(s, "Network.getCookies", json!({})).await,
        json!({"cookies": [{"name": "sid", "value": "1"}]})
    );
    let refused = cdp.call(s, "Page.captureScreenshot", json!({})).await;
    assert_eq!(
        refused["error"],
        json!({"code": -32601, "message": "'Page.captureScreenshot' wasn't found"})
    );
    assert_eq!(refused["sessionId"], session.as_str());
    let methods = server_events(&state, id, "cdp_method").await;
    assert_eq!(
        methods
            .iter()
            .map(|m| m["method"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["Network.getCookies", "Page.captureScreenshot"]
    );

    // A failed load: errorText in the answer, loadingFailed, no load events.
    let failed = cdp
        .result(s, "Page.navigate", json!({"url": "https://fail.test/"}))
        .await;
    assert_eq!(failed["errorText"], "net::ERR_NAME_NOT_RESOLVED");
    let events = cdp.until("Page.frameStoppedLoading").await;
    assert!(Cdp::methods(&events).contains(&"Network.loadingFailed".to_string()));
    assert!(!Cdp::methods(&events).contains(&"Page.loadEventFired".to_string()));
    let info = cdp
        .result(None, "Target.getTargetInfo", json!({"targetId": page}))
        .await;
    assert_eq!(
        info["targetInfo"]["url"], "https://example.test/start",
        "a failed load leaves the page where it was"
    );

    // A second page, then closing it detaches its session.
    let second = cdp
        .result(None, "Target.createTarget", json!({"url": "about:blank"}))
        .await["targetId"]
        .as_str()
        .unwrap()
        .to_string();
    let attached = cdp.until("Target.attachedToTarget").await;
    let second_session = attached
        .iter()
        .rev()
        .find(|e| e["method"] == "Target.attachedToTarget")
        .unwrap()["params"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        cdp.result(None, "Target.closeTarget", json!({"targetId": second}))
            .await,
        json!({"success": true})
    );
    let gone = cdp.until("Target.targetDestroyed").await;
    assert!(gone
        .iter()
        .any(|e| e["method"] == "Target.detachedFromTarget"
            && e["params"]["sessionId"] == second_session.as_str()));
    let orphan = cdp
        .call(Some(&second_session), "Page.enable", json!({}))
        .await;
    assert_eq!(
        orphan["error"],
        json!({"code": -32001, "message": "Session with given id not found."})
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn a_page_endpoint_without_sessions() {
    // chrome-remote-interface's default: connect to the page itself, no sessionId at all.
    let (state, id, addr) = start(handlers(), json!({})).await;
    let list: Value = serde_json::from_str(&http(addr, "GET", "/json/list").await.1).unwrap();
    let mut cdp = Cdp::connect(list[0]["webSocketDebuggerUrl"].as_str().unwrap()).await;
    cdp.result(None, "Page.enable", json!({})).await;
    cdp.result(
        None,
        "Page.navigate",
        json!({"url": "https://example.test/missing"}),
    )
    .await;
    let events = cdp.until("Page.loadEventFired").await;
    assert!(
        events.iter().all(|e| e.get("sessionId").is_none()),
        "{events:?}"
    );
    assert!(
        !Cdp::methods(&events)
            .iter()
            .any(|m| m.starts_with("Network.")),
        "Network was never enabled"
    );
    let title = cdp
        .result(
            None,
            "Runtime.evaluate",
            json!({"expression": "document.title", "returnByValue": true}),
        )
        .await;
    assert_eq!(title["result"]["value"], "Page missing");
    state.remove_server(id).await;
}

#[tokio::test]
async fn malformed_messages_and_bounds() {
    let (state, id, addr) = start(handlers(), json!({"idle_timeout_secs": 2})).await;
    let mut cdp = Cdp::browser(addr).await;
    cdp.raw("not json".into()).await;
    assert_eq!(
        cdp.next().await.unwrap(),
        json!({"error": {"code": -32700, "message": "Message must be a valid JSON"}})
    );
    // A depth bomb is a parse error, not a crash: serde stops at 128 levels.
    cdp.raw(format!(
        "{{\"id\":1,\"method\":\"Browser.getVersion\",\"params\":{{\"a\":{}1{}}}}}",
        "[".repeat(100_000),
        "]".repeat(100_000)
    ))
    .await;
    assert_eq!(cdp.next().await.unwrap()["error"]["code"], -32700);
    cdp.raw(json!({"method": "Browser.getVersion"}).to_string())
        .await;
    assert_eq!(cdp.next().await.unwrap()["error"]["code"], -32600);
    cdp.raw(json!({"id": 2, "method": "Page.enable", "sessionId": "nope"}).to_string())
        .await;
    assert_eq!(
        cdp.next().await.unwrap(),
        json!({"id": 2, "sessionId": "nope", "error": {"code": -32001, "message": "Session with given id not found."}})
    );
    cdp.raw(json!({"id": 3, "method": "Browser.getVersion", "params": [1]}).to_string())
        .await;
    assert_eq!(cdp.next().await.unwrap()["error"]["code"], -32602);
    // Still serving after all of that.
    assert_eq!(
        cdp.result(None, "Browser.getVersion", json!({})).await["protocolVersion"],
        "1.3"
    );

    // Sixteen pages at most, and thirty-two sessions per connection.
    for _ in 1..16 {
        cdp.result(None, "Target.createTarget", json!({"url": "about:blank"}))
            .await;
    }
    assert_eq!(
        cdp.call(None, "Target.createTarget", json!({"url": "about:blank"}))
            .await["error"]["message"],
        "Failed to open a new tab"
    );
    let page = cdp.result(None, "Target.getTargets", json!({})).await["targetInfos"][0]["targetId"]
        .as_str()
        .unwrap()
        .to_string();
    for _ in 0..32 {
        cdp.result(
            None,
            "Target.attachToTarget",
            json!({"targetId": page, "flatten": true}),
        )
        .await;
    }
    assert_eq!(
        cdp.call(
            None,
            "Target.attachToTarget",
            json!({"targetId": page, "flatten": true})
        )
        .await["error"]["message"],
        "Too many sessions"
    );

    // A message of exactly 1 MiB is read; one byte more closes the connection.
    let pad = |size: usize| {
        let shell =
            json!({"id": 9, "method": "Browser.getVersion", "params": {"pad": ""}}).to_string();
        json!({"id": 9, "method": "Browser.getVersion", "params": {"pad": "x".repeat(size - shell.len())}}).to_string()
    };
    cdp.raw(pad(1024 * 1024)).await;
    assert_eq!(cdp.next().await.unwrap()["id"], 9);
    cdp.raw(pad(1024 * 1024 + 1)).await;
    assert_eq!(cdp.next().await, None);
    // A binary frame closes the connection, as Chrome closes it.
    let mut binary = Cdp::browser(addr).await;
    binary
        .ws
        .send(Message::Binary(vec![1, 2, 3]))
        .await
        .unwrap();
    assert_eq!(binary.next().await, None);
    // An HTTP head past 16 KiB is refused before it ends.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(format!("GET /json/version HTTP/1.1\r\nX: {}", "a".repeat(17 * 1024)).as_bytes())
        .await
        .unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut rest))
        .await
        .expect("closed");
    assert!(rest.is_empty(), "nothing is answered to an oversized head");
    // A silent client is dropped at the idle deadline (2 s here).
    let started = std::time::Instant::now();
    let mut idle = Cdp::browser(addr).await;
    assert_eq!(idle.next().await, None);
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(1500) && waited < Duration::from_secs(15),
        "closed after {waited:?}"
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn methods_no_handler_answers_get_a_json_error() {
    let (state, id, addr) = start(vec![], json!({})).await;
    let mut cdp = Cdp::browser(addr).await;
    // What Rust owns still works.
    let page = cdp.result(None, "Target.getTargets", json!({})).await["targetInfos"][0]["targetId"]
        .as_str()
        .unwrap()
        .to_string();
    let session = cdp
        .result(
            None,
            "Target.attachToTarget",
            json!({"targetId": page, "flatten": true}),
        )
        .await["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    let s = Some(session.as_str());
    cdp.result(s, "Page.enable", json!({})).await;
    let failure = json!({"code": -32000, "message": "request could not be processed"});
    for (method, params) in [
        ("Page.navigate", json!({"url": "https://example.test/"})),
        ("Runtime.evaluate", json!({"expression": "1"})),
        ("DOM.getDocument", json!({})),
        ("Network.getCookies", json!({})),
    ] {
        let reply = cdp.call(s, method, params).await;
        assert_eq!(reply["error"], failure, "{method}");
    }
    assert_eq!(
        cdp.call(None, "SystemInfo.getInfo", json!({})).await["error"],
        failure
    );
    // A page that does not load stays where it was, and raises no load events.
    assert!(!Cdp::methods(&cdp.events).contains(&"Page.frameNavigated".to_string()));
    let (status, _) = http(addr, "PUT", "/json/new?https://example.test/").await;
    assert_eq!(status, "HTTP/1.1 500 Internal Server Error");
    state.remove_server(id).await;

    // Answers that cannot be sent are refused the same way, never repaired.
    for (handler, method, params) in [
        (
            json!({"type":"cdp_navigation","status":99}),
            "Page.navigate",
            json!({"url": "https://example.test/"}),
        ),
        (
            json!({"type":"cdp_navigation_failed","error":"timeout"}),
            "Page.navigate",
            json!({"url": "https://example.test/"}),
        ),
        (
            json!({"type":"cdp_result","result":[1]}),
            "Network.getCookies",
            json!({}),
        ),
        (
            json!({"type":"cdp_emit","method":"bad event","params":{}}),
            "Network.getCookies",
            json!({}),
        ),
    ] {
        let rule = json!({"event_pattern":"*","handler":{"type":"static","actions":[handler]}});
        let (state, id, addr) = start(vec![rule], json!({})).await;
        let list: Value = serde_json::from_str(&http(addr, "GET", "/json/list").await.1).unwrap();
        let mut cdp = Cdp::connect(list[0]["webSocketDebuggerUrl"].as_str().unwrap()).await;
        assert_eq!(
            cdp.call(None, method, params).await["error"],
            failure,
            "{method}"
        );
        state.remove_server(id).await;
    }
}
