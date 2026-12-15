//! The Icecast server over raw sockets: source auth and acceptance (PUT with Expect and legacy
//! SOURCE), the relay to listeners with ICY metadata interleaved every 16000 bytes, title
//! updates through /admin/metadata, a stream the handler supplies, refusals, the status page,
//! every bound on both sides, the source timeout, and the failure category when no handler
//! answers.
use base64::Engine;
use netget::cli::management::ServerForm;
use netget::server::icecast::http::{IcyReader, METAINT};
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::mpsc,
};

/// The handler: sources are accepted with the title "Studio", except on /private; a live
/// mount is relayed; /canned gets a supplied stream; anything else is 404.
pub const STATION: &str = r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
if t=='icecast_source':
    a=[{'type':'icecast_reject_source','status':403,'reason':'Mount reserved'}] if e['mount']=='/private' else [{'type':'icecast_accept_source','title':'Studio'}]
elif e['live']: a=[{'type':'icecast_relay'}]
elif e['mount']=='/canned': a=[{'type':'icecast_stream','data':'hello listener','encoding':'utf8','content_type':'text/plain','name':'Canned','title':'Canned title'}]
else: a=[{'type':'icecast_reject','status':404,'reason':'Not Found'}]
print(json.dumps({'actions':a}))"#;

pub fn handlers() -> Vec<Value> {
    vec![
        json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":STATION}}),
    ]
}

pub async fn try_start(
    handlers: Vec<Value>,
    params: Value,
) -> Result<(AppState, ServerId, SocketAddr), String> {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    state
        .set_llm_client(netget::llm::OllamaClient::new("http://127.0.0.1:1"))
        .await;
    let (tx, _) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "icecast".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("Be a radio station".into()),
        startup_params: Some(params),
        event_handlers: Some(handlers),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .map_err(|e| format!("{e:#}"))?;
    let addr = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match state.get_server(id).await {
                Some(server) if server.local_addr.is_some() => {
                    break Ok(server.local_addr.unwrap())
                }
                Some(server) if format!("{:?}", server.status).contains("Error") => {
                    break Err(format!("{:?}", server.status))
                }
                _ => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .map_err(|_| "the server never bound a port".to_string())??;
    Ok((state, id, SocketAddr::from(([127, 0, 0, 1], addr.port()))))
}

pub async fn start(handlers: Vec<Value>, params: Value) -> (AppState, ServerId, SocketAddr) {
    try_start(handlers, params)
        .await
        .expect("start the Icecast server")
}

pub async fn events(state: &AppState, id: ServerId, kind: &str) -> Vec<Value> {
    state
        .list_access_logs_for(Some(AccessLogOwner::Server(id.as_u32())), None)
        .await
        .into_iter()
        .rev()
        .filter(|entry| entry.event_type == kind)
        .map(|entry| entry.request)
        .collect()
}

pub fn basic(user: &str, password: &str) -> String {
    format!(
        "Authorization: Basic {}\r\n",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

/// One connection: send a head, read the response head.
pub struct Conn {
    pub reader: BufReader<TcpStream>,
}

impl Conn {
    pub async fn open(addr: SocketAddr, head: &str) -> Self {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(head.as_bytes()).await.unwrap();
        Self {
            reader: BufReader::new(stream),
        }
    }

    /// The status line and the header lines up to the blank line.
    pub async fn head(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            let n = tokio::time::timeout(Duration::from_secs(20), self.reader.read_line(&mut line))
                .await
                .expect("a response head")
                .unwrap();
            let line = line.trim_end().to_string();
            if n == 0 || line.is_empty() {
                return lines;
            }
            lines.push(line);
        }
    }

    pub async fn send(&mut self, bytes: &[u8]) {
        self.reader.get_mut().write_all(bytes).await.unwrap();
    }

    pub async fn rest(&mut self) -> Vec<u8> {
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(20), self.reader.read_to_end(&mut rest))
            .await
            .expect("the connection ended")
            .unwrap();
        rest
    }

    pub async fn exactly(&mut self, n: usize) -> Vec<u8> {
        let mut buf = vec![0; n];
        tokio::time::timeout(Duration::from_secs(20), self.reader.read_exact(&mut buf))
            .await
            .expect("stream bytes")
            .unwrap();
        buf
    }
}

/// A source that has been accepted on `mount`.
pub async fn source(addr: SocketAddr, mount: &str) -> Conn {
    let mut conn = Conn::open(
        addr,
        &format!(
            "PUT {mount} HTTP/1.1\r\nHost: x\r\n{}Content-Type: audio/mpeg\r\nIce-Name: Test FM\r\nIce-Genre: Jazz\r\nExpect: 100-continue\r\n\r\n",
            basic("source", "hackme")
        ),
    )
    .await;
    assert_eq!(conn.head().await, ["HTTP/1.1 100 Continue"]);
    assert_eq!(conn.head().await[0], "HTTP/1.0 200 OK");
    conn
}

pub async fn get(addr: SocketAddr, target: &str, extra: &str) -> (Vec<String>, Vec<u8>) {
    let mut conn = Conn::open(addr, &format!("GET {target} HTTP/1.0\r\n{extra}\r\n")).await;
    let head = conn.head().await;
    let body = conn.rest().await;
    (head, body)
}

async fn status(addr: SocketAddr) -> Value {
    let (_, body) = get(addr, "/status-json.xsl", "").await;
    serde_json::from_slice(&body).unwrap()
}

/// Wait until the status page says `mount` has `listeners`.
async fn wait_listeners(addr: SocketAddr, listeners: u64) {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if status(addr).await["icestats"]["source"]["listeners"] == listeners {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("listener count");
}

#[tokio::test]
async fn a_source_is_relayed_with_icy_metadata() {
    let (state, id, addr) = start(handlers(), json!({"source_password": "hackme"})).await;
    let mut src = source(addr, "/live.mp3").await;
    let mut listener = Conn::open(addr, "GET /live.mp3 HTTP/1.0\r\nIcy-MetaData: 1\r\n\r\n").await;
    let head = listener.head().await;
    assert_eq!(head[0], "HTTP/1.0 200 OK");
    for header in [
        "Content-Type: audio/mpeg",
        "icy-name: Test FM",
        "icy-genre: Jazz",
        "icy-metaint: 16000",
    ] {
        assert!(
            head.iter().any(|h| h == header),
            "{header} missing from {head:?}"
        );
    }
    wait_listeners(addr, 1).await;
    // 20000 bytes of audio: 16000, a metadata block, then 4000 more.
    let audio: Vec<u8> = (0..20000u32).map(|i| (i % 251) as u8).collect();
    src.send(&audio).await;
    let first = listener.exactly(METAINT).await;
    assert_eq!(first, audio[..METAINT]);
    let length = listener.exactly(1).await[0] as usize * 16;
    let block = listener.exactly(length).await;
    assert!(String::from_utf8_lossy(&block).starts_with("StreamTitle='Studio';"));
    assert_eq!(listener.exactly(4000).await, audio[METAINT..]);
    // A metadata update, then the next block carries the new title.
    let (head, body) = get(
        addr,
        "/admin/metadata?mode=updinfo&mount=/live.mp3&song=Miles+Davis+-+So%20What",
        &basic("admin", "hackme"),
    )
    .await;
    assert_eq!(head[0], "HTTP/1.0 200 OK");
    assert!(String::from_utf8_lossy(&body).contains("<return>1</return>"));
    src.send(&audio[..12000]).await;
    let mut reader = IcyReader::new(Some(METAINT)).unwrap();
    reader.feed(&vec![0; 4000]);
    let rest = listener.exactly(12000 + 1 + 48).await;
    let (bytes, titles) = reader.feed(&rest);
    assert_eq!(bytes, 12000);
    assert_eq!(titles, ["Miles Davis - So What"]);
    // The status page reports the mount, its title and its listener.
    let stats = status(addr).await;
    let mount = &stats["icestats"]["source"];
    assert_eq!(mount["title"], "Miles Davis - So What");
    assert_eq!(mount["server_name"], "Test FM");
    assert_eq!(mount["listeners"], 1);
    // The source leaves: the listener's stream ends and the mount is gone.
    drop(src);
    listener.rest().await;
    assert!(status(addr).await["icestats"].get("source").is_none());
    let sources = events(&state, id, "icecast_source").await;
    assert_eq!(sources[0]["mount"], "/live.mp3");
    assert_eq!(sources[0]["method"], "PUT");
    assert_eq!(sources[0]["ice"]["genre"], "Jazz");
    assert_eq!(sources[0]["username"], "source");
    assert!(
        !serde_json::to_string(&sources).unwrap().contains("hackme"),
        "the password reached an event"
    );
}

/// Wait until the server has read `bytes` from some connection (the source's).
async fn wait_received(state: &AppState, id: ServerId, bytes: u64) {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let read = state
                .get_server(id)
                .await
                .map(|s| {
                    s.connections
                        .values()
                        .map(|c| c.bytes_received)
                        .max()
                        .unwrap_or(0)
                })
                .unwrap_or(0);
            if read >= bytes {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the source's bytes were read");
}

/// A listener that joins late gets the last `BURST` bytes first, then the live stream; one
/// that joins before the source has sent `BURST` gets everything from the start.
#[tokio::test]
async fn a_late_listener_gets_the_burst_then_the_live_stream() {
    use netget::server::icecast::BURST;
    let (state, id, addr) = start(handlers(), json!({"source_password": "hackme"})).await;
    let mut src = source(addr, "/live.mp3").await;
    let early: Vec<u8> = (0..BURST as u32 - 1).map(|i| (i % 253) as u8).collect();
    src.send(&early).await;
    wait_received(&state, id, early.len() as u64).await;
    let mut first = Conn::open(addr, "GET /live.mp3 HTTP/1.0\r\n\r\n").await;
    assert_eq!(first.head().await[0], "HTTP/1.0 200 OK");
    assert_eq!(
        first.exactly(early.len()).await,
        early,
        "the whole stream so far"
    );
    let more: Vec<u8> = (0..40000u32).map(|i| (i % 241) as u8).collect();
    src.send(&more).await;
    assert_eq!(first.exactly(more.len()).await, more);
    wait_received(&state, id, (early.len() + more.len()) as u64).await;
    let mut late = Conn::open(addr, "GET /live.mp3 HTTP/1.0\r\n\r\n").await;
    assert_eq!(late.head().await[0], "HTTP/1.0 200 OK");
    let stream: Vec<u8> = early.iter().chain(&more).copied().collect();
    assert_eq!(
        late.exactly(BURST).await,
        stream[stream.len() - BURST..],
        "the last BURST bytes"
    );
    src.send(b"live").await;
    assert_eq!(late.exactly(4).await, b"live");
}

/// An Ogg stream's header pages (granule 0) are kept for listeners that join after the burst
/// has moved past them; headers over the bound are not kept.
#[test]
fn ogg_header_pages_are_collected_within_their_bound() {
    use netget::server::icecast::http::{OggHeaders, MAX_OGG_HEADERS};
    fn page(granule: u64, body: usize) -> Vec<u8> {
        let mut p = b"OggS\0\0".to_vec();
        p.extend_from_slice(&granule.to_le_bytes());
        p.extend_from_slice(&[0; 12]);
        let lacing: Vec<u8> = (0..body.div_ceil(255).max(1))
            .map(|i| (body - i * 255).min(255) as u8)
            .collect();
        p.push(lacing.len() as u8);
        p.extend_from_slice(&lacing);
        p.extend(vec![7; body]);
        p
    }
    let headers: Vec<u8> = [page(0, 19), page(0, 300)].concat();
    let stream: Vec<u8> = [headers.clone(), page(960, 100)].concat();
    let mut collector = OggHeaders::default();
    // Fed in small pieces, the pages are found across chunk boundaries.
    let found: Vec<Vec<u8>> = stream.chunks(7).filter_map(|c| collector.feed(c)).collect();
    assert_eq!(found, [headers]);
    // Header pages up to the bound are kept; past it, none are.
    let big = |total: usize| {
        let mut pages = Vec::new();
        while pages.len() + 27 + 255 + 65025 <= total {
            pages.extend(page(0, 65025));
        }
        let rest = total - pages.len();
        let body = rest - 27 - (rest - 27).div_ceil(256);
        pages.extend(page(0, body));
        assert_eq!(pages.len(), total);
        pages
    };
    for (size, kept) in [(MAX_OGG_HEADERS, true), (MAX_OGG_HEADERS + 1, false)] {
        let stream = [big(size), page(960, 10)].concat();
        let mut collector = OggHeaders::default();
        let found = stream.chunks(4096).find_map(|c| collector.feed(c));
        assert_eq!(found.is_some(), kept, "{size} bytes of headers");
    }
}

#[tokio::test]
async fn sources_are_authenticated_and_mounts_are_exclusive() {
    let (state, id, addr) = start(handlers(), json!({"source_password": "hackme"})).await;
    for auth in [
        String::new(),
        basic("source", "wrong"),
        basic("source", "hackm"),
    ] {
        let mut conn = Conn::open(
            addr,
            &format!("SOURCE /live ICE/1.0\r\n{auth}Content-Type: audio/mpeg\r\n\r\n"),
        )
        .await;
        let head = conn.head().await;
        assert_eq!(head[0], "HTTP/1.0 401 Authentication Required", "{auth}");
        assert!(head
            .iter()
            .any(|h| h.starts_with("WWW-Authenticate: Basic")));
    }
    // Refused before the handler is asked.
    assert!(events(&state, id, "icecast_source").await.is_empty());
    // Legacy SOURCE with the right password is accepted; a second source on the mount is not.
    let mut first = Conn::open(
        addr,
        &format!(
            "SOURCE /live ICE/1.0\r\n{}Content-Type: audio/ogg\r\n\r\n",
            basic("source", "hackme")
        ),
    )
    .await;
    assert_eq!(
        first.head().await,
        ["HTTP/1.0 200 OK", "Server: Icecast 2.4.4 (netget)"]
    );
    let mut second = Conn::open(
        addr,
        &format!("SOURCE /live ICE/1.0\r\n{}\r\n", basic("source", "hackme")),
    )
    .await;
    assert_eq!(second.head().await[0], "HTTP/1.0 403 Mountpoint in use");
    // The handler refuses /private with its own status.
    let mut private = Conn::open(
        addr,
        &format!("PUT /private HTTP/1.1\r\n{}\r\n", basic("source", "hackme")),
    )
    .await;
    assert_eq!(private.head().await[0], "HTTP/1.0 403 Mount reserved");
    // Metadata updates need the password too, and a live mount.
    let (head, _) = get(addr, "/admin/metadata?mode=updinfo&mount=/live&song=x", "").await;
    assert_eq!(head[0], "HTTP/1.0 401 Authentication Required");
    let (head, _) = get(
        addr,
        "/admin/metadata?mode=updinfo&mount=/nothing&song=x",
        &basic("admin", "hackme"),
    )
    .await;
    assert_eq!(head[0], "HTTP/1.0 400 Source does not exist");
    drop(first);
}

#[tokio::test]
async fn listeners_get_a_supplied_stream_or_a_refusal() {
    let (_state, _id, addr) = start(handlers(), json!({})).await;
    let (head, body) = get(addr, "/canned", "Icy-MetaData: 1\r\n").await;
    assert_eq!(head[0], "HTTP/1.0 200 OK");
    assert!(head.contains(&"Content-Type: text/plain".to_string()));
    assert!(head.contains(&"icy-name: Canned".to_string()));
    // Fewer bytes than one interval: no metadata block falls inside.
    assert_eq!(body, b"hello listener");
    let (head, body) = get(addr, "/canned", "").await;
    assert!(!head.iter().any(|h| h.starts_with("icy-metaint")));
    assert_eq!(body, b"hello listener");
    let (head, _) = get(addr, "/nothing.mp3", "").await;
    assert_eq!(head[0], "HTTP/1.0 404 Not Found");
    let (head, _) = get(addr, "/../etc", "").await;
    assert_eq!(head[0], "HTTP/1.0 404 Not Found");
    let mut conn = Conn::open(addr, "DELETE /live HTTP/1.0\r\n\r\n").await;
    assert_eq!(conn.head().await[0], "HTTP/1.0 405 Method Not Allowed");
    // Without source_password no source can authenticate.
    let mut conn = Conn::open(
        addr,
        &format!("PUT /live HTTP/1.1\r\n{}\r\n", basic("source", "")),
    )
    .await;
    let head = conn.head().await;
    assert_eq!(
        head[0], "HTTP/1.0 200 OK",
        "no password configured: the handler decides"
    );
}

#[tokio::test]
async fn head_and_listener_bounds() {
    let (_state, _id, addr) = start(
        handlers(),
        json!({"source_password": "hackme", "max_listeners": 1}),
    )
    .await;
    // A head of exactly 16 KiB is read; one byte more is refused.
    let head_of = |size: usize| {
        let fixed = "GET /status-json.xsl HTTP/1.0\r\nX-Pad: \r\n\r\n".len();
        format!(
            "GET /status-json.xsl HTTP/1.0\r\nX-Pad: {}\r\n\r\n",
            "p".repeat(size - fixed)
        )
    };
    assert_eq!(head_of(16384).len(), 16384);
    let mut conn = Conn::open(addr, &head_of(16384)).await;
    assert_eq!(conn.head().await[0], "HTTP/1.0 200 OK");
    let mut conn = Conn::open(addr, &head_of(16385)).await;
    assert_eq!(conn.head().await[0], "HTTP/1.0 400 Bad Request");
    // 64 header lines are read; 65 are refused.
    let headers = |n: usize| {
        format!(
            "GET /status-json.xsl HTTP/1.0\r\n{}\r\n",
            "X-A: b\r\n".repeat(n)
        )
    };
    let mut conn = Conn::open(addr, &headers(64)).await;
    assert_eq!(conn.head().await[0], "HTTP/1.0 200 OK");
    let mut conn = Conn::open(addr, &headers(65)).await;
    assert_eq!(conn.head().await[0], "HTTP/1.0 400 Bad Request");
    // max_listeners 1: the first listener is relayed, the second refused.
    let _src = source(addr, "/live").await;
    let mut one = Conn::open(addr, "GET /live HTTP/1.0\r\n\r\n").await;
    assert_eq!(one.head().await[0], "HTTP/1.0 200 OK");
    wait_listeners(addr, 1).await;
    let (head, _) = get(addr, "/live", "").await;
    assert_eq!(head[0], "HTTP/1.0 403 Too many listeners");
    drop(one);
    wait_listeners(addr, 0).await;
    let mut again = Conn::open(addr, "GET /live HTTP/1.0\r\n\r\n").await;
    assert_eq!(again.head().await[0], "HTTP/1.0 200 OK");
}

#[tokio::test]
async fn a_silent_source_is_dropped_after_its_timeout() {
    let (_state, _id, addr) = start(
        handlers(),
        json!({"source_password": "hackme", "source_timeout_secs": 1}),
    )
    .await;
    let mut src = source(addr, "/live").await;
    let mut listener = Conn::open(addr, "GET /live HTTP/1.0\r\n\r\n").await;
    assert_eq!(listener.head().await[0], "HTTP/1.0 200 OK");
    let started = std::time::Instant::now();
    // Sending keeps it alive past the timeout.
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        src.send(b"tick").await;
    }
    assert_eq!(listener.exactly(12).await, b"tick".repeat(3));
    // Then silence: the source is dropped and the listener's stream ends.
    listener.rest().await;
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(2400) && waited < Duration::from_secs(6),
        "dropped after {waited:?}"
    );
    assert_eq!(src.rest().await, b"");
}

#[tokio::test]
async fn no_usable_answer_is_a_category() {
    let (_state, _id, addr) = start(vec![], json!({"source_password": "hackme"})).await;
    let mut conn = Conn::open(addr, "GET /live HTTP/1.0\r\n\r\n").await;
    let head = conn.head().await;
    let body = conn.rest().await;
    assert_eq!(head[0], "HTTP/1.0 500 Internal Server Error");
    let body = String::from_utf8_lossy(&body);
    assert!(
        !body.contains("127.0.0.1") && !body.contains("rror:"),
        "{body}"
    );
    let mut conn = Conn::open(
        addr,
        &format!("PUT /live HTTP/1.1\r\n{}\r\n", basic("source", "hackme")),
    )
    .await;
    assert_eq!(conn.head().await[0], "HTTP/1.0 500 Internal Server Error");
    // A handler that answers a listener with nothing, or relays a mount that is not live.
    let (_state, _id, addr) = start(
        vec![json!({"event_pattern":"icecast_listener","handler":{"type":"script","language":"python","code":"import json,sys\ni=json.load(sys.stdin)\na=[] if i['event']['mount']=='/silent' else [{'type':'icecast_relay'}]\nprint(json.dumps({'actions':a}))"}})],
        json!({}),
    )
    .await;
    let (head, _) = get(addr, "/silent", "").await;
    assert_eq!(head[0], "HTTP/1.0 500 Internal Server Error");
    let (head, _) = get(addr, "/offline", "").await;
    assert_eq!(head[0], "HTTP/1.0 404 Not Found");
}

#[tokio::test]
async fn startup_parameters_are_checked() {
    for params in [
        json!({"max_listeners": 0}),
        json!({"max_listeners": 10001}),
        json!({"source_timeout_secs": 0}),
        json!({"source_timeout_secs": 3601}),
    ] {
        assert!(
            try_start(handlers(), params.clone()).await.is_err(),
            "{params} was accepted"
        );
    }
    start(
        handlers(),
        json!({"max_listeners": 10000, "source_timeout_secs": 3600}),
    )
    .await;
}
