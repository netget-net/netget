//! The gpsd server over the wire, spoken by hand: the VERSION banner, every command with and
//! without its terminator, WATCH with JSON reports and with raw NMEA, POLL, the repeating
//! stream, both sides of the command bound, the idle deadline, startup refusals, and an
//! ERROR object for every request no handler answers or answers unusably.
use netget::cli::management::ServerForm;
use netget::server::gpsd::MAX_COMMAND_BYTES;
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};

/// A fix in Munich at 545.4 m: 22.4 knots on 084.4, GSA 3D with five used, four in view.
pub const MUNICH: [&str; 4] = [
    "$GPRMC,123519.00,A,4807.038,N,01131.000,E,022.4,084.4,141226,003.1,W*49",
    "$GPGGA,123519.00,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*69",
    "$GPGSA,A,3,04,05,,09,12,,,24,,,,,2.5,1.3,2.1*39",
    "$GPGSV,2,1,08,01,40,083,46,02,17,308,41,12,07,344,39,14,22,228,45*75",
];

pub fn fix_rule(pattern: &str, sentences: &[&str]) -> Value {
    json!({"event_pattern": pattern, "handler": {"type": "static", "actions": [{"type": "gpsd_fix", "sentences": sentences}]}})
}

pub fn munich() -> Vec<Value> {
    vec![
        fix_rule("gpsd_watch", &MUNICH),
        fix_rule("gpsd_poll", &MUNICH),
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
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let id = ServerForm {
        protocol: "gpsd".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("Be a GPS receiver".into()),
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
        .expect("start the gpsd server")
}

/// The events of one type the server raised, as their data, in arrival order.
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

/// A gpsd client's side of the connection, by hand.
pub struct Client {
    pub stream: TcpStream,
    buf: Vec<u8>,
}

impl Client {
    pub async fn connect(addr: SocketAddr) -> Self {
        Self {
            stream: TcpStream::connect(addr).await.unwrap(),
            buf: Vec::new(),
        }
    }

    /// Connected, with the VERSION banner read and checked.
    pub async fn greeted(addr: SocketAddr) -> Self {
        let mut client = Self::connect(addr).await;
        let banner = client.line().await;
        assert!(
            banner.starts_with("{\"class\":\"VERSION\""),
            "the banner comes first, class first: {banner}"
        );
        client
    }

    pub async fn send(&mut self, text: &str) {
        self.stream.write_all(text.as_bytes()).await.unwrap();
    }

    /// The next line, which gpsd ends with CR LF.
    pub async fn line(&mut self) -> String {
        loop {
            if let Some(end) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let line: Vec<u8> = self.buf.drain(..end + 2).collect();
                return String::from_utf8(line[..end].to_vec()).unwrap();
            }
            let mut chunk = [0u8; 8192];
            let n = tokio::time::timeout(Duration::from_secs(20), self.stream.read(&mut chunk))
                .await
                .expect("server reply deadline")
                .unwrap_or(0);
            assert!(
                n > 0,
                "server closed with {:?} unread",
                String::from_utf8_lossy(&self.buf)
            );
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// The next object; its class must be `class`.
    pub async fn object(&mut self, class: &str) -> Value {
        let line = self.line().await;
        let value: Value = serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line}"));
        assert_eq!(value["class"], class, "{line}");
        value
    }

    pub async fn ask(&mut self, command: &str, class: &str) -> Value {
        self.send(command).await;
        self.object(class).await
    }

    /// The server closes without sending anything more than `last` lines.
    pub async fn closed(mut self) {
        let mut rest = std::mem::take(&mut self.buf);
        tokio::time::timeout(Duration::from_secs(20), self.stream.read_to_end(&mut rest))
            .await
            .expect("the server closes the connection")
            .unwrap();
        assert!(
            rest.is_empty(),
            "nothing after close: {:?}",
            String::from_utf8_lossy(&rest)
        );
    }
}

pub fn assert_munich_tpv(tpv: &Value, device: &str) {
    assert_eq!(tpv["device"], device);
    assert_eq!(tpv["mode"], 3);
    assert_eq!(tpv["time"], "2026-12-14T12:35:19.000Z");
    assert_eq!(tpv["lat"], 48.1173);
    assert_eq!(tpv["lon"], 11.516666667);
    assert_eq!(tpv["altMSL"], 545.4);
    assert_eq!(tpv["alt"], 545.4);
    assert_eq!(tpv["altHAE"], 592.3);
    assert_eq!(tpv["speed"], 11.524);
    assert_eq!(tpv["track"], 84.4);
}

pub fn assert_munich_sky(sky: &Value) {
    assert_eq!(sky["nSat"], 4);
    assert_eq!(sky["uSat"], 1, "only PRN 12 of those in view is used");
    assert_eq!(sky["pdop"], 2.5);
    assert_eq!(sky["hdop"], 1.3);
    assert_eq!(sky["vdop"], 2.1);
    assert_eq!(
        sky["satellites"][2],
        json!({"PRN": 12, "el": 7, "az": 344, "ss": 39.0, "used": true})
    );
    assert_eq!(sky["satellites"][0]["used"], false);
}

#[tokio::test]
async fn watching_with_json_reports_and_repeats_without_asking_again() {
    let (state, id, addr) = start(
        munich(),
        json!({"device_path": "/dev/ttyACM0", "report_interval_secs": 1}),
    )
    .await;
    let mut client = Client::connect(addr).await;
    let version = client.object("VERSION").await;
    assert_eq!(version["proto_major"], 3);
    assert_eq!(version["release"], "3.25");
    client.send("?WATCH={\"enable\":true,\"json\":true};").await;
    let devices = client.object("DEVICES").await;
    assert_eq!(devices["devices"][0]["path"], "/dev/ttyACM0");
    assert_eq!(devices["devices"][0]["driver"], "NMEA0183");
    assert_eq!(devices["devices"][0]["bps"], 4800);
    let watch = client.object("WATCH").await;
    assert_eq!(
        (
            watch["enable"].clone(),
            watch["json"].clone(),
            watch["nmea"].clone()
        ),
        (json!(true), json!(true), json!(false))
    );
    let first = client.object("TPV").await;
    assert_munich_tpv(&first, "/dev/ttyACM0");
    assert_munich_sky(&client.object("SKY").await);
    // The stream repeats the answer once a second: two more cycles, one handler answer.
    for _ in 0..2 {
        assert_eq!(client.object("TPV").await, first);
        assert_munich_sky(&client.object("SKY").await);
    }
    assert_eq!(
        events(&state, id, "gpsd_watch").await,
        vec![json!({"device": "/dev/ttyACM0", "json": true, "nmea": false})]
    );
    // Turning the watch off stops the reports: the next line answers the next command.
    client.send("?WATCH={\"enable\":false};").await;
    loop {
        let line = client.line().await;
        if line.starts_with("{\"class\":\"DEVICES\"") {
            break;
        }
        assert!(
            line.starts_with("{\"class\":\"TPV\"") || line.starts_with("{\"class\":\"SKY\""),
            "{line}"
        );
    }
    assert_eq!(client.object("WATCH").await["enable"], false);
    assert_eq!(client.ask("?VERSION;", "VERSION").await["rev"], "netget");
}

#[tokio::test]
async fn a_watch_without_json_asks_nothing_and_polls_ask_each_time() {
    let script = r#"import json,sys
i=json.load(sys.stdin)
print(json.dumps({'actions':[{'type':'gpsd_no_fix'}]}))"#;
    let (state, id, addr) = start(
        vec![
            json!({"event_pattern":"gpsd_poll","handler":{"type":"script","language":"python","code":script}}),
        ],
        json!({}),
    )
    .await;
    let mut client = Client::greeted(addr).await;
    // gpsd-py3's form: no terminator but a newline, and no JSON reports asked for.
    client.send("?WATCH={\"enable\":true}\n").await;
    assert_eq!(
        client.object("DEVICES").await["devices"][0]["path"],
        "/dev/ttyUSB0"
    );
    let watch = client.object("WATCH").await;
    assert_eq!(
        (watch["enable"].clone(), watch["json"].clone()),
        (json!(true), json!(false))
    );
    for command in ["?POLL;", "?POLL\n"] {
        let poll = client.ask(command, "POLL").await;
        assert_eq!(poll["active"], 1);
        assert_eq!(poll["tpv"][0]["class"], "TPV");
        assert_eq!(poll["tpv"][0]["mode"], 1);
        assert!(
            poll["tpv"][0].get("lat").is_none(),
            "no position without a fix"
        );
        assert_eq!(poll["sky"][0]["class"], "SKY");
        assert_eq!(poll["sky"][0]["satellites"], json!([]));
        assert!(poll["time"].as_str().unwrap().ends_with('Z'));
    }
    assert!(events(&state, id, "gpsd_watch").await.is_empty());
    assert_eq!(events(&state, id, "gpsd_poll").await.len(), 2);
}

#[tokio::test]
async fn nmea_watchers_get_the_sentences_with_their_checksums() {
    // Without checksums: the server computes them.
    let bare = [
        "$GPRMC,123519.00,A,4807.038,N,01131.000,E,022.4,084.4,141226,003.1,W",
        "$GPGGA,123519.00,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,",
        "$GPZDA,123519.00,14,12,2026,00,00",
    ];
    let (_state, _id, addr) = start(
        vec![fix_rule("gpsd_watch", &bare)],
        json!({"report_interval_secs": 0}),
    )
    .await;
    let mut client = Client::greeted(addr).await;
    // libgps's form: the ; and no newline.
    client.send("?WATCH={\"enable\":true,\"nmea\":true};").await;
    client.object("DEVICES").await;
    assert_eq!(client.object("WATCH").await["nmea"], true);
    assert_eq!(client.line().await, MUNICH[0]);
    assert_eq!(client.line().await, MUNICH[1]);
    let zda = client.line().await;
    assert!(
        zda.starts_with("$GPZDA,123519.00,14,12,2026,00,00*"),
        "{zda}"
    );
    // JSON added to the same watch asks again and sends both forms.
    client.send("?WATCH={\"json\":true};").await;
    client.object("DEVICES").await;
    client.object("WATCH").await;
    assert_eq!(client.line().await, MUNICH[0]);
    client.line().await;
    client.line().await;
    let tpv = client.object("TPV").await;
    assert_eq!(tpv["mode"], 3, "GGA quality 1 with an altitude");
    assert_eq!(tpv["lat"], 48.1173);
    // No GSA or GSV: no SKY follows, so the next line answers the next command.
    assert_eq!(client.ask("?VERSION;", "VERSION").await["proto_minor"], 15);
}

#[tokio::test]
async fn every_command_form_and_every_refusal() {
    let (state, id, addr) = start(munich(), json!({})).await;
    let mut client = Client::greeted(addr).await;
    // Two commands in one write, then one split across writes.
    client.send("?VERSION;?DEVICES;").await;
    client.object("VERSION").await;
    client.object("DEVICES").await;
    client.send("?VERS").await;
    client.stream.flush().await.unwrap();
    client.send("ION;").await;
    client.object("VERSION").await;
    let device = client.ask("?DEVICE;", "DEVICE").await;
    assert_eq!(device["path"], "/dev/ttyUSB0");
    assert_eq!(
        client.ask("?DEVICE={\"path\":\"/dev/x\"};", "ERROR").await["message"],
        "DEVICE configuration is not supported"
    );
    // ?WATCH; reports the policy without changing it.
    client.send("?WATCH;").await;
    client.object("DEVICES").await;
    assert_eq!(client.object("WATCH").await["enable"], false);
    // An argument whose ; arrives in a later write is answered once, and the ; is not a
    // command of its own.
    client.send("?WATCH={\"enable\":false}").await;
    client.object("DEVICES").await;
    client.object("WATCH").await;
    client.send(";").await;
    client.ask("?VERSION;", "VERSION").await;
    for (command, message) in [
        ("?FOO;", "Unrecognized request 'FOO'"),
        ("hello\n", "Unrecognized request ''"),
        (
            "?WATCH={\"enable\":\"yes\"};",
            "Invalid WATCH: enable is not a boolean",
        ),
        (
            "?WATCH={\"raw\":2};",
            "Invalid WATCH: raw mode is not supported",
        ),
        (
            "?WATCH=[1];",
            "Invalid WATCH: the argument is not an object",
        ),
        ("?WATCH={bad\n", "Invalid WATCH"),
        ("?POLL=1;", "Invalid POLL"),
        ("?POLL={};", "Unrecognized request 'POLL'"),
    ] {
        assert_eq!(
            client.ask(command, "ERROR").await["message"],
            message,
            "{command}"
        );
    }
    // Nothing above asked the handler.
    assert!(events(&state, id, "gpsd_watch").await.is_empty());
    assert!(events(&state, id, "gpsd_poll").await.is_empty());
}

/// `?WATCH={"enable":false<spaces>};` exactly `length` bytes long.
fn padded_watch(length: usize) -> String {
    let head = "?WATCH={\"enable\":false";
    let tail = "};";
    format!(
        "{head}{}{tail}",
        " ".repeat(length - head.len() - tail.len())
    )
}

#[tokio::test]
async fn the_command_bound_admits_its_limit_and_refuses_one_byte_more() {
    let (_state, _id, addr) = start(munich(), json!({})).await;
    let mut client = Client::greeted(addr).await;
    let at_limit = padded_watch(MAX_COMMAND_BYTES);
    assert_eq!(at_limit.len(), MAX_COMMAND_BYTES);
    client.send(&at_limit).await;
    client.object("DEVICES").await;
    client.object("WATCH").await;
    // The connection is still usable after the largest command.
    client.ask("?VERSION;", "VERSION").await;

    // One byte more, whole in one write: refused and closed.
    let mut client = Client::greeted(addr).await;
    client.send(&padded_watch(MAX_COMMAND_BYTES + 1)).await;
    assert_eq!(client.object("ERROR").await["message"], "Request too long");
    client.closed().await;

    // One byte more with no end in sight: refused without waiting for the rest.
    let mut client = Client::greeted(addr).await;
    let unfinished = padded_watch(MAX_COMMAND_BYTES + 3);
    client.send(&unfinished[..MAX_COMMAND_BYTES + 1]).await;
    assert_eq!(client.object("ERROR").await["message"], "Request too long");
    client.closed().await;
}

#[tokio::test]
async fn no_usable_answer_is_an_error_object_never_a_fix() {
    let bad_checksum = "$GPRMC,123519.00,A,4807.038,N,01131.000,E,022.4,084.4,141226,003.1,W*00";
    let (state, id, addr) = start(
        vec![
            fix_rule("gpsd_watch", &[bad_checksum]),
            json!({"event_pattern":"gpsd_poll","handler":{"type":"static","actions":[]}}),
        ],
        json!({}),
    )
    .await;
    let mut client = Client::greeted(addr).await;
    client.send("?WATCH={\"enable\":true,\"json\":true};").await;
    client.object("DEVICES").await;
    client.object("WATCH").await;
    assert_eq!(
        client.object("ERROR").await["message"],
        "request could not be processed",
        "a wrong checksum refuses the answer"
    );
    // Silence from the handler is refused the same way.
    assert_eq!(
        client.ask("?POLL;", "ERROR").await["message"],
        "request could not be processed"
    );
    // The watcher gets no reports after a refused answer: the next line answers the next
    // command.
    client.ask("?VERSION;", "VERSION").await;
    assert_eq!(events(&state, id, "gpsd_watch").await.len(), 1);

    // No handler at all: the model is unreachable and the client is told so in gpsd's terms.
    let (_state, _id, addr) = start(vec![], json!({})).await;
    let mut client = Client::greeted(addr).await;
    let error = client.ask("?POLL;", "ERROR").await;
    let message = error["message"].as_str().unwrap();
    assert!(
        message == "request could not be processed"
            || message == "backend at capacity, retry later",
        "a category, never the error: {message}"
    );
}

#[tokio::test]
async fn an_operator_fix_reaches_the_watcher_and_a_bad_one_is_refused() {
    use netget::state::client_handles::ClientSendOutcome;
    let (state, id, addr) = start(
        vec![
            json!({"event_pattern":"gpsd_watch","handler":{"type":"static","actions":[{"type":"gpsd_no_fix"}]}}),
        ],
        json!({"report_interval_secs": 0}),
    )
    .await;
    let mut client = Client::greeted(addr).await;
    client.send("?WATCH={\"enable\":true,\"json\":true};").await;
    client.object("DEVICES").await;
    client.object("WATCH").await;
    assert_eq!(client.object("TPV").await["mode"], 1);
    let connection = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(server) = state.get_server(id).await {
                for conn in server.connections.keys() {
                    if state.has_peer_handle(id, conn.as_u32()).await {
                        return conn.as_u32();
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the connection registers a peer handle");
    let refused = state
        .send_to_peer(
            id,
            connection,
            json!({"type": "gpsd_fix", "sentences": ["$GPRMC,bad*00"]}),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(
        matches!(refused, ClientSendOutcome::Rejected { .. }),
        "{refused:?}"
    );
    let sent = state
        .send_to_peer(
            id,
            connection,
            json!({"type": "gpsd_fix", "sentences": MUNICH}),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(
        matches!(sent, ClientSendOutcome::Executed { .. }),
        "{sent:?}"
    );
    // The refused fix sent nothing: the next report is the operator's.
    assert_munich_tpv(&client.object("TPV").await, "/dev/ttyUSB0");
    assert_munich_sky(&client.object("SKY").await);
    drop(client);
    tokio::time::timeout(Duration::from_secs(10), async {
        while state.has_peer_handle(id, connection).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the handle goes with the connection");
}

#[tokio::test]
async fn an_idle_client_is_closed_but_a_watcher_being_sent_reports_is_not() {
    let (_state, _id, addr) = start(
        munich(),
        json!({"idle_timeout_secs": 1, "report_interval_secs": 1}),
    )
    .await;
    let silent = Client::greeted(addr).await;
    silent.closed().await;
    let mut watcher = Client::greeted(addr).await;
    watcher
        .send("?WATCH={\"enable\":true,\"json\":true};")
        .await;
    watcher.object("DEVICES").await;
    watcher.object("WATCH").await;
    // Three report cycles take over two seconds, past the idle deadline.
    for _ in 0..3 {
        watcher.object("TPV").await;
        watcher.object("SKY").await;
    }
}

#[tokio::test]
async fn startup_parameters_are_checked() {
    for params in [
        json!({"report_interval_secs": 3601}),
        json!({"idle_timeout_secs": 0}),
        json!({"device_path": "/dev/tty\u{1b}[2J"}),
        json!({"device_path": ""}),
    ] {
        assert!(
            try_start(munich(), params.clone()).await.is_err(),
            "{params} is refused"
        );
    }
    // The limits themselves are accepted.
    try_start(
        munich(),
        json!({"report_interval_secs": 3600, "idle_timeout_secs": 86400}),
    )
    .await
    .expect("the limits start");
}
