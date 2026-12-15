//! The JetDirect server over the wire, spoken by hand: PJL status, INFO, INQUIRE and DINQUIRE
//! answered by handlers and ECHO answered without one; a PJL job with USTATUS JOB START and
//! END; a raw document with no PJL; both sides of the PJL line bound and of max_job_bytes; the
//! idle deadline; startup refusals; and the fail-closed answers when no handler answers.
use netget::cli::management::ServerForm;
use netget::server::jetdirect::wire::{FF, MAX_PJL_LINE, UEL};
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};

pub fn rule(pattern: &str, actions: Value) -> Value {
    json!({"event_pattern": pattern, "handler": {"type": "static", "actions": actions}})
}

/// An HP LaserJet 4250: ready, ID and page count, COPIES known and nothing else, three pages a
/// job.
pub fn laserjet() -> Vec<Value> {
    vec![
        rule(
            "jetdirect_status_query",
            json!([{"type":"jetdirect_status","code":10001,"display":"Ready","online":true}]),
        ),
        json!({"event_pattern":"jetdirect_info_query","handler":{"type":"script","language":"python","code":concat!(
            "import json,sys\n",
            "e=json.load(sys.stdin)['event']\n",
            "l=['\"HP LaserJet 4250\"'] if e['category']=='ID' else ['1234']\n",
            "print(json.dumps({'actions':[{'type':'jetdirect_info','lines':l}]}))\n"
        )}}),
        json!({"event_pattern":"jetdirect_variable_query","handler":{"type":"script","language":"python","code":concat!(
            "import json,sys\n",
            "e=json.load(sys.stdin)['event']\n",
            "a={'type':'jetdirect_variable','value':'1'} if e['variable']=='COPIES' else {'type':'jetdirect_variable','supported':False}\n",
            "print(json.dumps({'actions':[a]}))\n"
        )}}),
        rule(
            "jetdirect_job_received",
            json!([{"type":"jetdirect_job_done","pages":3}]),
        ),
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
        protocol: "jetdirect".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("Be an HP LaserJet 4250".into()),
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
        .expect("start the JetDirect server")
}

/// The events of one type the server raised, as their data, in arrival order, once there are
/// `count`.
pub async fn events(state: &AppState, id: ServerId, kind: &str, count: usize) -> Vec<Value> {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let rows: Vec<Value> = state
                .list_access_logs_for(Some(AccessLogOwner::Server(id.as_u32())), None)
                .await
                .into_iter()
                .rev()
                .filter(|entry| entry.event_type == kind)
                .map(|entry| entry.request)
                .collect();
            if rows.len() >= count {
                break rows;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {count} {kind} events"))
}

/// A sender's side of the print port, by hand.
pub struct Sender {
    pub stream: TcpStream,
    buf: Vec<u8>,
}

impl Sender {
    pub async fn connect(addr: SocketAddr) -> Self {
        Self {
            stream: TcpStream::connect(addr).await.unwrap(),
            buf: Vec::new(),
        }
    }

    pub async fn send(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).await.unwrap();
    }

    /// The next printer message, up to and without its form feed.
    pub async fn message(&mut self) -> String {
        loop {
            if let Some(end) = self.buf.iter().position(|b| *b == FF) {
                let message: Vec<u8> = self.buf.drain(..end + 1).collect();
                return String::from_utf8(message[..end].to_vec()).unwrap();
            }
            let mut chunk = [0u8; 8192];
            let n = tokio::time::timeout(Duration::from_secs(20), self.stream.read(&mut chunk))
                .await
                .expect("printer reply deadline")
                .unwrap_or(0);
            assert!(
                n > 0,
                "printer closed with {:?} unread",
                String::from_utf8_lossy(&self.buf)
            );
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    pub async fn ask(&mut self, command: &str) -> String {
        self.send(format!("@PJL {command}\r\n").as_bytes()).await;
        self.message().await
    }

    /// The printer closes without writing anything more.
    pub async fn closed(mut self) {
        let mut rest = std::mem::take(&mut self.buf);
        tokio::time::timeout(Duration::from_secs(20), self.stream.read_to_end(&mut rest))
            .await
            .expect("the printer closes the connection")
            .unwrap();
        assert!(
            rest.is_empty(),
            "nothing before close: {:?}",
            String::from_utf8_lossy(&rest)
        );
    }
}

fn uel_pjl() -> Vec<u8> {
    let mut bytes = UEL.to_vec();
    bytes.extend_from_slice(b"@PJL\r\n");
    bytes
}

#[tokio::test]
async fn status_info_inquire_and_echo_are_answered() {
    let (state, id, addr) = start(laserjet(), json!({})).await;
    let mut sender = Sender::connect(addr).await;
    sender.send(&uel_pjl()).await;
    assert_eq!(
        sender.ask("INFO STATUS").await,
        "@PJL INFO STATUS\r\nCODE=10001\r\nDISPLAY=\"Ready\"\r\nONLINE=TRUE\r\n"
    );
    assert_eq!(
        sender.ask("INFO ID").await,
        "@PJL INFO ID\r\n\"HP LaserJet 4250\"\r\n"
    );
    assert_eq!(
        sender.ask("info pagecount").await,
        "@PJL INFO PAGECOUNT\r\n1234\r\n"
    );
    assert_eq!(
        sender.ask("INQUIRE COPIES").await,
        "@PJL INQUIRE COPIES\r\n1\r\n"
    );
    assert_eq!(
        sender.ask("DINQUIRE RESOLUTION").await,
        "@PJL DINQUIRE RESOLUTION\r\n?\r\n",
        "an unsupported variable is PJL's ?"
    );
    // ECHO is Rust's: no handler is asked.
    assert_eq!(
        sender.ask("ECHO 1702 hello").await,
        "@PJL ECHO 1702 hello\r\n"
    );
    assert_eq!(
        events(&state, id, "jetdirect_status_query", 1).await.len(),
        1
    );
    assert_eq!(
        events(&state, id, "jetdirect_info_query", 2).await,
        vec![json!({"category": "ID"}), json!({"category": "PAGECOUNT"})]
    );
    assert_eq!(
        events(&state, id, "jetdirect_variable_query", 2).await,
        vec![
            json!({"variable": "COPIES", "default": false}),
            json!({"variable": "RESOLUTION", "default": true})
        ]
    );
}

#[tokio::test]
async fn a_pjl_job_gets_ustatus_start_and_end_and_is_reported() {
    let (state, id, addr) = start(laserjet(), json!({})).await;
    let mut sender = Sender::connect(addr).await;
    let document = b"%!PS-Adobe-3.0\n/Courier findfont 12 scalefont setfont\n72 720 moveto (memo) show showpage\n";
    sender.send(&uel_pjl()).await;
    sender
        .send(b"@PJL USTATUS JOB=ON\r\n@PJL JOB NAME=\"memo\"\r\n")
        .await;
    assert_eq!(
        sender.message().await,
        "@PJL USTATUS JOB\r\nSTART\r\nNAME=\"memo\"\r\n"
    );
    let mut job = b"@PJL SET COPIES=2\r\n@PJL SET DUPLEX=ON\r\n@PJL RDYMSG DISPLAY=\"printing\"\r\n@PJL ENTER LANGUAGE=POSTSCRIPT\r\n".to_vec();
    job.extend_from_slice(document);
    job.extend_from_slice(UEL);
    job.extend_from_slice(b"@PJL EOJ NAME=\"memo\"\r\n");
    job.extend_from_slice(UEL);
    sender.send(&job).await;
    assert_eq!(
        sender.message().await,
        "@PJL USTATUS JOB\r\nEND\r\nNAME=\"memo\"\r\nPAGES=3\r\n"
    );
    let jobs = events(&state, id, "jetdirect_job_received", 1).await;
    let job = &jobs[0];
    assert_eq!(job["name"], "memo");
    assert_eq!(job["language"], "POSTSCRIPT");
    assert_eq!(job["size"], document.len());
    assert_eq!(job["sha256"], hex::encode(Sha256::digest(document)));
    assert_eq!(job["settings"], json!({"COPIES": "2", "DUPLEX": "ON"}));
    assert_eq!(job["commands"][0], "RDYMSG DISPLAY=\"printing\"");
    assert_eq!(job["ended_by"], "eoj");
    assert_eq!(job["job_status_requested"], true);
    assert!(job["text"].as_str().unwrap().contains("(memo) show"));
}

#[tokio::test]
async fn a_raw_document_is_one_job_reported_when_the_sender_closes() {
    let (state, id, addr) = start(laserjet(), json!({})).await;
    let mut sender = Sender::connect(addr).await;
    let document = b"Hello\x0cWorld\x0c";
    sender.send(document).await;
    sender.stream.shutdown().await.unwrap();
    // The job had no USTATUS: the printer says nothing and closes.
    sender.closed().await;
    let jobs = events(&state, id, "jetdirect_job_received", 1).await;
    assert_eq!(jobs[0]["language"], "UNKNOWN");
    assert_eq!(jobs[0]["size"], document.len());
    assert_eq!(jobs[0]["form_feeds"], 2);
    assert_eq!(jobs[0]["ended_by"], "end_of_connection");
    assert_eq!(jobs[0]["job_status_requested"], false);
    assert_eq!(jobs[0]["text"], "Hello\u{c}World\u{c}");
}

#[tokio::test]
async fn the_pjl_line_bound_admits_its_limit_and_closes_one_byte_over() {
    let (_state, _id, addr) = start(laserjet(), json!({})).await;
    let echo = |len: usize| {
        let head = "@PJL ECHO ";
        format!("{head}{}", "x".repeat(len - head.len()))
    };
    let mut sender = Sender::connect(addr).await;
    sender.send(&uel_pjl()).await;
    let at_bound = echo(MAX_PJL_LINE);
    sender.send(format!("{at_bound}\r\n").as_bytes()).await;
    assert_eq!(sender.message().await, format!("{at_bound}\r\n"));
    sender
        .send(format!("{}\r\n", echo(MAX_PJL_LINE + 1)).as_bytes())
        .await;
    sender.closed().await;
}

#[tokio::test]
async fn a_pjl_line_is_refused_the_moment_it_crosses_the_bound() {
    let (_state, _id, addr) = start(laserjet(), json!({})).await;
    let echo = |len: usize| {
        let head = "@PJL ECHO ";
        format!("{head}{}", "x".repeat(len - head.len()))
    };
    let mut sender = Sender::connect(addr).await;
    sender.send(&uel_pjl()).await;
    // Byte MAX_PJL_LINE + 1 is a CR: it may still be the CRLF of a line at the bound, so
    // nothing is decided until the LF arrives, and then the line is answered.
    let at_bound = echo(MAX_PJL_LINE);
    sender.send(format!("{at_bound}\r").as_bytes()).await;
    sender.send(b"\n").await;
    assert_eq!(sender.message().await, format!("{at_bound}\r\n"));
    // One byte over with no line end at all: refused at once, not when a line end arrives.
    sender.send(echo(MAX_PJL_LINE + 1).as_bytes()).await;
    let started = std::time::Instant::now();
    sender.closed().await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "closed only after {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn max_job_bytes_admits_its_limit_and_drops_one_byte_more() {
    let (state, id, addr) = start(laserjet(), json!({"max_job_bytes": 64})).await;
    let mut at_bound = Sender::connect(addr).await;
    at_bound.send(&[b'a'; 64]).await;
    at_bound.stream.shutdown().await.unwrap();
    at_bound.closed().await;
    assert_eq!(
        events(&state, id, "jetdirect_job_received", 1).await[0]["size"],
        64
    );
    let mut over = Sender::connect(addr).await;
    over.send(&[b'b'; 65]).await;
    // Refused whole and closed: the job is never reported.
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), over.stream.read_to_end(&mut rest))
        .await
        .expect("the printer closes the over-long job")
        .ok();
    assert!(rest.is_empty());
    let mut probe = Sender::connect(addr).await;
    probe.send(&uel_pjl()).await;
    probe.ask("ECHO after").await;
    assert_eq!(
        events(&state, id, "jetdirect_job_received", 1).await.len(),
        1
    );
}

#[tokio::test]
async fn no_usable_answer_is_offline_or_unknown_and_never_an_end() {
    // A handler answering out of range is refused, the same as silence.
    let (state, id, addr) = start(
        vec![
            rule(
                "jetdirect_status_query",
                json!([{"type":"jetdirect_status","code":5,"display":"Ready","online":true}]),
            ),
            rule("jetdirect_info_query", json!([])),
            rule(
                "jetdirect_variable_query",
                json!([{"type":"jetdirect_variable","value":"two\nlines"}]),
            ),
            rule("jetdirect_job_received", json!([])),
        ],
        json!({}),
    )
    .await;
    let mut sender = Sender::connect(addr).await;
    sender.send(&uel_pjl()).await;
    assert_eq!(
        sender.ask("INFO STATUS").await,
        "@PJL INFO STATUS\r\nCODE=10002\r\nDISPLAY=\"request could not be processed\"\r\nONLINE=FALSE\r\n"
    );
    assert_eq!(sender.ask("INFO ID").await, "@PJL INFO ID\r\n?\r\n");
    assert_eq!(
        sender.ask("INQUIRE COPIES").await,
        "@PJL INQUIRE COPIES\r\n?\r\n"
    );
    sender
        .send(b"@PJL USTATUS JOB=ON\r\n@PJL JOB NAME=\"x\"\r\n")
        .await;
    assert!(sender.message().await.contains("START"));
    let mut job = b"@PJL ENTER LANGUAGE=PCL\r\n\x1bEtext".to_vec();
    job.extend_from_slice(UEL);
    job.extend_from_slice(b"@PJL EOJ\r\n");
    sender.send(&job).await;
    // The job's silence sends no END: the next message answers the next command.
    assert_eq!(sender.ask("ECHO next").await, "@PJL ECHO next\r\n");
    assert_eq!(
        events(&state, id, "jetdirect_job_received", 1).await.len(),
        1
    );

    // No handler at all: the model is unreachable and the sender is told so in PJL's terms.
    let (_state, _id, addr) = start(vec![], json!({})).await;
    let mut sender = Sender::connect(addr).await;
    sender.send(&uel_pjl()).await;
    let status = sender.ask("INFO STATUS").await;
    assert!(
        status.ends_with("ONLINE=FALSE\r\n")
            && (status.contains("CODE=10002\r\nDISPLAY=\"request could not be processed\"")
                || status.contains("CODE=10003\r\nDISPLAY=\"backend at capacity, retry later\"")),
        "a category, never the error: {status}"
    );
}

#[tokio::test]
async fn an_idle_sender_is_closed() {
    let (_state, _id, addr) = start(laserjet(), json!({"idle_timeout_secs": 1})).await;
    let mut sender = Sender::connect(addr).await;
    sender.send(&uel_pjl()).await;
    let started = std::time::Instant::now();
    sender.closed().await;
    assert!(started.elapsed() >= Duration::from_millis(900));
}

#[tokio::test]
async fn startup_parameters_are_checked() {
    for params in [
        json!({"max_job_bytes": 0}),
        json!({"max_job_bytes": 1024u64 * 1024 * 1024 + 1}),
        json!({"idle_timeout_secs": 0}),
        json!({"idle_timeout_secs": 86401}),
        json!({"idle_timeout_secs": "soon"}),
    ] {
        assert!(
            try_start(laserjet(), params.clone()).await.is_err(),
            "{params} is refused"
        );
    }
    try_start(
        laserjet(),
        json!({"max_job_bytes": 1024u64 * 1024 * 1024, "idle_timeout_secs": 86400}),
    )
    .await
    .expect("the limits start");
}
