//! The MPD server over a raw socket: the greeting, the tokenizer, command lists with
//! `list_OK` and `ACK [code@index]`, `ping`/`close`, idle with changes pushed from outside,
//! binary responses, every bound on both sides, the idle timeout, and an `ACK [52@…]` category
//! (never the error) when no handler answers.
use netget::cli::management::ServerForm;
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::mpsc,
};

/// A small player as a script handler: two songs in the library, a queue, play state, volume
/// and random mode, kept in the server's memory (the generic facility; the server stores
/// nothing). `password` accepts `s3cret`; `albumart` answers four PNG bytes.
pub const PLAYER: &str = r#"import json,sys
i=json.load(sys.stdin); e=i['event']; c=e['command']; a=e['args']
m=dict(l.split(': ',1) for l in i['server']['memory'].splitlines() if ': ' in l)
st=m.get('state','stop'); vol=m.get('volume','40'); rnd=m.get('random','0')
q=[s for s in m.get('queue','').split('|') if s]
SONGS={'jazz/so_what.flac':'So What','jazz/blue_in_green.flac':'Blue in Green'}
out=[]
def remember(k,v): out.append({'type':'append_memory','value':k+': '+v})
def ok(*f): out.append({'type':'mpd_response','fields':[{'key':k,'value':str(v)} for k,v in f]})
def ack(code,msg): out.append({'type':'mpd_error','code':code,'message':msg})
if c=='status':
    f=[('volume',vol),('repeat','0'),('random',rnd),('single','0'),('consume','0'),('playlist','2'),('playlistlength',len(q)),('state',st)]
    if st!='stop' and q: f+=[('song','0'),('songid','1'),('elapsed','12.000'),('duration','545.000')]
    ok(*f)
elif c=='currentsong': ok(*([('file',q[0]),('Title',SONGS[q[0]]),('Pos','0'),('Id','1')] if st!='stop' and q else []))
elif c=='play':
    if q: remember('state','play'); ok()
    else: ack('no_exist','Bad song index')
elif c=='pause': remember('state','pause' if (a[:1]!=['0'] and st=='play') else 'play'); ok()
elif c=='stop': remember('state','stop'); ok()
elif c=='setvol': remember('volume',a[0]); ok()
elif c=='random': remember('random',a[0]); ok()
elif c=='clear': remember('queue',''); ok()
elif c=='add':
    if a and a[0] in SONGS: remember('queue','|'.join(q+[a[0]])); ok()
    else: ack('no_exist','No such directory')
elif c=='addid':
    if a and a[0] in SONGS: remember('queue','|'.join(q+[a[0]])); ok(('Id',len(q)+1))
    else: ack('no_exist','No such directory')
elif c=='playlistinfo': ok(*[x for n,s in enumerate(q) for x in (('file',s),('Title',SONGS[s]),('Pos',n),('Id',n+1))])
elif c=='password': ok() if a==['s3cret'] else ack('password','incorrect password')
elif c=='albumart': out.append({'type':'mpd_response','fields':[{'key':'size','value':'4'}],'binary':'89504e47'})
elif c=='echo': ok(*[('arg',x) for x in a])
elif c=='tagtypes': ok()
else: ack('unknown','unknown command "'+c+'"')
print(json.dumps({'actions':out}))"#;

pub fn handlers() -> Vec<Value> {
    vec![
        json!({"event_pattern":"mpd_command","handler":{"type":"script","language":"python","code":PLAYER}}),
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
        protocol: "mpd".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("Be a music player".into()),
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
        .expect("start the MPD server")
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

/// A client's side of the connection, written by hand.
pub struct Peer {
    reader: BufReader<TcpStream>,
}

impl Peer {
    pub async fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut peer = Self {
            reader: BufReader::new(stream),
        };
        assert_eq!(peer.line().await, "OK MPD 0.24.0");
        peer
    }

    pub async fn send(&mut self, text: &str) {
        self.reader
            .get_mut()
            .write_all(text.as_bytes())
            .await
            .unwrap();
    }

    pub async fn line(&mut self) -> String {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(20), self.reader.read_line(&mut line))
            .await
            .expect("a reply line")
            .unwrap();
        line.trim_end_matches('\n').to_string()
    }

    /// Lines up to and including the one that ends a response (`OK` or `ACK …`).
    pub async fn response(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        loop {
            let line = self.line().await;
            let end = line == "OK" || line.starts_with("ACK ");
            lines.push(line);
            if end {
                return lines;
            }
        }
    }

    pub async fn ask(&mut self, text: &str) -> Vec<String> {
        self.send(text).await;
        self.response().await
    }

    /// Whether the server closed the connection (EOF within the wait).
    pub async fn closed_within(&mut self, wait: Duration) -> bool {
        let mut rest = Vec::new();
        matches!(
            tokio::time::timeout(wait, self.reader.read_to_end(&mut rest)).await,
            Ok(Ok(_))
        )
    }
}

async fn connection_id(state: &AppState, id: ServerId) -> u32 {
    tokio::time::timeout(Duration::from_secs(10), async {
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
    .unwrap()
}

#[tokio::test]
async fn commands_arguments_and_errors() {
    let (state, id, addr) = start(handlers(), json!({})).await;
    let mut peer = Peer::connect(addr).await;
    assert_eq!(peer.ask("ping\n").await, ["OK"]);
    assert_eq!(
        peer.ask("status\n").await[..2],
        ["volume: 40".to_string(), "repeat: 0".to_string()]
    );
    // Bare and quoted arguments, escapes undone, a CRLF line ending accepted.
    assert_eq!(
        peer.ask("echo bare \"two words\" \"q\\\"uote\\\\\"\r\n")
            .await,
        ["arg: bare", "arg: two words", "arg: q\"uote\\", "OK"]
    );
    assert_eq!(
        peer.ask("add \"jazz/none.flac\"\n").await,
        ["ACK [50@0] {add} No such directory"]
    );
    assert_eq!(peer.ask("add \"jazz/so_what.flac\"\n").await, ["OK"]);
    assert_eq!(peer.ask("play\n").await, ["OK"]);
    assert_eq!(
        peer.ask("currentsong\n").await,
        [
            "file: jazz/so_what.flac",
            "Title: So What",
            "Pos: 0",
            "Id: 1",
            "OK"
        ]
    );
    assert_eq!(
        peer.ask("password wrong\n").await,
        ["ACK [3@0] {password} incorrect password"]
    );
    // Tokenizer refusals are answered without asking the handler.
    assert_eq!(
        peer.ask("echo \"unterminated\n").await,
        ["ACK [5@0] {} Missing closing '\"'"]
    );
    assert_eq!(peer.ask("\n").await, ["ACK [5@0] {} No command given"]);
    // A binary response: the size field, the chunk, then OK.
    peer.send("albumart \"jazz/so_what.flac\" 0\n").await;
    assert_eq!(peer.line().await, "size: 4");
    assert_eq!(peer.line().await, "binary: 4");
    let mut chunk = [0u8; 5];
    peer.reader.read_exact(&mut chunk).await.unwrap();
    assert_eq!(&chunk, b"\x89PNG\n");
    assert_eq!(peer.line().await, "OK");
    // noidle outside idle is ignored; close ends the connection without a reply.
    peer.send("noidle\nclose\n").await;
    assert!(peer.closed_within(Duration::from_secs(10)).await);
    let echoed = events(&state, id, "mpd_command").await;
    assert!(
        echoed.contains(
            &json!({"command":"echo","args":["bare","two words","q\"uote\\"],"list_index":0})
        ),
        "{echoed:?}"
    );
    assert!(
        !echoed
            .iter()
            .any(|e| e["command"] == "ping" || e["command"] == "noidle" || e["command"] == "close"),
        "the server answers ping, noidle and close itself: {echoed:?}"
    );
}

#[tokio::test]
async fn command_lists() {
    let (state, id, addr) = start(handlers(), json!({})).await;
    let mut peer = Peer::connect(addr).await;
    // ok mode: list_OK after each command, OK at the end.
    peer.send("command_list_ok_begin\nsetvol 70\nstatus\ncommand_list_end\n")
        .await;
    assert_eq!(peer.line().await, "list_OK");
    let mut status = Vec::new();
    loop {
        let line = peer.line().await;
        if line == "list_OK" {
            break;
        }
        status.push(line);
    }
    assert_eq!(status[0], "volume: 70");
    assert_eq!(status.len(), 8, "{status:?}");
    assert_eq!(peer.line().await, "OK");
    // A refusal stops the list at its index; later commands never run.
    peer.send("command_list_begin\nrandom 1\nadd nothing\nsetvol 5\ncommand_list_end\n")
        .await;
    assert_eq!(peer.line().await, "ACK [50@1] {add} No such directory");
    assert_eq!(peer.ask("status\n").await[0], "volume: 70");
    assert_eq!(
        peer.ask("command_list_end\n").await,
        ["ACK [1@0] {command_list_end} not in command list"]
    );
    peer.send("command_list_begin\nidle\ncommand_list_end\n")
        .await;
    assert_eq!(
        peer.line().await,
        "ACK [2@0] {idle} not allowed in a command list"
    );
    let seen = events(&state, id, "mpd_command").await;
    assert!(
        seen.contains(&json!({"command":"add","args":["nothing"],"list_index":1})),
        "{seen:?}"
    );
    assert!(
        !seen
            .iter()
            .any(|e| e["command"] == "setvol" && e["args"] == json!(["5"])),
        "the command after the refusal ran: {seen:?}"
    );
}

#[tokio::test]
async fn idle_waits_for_noidle_or_an_injected_change() {
    let (state, id, addr) = start(handlers(), json!({"idle_timeout_secs": 1})).await;
    let mut peer = Peer::connect(addr).await;
    let connection = connection_id(&state, id).await;
    let send = |action: Value| state.send_to_peer(id, connection, action, Duration::from_secs(10));
    let outside = send(json!({"type":"mpd_idle_changed","subsystems":["player"]}))
        .await
        .unwrap();
    assert!(
        format!("{outside:?}").contains("not waiting in idle"),
        "{outside:?}"
    );
    peer.send("idle player mixer\n").await;
    // Idle is exempt from the idle timeout: the connection outlives it.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let wrong = send(json!({"type":"mpd_idle_changed","subsystems":["database"]}))
        .await
        .unwrap();
    assert!(
        format!("{wrong:?}").contains("idles only for player, mixer"),
        "{wrong:?}"
    );
    let sent = send(json!({"type":"mpd_idle_changed","subsystems":["mixer","database"]}))
        .await
        .unwrap();
    assert!(format!("{sent:?}").contains("Sent"), "{sent:?}");
    assert_eq!(peer.response().await, ["changed: mixer", "OK"]);
    peer.send("idle\n").await;
    assert_eq!(peer.ask("noidle\n").await, ["OK"]);
    // Anything but noidle during idle closes the connection, as MPD does.
    peer.send("idle\nstatus\n").await;
    assert!(peer.closed_within(Duration::from_secs(10)).await);
    let mut peer = Peer::connect(addr).await;
    assert_eq!(
        peer.ask("idle nonsense\n").await,
        ["ACK [2@0] {idle} Unrecognized idle event: nonsense"]
    );
}

#[tokio::test]
async fn idle_timeout_closes_a_silent_connection() {
    let (_state, _id, addr) = start(handlers(), json!({"idle_timeout_secs": 1})).await;
    let mut peer = Peer::connect(addr).await;
    let started = std::time::Instant::now();
    assert!(peer.closed_within(Duration::from_secs(10)).await);
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(900) && waited < Duration::from_secs(5),
        "closed after {waited:?}"
    );
}

#[tokio::test]
async fn line_argument_and_list_bounds() {
    let (state, id, addr) = start(handlers(), json!({})).await;
    let mut peer = Peer::connect(addr).await;
    // The longest line (4096 bytes with its newline) is read; ping costs no handler call.
    let longest = format!("ping {}\n", "a".repeat(4096 - 6));
    assert_eq!(longest.len(), 4096);
    assert_eq!(peer.ask(&longest).await, ["OK"]);
    // 64 arguments are accepted, 65 refused.
    let args = |n: usize| format!("ping{}\n", " x".repeat(n));
    assert_eq!(peer.ask(&args(64)).await, ["OK"]);
    assert_eq!(
        peer.ask(&args(65)).await,
        ["ACK [5@0] {} Too many arguments"]
    );
    // 256 commands in a list run; 257 are refused and the connection closed.
    let list = |n: usize| format!("command_list_begin\n{}", "ping\n".repeat(n));
    assert_eq!(peer.ask(&(list(256) + "command_list_end\n")).await, ["OK"]);
    // Nothing follows the 257th, so the server has read everything before it closes.
    peer.send(&list(257)).await;
    assert_eq!(
        peer.line().await,
        "ACK [2@256] {} command list exceeds 256 commands"
    );
    assert!(peer.closed_within(Duration::from_secs(10)).await);
    // One byte longer than the longest line: refused and closed.
    let mut peer = Peer::connect(addr).await;
    peer.send(&format!("ping {}\n", "a".repeat(4096 - 5))).await;
    assert_eq!(peer.line().await, "ACK [2@0] {} line too long");
    assert!(peer.closed_within(Duration::from_secs(10)).await);
    assert!(events(&state, id, "mpd_command").await.is_empty());
}

#[tokio::test]
async fn no_usable_answer_is_a_system_ack_category() {
    // No handler and an unreachable model: a category, never the error text.
    let (_state, _id, addr) = start(vec![], json!({})).await;
    let mut peer = Peer::connect(addr).await;
    let reply = peer.ask("status\n").await;
    assert_eq!(
        reply,
        ["ACK [52@0] {status} request could not be processed"]
    );
    // A handler that answers nothing, and one whose answer is invalid.
    let (_state, _id, addr) = start(
        vec![
            json!({"event_pattern":"mpd_command","handler":{"type":"script","language":"python","code":"import json,sys\ni=json.load(sys.stdin)\nc=i['event']['command']\na=[] if c=='status' else [{'type':'mpd_response','fields':[{'key':'bad key','value':'x'}]}] if c=='stats' else [{'type':'mpd_error','code':'nonsense','message':'x'}]\nprint(json.dumps({'actions':a}))"}}),
        ],
        json!({}),
    )
    .await;
    let mut peer = Peer::connect(addr).await;
    for command in ["status", "stats", "play"] {
        assert_eq!(
            peer.ask(&format!("{command}\n")).await,
            [format!(
                "ACK [52@0] {{{command}}} request could not be processed"
            )]
        );
    }
    // The connection stays usable.
    assert_eq!(peer.ask("ping\n").await, ["OK"]);
}

#[tokio::test]
async fn startup_parameters_are_checked() {
    for params in [
        json!({"version": "zero"}),
        json!({"idle_timeout_secs": 0}),
        json!({"idle_timeout_secs": 86401}),
    ] {
        assert!(
            try_start(handlers(), params.clone()).await.is_err(),
            "{params} was accepted"
        );
    }
    let (_state, _id, addr) = start(
        handlers(),
        json!({"version": "0.23.5", "idle_timeout_secs": 86400}),
    )
    .await;
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert_eq!(line, "OK MPD 0.23.5\n");
}
