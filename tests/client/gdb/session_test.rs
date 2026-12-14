//! The GDB remote client against a scripted stub that records every packet: the handshake
//! (features, no-ack mode, the target description with an included file), named register
//! reads over `p` and over a sliced `g`, run-length decoding, register and memory writes,
//! chunking to the stub's packet size, breakpoints, a monitor command, a run with console
//! output interrupted by Ctrl-C, detach and kill, a retransmission after a corrupt reply -
//! and the bounds: expansion, packet size and description size.
use netget::{
    cli::management::ClientForm,
    client::gdb::{description, parse_stop},
    server::gdb::wire,
    state::{app_state::AppState, client_handles::ClientSendOutcome, AccessLogOwner, ClientId},
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
};

pub async fn client(remote: String, handlers: Vec<Value>) -> Result<(AppState, ClientId), String> {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, _) = mpsc::unbounded_channel();
    let id = ClientForm {
        protocol: "gdb".into(),
        remote_addr: Some(remote),
        instruction: Some("Debug the program".into()),
        event_handlers: Some(handlers),
        ..Default::default()
    }
    .create(
        &state,
        netget::llm::OllamaClient::new("http://127.0.0.1:1"),
        tx,
    )
    .await
    .map_err(|e| format!("{e:#}"))?;
    let ready = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if state.has_client_handle(id).await {
                return Ok(());
            }
            let status = format!("{:?}", state.get_client(id).await.map(|c| c.status));
            if status.contains("Error") {
                return Err(status);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| "client never connected".to_string())?;
    ready.map(|()| (state, id))
}

/// Handlers that answer every event with nothing, so tests drive the client by injection.
pub fn quiet() -> Vec<Value> {
    vec![json!({"event_pattern":"*","handler":{"type":"static","actions":[]}})]
}

/// The events of one type the client raised, as their data.
pub async fn events(state: &AppState, id: ClientId, kind: &str) -> Vec<Value> {
    state
        .list_access_logs_for(Some(AccessLogOwner::Client(id.as_u32())), None)
        .await
        .into_iter()
        // The log lists newest first; these helpers give arrival order.
        .rev()
        .filter(|entry| entry.event_type == kind)
        .map(|entry| entry.request)
        .collect()
}

/// Wait until the client has raised `count` events of one type; return them.
pub async fn wait_events(state: &AppState, id: ClientId, kind: &str, count: usize) -> Vec<Value> {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let found = events(state, id, kind).await;
            if found.len() >= count {
                break found;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the client never raised {count} {kind} event(s)"))
}

pub async fn inject(state: &AppState, id: ClientId, action: Value) -> ClientSendOutcome {
    state
        .send_to_client(id, action, Duration::from_secs(20))
        .await
        .expect("injected action")
}

fn hex(text: &str) -> String {
    text.bytes().map(|b| format!("{b:02x}")).collect()
}

/// Frame a payload as the stub sends it, without escaping: tests write escapes and runs by hand.
pub fn pkt(payload: &str) -> Vec<u8> {
    let sum = payload.bytes().fold(0u8, |a, b| a.wrapping_add(b));
    format!("${payload}#{sum:02x}").into_bytes()
}

/// One chunk of a qXfer object for a request ending `:offset,length`.
fn xfer(document: &str, request: &str) -> Vec<u8> {
    let range = request.rsplit(':').next().unwrap();
    let (offset, length) = range.split_once(',').unwrap();
    let offset = usize::from_str_radix(offset, 16)
        .unwrap()
        .min(document.len());
    let end = (offset + usize::from_str_radix(length, 16).unwrap()).min(document.len());
    let marker = if end < document.len() { 'm' } else { 'l' };
    pkt(&format!("{marker}{}", &document[offset..end]))
}

pub struct Stub {
    pub addr: SocketAddr,
    /// Every packet payload the client sent, in order; "^C" for the interrupt byte and "-"
    /// for a retransmission request.
    pub seen: Arc<Mutex<Vec<String>>>,
    /// How many of the stub's packets the client acknowledged with '+'.
    pub acks: Arc<Mutex<usize>>,
    pub done: tokio::task::JoinHandle<()>,
}

impl Stub {
    pub fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

/// A stub for one connection: `respond` maps each request to the frames to write back.
pub async fn stub(respond: impl Fn(&str) -> Vec<Vec<u8>> + Send + 'static) -> Stub {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let acks = Arc::new(Mutex::new(0));
    let (seen_in, acks_in) = (seen.clone(), acks.clone());
    let done = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let mut ack = true;
        loop {
            // Take every complete item out of the buffer, then read more.
            loop {
                let request = match buf.first() {
                    None => break,
                    Some(b'+') => {
                        buf.remove(0);
                        *acks_in.lock().unwrap() += 1;
                        continue;
                    }
                    Some(b'-') => {
                        buf.remove(0);
                        "-".to_string()
                    }
                    Some(0x03) => {
                        buf.remove(0);
                        "^C".to_string()
                    }
                    Some(b'$') => {
                        let Some(hash) = buf.iter().position(|b| *b == b'#') else {
                            break;
                        };
                        if buf.len() < hash + 3 {
                            break;
                        }
                        let payload = String::from_utf8(buf[1..hash].to_vec()).unwrap();
                        let sum = payload.bytes().fold(0u8, |a, b| a.wrapping_add(b));
                        assert_eq!(
                            std::str::from_utf8(&buf[hash + 1..hash + 3]).unwrap(),
                            format!("{sum:02x}"),
                            "checksum of the client's {payload}"
                        );
                        buf.drain(..hash + 3);
                        if ack {
                            socket.write_all(b"+").await.unwrap();
                        }
                        payload
                    }
                    Some(other) => panic!("the client sent byte {other:#x} outside a packet"),
                };
                seen_in.lock().unwrap().push(request.clone());
                for frame in respond(&request) {
                    if socket.write_all(&frame).await.is_err() {
                        return;
                    }
                }
                if request == "QStartNoAckMode" {
                    ack = false;
                }
            }
            let mut chunk = [0u8; 4096];
            match socket.read(&mut chunk).await {
                Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                _ => return,
            }
        }
    });
    Stub {
        addr,
        seen,
        acks,
        done,
    }
}

const MAIN_XML: &str = "<?xml version=\"1.0\"?><!DOCTYPE target SYSTEM \"gdb-target.dtd\"><target version=\"1.0\"><architecture>aarch64</architecture><xi:include href=\"core.xml\"/><feature name=\"extra\"><reg name=\"extra0\" bitsize=\"32\" regnum=\"40\"/></feature></target>";
const CORE_XML: &str = "<?xml version=\"1.0\"?><feature name=\"org.gnu.gdb.aarch64.core\"><reg name=\"x0\" bitsize=\"64\"/><reg name=\"x1\" bitsize=\"64\"/><reg name=\"sp\" bitsize=\"64\" type=\"data_ptr\"/><reg name=\"pc\" bitsize=\"64\" type=\"code_ptr\" regnum=\"32\"/></feature>";

#[tokio::test]
async fn every_request_as_the_stub_sees_it() {
    let stub = stub(|request| {
        let reply = match request {
            "qSupported:swbreak+;hwbreak+;vContSupported+;xmlRegisters=i386" => {
                "PacketSize=100;QStartNoAckMode+;qXfer:features:read+;swbreak+".into()
            }
            "QStartNoAckMode" => "OK".into(),
            r if r.starts_with("qXfer:features:read:target.xml:") => {
                return vec![xfer(MAIN_XML, r)]
            }
            r if r.starts_with("qXfer:features:read:core.xml:") => return vec![xfer(CORE_XML, r)],
            // A breakpoint stop that brings the pc along.
            "?" => "T05thread:1;20:0010400000000000;swbreak:;".into(),
            "p20" => "0010400000000000".into(),
            // Sixteen zeros, run-length encoded: '0' and fifteen repeats.
            "p1" => "0*,".into(),
            "P0=3412000000000000" => "OK".into(),
            "m1000,80" => "ab".repeat(128),
            // The stub gives fewer bytes than asked: the read ends there.
            "m1080,48" => "cd".repeat(16),
            "m2000,4" => "E01".into(),
            "M3000,2:6869" => "OK".into(),
            r if r.starts_with("M4000,6c:") || r.starts_with("M406c,2a:") => "OK".into(),
            "Z1,401010,4" => String::new(),
            "z0,401010,1" => "OK".into(),
            "qRcmd,7265736574" => return vec![pkt(&format!("O{}", hex("done\n"))), pkt("OK")],
            // The program runs: only console output until the interrupt.
            "c" => return vec![pkt(&format!("O{}", hex("hi\n")))],
            "^C" => "T02thread:1;".into(),
            "s" => "W00".into(),
            "D" => "OK".into(),
            other => panic!("unexpected request {other}"),
        };
        vec![pkt(&reply)]
    })
    .await;
    let (state, id) = client(stub.addr.to_string(), quiet()).await.unwrap();

    let connected = wait_events(&state, id, "gdb_connected", 1).await;
    assert_eq!(
        connected[0],
        json!({
            "remote_addr": stub.addr.to_string(),
            "features": ["PacketSize=100", "QStartNoAckMode+", "qXfer:features:read+", "swbreak+"],
            "architecture": "aarch64",
            "register_names": ["x0", "x1", "sp", "pc", "extra0"],
            "stop": {"reason": "breakpoint", "signal": 5, "thread": 1, "registers": {"pc": "0x401000"}},
        })
    );
    // Chunks of 127 bytes, the half of the stub's 256-byte packets less the marker.
    let handshake = stub.seen();
    assert_eq!(handshake[2], "qXfer:features:read:target.xml:0,7f");
    assert_eq!(handshake[3], "qXfer:features:read:target.xml:7f,7f");
    assert!(handshake.contains(&"qXfer:features:read:core.xml:0,7f".to_string()));
    assert_eq!(handshake.last().unwrap(), "?");
    assert_eq!(
        *stub.acks.lock().unwrap(),
        2,
        "acknowledgements stop with no-ack mode"
    );

    // Registers by name, one `p` each; the run-length encoded reply is expanded.
    let outcome = inject(
        &state,
        id,
        json!({"type":"gdb_read_registers","names":["pc","x1"]}),
    )
    .await;
    assert!(
        matches!(outcome, ClientSendOutcome::Executed { .. }),
        "{outcome:?}"
    );
    let registers = wait_events(&state, id, "gdb_registers", 1).await;
    assert_eq!(
        registers[0],
        json!({"registers": {"pc": "0x401000", "x1": "0x0"}})
    );

    inject(
        &state,
        id,
        json!({"type":"gdb_write_register","name":"x0","value":"0x1234"}),
    )
    .await;
    // A register the description does not have never reaches the wire.
    let refused = inject(
        &state,
        id,
        json!({"type":"gdb_write_register","name":"rax","value":1}),
    )
    .await;
    assert!(
        matches!(refused, ClientSendOutcome::Rejected { .. }),
        "{refused:?}"
    );
    let refused = inject(
        &state,
        id,
        json!({"type":"gdb_write_register","name":"extra0","value":"0x100000000"}),
    )
    .await;
    assert!(
        matches!(refused, ClientSendOutcome::Rejected { .. }),
        "33 bits into 32: {refused:?}"
    );
    let refused = inject(
        &state,
        id,
        json!({"type":"gdb_read_registers","names":["eip"]}),
    )
    .await;
    assert!(
        matches!(refused, ClientSendOutcome::Rejected { .. }),
        "{refused:?}"
    );

    // Memory: reads are split to fit the stub's packets, and a short answer ends the read.
    inject(
        &state,
        id,
        json!({"type":"gdb_read_memory","address":"0x1000","length":200}),
    )
    .await;
    let memory = wait_events(&state, id, "gdb_memory", 1).await;
    assert_eq!(
        memory[0],
        json!({"address": "0x1000", "length": 144, "data": format!("{}{}", "ab".repeat(128), "cd".repeat(16))})
    );
    inject(
        &state,
        id,
        json!({"type":"gdb_read_memory","address":"0x2000","length":4}),
    )
    .await;
    inject(
        &state,
        id,
        json!({"type":"gdb_write_memory","address":"0x3000","data":"hi","encoding":"utf8"}),
    )
    .await;
    inject(
        &state,
        id,
        json!({"type":"gdb_write_memory","address":"0x4000","data":"11".repeat(150)}),
    )
    .await;
    for bad in [
        json!({"type":"gdb_read_memory","address":"0x1000","length":0}),
        json!({"type":"gdb_read_memory","address":"0x1000","length":4097}),
        json!({"type":"gdb_read_memory","address":"1000","length":4}),
        json!({"type":"gdb_write_memory","address":"0x1000","data":"zz"}),
        json!({"type":"gdb_write_memory","address":"0x1000","data":""}),
        json!({"type":"gdb_insert_breakpoint","address":"0x1000","kind":"soft"}),
        json!({"type":"gdb_monitor","command":""}),
        json!({"type":"gdb_interrupt"}),
        json!({"type":"gdb_frobnicate"}),
    ] {
        let refused = inject(&state, id, bad.clone()).await;
        assert!(
            matches!(refused, ClientSendOutcome::Rejected { .. }),
            "{bad}: {refused:?}"
        );
    }

    inject(
        &state,
        id,
        json!({"type":"gdb_insert_breakpoint","address":"0x401010","kind":"hardware","size":4}),
    )
    .await;
    inject(
        &state,
        id,
        json!({"type":"gdb_remove_breakpoint","address":"0x401010"}),
    )
    .await;
    inject(&state, id, json!({"type":"gdb_monitor","command":"reset"})).await;
    let results = wait_events(&state, id, "gdb_result", 10).await;
    assert_eq!(
        results[0],
        json!({"request":"gdb_write_register","ok":true})
    );
    assert_eq!(results[1]["ok"], false);
    assert!(
        results[1]["error"]
            .as_str()
            .unwrap()
            .contains("no register named rax"),
        "{}",
        results[1]
    );
    assert!(
        results[2]["error"]
            .as_str()
            .unwrap()
            .contains("does not fit 32 bits"),
        "{}",
        results[2]
    );
    assert!(
        results[3]["error"]
            .as_str()
            .unwrap()
            .contains("no register named eip"),
        "{}",
        results[3]
    );
    assert_eq!(
        results[4],
        json!({"request":"gdb_read_memory","ok":false,"error":"E01"})
    );
    assert_eq!(results[5], json!({"request":"gdb_write_memory","ok":true}));
    assert_eq!(results[6], json!({"request":"gdb_write_memory","ok":true}));
    assert_eq!(
        results[7],
        json!({"request":"gdb_insert_breakpoint","ok":false,"unsupported":true})
    );
    assert_eq!(
        results[8],
        json!({"request":"gdb_remove_breakpoint","ok":true})
    );
    assert_eq!(
        results[9],
        json!({"request":"gdb_monitor","ok":true,"output":"done\n"})
    );

    // A run: actions that arrive meanwhile wait for the stop, except the interrupt.
    let before = stub.seen().len();
    let sent = inject(&state, id, json!({"type":"gdb_continue"})).await;
    assert!(matches!(sent, ClientSendOutcome::Sent { .. }), "{sent:?}");
    let waiting = {
        let state = state.clone();
        tokio::spawn(async move {
            inject(
                &state,
                id,
                json!({"type":"gdb_read_registers","names":["pc"]}),
            )
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        while stub.seen().len() < before + 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the continue reached the stub");
    let interrupted = inject(&state, id, json!({"type":"gdb_interrupt"})).await;
    assert!(
        matches!(interrupted, ClientSendOutcome::Sent { bytes_sent: 1 }),
        "{interrupted:?}"
    );
    let stopped = wait_events(&state, id, "gdb_stopped", 1).await;
    assert_eq!(
        stopped[0],
        json!({"reason":"signal","signal":2,"thread":1,"output":"hi\n"})
    );
    assert!(matches!(
        waiting.await.unwrap(),
        ClientSendOutcome::Executed { .. }
    ));
    assert_eq!(
        stub.seen()[before..],
        ["c", "^C", "p20"],
        "the read waited for the stop"
    );

    inject(&state, id, json!({"type":"gdb_step"})).await;
    let stopped = wait_events(&state, id, "gdb_stopped", 2).await;
    assert_eq!(
        stopped[1],
        json!({"reason":"exited","exit_code":0,"output":""})
    );
    let detached = inject(&state, id, json!({"type":"gdb_detach"})).await;
    assert!(
        matches!(detached, ClientSendOutcome::Sent { .. }),
        "{detached:?}"
    );
    tokio::time::timeout(Duration::from_secs(10), stub.done)
        .await
        .expect("the client closed after detaching")
        .unwrap();
    let seen = stub.seen.lock().unwrap().clone();
    let from = seen.iter().position(|r| r == "p20").unwrap();
    let first_write = format!("M4000,6c:{}", "11".repeat(108));
    let second_write = format!("M406c,2a:{}", "11".repeat(42));
    assert_eq!(
        seen[from..before],
        [
            "p20",
            "p1",
            "P0=3412000000000000",
            "m1000,80",
            "m1080,48",
            "m2000,4",
            "M3000,2:6869",
            first_write.as_str(),
            second_write.as_str(),
            "Z1,401010,4",
            "z0,401010,1",
            "qRcmd,7265736574",
        ],
        "exactly these requests, in order"
    );
    assert_eq!(seen[before + 3..], ["s", "D"]);
    state.remove_client(id).await;
}

#[tokio::test]
async fn ack_mode_a_corrupt_reply_and_registers_sliced_from_g() {
    let corrupt_once = Arc::new(Mutex::new(true));
    let description = "<target><feature name=\"core\"><reg name=\"r0\" bitsize=\"32\"/><reg name=\"r1\" bitsize=\"32\"/><reg name=\"pc\" bitsize=\"64\" type=\"code_ptr\"/></feature></target>";
    let stub = stub(move |request| {
        let reply = match request {
            r if r.starts_with("qSupported") => "PacketSize=3fff;qXfer:features:read+",
            r if r.starts_with("qXfer:features:read:target.xml:") => {
                return vec![xfer(description, r)]
            }
            // The first answer has a bad checksum; the client asks again with '-'.
            "?" if std::mem::take(&mut *corrupt_once.lock().unwrap()) => {
                return vec![b"$S05#00".to_vec()]
            }
            "?" | "-" => "S05",
            // No `p` here: the client falls back to one `g` and slices it.
            r if r.starts_with('p') => "",
            "g" => "78563412xxxxxxxx0010400000000000",
            "k" => return vec![],
            other => panic!("unexpected request {other}"),
        };
        vec![pkt(reply)]
    })
    .await;
    let (state, id) = client(stub.addr.to_string(), quiet()).await.unwrap();
    let connected = wait_events(&state, id, "gdb_connected", 1).await;
    assert_eq!(connected[0]["stop"], json!({"reason":"signal","signal":5}));
    assert_eq!(connected[0]["register_names"], json!(["r0", "r1", "pc"]));
    assert!(connected[0].get("architecture").is_none());
    inject(&state, id, json!({"type":"gdb_read_registers"})).await;
    let registers = wait_events(&state, id, "gdb_registers", 1).await;
    assert_eq!(
        registers[0],
        json!({"registers": {"r0": "0x12345678", "pc": "0x401000"}}),
        "r1 is unavailable and left out"
    );
    let seen = stub.seen();
    assert_eq!(seen[seen.len() - 4..], ["?", "-", "p0", "g"], "{seen:?}");
    // Every packet the stub sent was acknowledged, the corrupt one excepted (counted once
    // the connection is over, so the last acknowledgement has been read).
    let expected_acks = seen.len() - 1;
    let acks = stub.acks.clone();
    let killed = inject(&state, id, json!({"type":"gdb_kill"})).await;
    assert!(
        matches!(killed, ClientSendOutcome::Sent { .. }),
        "{killed:?}"
    );
    tokio::time::timeout(Duration::from_secs(10), stub.done)
        .await
        .expect("the client closed after the kill")
        .unwrap();
    assert_eq!(*acks.lock().unwrap(), expected_acks);
    assert_eq!(stub.seen.lock().unwrap().last().unwrap(), "k");
    state.remove_client(id).await;
}

/// Apple's debugserver writes every checksum as `00` once acknowledgements are off. Before
/// no-ack mode a wrong checksum is still refused with '-'.
#[tokio::test]
async fn checksums_are_not_checked_once_acks_are_off() {
    let stub = stub(|request| {
        let zero = |payload: &str| format!("${payload}#00").into_bytes();
        match request {
            r if r.starts_with("qSupported") => vec![pkt("PacketSize=1000;QStartNoAckMode+")],
            "QStartNoAckMode" => vec![pkt("OK")],
            "?" => vec![zero("S05")],
            "p3" => vec![zero("2a000000")],
            other => panic!("unexpected request {other}"),
        }
    })
    .await;
    let (state, id) = client(stub.addr.to_string(), quiet()).await.unwrap();
    let connected = wait_events(&state, id, "gdb_connected", 1).await;
    assert_eq!(connected[0]["stop"], json!({"reason":"signal","signal":5}));
    inject(
        &state,
        id,
        json!({"type":"gdb_read_registers","names":["r3"]}),
    )
    .await;
    let registers = wait_events(&state, id, "gdb_registers", 1).await;
    assert_eq!(registers[0], json!({"registers": {"r3": "0x2a"}}));
    assert!(
        !stub.seen().contains(&"-".to_string()),
        "nothing was refused"
    );
    state.remove_client(id).await;
}

#[tokio::test]
async fn oversized_and_exploding_replies_fail_the_connect() {
    // A reply that run-length expands past the bound: 4 KB on the wire, 290 KB expanded.
    let bomb = format!("a{}", "*~".repeat(3000));
    let stub_a = stub(move |_| vec![pkt(&bomb)]).await;
    let error = client(stub_a.addr.to_string(), quiet())
        .await
        .err()
        .expect("refused");
    assert!(error.contains("expands past"), "{error}");
    // A packet that never ends.
    let stub_b =
        stub(|_| vec![format!("${}", "a".repeat(wire::MAX_EXPANDED + 2)).into_bytes()]).await;
    let error = client(stub_b.addr.to_string(), quiet())
        .await
        .err()
        .expect("refused");
    assert!(error.contains("exceeds"), "{error}");
    // Bytes that are not a packet at all.
    let stub_c = stub(|_| vec![b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec()]).await;
    let error = client(stub_c.addr.to_string(), quiet())
        .await
        .err()
        .expect("refused");
    assert!(error.contains("outside a packet"), "{error}");
    // A target description that never ends is given up on at 1 MiB; the session goes on
    // without register names.
    let stub_d = stub(|request| {
        let reply = match request {
            r if r.starts_with("qSupported") => {
                "PacketSize=4000;QStartNoAckMode+;qXfer:features:read+".to_string()
            }
            "QStartNoAckMode" => "OK".into(),
            r if r.starts_with("qXfer") => format!("m{}", "<a>".repeat(1000)),
            "?" => "S05".into(),
            "p3" => "2a000000".into(),
            other => panic!("unexpected request {other}"),
        };
        vec![pkt(&reply)]
    })
    .await;
    let (state, id) = client(stub_d.addr.to_string(), quiet()).await.unwrap();
    let connected = wait_events(&state, id, "gdb_connected", 1).await;
    assert_eq!(connected[0]["register_names"], json!([]));
    let chunks = stub_d
        .seen()
        .iter()
        .filter(|r| r.starts_with("qXfer"))
        .count();
    assert!(
        (300..=400).contains(&chunks),
        "1 MiB in 3000-byte chunks, then no more: {chunks}"
    );
    // Without a description registers go by number.
    inject(
        &state,
        id,
        json!({"type":"gdb_read_registers","names":["r3"]}),
    )
    .await;
    let registers = wait_events(&state, id, "gdb_registers", 1).await;
    assert_eq!(registers[0], json!({"registers": {"r3": "0x2a"}}));
    let refused = inject(&state, id, json!({"type":"gdb_read_registers"})).await;
    assert!(
        matches!(refused, ClientSendOutcome::Rejected { .. }),
        "{refused:?}"
    );
    state.remove_client(id).await;
}

#[test]
fn descriptions_stop_replies_and_expansion() {
    // Depth costs nothing: a quarter of a million nested elements around one register.
    let deep = format!(
        "{}<reg name=\"only\" bitsize=\"16\"/>{}",
        "<f>".repeat(250_000),
        "</f>".repeat(250_000)
    );
    let registers = description::parse(&deep, &HashMap::new()).unwrap();
    assert_eq!(registers.names(8), ["only"]);
    // Numbering runs on from a regnum, across an included file, and generic names resolve.
    let files = HashMap::from([("core.xml".to_string(), CORE_XML.to_string())]);
    let registers = description::parse(MAIN_XML, &files).unwrap();
    assert_eq!(description::includes(MAIN_XML).unwrap(), ["core.xml"]);
    assert_eq!(registers.architecture.as_deref(), Some("aarch64"));
    assert_eq!(registers.number("sp"), Some(2));
    assert_eq!(registers.number("pc"), Some(32));
    assert_eq!(registers.number("extra0"), Some(40));
    assert_eq!(registers.bits(40), Some(32));
    assert_eq!(
        registers.number("r3"),
        None,
        "numbered names only without a description"
    );
    assert_eq!(
        registers
            .slice(32, "0".repeat(64).as_bytes())
            .map(<[u8]>::len),
        Some(16)
    );
    assert_eq!(
        registers.slice(40, "0".repeat(64).as_bytes()),
        None,
        "past the end of the block"
    );
    let lldb = description::parse(
        "<target><feature><reg name=\"rip\" regnum=\"16\" bitsize=\"64\" generic=\"pc\"/><reg name=\"rsp\" bitsize=\"64\"/></feature></target>",
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(
        (lldb.number("pc"), lldb.number("sp"), lldb.number("rsp")),
        (Some(16), Some(17), Some(17))
    );
    for bad in [
        "<target><reg name=\"odd\" bitsize=\"12\"/></target>".to_string(),
        "<target><reg name=\"big\" bitsize=\"1048576\"/></target>".to_string(),
        "<reg name=\"a\" bitsize=\"8\"/>".repeat(5000),
        "<target><reg name=\"n\" bitsize=\"8\" regnum=\"70000\"/></target>".to_string(),
    ] {
        assert!(
            description::parse(&bad, &HashMap::new()).is_err(),
            "{}",
            &bad[..40]
        );
    }

    // A stop reply the way debugserver writes it: extra keys are ignored.
    let stop = parse_stop(
        b"T11thread:ef8d739;threads:ef8d739;thread-pcs:100003f00;20:003f000001000000;metype:6;mecount:2;medata:1;memory:0x16fdff6b0=00;",
        &registers,
    )
    .unwrap();
    assert_eq!(
        stop,
        json!({"reason":"signal","signal":17,"thread":0xef8d739u64,"registers":{"pc":"0x100003f00"}})
    );
    assert_eq!(
        parse_stop(b"T05watch:7ffe0010;thread:p1.2;", &registers).unwrap(),
        json!({"reason":"watchpoint","signal":5,"watch_address":"0x7ffe0010","thread":2})
    );
    assert_eq!(
        parse_stop(b"X09", &registers).unwrap(),
        json!({"reason":"terminated","signal":9})
    );
    assert_eq!(
        parse_stop(b"W07;process:1", &registers).unwrap(),
        json!({"reason":"exited","exit_code":7})
    );
    assert!(parse_stop(b"OK", &registers).is_err());
    assert!(parse_stop(b"", &registers).is_err());

    assert_eq!(wire::expand(b"0* ", true, 64).unwrap(), b"0000");
    assert_eq!(wire::expand(b"a}\x03}]", false, 64).unwrap(), b"a#}");
    assert_eq!(
        wire::expand(b"0* ", false, 64).unwrap(),
        b"0* ",
        "gdb itself never sends runs"
    );
    for bad in [&b"*!"[..], b"a*\x1f", b"a*", b"}", b"a*~"] {
        assert!(wire::expand(bad, true, 64).is_err(), "{bad:?}");
    }
}
