//! The GDB remote stub over raw packets: acknowledgements and no-ack mode, feature
//! negotiation, the target description in chunks, the stop state and threads, registers (one
//! handler answer per stop and thread), memory, breakpoints, resumes, monitor commands, the
//! packet bounds, and `E01` when no handler answers.
use netget::cli::management::ServerForm;
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};

/// A small stopped program, as a script handler: code (NOPs) at 0x400000-0x402000, the
/// string "hello" on a zeroed stack page at 0x7ffe0000, threads 1 and 2, one software
/// breakpoint, and an exit with status 7 once nothing stops it. What it has to remember
/// between events (the pc and the breakpoint) is kept in the server's memory, the generic
/// facility; the stub itself stores nothing.
pub fn target_script(architecture: &str) -> String {
    let (first, step) = if architecture == "aarch64" {
        ("x0", 4)
    } else {
        ("rax", 1)
    };
    format!(
        r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
m=dict(l.split(': ',1) for l in i['server']['memory'].splitlines() if ': ' in l)
pc=int(m.get('pc','0x401000'),16); bp=m.get('bp','none')
a=[]
def remember(k,v): a.append({{'type':'append_memory','value':k+': '+v}})
def stop(reason,**more): a.append(dict(type='gdb_stop_reply',reason=reason,thread=1,threads=[1,2],**more))
if t=='gdb_stop_query': stop('signal',signal=5)
elif t=='gdb_resume':
    if e['action']=='step': remember('pc',hex(pc+{step})); stop('signal',signal=5)
    elif bp!='none' and int(bp,16)!=pc: remember('pc',bp); stop('breakpoint')
    else: a.append({{'type':'gdb_stop_reply','reason':'exited','exit_code':7}})
elif t=='gdb_read_registers':
    a.append({{'type':'gdb_registers','registers':{{'pc':hex(pc),'sp':'0x7ffe0000','{first}':42 if e['thread']==1 else '0x2b'}}}})
elif t=='gdb_write_registers':
    for k,v in e['registers'].items():
        if k in ('rip','pc'): remember('pc',v)
    a.append({{'type':'gdb_ok'}})
elif t=='gdb_read_memory':
    at=int(e['address'],16); n=e['length']
    if 0x400000<=at<0x402000: a.append({{'type':'gdb_memory','data':'90'*min(n,0x402000-at)}})
    elif at==0x7ffe0000 and n==5: a.append({{'type':'gdb_memory','data':'hello','encoding':'utf8'}})
    elif 0x7ffe0000<=at<0x7ffe1000:
        page=b'hello'+bytes(0x1000-5); a.append({{'type':'gdb_memory','data':page[at-0x7ffe0000:][:n].hex()}})
    else: a.append({{'type':'gdb_error','code':14}})
elif t=='gdb_write_memory':
    a.append({{'type':'gdb_ok'}} if int(e['address'],16)>=0x7ffe0000 else {{'type':'gdb_error','code':13}})
elif t=='gdb_breakpoint':
    if e['kind']=='software':
        remember('bp',e['address'] if e['operation']=='insert' else 'none'); a.append({{'type':'gdb_ok'}})
    elif e['kind']=='hardware': a.append({{'type':'gdb_unsupported'}})
    else: a.append({{'type':'gdb_error','code':28}})
elif t=='gdb_monitor_command': a.append({{'type':'gdb_monitor_output','output':'ran: '+e['command']+'\n'}})
print(json.dumps({{'actions':a}}))"#
    )
}

pub fn handlers(architecture: &str) -> Vec<Value> {
    vec![
        json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":target_script(architecture)}}),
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
        protocol: "gdb".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("Be a stopped program".into()),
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
    .map_err(|_| "the stub never bound a port".to_string())??;
    Ok((state, id, SocketAddr::from(([127, 0, 0, 1], addr.port()))))
}

pub async fn start(handlers: Vec<Value>, params: Value) -> (AppState, ServerId, SocketAddr) {
    try_start(handlers, params)
        .await
        .expect("start the GDB stub")
}

/// The events of one type the server raised, as their data.
pub async fn events(state: &AppState, id: ServerId, kind: &str) -> Vec<Value> {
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

pub fn frame(payload: &[u8]) -> Vec<u8> {
    let sum = payload.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    let mut out = vec![b'$'];
    out.extend_from_slice(payload);
    out.extend_from_slice(format!("#{sum:02x}").as_bytes());
    out
}

/// A debugger's side of the connection, speaking packets by hand.
pub struct Peer {
    pub stream: TcpStream,
    buf: Vec<u8>,
    /// Acknowledge what arrives, and expect what is sent to be acknowledged.
    pub ack: bool,
}

impl Peer {
    pub async fn connect(addr: SocketAddr) -> Self {
        Self {
            stream: TcpStream::connect(addr).await.unwrap(),
            buf: Vec::new(),
            ack: true,
        }
    }

    async fn fill(&mut self) -> bool {
        let mut chunk = [0u8; 8192];
        let n = tokio::time::timeout(Duration::from_secs(20), self.stream.read(&mut chunk))
            .await
            .expect("stub reply deadline")
            .unwrap_or(0);
        self.buf.extend_from_slice(&chunk[..n]);
        n > 0
    }

    /// The next byte the stub sent that is not part of a packet (`+` or `-`).
    pub async fn byte(&mut self) -> u8 {
        while self.buf.is_empty() {
            assert!(self.fill().await, "stub closed instead of answering");
        }
        self.buf.remove(0)
    }

    pub async fn send_raw(&mut self, payload: &[u8]) {
        self.stream.write_all(&frame(payload)).await.unwrap();
        if self.ack {
            assert_eq!(self.byte().await, b'+', "the stub acknowledges each packet");
        }
    }

    pub async fn recv(&mut self) -> String {
        loop {
            if let Some(hash) = self.buf.iter().position(|b| *b == b'#') {
                if self.buf.len() >= hash + 3 {
                    assert_eq!(
                        self.buf[0],
                        b'$',
                        "a packet starts with $: {:?}",
                        String::from_utf8_lossy(&self.buf)
                    );
                    let payload = self.buf[1..hash].to_vec();
                    let sum = payload.iter().fold(0u8, |a, b| a.wrapping_add(*b));
                    assert_eq!(
                        std::str::from_utf8(&self.buf[hash + 1..hash + 3]).unwrap(),
                        format!("{sum:02x}"),
                        "checksum of the stub's reply"
                    );
                    self.buf.drain(..hash + 3);
                    if self.ack {
                        self.stream.write_all(b"+").await.unwrap();
                    }
                    return String::from_utf8(payload).unwrap();
                }
            }
            assert!(self.fill().await, "stub closed instead of answering");
        }
    }

    /// The next packet exactly as framed, without acknowledging it.
    pub async fn raw_packet(&mut self) -> Vec<u8> {
        loop {
            if let Some(hash) = self.buf.iter().position(|b| *b == b'#') {
                if self.buf.len() >= hash + 3 {
                    return self.buf.drain(..hash + 3).collect();
                }
            }
            assert!(self.fill().await, "stub closed instead of answering");
        }
    }

    pub async fn ask(&mut self, payload: &str) -> String {
        self.send_raw(payload.as_bytes()).await;
        self.recv().await
    }

    /// The stub closes without sending anything more.
    pub async fn closed(mut self) {
        let mut rest = std::mem::take(&mut self.buf);
        let _ = tokio::time::timeout(Duration::from_secs(20), self.stream.read_to_end(&mut rest))
            .await
            .expect("the stub closes the connection");
        assert!(
            rest.is_empty(),
            "nothing after close: {:?}",
            String::from_utf8_lossy(&rest)
        );
    }

    /// A debugger past its handshake: no-ack mode, software breakpoints announced.
    pub async fn attached(addr: SocketAddr) -> Self {
        let mut peer = Self::connect(addr).await;
        peer.ask("qSupported:swbreak+;hwbreak+").await;
        assert_eq!(peer.ask("QStartNoAckMode").await, "OK");
        peer.ack = false;
        peer
    }
}

fn hex(text: &str) -> String {
    text.bytes().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn handshake_description_stop_state_and_threads() {
    let (state, id, addr) = start(handlers("x86_64"), json!({})).await;
    let mut peer = Peer::connect(addr).await;
    assert_eq!(
        peer.ask("qSupported:multiprocess+;swbreak+").await,
        "PacketSize=4000;QStartNoAckMode+;qXfer:features:read+;swbreak+;hwbreak+;vContSupported+"
    );
    // A corrupt packet is refused with '-', and the same packet sent well is then answered.
    peer.stream.write_all(b"$qC#00").await.unwrap();
    assert_eq!(peer.byte().await, b'-');
    assert_eq!(peer.ask("qC").await, "QC1");
    assert_eq!(peer.ask("QStartNoAckMode").await, "OK");
    peer.ack = false;
    // From here nothing is acknowledged: the next byte after a request is the reply's '$'.
    let first = peer.ask("qXfer:features:read:target.xml:0,40").await;
    assert_eq!((first.len(), &first[..6]), (65, "m<?xml"), "{first}");
    let rest = peer.ask("qXfer:features:read:target.xml:40,3fff").await;
    assert!(rest.starts_with('l'), "the last chunk is marked l");
    let xml = format!("{}{}", &first[1..], &rest[1..]);
    assert!(
        xml.contains("<architecture>i386:x86-64</architecture>"),
        "{xml}"
    );
    assert!(
        xml.contains("<feature name=\"org.gnu.gdb.i386.core\">"),
        "{xml}"
    );
    assert_eq!(
        xml.matches("<reg ").count(),
        40,
        "the forty amd64 core registers"
    );
    assert!(xml.contains("<reg name=\"rip\" bitsize=\"64\" type=\"code_ptr\"/>"));
    assert_eq!(
        peer.ask("qXfer:features:read:target.xml:ffff,10").await,
        "l"
    );
    assert_eq!(peer.ask("qXfer:features:read:other.xml:0,10").await, "E00");
    assert_eq!(peer.ask("?").await, "T05thread:1;");
    assert_eq!(peer.ask("qfThreadInfo").await, "m1,2");
    assert_eq!(peer.ask("qsThreadInfo").await, "l");
    assert_eq!(peer.ask("qAttached").await, "1");
    assert_eq!(peer.ask("Hg0").await, "OK");
    assert_eq!(peer.ask("Hg2").await, "OK");
    assert_eq!(peer.ask("Hc-1").await, "OK");
    assert_eq!(peer.ask("Hg9").await, "E01", "no such thread");
    assert_eq!(peer.ask("T2").await, "OK");
    assert_eq!(peer.ask("T9").await, "E01");
    assert_eq!(peer.ask("vCont?").await, "vCont;c;C;s;S");
    assert_eq!(peer.ask("qSymbol::").await, "OK");
    // What the stub does not implement gets the empty reply.
    for unknown in [
        "vMustReplyEmpty",
        "qTStatus",
        "qOffsets",
        "!",
        "x0,0",
        "vRun;",
        "Z9,1,1",
    ] {
        assert_eq!(peer.ask(unknown).await, "", "{unknown}");
    }
    assert_eq!(
        events(&state, id, "gdb_stop_query").await.len(),
        1,
        "the stop state is asked for once and reused by ?, qC, qfThreadInfo, H and T"
    );
    state.remove_server(id).await;
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "stop releases the port"
    );
}

#[tokio::test]
async fn registers_memory_breakpoints_resume_and_monitor() {
    let (state, id, addr) = start(handlers("x86_64"), json!({"architecture":"x86_64"})).await;
    let mut peer = Peer::attached(addr).await;

    // Registers: named values laid out by number, little-endian; no value is "unavailable".
    let all = peer.ask("g").await;
    assert_eq!(all.len(), 552, "17 x 8 + 7 x 4 + 8 x 10 + 8 x 4 bytes");
    assert_eq!(&all[..16], "2a00000000000000", "rax");
    assert_eq!(&all[16..32], "xxxxxxxxxxxxxxxx", "rbx was not given");
    assert_eq!(
        &all[7 * 16..8 * 16],
        "0000fe7f00000000",
        "rsp, from the alias sp"
    );
    assert_eq!(
        &all[16 * 16..17 * 16],
        "0010400000000000",
        "rip, from the alias pc"
    );
    assert_eq!(peer.ask("p10").await, "0010400000000000");
    assert_eq!(peer.ask("p0").await, "2a00000000000000");
    assert_eq!(peer.ask("p11").await, "xxxxxxxx", "eflags is 32 bits");
    assert_eq!(peer.ask("p28").await, "E01", "register 40 does not exist");
    assert_eq!(
        events(&state, id, "gdb_read_registers").await.len(),
        1,
        "one answer serves g and p"
    );
    assert_eq!(peer.ask("Hg2").await, "OK");
    assert_eq!(
        peer.ask("p0").await,
        "2b00000000000000",
        "thread 2 has its own answer"
    );
    assert_eq!(peer.ask("Hg1").await, "OK");
    let reads = events(&state, id, "gdb_read_registers").await;
    assert_eq!(reads.len(), 2);
    assert_eq!(reads[0]["thread"], 1);
    assert_eq!(reads[1]["thread"], 2);
    assert_eq!(reads[0]["register_names"].as_array().unwrap().len(), 40);

    // Writes reach the handler as named values, and the next read asks again.
    assert_eq!(peer.ask("P0=0500000000000000").await, "OK");
    let mut block = "xx".repeat(276);
    block.replace_range(16..32, "efbeadde00000000");
    assert_eq!(peer.ask(&format!("G{block}")).await, "OK");
    let writes = events(&state, id, "gdb_write_registers").await;
    assert_eq!(writes[0], json!({"thread":1,"registers":{"rax":"0x5"}}));
    assert_eq!(
        writes[1],
        json!({"thread":1,"registers":{"rbx":"0xdeadbeef"}})
    );
    assert_eq!(peer.ask("P28=00").await, "E01");
    assert_eq!(
        peer.ask("G00").await,
        "E01",
        "a block shorter than the layout"
    );
    assert_eq!(peer.ask("p0").await, "2a00000000000000");
    assert_eq!(events(&state, id, "gdb_read_registers").await.len(), 3);

    // Memory.
    assert_eq!(peer.ask("m401000,4").await, "90909090");
    assert_eq!(peer.ask("m7ffe0000,5").await, hex("hello"), "utf8 data");
    assert_eq!(
        peer.ask("m401ffe,8").await,
        "9090",
        "a short read is passed on"
    );
    assert_eq!(peer.ask("m10,4").await, "E0e", "the handler's error number");
    assert_eq!(
        peer.ask("m400000,ffffff").await.len(),
        2 * 8192,
        "one read is capped at 8192 bytes"
    );
    assert_eq!(peer.ask("mzz,4").await, "E01");
    assert_eq!(peer.ask("M7ffe0000,2:4142").await, "OK");
    assert_eq!(
        peer.ask("X7ffe0000,0:").await,
        "OK",
        "gdb's probe for binary writes"
    );
    // A binary write with an escaped '#' (}\x03), a NUL and a letter.
    peer.send_raw(b"X7ffe0010,3:}\x03\x00A").await;
    assert_eq!(peer.recv().await, "OK");
    assert_eq!(peer.ask("M400000,1:90").await, "E0d");
    assert_eq!(
        peer.ask("M7ffe0000,3:4142").await,
        "E01",
        "length and data disagree"
    );
    let writes = events(&state, id, "gdb_write_memory").await;
    assert_eq!(
        writes[0],
        json!({"address":"0x7ffe0000","length":2,"data":"4142"})
    );
    assert_eq!(
        writes[1],
        json!({"address":"0x7ffe0010","length":3,"data":"230041"})
    );
    assert_eq!(
        writes.len(),
        3,
        "the zero-length probe and the malformed write raise nothing"
    );

    // Breakpoints, and what a resume leads to.
    assert_eq!(
        peer.ask("Z1,401010,1").await,
        "",
        "hardware breakpoints: unsupported"
    );
    assert_eq!(peer.ask("Z2,7ffe0000,4").await, "E1c");
    assert_eq!(peer.ask("Z0,401010,1").await, "OK");
    let breakpoints = events(&state, id, "gdb_breakpoint").await;
    assert_eq!(
        breakpoints[2],
        json!({"operation":"insert","kind":"software","address":"0x401010","size":1})
    );
    assert_eq!(breakpoints[1]["kind"], "write_watchpoint");
    assert_eq!(peer.ask("vCont;c").await, "T05swbreak:;thread:1;");
    assert_eq!(
        peer.ask("p10").await,
        "1010400000000000",
        "registers are asked again after a resume"
    );
    assert_eq!(peer.ask("vCont;s:1;c").await, "T05thread:1;");
    assert_eq!(peer.ask("p10").await, "1110400000000000");
    assert_eq!(peer.ask("z0,401010,1").await, "OK");
    assert_eq!(peer.ask("C0b;401020").await, "W07");
    let resumes = events(&state, id, "gdb_resume").await;
    assert_eq!(resumes[0], json!({"action":"continue"}));
    assert_eq!(resumes[1], json!({"action":"step","thread":1}));
    assert_eq!(
        resumes[2],
        json!({"action":"continue","signal":11,"address":"0x401020"})
    );
    // The program is gone: nothing to read, and a resume says again how it ended.
    assert_eq!(peer.ask("g").await, "E01");
    assert_eq!(peer.ask("m401000,4").await, "E01");
    assert_eq!(peer.ask("c").await, "W07");
    assert_eq!(peer.ask("?").await, "W07");
    assert_eq!(events(&state, id, "gdb_resume").await.len(), 3);

    // A monitor command: console output in an O packet, then OK.
    peer.send_raw(format!("qRcmd,{}", hex("reset halt")).as_bytes())
        .await;
    assert_eq!(peer.recv().await, format!("O{}", hex("ran: reset halt\n")));
    assert_eq!(peer.recv().await, "OK");
    assert_eq!(peer.ask("qRcmd,zz").await, "E01");

    assert_eq!(peer.ask("D").await, "OK");
    peer.closed().await;
    state.remove_server(id).await;
}

#[tokio::test]
async fn aarch64_layout_and_a_stop_without_swbreak() {
    let (state, id, addr) = start(handlers("aarch64"), json!({"architecture":"aarch64"})).await;
    let mut peer = Peer::connect(addr).await;
    // This debugger does not announce swbreak, so a breakpoint stop is a plain SIGTRAP.
    peer.ask("qSupported").await;
    assert_eq!(peer.ask("QStartNoAckMode").await, "OK");
    peer.ack = false;
    let xml = peer.ask("qXfer:features:read:target.xml:0,3fff").await;
    assert!(
        xml.contains("<architecture>aarch64</architecture>"),
        "{xml}"
    );
    assert_eq!(xml.matches("<reg ").count(), 34);
    let all = peer.ask("g").await;
    assert_eq!(all.len(), 536, "33 x 8 + 4 bytes");
    assert_eq!(&all[..16], "2a00000000000000", "x0");
    assert_eq!(&all[31 * 16..32 * 16], "0000fe7f00000000", "sp");
    assert_eq!(&all[32 * 16..33 * 16], "0010400000000000", "pc");
    assert_eq!(&all[33 * 16..], "xxxxxxxx", "cpsr");
    assert_eq!(peer.ask("Z0,401010,4").await, "OK");
    assert_eq!(peer.ask("c").await, "T05thread:1;");
    assert_eq!(peer.ask("s").await, "T05thread:1;");
    assert_eq!(
        peer.ask("p20").await,
        "1410400000000000",
        "one instruction is four bytes"
    );
    assert_eq!(peer.ask("vKill;1").await, "OK");
    peer.closed().await;
    state.remove_server(id).await;
    let error = try_start(handlers("x86_64"), json!({"architecture":"mips"}))
        .await
        .err()
        .expect("an unknown architecture is refused at start");
    assert!(error.contains("x86_64 or aarch64"), "{error}");
}

#[tokio::test]
async fn bounds_and_framing_errors_close_the_connection() {
    let (state, id, addr) = start(handlers("x86_64"), json!({"idle_timeout_secs":2})).await;
    // A payload of exactly PacketSize bytes is a packet like any other...
    let mut peer = Peer::attached(addr).await;
    let exact = format!("qNothing{}", "a".repeat(0x4000 - 8));
    assert_eq!(peer.ask(&exact).await, "");
    // ...and one byte more is refused before its end arrives.
    peer.stream
        .write_all(format!("${}", "a".repeat(0x4001)).as_bytes())
        .await
        .unwrap();
    peer.closed().await;
    // A byte outside any packet.
    let mut peer = Peer::attached(addr).await;
    peer.stream.write_all(b"A").await.unwrap();
    peer.closed().await;
    // A bad checksum once acknowledgements are off cannot be retried.
    let mut peer = Peer::attached(addr).await;
    peer.stream.write_all(b"$qC#00").await.unwrap();
    peer.closed().await;
    // A debugger that keeps refusing a reply is not retransmitted to for ever.
    let mut peer = Peer::connect(addr).await;
    peer.send_raw(b"qC").await;
    let first = peer.raw_packet().await;
    assert_eq!(first, frame(b"QC1"));
    for _ in 0..3 {
        peer.stream.write_all(b"-").await.unwrap();
        assert_eq!(peer.raw_packet().await, first, "the same reply again");
    }
    peer.stream.write_all(b"-").await.unwrap();
    peer.closed().await;
    // k ends the session without a reply.
    let mut peer = Peer::attached(addr).await;
    peer.stream.write_all(&frame(b"k")).await.unwrap();
    peer.closed().await;
    // A silent debugger is dropped at the idle deadline (2 s here).
    let started = std::time::Instant::now();
    let peer = Peer::connect(addr).await;
    peer.closed().await;
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(1500) && waited < Duration::from_secs(15),
        "closed after {waited:?}"
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn a_request_no_handler_answers_gets_e01() {
    // No handler and an unreachable model.
    let (state, id, addr) = start(vec![], json!({})).await;
    let mut peer = Peer::attached(addr).await;
    for request in ["?", "qC", "g", "T1"] {
        assert_eq!(peer.ask(request).await, "E01", "{request}");
    }
    // Protocol plumbing still works without a handler.
    assert_eq!(peer.ask("qAttached").await, "1");
    assert!(peer
        .ask("qXfer:features:read:target.xml:0,3fff")
        .await
        .starts_with("l<?xml"));
    state.remove_server(id).await;

    // With the stop state known, each request reaches its own event, and fails the same way.
    let stopped = json!({"event_pattern":"gdb_stop_query","handler":{"type":"static","actions":[{"type":"gdb_stop_reply","reason":"signal"}]}});
    let (state, id, addr) = start(vec![stopped.clone()], json!({})).await;
    let mut peer = Peer::attached(addr).await;
    assert_eq!(peer.ask("?").await, "T05thread:1;");
    let monitor = format!("qRcmd,{}", hex("reset"));
    for request in [
        "g",
        "p0",
        "P0=0500000000000000",
        "m401000,4",
        "M401000,1:90",
        "Z0,401000,1",
        monitor.as_str(),
        "vCont;c",
    ] {
        assert_eq!(peer.ask(request).await, "E01", "{request}");
    }
    state.remove_server(id).await;

    // Answers the stub cannot put on the wire are refused the same way, never repaired.
    for (bad, request) in [
        // A register the layout does not have.
        (
            json!({"event_pattern":"gdb_read_registers","handler":{"type":"static","actions":[{"type":"gdb_registers","registers":{"x0":1}}]}}),
            "g",
        ),
        // A value wider than its register.
        (
            json!({"event_pattern":"gdb_read_registers","handler":{"type":"static","actions":[{"type":"gdb_registers","registers":{"eflags":"0x1ffffffff"}}]}}),
            "p11",
        ),
        // Two answers to one request.
        (
            json!({"event_pattern":"gdb_read_memory","handler":{"type":"static","actions":[{"type":"gdb_memory","data":"90"},{"type":"gdb_error","code":2}]}}),
            "m401000,1",
        ),
        // Not hex.
        (
            json!({"event_pattern":"gdb_read_memory","handler":{"type":"static","actions":[{"type":"gdb_memory","data":"zz"}]}}),
            "m401000,1",
        ),
        // An answer that belongs to another request.
        (
            json!({"event_pattern":"gdb_resume","handler":{"type":"static","actions":[{"type":"gdb_ok"}]}}),
            "c",
        ),
        // No bytes at all would read as "unsupported".
        (
            json!({"event_pattern":"gdb_read_memory","handler":{"type":"static","actions":[{"type":"gdb_memory","data":""}]}}),
            "m401000,1",
        ),
    ] {
        let (state, id, addr) = start(vec![stopped.clone(), bad], json!({})).await;
        let mut peer = Peer::attached(addr).await;
        assert_eq!(peer.ask(request).await, "E01", "{request}");
        state.remove_server(id).await;
    }
    for reply in [
        json!({"type":"gdb_stop_reply","reason":"paused"}),
        json!({"type":"gdb_stop_reply","reason":"signal","signal":0}),
        json!({"type":"gdb_stop_reply","reason":"signal","thread":0}),
        json!({"type":"gdb_stop_reply","reason":"watchpoint"}),
        json!({"type":"gdb_stop_reply","reason":"exited","exit_code":256}),
    ] {
        let handler =
            json!({"event_pattern":"gdb_stop_query","handler":{"type":"static","actions":[reply]}});
        let (state, id, addr) = start(vec![handler], json!({})).await;
        let mut peer = Peer::attached(addr).await;
        assert_eq!(peer.ask("?").await, "E01");
        state.remove_server(id).await;
    }
    // The other stop reasons, as the wire writes them.
    for (reply, wire) in [
        (
            json!({"type":"gdb_stop_reply","reason":"signal","signal":11,"thread":255}),
            "T0bthread:ff;",
        ),
        (
            json!({"type":"gdb_stop_reply","reason":"hardware_breakpoint"}),
            "T05hwbreak:;thread:1;",
        ),
        (
            json!({"type":"gdb_stop_reply","reason":"watchpoint","watch_address":"0x7ffe0010","thread":2}),
            "T05watch:7ffe0010;thread:2;",
        ),
        (
            json!({"type":"gdb_stop_reply","reason":"terminated","signal":9}),
            "X09",
        ),
        (json!({"type":"gdb_stop_reply","reason":"exited"}), "W00"),
    ] {
        let handler =
            json!({"event_pattern":"gdb_stop_query","handler":{"type":"static","actions":[reply]}});
        let (state, id, addr) = start(vec![handler], json!({})).await;
        let mut peer = Peer::attached(addr).await;
        assert_eq!(peer.ask("?").await, wire);
        state.remove_server(id).await;
    }
}
