//! The ADB device over raw messages: the connection handshake in both protocol versions,
//! the three authentication modes, shell and exec streams (the v2 shell protocol and the
//! legacy one), flow control, the sync requests, every bound, and what a host sees when no
//! handler answers.
use netget::cli::management::ServerForm;
use netget::server::adb::{keys, wire};
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use rsa::pkcs8::DecodePrivateKey;
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};

/// A throwaway RSA-2048 key generated for these tests. It authenticates nothing anywhere.
pub const TEST_KEY_PEM: &str = include_str!("test_adbkey.pem");

/// The public half of [`TEST_KEY_PEM`], as an adbkey.pub line: a key no peer holds.
pub fn other_public_key() -> String {
    let key = rsa::RsaPrivateKey::from_pkcs8_pem(TEST_KEY_PEM).unwrap();
    let text = keys::encode_public(&key, "nobody@nowhere").unwrap();
    String::from_utf8(text)
        .unwrap()
        .trim_end_matches('\0')
        .to_string()
}

/// A device as a script handler: a Pixel 8 with two entries under /sdcard, a few shell
/// commands, and a rule about who may connect (anyone whose key is not labelled mallory@).
pub const DEVICE_SCRIPT: &str = r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
if t=='adb_connect':
    ok=not e.get('key_comment','').startswith('mallory@')
    a={'type':'adb_accept','product':'shiba','model':'Pixel 8','device':'shiba'} if ok else {'type':'adb_refuse'}
elif t=='adb_shell_command':
    c=e['command']
    if c=='echo hi': a={'type':'adb_shell_output','stdout':'hi\n'}
    elif c=='fail': a={'type':'adb_shell_output','stdout':'','stderr':'boom\n','exit_code':3}
    elif c=='big': a={'type':'adb_shell_output','stdout':'x'*600000}
    elif c=='bin': a={'type':'adb_shell_output','stdout':'ff0001','encoding':'hex'}
    elif c=='silent': a={'type':'adb_shell_output','stdout':''}
    elif c=='nope': a={'type':'adb_refuse'}
    else: a={'type':'adb_shell_output','stdout':e['service']+': '+c+'\n'}
elif t=='adb_stat':
    p=e['path']
    if p=='/sdcard/hello.txt': a={'type':'adb_stat_result','exists':True,'kind':'file','size':22,'mtime':1700000000}
    elif p=='/sdcard/large.txt': a={'type':'adb_stat_result','exists':True,'kind':'file','size':300000}
    elif p=='/sdcard/blob.bin': a={'type':'adb_stat_result','exists':True,'kind':'file','size':6}
    elif p in ('/sdcard','/sdcard/'): a={'type':'adb_stat_result','exists':True,'kind':'directory','permissions':'771'}
    else: a={'type':'adb_stat_result','exists':False}
elif t=='adb_list':
    a={'type':'adb_directory_listing','entries':[{'name':'hello.txt','size':22,'mtime':1700000000},{'name':'Download','kind':'directory'}] if e['path'].rstrip('/')=='/sdcard' else []}
elif t=='adb_pull':
    p=e['path']
    if p=='/sdcard/hello.txt': a={'type':'adb_file_content','data':'hello from the device\n'}
    elif p=='/sdcard/blob.bin': a={'type':'adb_file_content','data':'deadbeef00ff','encoding':'hex'}
    elif p=='/sdcard/large.txt': a={'type':'adb_file_content','data':'A'*300000}
    else: a={'type':'adb_fail','message':'No such file or directory'}
elif t=='adb_push':
    a={'type':'adb_ok'} if e['path'].startswith('/sdcard/') else {'type':'adb_fail','message':'Permission denied'}
print(json.dumps({'actions':[a]}))"#;

pub fn handlers() -> Vec<Value> {
    vec![
        json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":DEVICE_SCRIPT}}),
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
        protocol: "adb".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("Be an Android phone".into()),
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
    .map_err(|_| "the device never bound a port".to_string())??;
    Ok((state, id, SocketAddr::from(([127, 0, 0, 1], addr.port()))))
}

pub async fn start(handlers: Vec<Value>, params: Value) -> (AppState, ServerId, SocketAddr) {
    try_start(handlers, params)
        .await
        .expect("start the ADB device")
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

pub const CNXN: &[u8; 4] = b"CNXN";
pub const AUTH: &[u8; 4] = b"AUTH";
pub const OPEN: &[u8; 4] = b"OPEN";
pub const OKAY: &[u8; 4] = b"OKAY";
pub const CLSE: &[u8; 4] = b"CLSE";
pub const WRTE: &[u8; 4] = b"WRTE";

/// A message as (command, arg0, arg1, payload).
pub type Msg = ([u8; 4], u32, u32, Vec<u8>);

/// An adb host speaking messages by hand.
pub struct Host {
    pub stream: TcpStream,
    /// Send and require payload checksums, as protocol version 0x01000000 does.
    pub checksums: bool,
}

impl Host {
    pub async fn connect(addr: SocketAddr) -> Self {
        Self {
            stream: TcpStream::connect(addr).await.unwrap(),
            checksums: false,
        }
    }

    pub async fn send(&mut self, command: &[u8; 4], arg0: u32, arg1: u32, data: &[u8]) {
        let word = u32::from_le_bytes(*command);
        let sum = if self.checksums || command == CNXN {
            data.iter().fold(0u32, |a, b| a.wrapping_add(u32::from(*b)))
        } else {
            0
        };
        let mut out = Vec::new();
        for field in [word, arg0, arg1, data.len() as u32, sum, word ^ 0xffff_ffff] {
            out.extend_from_slice(&field.to_le_bytes());
        }
        out.extend_from_slice(data);
        self.stream.write_all(&out).await.unwrap();
    }

    /// The next message, or `None` once the device has closed the connection.
    pub async fn next(&mut self) -> Option<Msg> {
        tokio::time::timeout(Duration::from_secs(20), async {
            let mut header = [0u8; 24];
            self.stream.read_exact(&mut header).await.ok()?;
            let word = |i: usize| u32::from_le_bytes(header[i..i + 4].try_into().unwrap());
            assert_eq!(word(20), word(0) ^ 0xffff_ffff, "magic");
            let mut data = vec![0u8; word(12) as usize];
            self.stream.read_exact(&mut data).await.ok()?;
            let sum = data.iter().fold(0u32, |a, b| a.wrapping_add(u32::from(*b)));
            assert_eq!(
                word(16),
                if self.checksums { sum } else { 0 },
                "checksums are sent exactly when the negotiated version has them"
            );
            Some((header[..4].try_into().unwrap(), word(4), word(8), data))
        })
        .await
        .expect("device reply deadline")
    }

    pub async fn expect(&mut self) -> Msg {
        self.next()
            .await
            .expect("the device closed instead of answering")
    }

    pub async fn closed(&mut self) {
        assert_eq!(self.next().await, None, "the device closes the connection");
    }

    /// A host past the handshake of a device without authentication.
    pub async fn connected(addr: SocketAddr) -> Self {
        let mut host = Self::connect(addr).await;
        host.send(
            CNXN,
            0x0100_0001,
            1024 * 1024,
            b"host::features=shell_v2,cmd",
        )
        .await;
        let (command, version, maxdata, banner) = host.expect().await;
        assert_eq!(
            (&command, version, maxdata),
            (CNXN, 0x0100_0001, 256 * 1024)
        );
        assert_eq!(
            String::from_utf8(banner).unwrap(),
            "device::ro.product.name=shiba;ro.product.model=Pixel_8;ro.product.device=shiba;features=shell_v2"
        );
        host
    }

    /// Open a stream and return the device's id for it.
    pub async fn open(&mut self, local: u32, service: &str) -> u32 {
        self.send(OPEN, local, 0, format!("{service}\0").as_bytes())
            .await;
        let (command, remote, to, data) = self.expect().await;
        assert_eq!(
            (&command, to, data.len()),
            (OKAY, local, 0),
            "{service} is opened"
        );
        remote
    }

    /// Everything the device writes to a stream until it closes it, acknowledging each write.
    pub async fn read_stream(&mut self, local: u32, remote: u32) -> Vec<Vec<u8>> {
        let mut writes = Vec::new();
        loop {
            let (command, from, to, data) = self.expect().await;
            assert_eq!((from, to), (remote, local), "stream ids");
            if &command == CLSE {
                return writes;
            }
            assert_eq!(&command, WRTE);
            writes.push(data);
            self.send(OKAY, local, remote, &[]).await;
        }
    }

    /// Write to a stream and take the device's acknowledgement.
    pub async fn write(&mut self, local: u32, remote: u32, data: &[u8]) {
        self.send(WRTE, local, remote, data).await;
        assert_eq!(self.expect().await, (*OKAY, remote, local, vec![]));
    }

    /// One reply written to the stream, acknowledged.
    pub async fn reply(&mut self, local: u32, remote: u32) -> Vec<u8> {
        let (command, from, to, data) = self.expect().await;
        assert_eq!((&command, from, to), (WRTE, remote, local));
        self.send(OKAY, local, remote, &[]).await;
        data
    }
}

fn sync(id: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut out = id.to_vec();
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

#[tokio::test]
async fn shell_and_exec_streams_in_both_shell_protocols() {
    let (state, id, addr) = start(handlers(), json!({"auth":"none"})).await;
    let mut host = Host::connected(addr).await;
    assert_eq!(
        events(&state, id, "adb_connect").await,
        [json!({"host_banner":"host::features=shell_v2,cmd","auth":"none"})]
    );

    // The v2 shell protocol: stdout, stderr and the exit status each in their own packet.
    let remote = host
        .open(7, "shell,v2,TERM=xterm-256color,raw:echo hi")
        .await;
    assert_eq!(
        host.read_stream(7, remote).await,
        [b"\x01\x03\x00\x00\x00hi\n\x03\x01\x00\x00\x00\x00".to_vec()]
    );
    let remote = host.open(8, "shell,v2,raw:fail").await;
    assert_eq!(
        host.read_stream(8, remote).await,
        [b"\x02\x05\x00\x00\x00boom\n\x03\x01\x00\x00\x00\x03".to_vec()]
    );
    // The legacy shell has no channel for either: the text is all there is.
    let remote = host.open(9, "shell:fail").await;
    assert_eq!(host.read_stream(9, remote).await, [b"boom\n".to_vec()]);
    let remote = host.open(10, "exec:bin").await;
    assert_eq!(host.read_stream(10, remote).await, [vec![0xff, 0x00, 0x01]]);
    let remote = host.open(11, "shell:silent").await;
    assert!(
        host.read_stream(11, remote).await.is_empty(),
        "no output: just the close"
    );
    let remote = host.open(12, "exec:uname -a").await;
    assert_eq!(
        host.read_stream(12, remote).await,
        [b"exec: uname -a\n".to_vec()]
    );
    // A host that closes first gets the device's close in answer, and data for a stream
    // that is gone gets a close too.
    let remote = host.open(13, "sync:").await;
    host.send(CLSE, 13, remote, &[]).await;
    assert_eq!(host.expect().await, (*CLSE, remote, 13, vec![]));
    host.send(WRTE, 13, remote, b"late").await;
    assert_eq!(host.expect().await, (*CLSE, remote, 13, vec![]));

    // Refusals: the handler's, an interactive shell, and services this device does not offer.
    for (local, service) in [
        (20, "shell:nope"),
        (21, "shell:"),
        (22, "shell,v2,pty:"),
        (23, "reboot:"),
        (24, "tcp:8080"),
        (25, "sync:x"),
    ] {
        host.send(OPEN, local, 0, format!("{service}\0").as_bytes())
            .await;
        assert_eq!(host.expect().await, (*CLSE, 0, local, vec![]), "{service}");
    }
    let commands = events(&state, id, "adb_shell_command").await;
    assert_eq!(commands[0], json!({"command":"echo hi","service":"shell"}));
    assert_eq!(commands[3], json!({"command":"bin","service":"exec"}));
    assert_eq!(
        commands.len(),
        7,
        "the interactive shells and other services raise nothing"
    );
    state.remove_server(id).await;
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "stop releases the port"
    );
}

#[tokio::test]
async fn an_old_host_gets_checksums_and_4096_byte_payloads() {
    let (state, id, addr) = start(handlers(), json!({"auth":"none"})).await;
    let mut host = Host::connect(addr).await;
    host.checksums = true;
    host.send(CNXN, 0x0100_0000, 4096, b"host::").await;
    let (command, version, maxdata, _) = host.expect().await;
    assert_eq!(
        (&command, version, maxdata),
        (CNXN, 0x0100_0000, 256 * 1024)
    );
    // 600 000 bytes arrive in payloads of at most 4096, one per acknowledgement.
    let remote = host.open(1, "shell:big").await;
    let writes = host.read_stream(1, remote).await;
    assert_eq!(writes.len(), 147, "ceil(600000 / 4096)");
    assert!(writes[..146].iter().all(|w| w.len() == 4096));
    assert_eq!(writes.iter().map(Vec::len).sum::<usize>(), 600_000);
    // With the v2 protocol each packet's header fits the same payload.
    let remote = host.open(2, "shell,v2:big").await;
    let writes = host.read_stream(2, remote).await;
    assert!(writes.iter().all(|w| w.len() <= 4096));
    let mut stream: Vec<u8> = writes.concat();
    let mut total = 0;
    while let Some((kind, data)) = wire::take_shell_packet(&mut stream, 1 << 20).unwrap() {
        match kind {
            1 => total += data.len(),
            3 => assert_eq!(data, [0]),
            other => panic!("unexpected shell packet {other}"),
        }
    }
    assert_eq!(total, 600_000);
    // A payload whose checksum is wrong ends the connection.
    let mut bad = Host::connect(addr).await;
    bad.checksums = true;
    bad.send(CNXN, 0x0100_0000, 4096, b"host::").await;
    bad.expect().await;
    // From here this host writes a zero where the checksum belongs.
    bad.checksums = false;
    bad.send(OPEN, 1, 0, b"shell:echo hi\0").await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(20), async {
            let mut rest = Vec::new();
            let _ = bad.stream.read_to_end(&mut rest).await;
            rest
        })
        .await
        .expect("the device closes"),
        Vec::<u8>::new(),
        "nothing is answered to a corrupt payload"
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn sync_stat_list_pull_and_push() {
    let (state, id, addr) = start(handlers(), json!({"auth":"none","max_push_bytes":100000})).await;
    let mut host = Host::connected(addr).await;
    let remote = host.open(5, "sync:").await;

    host.write(5, remote, &sync(b"STAT", b"/sdcard/hello.txt"))
        .await;
    assert_eq!(
        host.reply(5, remote).await,
        [b"STAT".to_vec(), words(&[0o100644, 22, 1_700_000_000])].concat()
    );
    host.write(5, remote, &sync(b"STAT", b"/sdcard")).await;
    assert_eq!(
        host.reply(5, remote).await,
        [b"STAT".to_vec(), words(&[0o040771, 0, 0])].concat()
    );
    host.write(5, remote, &sync(b"STAT", b"/nowhere")).await;
    assert_eq!(
        host.reply(5, remote).await,
        [b"STAT".to_vec(), words(&[0, 0, 0])].concat(),
        "mode 0: does not exist"
    );

    host.write(5, remote, &sync(b"LIST", b"/sdcard")).await;
    let listing = [
        b"DENT".to_vec(),
        words(&[0o100644, 22, 1_700_000_000, 9]),
        b"hello.txt".to_vec(),
        b"DENT".to_vec(),
        words(&[0o040755, 0, 0, 8]),
        b"Download".to_vec(),
        b"DONE".to_vec(),
        vec![0; 16],
    ]
    .concat();
    assert_eq!(host.reply(5, remote).await, listing);

    host.write(5, remote, &sync(b"RECV", b"/sdcard/hello.txt"))
        .await;
    assert_eq!(
        host.reply(5, remote).await,
        [
            sync(b"DATA", b"hello from the device\n"),
            b"DONE".to_vec(),
            vec![0; 4]
        ]
        .concat()
    );
    host.write(5, remote, &sync(b"RECV", b"/sdcard/blob.bin"))
        .await;
    assert_eq!(
        host.reply(5, remote).await,
        [
            sync(b"DATA", &[0xde, 0xad, 0xbe, 0xef, 0x00, 0xff]),
            b"DONE".to_vec(),
            vec![0; 4]
        ]
        .concat()
    );
    host.write(5, remote, &sync(b"RECV", b"/sdcard/none")).await;
    assert_eq!(
        host.reply(5, remote).await,
        sync(b"FAIL", b"No such file or directory")
    );
    // 300 000 bytes: DATA chunks of at most 64 KiB, in payloads of at most 256 KiB.
    host.write(5, remote, &sync(b"RECV", b"/sdcard/large.txt"))
        .await;
    let first = host.reply(5, remote).await;
    let second = host.reply(5, remote).await;
    assert_eq!(
        (first.len(), second.len()),
        (256 * 1024, 300_000 + 5 * 8 + 8 - 256 * 1024)
    );
    assert_eq!(&first[..8], [b"DATA".to_vec(), words(&[65536])].concat());

    // A push: the request, its data in two chunks split across two writes, and the end.
    let mut push = sync(b"SEND", b"/sdcard/notes.txt,33188");
    push.extend(sync(b"DATA", b"first line\n"));
    host.write(5, remote, &push[..20]).await;
    let mut rest = push[20..].to_vec();
    rest.extend(sync(b"DATA", b"second line\n"));
    rest.extend([b"DONE".to_vec(), words(&[1_700_000_123])].concat());
    host.write(5, remote, &rest).await;
    assert_eq!(
        host.reply(5, remote).await,
        [b"OKAY".to_vec(), words(&[0])].concat()
    );
    // Binary content reaches the handler as hex; a refused push carries the handler's words.
    let mut push = sync(b"SEND", b"/system/x.bin,33261");
    push.extend(sync(b"DATA", &[0xff, 0xfe, 0x00]));
    push.extend([b"DONE".to_vec(), words(&[7])].concat());
    host.write(5, remote, &push).await;
    assert_eq!(
        host.reply(5, remote).await,
        sync(b"FAIL", b"Permission denied")
    );
    let pushes = events(&state, id, "adb_push").await;
    assert_eq!(
        pushes[0],
        json!({"path":"/sdcard/notes.txt","permissions":"644","mtime":1_700_000_123,"size":23,"data":"first line\nsecond line\n","encoding":"utf8"})
    );
    assert_eq!(
        pushes[1],
        json!({"path":"/system/x.bin","permissions":"755","mtime":7,"size":3,"data":"fffe00","encoding":"hex"})
    );

    host.write(5, remote, &sync(b"QUIT", b"")).await;
    assert_eq!(host.expect().await, (*CLSE, remote, 5, vec![]));

    // Past max_push_bytes the push fails and the stream closes, without an event.
    let remote = host.open(6, "sync:").await;
    let mut push = sync(b"SEND", b"/sdcard/huge.txt,33188");
    push.extend(sync(b"DATA", &vec![b'a'; 60000]));
    push.extend(sync(b"DATA", &vec![b'a'; 60000]));
    host.write(6, remote, &push).await;
    assert_eq!(
        host.reply(6, remote).await,
        sync(b"FAIL", b"file too large")
    );
    assert_eq!(host.expect().await, (*CLSE, remote, 6, vec![]));
    // A binary file past 64 KiB cannot be shown to a handler: it fails, the stream stays.
    let remote = host.open(7, "sync:").await;
    let mut push = sync(b"SEND", b"/sdcard/big.bin,33188");
    push.extend(sync(b"DATA", &vec![0xff; 40000]));
    push.extend(sync(b"DATA", &vec![0xff; 40000]));
    push.extend([b"DONE".to_vec(), words(&[0])].concat());
    host.write(7, remote, &push).await;
    assert_eq!(
        host.reply(7, remote).await,
        sync(b"FAIL", b"binary file too large")
    );
    assert_eq!(events(&state, id, "adb_push").await.len(), 2);
    // Malformed sync requests close the stream: an unknown id, a path past 1024 bytes, a
    // chunk past 64 KiB, data with no SEND before it.
    for (local, bad) in [
        (30, sync(b"HELO", b"x")),
        (31, [b"STAT".to_vec(), words(&[1025])].concat()),
        (
            32,
            [
                sync(b"SEND", b"/sdcard/a,33188"),
                b"DATA".to_vec(),
                words(&[65537]),
            ]
            .concat(),
        ),
        (33, sync(b"DATA", b"orphan")),
        (34, [b"DONE".to_vec(), words(&[0])].concat()),
    ] {
        let remote = host.open(local, "sync:").await;
        host.write(local, remote, &bad).await;
        assert_eq!(
            host.expect().await,
            (*CLSE, remote, local, vec![]),
            "stream {local}"
        );
    }
    state.remove_server(id).await;
}

#[tokio::test]
async fn authentication_by_key_by_handler_and_refused() {
    let key = rsa::RsaPrivateKey::from_pkcs8_pem(TEST_KEY_PEM).unwrap();
    let public = |comment: &str| keys::encode_public(&key, comment).unwrap();
    let authorized = String::from_utf8(public("dev@workstation")).unwrap();
    let authorized = authorized.trim_end_matches('\0').to_string();
    let parsed = keys::PublicKey::parse(authorized.as_bytes()).unwrap();
    assert_eq!(parsed.comment, "dev@workstation");
    assert_eq!(
        parsed.fingerprint.len(),
        47,
        "sixteen bytes, colon-separated"
    );
    let hello = b"host::features=shell_v2";

    // A key in authorized_keys: its signature over the device's token is checked in Rust.
    let (state, id, addr) = start(
        handlers(),
        json!({"auth":"keys","authorized_keys":[authorized]}),
    )
    .await;
    let mut host = Host::connect(addr).await;
    host.send(CNXN, 0x0100_0001, 1 << 20, hello).await;
    let (command, kind, _, token) = host.expect().await;
    assert_eq!((&command, kind, token.len()), (AUTH, 1, 20));
    // A signature over some other token is not accepted: the device asks again.
    host.send(AUTH, 2, 0, &keys::sign(&key, &[7u8; 20]).unwrap())
        .await;
    let (command, kind, _, second) = host.expect().await;
    assert_eq!((&command, kind), (AUTH, 1));
    assert_ne!(token, second, "a new token each time");
    host.send(AUTH, 2, 0, &keys::sign(&key, &second).unwrap())
        .await;
    let (command, _, _, banner) = host.expect().await;
    assert_eq!(&command, CNXN, "{}", String::from_utf8_lossy(&banner));
    assert_eq!(
        events(&state, id, "adb_connect").await,
        [
            json!({"host_banner":"host::features=shell_v2","auth":"authorized_key","key_fingerprint":parsed.fingerprint,"key_comment":"dev@workstation"})
        ]
    );
    // In this mode a key that is only presented is not enough, and nobody is asked.
    let mut host = Host::connect(addr).await;
    host.send(CNXN, 0x0100_0001, 1 << 20, hello).await;
    host.expect().await;
    host.send(AUTH, 3, 0, &public("alice@trusted")).await;
    host.closed().await;
    // Four signatures that verify against nothing, and the device hangs up.
    let mut host = Host::connect(addr).await;
    host.send(CNXN, 0x0100_0001, 1 << 20, hello).await;
    for _ in 0..4 {
        assert_eq!(host.expect().await.0, *AUTH);
        host.send(AUTH, 2, 0, &[0u8; 256]).await;
    }
    host.closed().await;
    assert_eq!(events(&state, id, "adb_connect").await.len(), 1);
    state.remove_server(id).await;

    // The default: the handler judges a presented key by its fingerprint and label, as a
    // device's owner does.
    let (state, id, addr) = start(handlers(), json!({})).await;
    let mut host = Host::connect(addr).await;
    host.send(CNXN, 0x0100_0001, 1 << 20, hello).await;
    host.expect().await;
    host.send(AUTH, 3, 0, &public("alice@trusted")).await;
    assert_eq!(host.expect().await.0, *CNXN);
    let mut host = Host::connect(addr).await;
    host.send(CNXN, 0x0100_0001, 1 << 20, hello).await;
    host.expect().await;
    host.send(AUTH, 3, 0, &public("mallory@elsewhere")).await;
    host.closed().await;
    let asked = events(&state, id, "adb_connect").await;
    assert_eq!(asked[0]["auth"], "public_key");
    assert_eq!(asked[0]["key_comment"], "alice@trusted");
    assert_eq!(asked[0]["key_fingerprint"], parsed.fingerprint.as_str());
    assert_eq!(asked[1]["key_comment"], "mallory@elsewhere");
    // A key that is not a key is refused without asking.
    let mut host = Host::connect(addr).await;
    host.send(CNXN, 0x0100_0001, 1 << 20, hello).await;
    host.expect().await;
    host.send(AUTH, 3, 0, b"bm90IGEga2V5 nobody@trusted\0")
        .await;
    host.closed().await;
    assert_eq!(events(&state, id, "adb_connect").await.len(), 2);
    state.remove_server(id).await;

    for (params, wanted) in [
        (json!({"auth":"keys"}), "needs authorized_keys"),
        (json!({"auth":"password"}), "handler, keys or none"),
        (
            json!({"authorized_keys":["bm90IGEga2V5"]}),
            "authorized_keys[0]",
        ),
        (json!({"max_push_bytes":0}), "max_push_bytes"),
    ] {
        let error = try_start(handlers(), params)
            .await
            .err()
            .expect("refused at start");
        assert!(error.contains(wanted), "{error}");
    }
}

#[tokio::test]
async fn bounds_close_the_connection_or_refuse_the_stream() {
    let (state, id, addr) = start(handlers(), json!({"auth":"none","idle_timeout_secs":2})).await;
    // The first message must be CNXN.
    let mut host = Host::connect(addr).await;
    host.send(OPEN, 1, 0, b"shell:echo hi\0").await;
    host.closed().await;
    // A CNXN banner larger than a first message may be.
    let mut host = Host::connect(addr).await;
    host.send(CNXN, 0x0100_0001, 1 << 20, &vec![b'a'; 4097])
        .await;
    host.closed().await;
    // A payload one byte past the announced maximum is refused from its header alone...
    let mut host = Host::connected(addr).await;
    let remote = host.open(1, "sync:").await;
    let mut header = Vec::new();
    for field in [
        u32::from_le_bytes(*WRTE),
        1,
        remote,
        256 * 1024 + 1,
        0,
        u32::from_le_bytes(*WRTE) ^ 0xffff_ffff,
    ] {
        header.extend_from_slice(&field.to_le_bytes());
    }
    host.stream.write_all(&header).await.unwrap();
    host.closed().await;
    // ...and one of exactly the maximum is a message like any other.
    let mut host = Host::connected(addr).await;
    let remote = host.open(1, "shell:silent").await;
    assert!(host.read_stream(1, remote).await.is_empty());
    let remote = host.open(2, "sync:").await;
    host.send(CLSE, 2, remote, &[]).await;
    host.expect().await;
    host.send(WRTE, 2, remote, &vec![0u8; 256 * 1024]).await;
    assert_eq!(
        host.expect().await,
        (*CLSE, remote, 2, vec![]),
        "read whole, answered for a closed stream"
    );
    // A header whose magic does not match, an unknown command, a second CNXN.
    let mut host = Host::connected(addr).await;
    host.stream
        .write_all(&[words(&[u32::from_le_bytes(*OKAY), 0, 0, 0, 0, 1])].concat())
        .await
        .unwrap();
    host.closed().await;
    let mut host = Host::connected(addr).await;
    host.send(b"SYNC", 0, 0, &[]).await;
    host.closed().await;
    let mut host = Host::connected(addr).await;
    host.send(CNXN, 0x0100_0001, 4096, b"host::").await;
    host.closed().await;
    // Sixteen streams may be open; the seventeenth is refused and the others live on.
    let mut host = Host::connected(addr).await;
    let mut remotes = Vec::new();
    for local in 1..=16 {
        remotes.push(host.open(local, "sync:").await);
    }
    host.send(OPEN, 17, 0, b"sync:\0").await;
    assert_eq!(host.expect().await, (*CLSE, 0, 17, vec![]));
    host.write(16, remotes[15], &sync(b"STAT", b"/sdcard"))
        .await;
    assert_eq!(host.reply(16, remotes[15]).await.len(), 16);
    host.send(CLSE, 1, remotes[0], &[]).await;
    host.expect().await;
    host.open(18, "sync:").await;
    // A silent host is disconnected at the idle deadline (2 s here).
    let started = std::time::Instant::now();
    let mut host = Host::connected(addr).await;
    host.closed().await;
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(1500) && waited < Duration::from_secs(15),
        "closed after {waited:?}"
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn a_request_no_handler_answers_is_refused() {
    // No handler and an unreachable model: nobody admits the host, so it is not connected.
    let (state, id, addr) = start(vec![], json!({"auth":"none"})).await;
    let mut host = Host::connect(addr).await;
    host.send(CNXN, 0x0100_0001, 1 << 20, b"host::").await;
    host.closed().await;
    state.remove_server(id).await;

    // Admitted, but nothing answers what follows.
    let accept = json!({"event_pattern":"adb_connect","handler":{"type":"static","actions":[{"type":"adb_accept","product":"shiba","model":"Pixel 8","device":"shiba"}]}});
    let (state, id, addr) = start(vec![accept.clone()], json!({"auth":"none"})).await;
    let mut host = Host::connected(addr).await;
    host.send(OPEN, 1, 0, b"shell,v2,raw:id\0").await;
    assert_eq!(
        host.expect().await,
        (*CLSE, 0, 1, vec![]),
        "the command is not run"
    );
    // STAT and LIST have no way to say "failed": the stream closes instead of claiming the
    // path is missing or the directory empty.
    let remote = host.open(2, "sync:").await;
    host.write(2, remote, &sync(b"STAT", b"/sdcard")).await;
    assert_eq!(host.expect().await, (*CLSE, remote, 2, vec![]));
    let remote = host.open(3, "sync:").await;
    host.write(3, remote, &sync(b"LIST", b"/sdcard")).await;
    assert_eq!(host.expect().await, (*CLSE, remote, 3, vec![]));
    // RECV and SEND can fail in words: a fixed category, nothing of the error itself.
    let remote = host.open(4, "sync:").await;
    host.write(4, remote, &sync(b"RECV", b"/sdcard/hello.txt"))
        .await;
    assert_eq!(
        host.reply(4, remote).await,
        sync(b"FAIL", b"request could not be processed")
    );
    let mut push = sync(b"SEND", b"/sdcard/a.txt,33188");
    push.extend(sync(b"DATA", b"x"));
    push.extend([b"DONE".to_vec(), words(&[0])].concat());
    host.write(4, remote, &push).await;
    assert_eq!(
        host.reply(4, remote).await,
        sync(b"FAIL", b"request could not be processed")
    );
    state.remove_server(id).await;

    // Answers that cannot go on the wire are refused the same way.
    for (bad, service, request) in [
        (
            json!({"event_pattern":"adb_shell_command","handler":{"type":"static","actions":[{"type":"adb_shell_output","stdout":"zz","encoding":"hex"}]}}),
            "exec:x",
            None,
        ),
        (
            json!({"event_pattern":"adb_shell_command","handler":{"type":"static","actions":[{"type":"adb_shell_output","stdout":"a","exit_code":256}]}}),
            "shell:x",
            None,
        ),
        (
            json!({"event_pattern":"adb_shell_command","handler":{"type":"static","actions":[{"type":"adb_shell_output","stdout":"a"},{"type":"adb_shell_output","stdout":"b"}]}}),
            "shell:x",
            None,
        ),
        (
            json!({"event_pattern":"adb_stat","handler":{"type":"static","actions":[{"type":"adb_stat_result","exists":true,"kind":"socket"}]}}),
            "sync:",
            Some(sync(b"STAT", b"/x")),
        ),
        (
            json!({"event_pattern":"adb_stat","handler":{"type":"static","actions":[{"type":"adb_stat_result","exists":true,"permissions":"999"}]}}),
            "sync:",
            Some(sync(b"STAT", b"/x")),
        ),
        (
            json!({"event_pattern":"adb_list","handler":{"type":"static","actions":[{"type":"adb_directory_listing","entries":[{"name":"a/b"}]}]}}),
            "sync:",
            Some(sync(b"LIST", b"/x")),
        ),
    ] {
        let (state, id, addr) = start(vec![accept.clone(), bad], json!({"auth":"none"})).await;
        let mut host = Host::connected(addr).await;
        match request {
            None => {
                host.send(OPEN, 1, 0, format!("{service}\0").as_bytes())
                    .await;
                assert_eq!(host.expect().await, (*CLSE, 0, 1, vec![]), "{service}");
            }
            Some(request) => {
                let remote = host.open(1, service).await;
                host.write(1, remote, &request).await;
                assert_eq!(host.expect().await, (*CLSE, remote, 1, vec![]));
            }
        }
        state.remove_server(id).await;
    }
    // A banner field that would break the banner's own syntax refuses the connection.
    for model in ["Pixel;features=root", "", "a=b"] {
        let handler = json!({"event_pattern":"adb_connect","handler":{"type":"static","actions":[{"type":"adb_accept","product":"p","model":model,"device":"d"}]}});
        let (state, id, addr) = start(vec![handler], json!({"auth":"none"})).await;
        let mut host = Host::connect(addr).await;
        host.send(CNXN, 0x0100_0001, 1 << 20, b"host::").await;
        host.closed().await;
        state.remove_server(id).await;
    }
}
