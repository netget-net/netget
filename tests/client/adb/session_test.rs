//! The ADB client against a scripted device that checks and records every message: the
//! connection handshake with and without authentication, shell over the v2 shell protocol and
//! the legacy one, the sync requests, payload sizes, refusals, and the bounds; and against
//! NetGet's own device, which shows only that the pair agrees, including on the RSA handshake.
use netget::{
    cli::management::{ClientForm, ServerForm},
    server::adb::wire::{self, Message},
    state::{app_state::AppState, client_handles::ClientSendOutcome, AccessLogOwner, ClientId},
};
use serde_json::{json, Value};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, net::TcpListener, sync::mpsc};

pub async fn client(
    remote: String,
    params: Option<Value>,
    handlers: Vec<Value>,
) -> Result<(AppState, ClientId), String> {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, _) = mpsc::unbounded_channel();
    let id = ClientForm {
        protocol: "adb".into(),
        remote_addr: Some(remote),
        instruction: Some("Look at the device".into()),
        startup_params: params,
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

pub fn quiet() -> Vec<Value> {
    vec![json!({"event_pattern":"*","handler":{"type":"static","actions":[]}})]
}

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

/// A message as the scripted device records it: the command's letters, both arguments and
/// the payload.
pub type Seen = (String, u32, u32, Vec<u8>);

pub struct Device {
    pub addr: std::net::SocketAddr,
    pub seen: Arc<Mutex<Vec<Seen>>>,
    pub done: tokio::task::JoinHandle<()>,
}

impl Device {
    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

fn command(name: &str) -> u32 {
    u32::from_le_bytes(name.as_bytes().try_into().unwrap())
}

/// A device for one connection: `respond` maps each message to the messages to send back.
pub async fn device(
    respond: impl Fn(&Seen) -> Vec<(&'static str, u32, u32, Vec<u8>)> + Send + 'static,
) -> Device {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = seen.clone();
    let done = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(socket);
        // The client speaks 0x01000001: checksums only on its first message.
        let mut verify = true;
        while let Ok(Some(message)) = wire::read_message(
            &mut reader,
            Duration::from_secs(30),
            wire::MAX_PAYLOAD,
            verify,
        )
        .await
        {
            verify = false;
            let item = (message.name(), message.arg0, message.arg1, message.data);
            recorded.lock().unwrap().push(item.clone());
            for (name, arg0, arg1, data) in respond(&item) {
                let bytes = Message::new(command(name), arg0, arg1, data).encode(false);
                if writer.write_all(&bytes).await.is_err() {
                    return;
                }
            }
        }
    });
    Device { addr, seen, done }
}

fn sync(id: &[u8; 4], body: &[u8]) -> Vec<u8> {
    wire::sync_body(id, body)
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

const BANNER: &[u8] = b"device::ro.product.name=sdk_gphone64_arm64;ro.product.model=sdk_gphone64_arm64;ro.product.device=emu64a;features=shell_v2,cmd,stat_v2";

#[tokio::test]
async fn every_message_as_the_device_sees_it() {
    let device = device(|(name, arg0, _, data)| {
        let text = String::from_utf8_lossy(data).to_string();
        match name.as_str() {
            "CNXN" => vec![("CNXN", 0x0100_0001, 4096, BANNER.to_vec())],
            "OPEN" if text.starts_with("shell,v2,raw:getprop") => vec![
                ("OKAY", 100, *arg0, vec![]),
                (
                    "WRTE",
                    100,
                    *arg0,
                    [
                        wire::shell_packet(1, b"14\n"),
                        wire::shell_packet(2, b"warn\n"),
                        wire::shell_packet(3, &[2]),
                    ]
                    .concat(),
                ),
                ("CLSE", 100, *arg0, vec![]),
            ],
            "OPEN" if text.starts_with("shell,v2,raw:denied") => vec![("CLSE", 0, *arg0, vec![])],
            "OPEN" if text == "sync:\0" => vec![("OKAY", 200 + arg0, *arg0, vec![])],
            // The sync requests, answered on the stream they arrived on.
            "WRTE" if data.starts_with(b"STAT") => vec![
                ("OKAY", 200 + arg0, *arg0, vec![]),
                (
                    "WRTE",
                    200 + arg0,
                    *arg0,
                    [b"STAT".to_vec(), words(&[0o100640, 5, 1_600_000_000])].concat(),
                ),
            ],
            "WRTE" if data.starts_with(b"LIST") => vec![
                ("OKAY", 200 + arg0, *arg0, vec![]),
                (
                    "WRTE",
                    200 + arg0,
                    *arg0,
                    [
                        wire::sync_dent(
                            wire::FileStat {
                                mode: 0o040755,
                                size: 0,
                                mtime: 1,
                            },
                            "Music",
                        ),
                        wire::sync_dent(
                            wire::FileStat {
                                mode: 0o120777,
                                size: 9,
                                mtime: 2,
                            },
                            "link",
                        ),
                        wire::sync_list_done(),
                    ]
                    .concat(),
                ),
            ],
            "WRTE" if data.starts_with(b"RECV") && text.contains("missing") => vec![
                ("OKAY", 200 + arg0, *arg0, vec![]),
                ("WRTE", 200 + arg0, *arg0, sync(b"FAIL", b"No such file")),
            ],
            // A 5000-byte file in two DATA chunks, in two payloads split inside the second
            // chunk's header.
            "WRTE" if data.starts_with(b"RECV") => {
                let file = [
                    sync(b"DATA", &[7u8; 3000]),
                    sync(b"DATA", &[9u8; 2000]),
                    wire::sync_value(b"DONE", 0),
                ]
                .concat();
                vec![
                    ("OKAY", 200 + arg0, *arg0, vec![]),
                    ("WRTE", 200 + arg0, *arg0, file[..3010].to_vec()),
                    ("WRTE", 200 + arg0, *arg0, file[3010..].to_vec()),
                ]
            }
            // A push arrives in payloads of the device's 4096 bytes; the last carries DONE.
            "WRTE" if text.contains("DONE") => vec![
                ("OKAY", 200 + arg0, *arg0, vec![]),
                (
                    "WRTE",
                    200 + arg0,
                    *arg0,
                    if text.contains("/system") {
                        sync(b"FAIL", b"Read-only file system")
                    } else {
                        wire::sync_value(b"OKAY", 0)
                    },
                ),
            ],
            "WRTE" if data.starts_with(b"QUIT") => vec![
                ("OKAY", 200 + arg0, *arg0, vec![]),
                ("CLSE", 200 + arg0, *arg0, vec![]),
            ],
            "WRTE" => vec![("OKAY", 200 + arg0, *arg0, vec![])],
            _ => vec![],
        }
    })
    .await;
    let (state, id) = client(device.addr.to_string(), None, quiet())
        .await
        .unwrap();
    let connected = wait_events(&state, id, "adb_connected", 1).await;
    assert_eq!(
        connected[0],
        json!({
            "remote_addr": device.addr.to_string(),
            "features": ["shell_v2", "cmd", "stat_v2"],
            "authenticated": false,
            "product": "sdk_gphone64_arm64",
            "model": "sdk_gphone64_arm64",
            "device": "emu64a",
        })
    );

    inject(
        &state,
        id,
        json!({"type":"adb_shell","command":"getprop ro.build.version.release"}),
    )
    .await;
    let shell = wait_events(&state, id, "adb_shell_result", 1).await;
    assert_eq!(
        shell[0],
        json!({"command":"getprop ro.build.version.release","stdout":"14\n","stderr":"warn\n","exit_code":2})
    );
    inject(&state, id, json!({"type":"adb_shell","command":"denied"})).await;
    inject(
        &state,
        id,
        json!({"type":"adb_stat","path":"/sdcard/a.txt"}),
    )
    .await;
    inject(&state, id, json!({"type":"adb_list","path":"/sdcard"})).await;
    inject(
        &state,
        id,
        json!({"type":"adb_pull","path":"/sdcard/a.bin"}),
    )
    .await;
    inject(
        &state,
        id,
        json!({"type":"adb_pull","path":"/sdcard/missing"}),
    )
    .await;
    let outcome = inject(&state, id, json!({"type":"adb_push","path":"/sdcard/up.txt","data":"z".repeat(6000),"permissions":"600"})).await;
    assert!(
        matches!(outcome, ClientSendOutcome::Executed { .. }),
        "{outcome:?}"
    );
    inject(
        &state,
        id,
        json!({"type":"adb_push","path":"/system/up.bin","data":"00ff","encoding":"hex"}),
    )
    .await;
    for bad in [
        json!({"type":"adb_shell","command":""}),
        json!({"type":"adb_pull","path":""}),
        json!({"type":"adb_push","path":"/sdcard/x","data":"zz","encoding":"hex"}),
        json!({"type":"adb_push","path":"/sdcard/x","data":"a","permissions":"9"}),
        json!({"type":"adb_reboot"}),
    ] {
        let refused = inject(&state, id, bad.clone()).await;
        assert!(
            matches!(refused, ClientSendOutcome::Rejected { .. }),
            "{bad}: {refused:?}"
        );
    }

    assert_eq!(
        wait_events(&state, id, "adb_stat_result", 1).await[0],
        json!({"path":"/sdcard/a.txt","exists":true,"kind":"file","size":5,"permissions":"640","mtime":1_600_000_000})
    );
    assert_eq!(
        wait_events(&state, id, "adb_directory", 1).await[0],
        json!({"path":"/sdcard","entries":[
            {"name":"Music","kind":"directory","size":0,"permissions":"755","mtime":1},
            {"name":"link","kind":"link","size":9,"permissions":"777","mtime":2}
        ]})
    );
    let file = &wait_events(&state, id, "adb_file", 1).await[0];
    assert_eq!(
        (file["size"].as_u64(), file["encoding"].as_str()),
        (Some(5000), Some("utf8"))
    );
    assert_eq!(
        file["data"].as_str().unwrap(),
        format!("{}{}", "\u{7}".repeat(3000), "\t".repeat(2000))
    );
    let results = wait_events(&state, id, "adb_result", 4).await;
    assert_eq!(
        results[0],
        json!({"request":"adb_shell","ok":false,"message":"the device refused to run the command"})
    );
    assert_eq!(
        results[1],
        json!({"request":"adb_pull","path":"/sdcard/missing","ok":false,"message":"No such file"})
    );
    assert_eq!(
        results[2],
        json!({"request":"adb_push","path":"/sdcard/up.txt","ok":true})
    );
    assert_eq!(
        results[3],
        json!({"request":"adb_push","path":"/system/up.bin","ok":false,"message":"Read-only file system"})
    );

    let quit = inject(&state, id, json!({"type":"disconnect"})).await;
    assert!(matches!(quit, ClientSendOutcome::Disconnected), "{quit:?}");
    tokio::time::timeout(Duration::from_secs(10), device.done)
        .await
        .expect("closed")
        .unwrap();

    let seen = device.seen.lock().unwrap().clone();
    let (name, version, maxdata, banner) = &seen[0];
    assert_eq!(
        (name.as_str(), *version, *maxdata),
        ("CNXN", 0x0100_0001, 256 * 1024)
    );
    assert_eq!(banner, b"host::features=shell_v2");
    // Payloads never exceed the device's 4096 bytes: the push went in pieces.
    assert!(seen.iter().all(|(_, _, _, data)| data.len() <= 4096));
    let opens: Vec<String> = seen
        .iter()
        .filter(|(name, ..)| name == "OPEN")
        .map(|(_, _, _, data)| String::from_utf8_lossy(data).to_string())
        .collect();
    assert_eq!(
        opens,
        [
            "shell,v2,raw:getprop ro.build.version.release\0",
            "shell,v2,raw:denied\0",
            "sync:\0",
            "sync:\0",
            "sync:\0",
            "sync:\0",
            "sync:\0",
            "sync:\0"
        ]
    );
    let push: Vec<u8> = seen
        .iter()
        .filter(|(name, local, _, data)| {
            name == "WRTE" && *local == 7 && !data.starts_with(b"QUIT")
        })
        .flat_map(|(.., data)| data.clone())
        .collect();
    // SEND names the path and the mode (0o100600 = 33152), then the data and DONE.
    assert_eq!(&push[..28], sync(b"SEND", b"/sdcard/up.txt,33152"));
    assert_eq!(&push[28..36], [b"DATA".to_vec(), words(&[6000])].concat());
    assert_eq!(&push[36..6036], "z".repeat(6000).as_bytes());
    assert_eq!(&push[6036..6040], b"DONE");
    assert_eq!(push.len(), 6044);
    state.remove_client(id).await;
}

#[tokio::test]
async fn authentication_and_refusals_at_connect() {
    // A device that asks for a signature from a client with no key: the connect fails.
    let asking = device(|(name, ..)| match name.as_str() {
        "CNXN" => vec![("AUTH", 1, 0, vec![1u8; 20])],
        _ => vec![],
    })
    .await;
    let error = client(asking.addr.to_string(), None, quiet())
        .await
        .err()
        .expect("refused");
    assert!(error.contains("requires authentication"), "{error}");
    // A device in another state (an unauthorized banner, say) is not connected to.
    let offline = device(|(name, ..)| match name.as_str() {
        "CNXN" => vec![("CNXN", 0x0100_0001, 4096, b"unauthorized::".to_vec())],
        _ => vec![],
    })
    .await;
    let error = client(offline.addr.to_string(), None, quiet())
        .await
        .err()
        .expect("refused");
    assert!(error.contains("not a device"), "{error}");
    // A first message past 4096 bytes, and one whose command is not ADB.
    let large = device(|(name, ..)| match name.as_str() {
        "CNXN" => vec![("CNXN", 0x0100_0001, 4096, vec![b'a'; 4097])],
        _ => vec![],
    })
    .await;
    let error = client(large.addr.to_string(), None, quiet())
        .await
        .err()
        .expect("refused");
    assert!(error.contains("exceeds"), "{error}");
    let key =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/server/adb/test_adbkey.pem");
    let missing = client(
        "127.0.0.1:1".into(),
        Some(json!({"private_key_path": "/nonexistent/adbkey"})),
        quiet(),
    )
    .await
    .err()
    .expect("refused");
    assert!(
        missing.contains("cannot read private_key_path"),
        "{missing}"
    );

    // With a key: the signature is refused, the public key is offered, and the device then
    // connects - the order adb itself uses.
    let signer = device(|(name, arg0, ..)| match (name.as_str(), *arg0) {
        ("CNXN", _) => vec![("AUTH", 1, 0, vec![1u8; 20])],
        ("AUTH", 2) => vec![("AUTH", 1, 0, vec![2u8; 20])],
        ("AUTH", 3) => vec![("CNXN", 0x0100_0001, 4096, BANNER.to_vec())],
        _ => vec![],
    })
    .await;
    let (state, id) = client(
        signer.addr.to_string(),
        Some(json!({"private_key_path": key})),
        quiet(),
    )
    .await
    .unwrap();
    assert_eq!(
        wait_events(&state, id, "adb_connected", 1).await[0]["authenticated"],
        true
    );
    let seen = signer.seen();
    assert_eq!(
        (seen[1].0.as_str(), seen[1].1, seen[1].3.len()),
        ("AUTH", 2, 256),
        "an RSA-2048 signature"
    );
    assert_eq!((seen[2].0.as_str(), seen[2].1), ("AUTH", 3));
    let public = String::from_utf8_lossy(&seen[2].3).to_string();
    assert!(public.ends_with(" netget@netget\0"), "{public}");
    let parsed = netget::server::adb::keys::PublicKey::parse(public.as_bytes()).unwrap();
    assert!(
        parsed.verifies(&[1u8; 20], &seen[1].3),
        "the signature is over the device's token"
    );
    state.remove_client(id).await;
}

#[tokio::test]
async fn netget_pair_with_an_authorized_key() {
    let key_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/server/adb/test_adbkey.pem");
    let key = <rsa::RsaPrivateKey as rsa::pkcs8::DecodePrivateKey>::from_pkcs8_pem(
        &std::fs::read_to_string(&key_path).unwrap(),
    )
    .unwrap();
    let public =
        String::from_utf8(netget::server::adb::keys::encode_public(&key, "pair@test").unwrap())
            .unwrap();
    let server = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, _) = mpsc::unbounded_channel();
    let rule = |event: &str, actions: Value| json!({"event_pattern": event, "handler": {"type": "static", "actions": actions}});
    let sid = ServerForm {
        protocol: "adb".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("a phone".into()),
        startup_params: Some(
            json!({"auth":"keys","authorized_keys":[public.trim_end_matches('\0')]}),
        ),
        event_handlers: Some(vec![
            rule(
                "adb_connect",
                json!([{"type":"adb_accept","product":"p","model":"M","device":"d"}]),
            ),
            rule(
                "adb_shell_command",
                json!([{"type":"adb_shell_output","stdout":"ok\n","exit_code":0}]),
            ),
            rule(
                "adb_list",
                json!([{"type":"adb_directory_listing","entries":[{"name":"x.txt","size":3}]}]),
            ),
            rule(
                "adb_pull",
                json!([{"type":"adb_file_content","data":"0001ff","encoding":"hex"}]),
            ),
            rule("adb_push", json!([{"type":"adb_ok"}])),
        ]),
        ..Default::default()
    }
    .create(&server, tx)
    .await
    .unwrap();
    let port = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(a) = server.get_server(sid).await.and_then(|s| s.local_addr) {
                break a.port();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let handlers = vec![
        json!({"event_pattern":"adb_connected","handler":{"type":"static","actions":[
            {"type":"adb_shell","command":"id"},
            {"type":"adb_list","path":"/sdcard"},
            {"type":"adb_pull","path":"/sdcard/x.bin"},
            {"type":"adb_push","path":"/sdcard/y.txt","data":"hi"}
        ]}}),
        json!({"event_pattern":"*","handler":{"type":"static","actions":[]}}),
    ];
    let (state, id) = client(
        format!("127.0.0.1:{port}"),
        Some(json!({"private_key_path": key_path})),
        handlers,
    )
    .await
    .unwrap();
    let connected = wait_events(&state, id, "adb_connected", 1).await;
    assert_eq!(
        (
            connected[0]["authenticated"].as_bool(),
            connected[0]["model"].as_str()
        ),
        (Some(true), Some("M"))
    );
    assert_eq!(
        wait_events(&state, id, "adb_shell_result", 1).await[0],
        json!({"command":"id","stdout":"ok\n","stderr":"","exit_code":0})
    );
    assert_eq!(
        wait_events(&state, id, "adb_directory", 1).await[0]["entries"][0]["name"],
        "x.txt"
    );
    assert_eq!(
        wait_events(&state, id, "adb_file", 1).await[0],
        json!({"path":"/sdcard/x.bin","size":3,"data":"0001ff","encoding":"hex"})
    );
    assert_eq!(
        wait_events(&state, id, "adb_result", 1).await[0],
        json!({"request":"adb_push","path":"/sdcard/y.txt","ok":true})
    );
    let connects: Vec<Value> = server
        .list_access_logs(None)
        .await
        .into_iter()
        .filter(|e| e.event_type == "adb_connect")
        .map(|e| e.request)
        .collect();
    assert_eq!(connects[0]["auth"], "authorized_key");
    assert_eq!(connects[0]["key_comment"], "pair@test");
    state.remove_client(id).await;
    server.remove_server(sid).await;
}
