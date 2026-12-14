//! The ISO 8583 host over hand-built frames: a literal 0200 and the 0210 it earns, the echoed
//! elements, a secondary bitmap, both length headers and both bitmap encodings, both sides of
//! the message and element bounds, masking of the card number and withholding of track and PIN
//! data, format errors, network management without a model call, and 91/96 — never 00 — when
//! no usable answer comes.
use netget::cli::management::ServerForm;
use netget::server::iso8583::codec::{self, BitmapEncoding, LengthHeader, Message};
use netget::server::iso8583::Framing;
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};

pub const PAN: &str = "4111111111111111";
pub const TRACK2: &str = "4111111111111111=29121010000012300000";

/// Approve amounts up to 10.00, decline larger ones with 51; echo the STAN in field 44 to show
/// the handler saw it.
pub fn issuer_script() -> Value {
    json!({"event_pattern":"iso8583_request","handler":{"type":"script","language":"python","code":concat!(
        "import json,sys\n",
        "e=json.load(sys.stdin)['event']\n",
        "amount=int(e['fields'].get('4','0'))\n",
        "f={'39':'00','38':'A1B2C3','44':'seen '+e.get('stan','none')} if amount<=1000 else {'39':'51'}\n",
        "print(json.dumps({'actions':[{'type':'iso8583_respond','fields':f}]}))\n"
    )}})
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
    // Everything NetGet printed, so a test can show what never reached it.
    let printed = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let sink = printed.clone();
    tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            sink.lock().unwrap().push_str(&line);
        }
    });
    PRINTED.with(|p| *p.borrow_mut() = Some(printed));
    let id = ServerForm {
        protocol: "iso8583".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("Be an issuer".into()),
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
    .map_err(|_| "the host never bound a port".to_string())??;
    Ok((state, id, SocketAddr::from(([127, 0, 0, 1], addr.port()))))
}

thread_local! {
    static PRINTED: std::cell::RefCell<Option<std::sync::Arc<std::sync::Mutex<String>>>> =
        const { std::cell::RefCell::new(None) };
}

/// What the last server this thread started has printed so far.
pub fn printed() -> String {
    PRINTED.with(|p| {
        p.borrow()
            .as_ref()
            .map(|s| s.lock().unwrap().clone())
            .unwrap_or_default()
    })
}

pub async fn start(handlers: Vec<Value>, params: Value) -> (AppState, ServerId, SocketAddr) {
    try_start(handlers, params)
        .await
        .expect("start the ISO 8583 host")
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

pub fn framing(header: LengthHeader, bitmap: BitmapEncoding) -> Framing {
    Framing {
        header,
        bitmap,
        max: codec::DEFAULT_MAX_MESSAGE_BYTES,
    }
}

pub fn message(mti: &str, fields: &[(usize, &str)]) -> Message {
    Message {
        mti: mti.into(),
        fields: fields
            .iter()
            .map(|(n, v)| (*n, v.to_string()))
            .collect::<BTreeMap<_, _>>(),
    }
}

pub struct Acquirer {
    pub stream: TcpStream,
    pub framing: Framing,
}

impl Acquirer {
    pub async fn connect(addr: SocketAddr, framing: Framing) -> Self {
        Self {
            stream: TcpStream::connect(addr).await.unwrap(),
            framing,
        }
    }
    pub async fn send_raw(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).await.unwrap();
    }
    pub async fn send(&mut self, message: &Message) {
        let body = codec::encode(message, self.framing.bitmap).unwrap();
        let bytes = codec::frame(&body, self.framing.header).unwrap();
        self.send_raw(&bytes).await;
    }
    pub async fn recv(&mut self) -> Message {
        tokio::time::timeout(
            Duration::from_secs(20),
            netget::server::iso8583::read_message(&mut self.stream, self.framing),
        )
        .await
        .expect("host reply deadline")
        .expect("a decodable reply")
        .expect("a reply, not the end of the stream")
    }
    pub async fn ask(&mut self, message: &Message) -> Message {
        self.send(message).await;
        self.recv().await
    }
    /// The host closed the connection (EOF or reset), within the deadline.
    pub async fn closed(&mut self) {
        let mut byte = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(20), self.stream.read(&mut byte))
            .await
            .expect("the host closes the connection");
        assert!(
            matches!(n, Ok(0) | Err(_)),
            "expected the connection closed"
        );
    }
}

fn purchase(stan: &str, amount: &str) -> Message {
    message(
        "0200",
        &[
            (2, PAN),
            (3, "000000"),
            (4, amount),
            (7, "1214103000"),
            (11, stan),
            (14, "2912"),
            (35, TRACK2),
            (41, "TERM0001"),
            (49, "978"),
            (52, "0123456789ABCDEF"),
        ],
    )
}

#[tokio::test]
async fn a_literal_purchase_is_answered_with_the_echoed_elements() {
    let (state, id, addr) = start(vec![issuer_script()], json!({})).await;
    let mut acquirer = Acquirer::connect(
        addr,
        framing(LengthHeader::TwoByteBinary, BitmapEncoding::Hex),
    )
    .await;
    // Written out by hand: MTI 0200, primary bitmap 7000000000000000 (fields 2, 3, 4), the
    // card number as LLVAR 16, processing code, amount.
    let body = b"02007000000000000000164111111111111111000000000000000500";
    let mut frame = (body.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(body);
    acquirer.send_raw(&frame).await;
    let reply = acquirer.recv().await;
    assert_eq!(reply.mti, "0210");
    assert_eq!(reply.fields[&39], "00");
    assert_eq!(reply.fields[&38], "A1B2C3");
    assert_eq!(
        reply.fields[&2], PAN,
        "the host echoes the card number itself"
    );
    assert_eq!(reply.fields[&4], "000000000500");
    assert_eq!(reply.fields[&44], "seen none");

    // The full purchase: the trace number and terminal come back; the handler saw the card
    // number masked, the trace number, and nothing of the track, expiry or PIN.
    let reply = acquirer.ask(&purchase("000042", "000000000700")).await;
    assert_eq!(reply.mti, "0210");
    assert_eq!(reply.fields[&11], "000042");
    assert_eq!(reply.fields[&41], "TERM0001");
    assert_eq!(reply.fields[&44], "seen 000042");
    assert!(!reply.fields.contains_key(&35), "track data is not echoed");
    let seen = events(&state, id, "iso8583_request").await;
    let last = seen.last().unwrap();
    assert_eq!(last["fields"]["2"], "411111******1111");
    assert_eq!(last["pan_bin"], "411111");
    assert_eq!(last["pan_last4"], "1111");
    let all = serde_json::to_string(&seen).unwrap();
    for secret in [PAN, TRACK2, "0123456789ABCDEF", "2912"] {
        assert!(!all.contains(secret), "{secret} reached an event: {all}");
    }
    let printed = printed();
    for secret in [PAN, TRACK2, "0123456789ABCDEF"] {
        assert!(!printed.contains(secret), "{secret} was printed");
    }

    // A larger amount is declined by the handler: 51, logged as the model's rejection.
    let reply = acquirer.ask(&purchase("000043", "000000005000")).await;
    assert_eq!(reply.fields[&39], "51");
}

#[tokio::test]
async fn secondary_bitmaps_both_headers_and_both_bitmap_encodings() {
    for (header, bitmap) in [
        (LengthHeader::TwoByteBinary, BitmapEncoding::Hex),
        (LengthHeader::FourByteAscii, BitmapEncoding::Hex),
        (LengthHeader::TwoByteBinary, BitmapEncoding::Binary),
        (LengthHeader::FourByteAscii, BitmapEncoding::Binary),
    ] {
        let (_state, _id, addr) = start(
            vec![issuer_script()],
            json!({"length_header": header.name(), "bitmap_encoding": bitmap.name()}),
        )
        .await;
        let mut acquirer = Acquirer::connect(addr, framing(header, bitmap)).await;
        // Field 100 needs the secondary bitmap.
        let request = message(
            "0100",
            &[
                (3, "000000"),
                (4, "000000000100"),
                (11, "000007"),
                (100, "12345"),
            ],
        );
        let reply = acquirer.ask(&request).await;
        assert_eq!(reply.mti, "0110", "{header:?} {bitmap:?}");
        assert_eq!(reply.fields[&39], "00");
        assert_eq!(reply.fields[&11], "000007");
    }
}

#[tokio::test]
async fn the_message_bound_admits_its_limit_and_refuses_one_byte_more() {
    let (_state, _id, addr) = start(vec![issuer_script()], json!({"max_message_bytes": 256})).await;
    let f = Framing {
        max: 256,
        ..framing(LengthHeader::TwoByteBinary, BitmapEncoding::Hex)
    };
    // MTI 4 + bitmap 16 + 11 (6) + 48 (LLL 3 + n) = 256 when n is 227.
    let at_bound = message("0100", &[(11, "000001"), (48, &"x".repeat(227))]);
    assert_eq!(codec::encode(&at_bound, f.bitmap).unwrap().len(), 256);
    let mut acquirer = Acquirer::connect(addr, f).await;
    assert_eq!(acquirer.ask(&at_bound).await.fields[&39], "00");
    // One more byte announced: refused unread, the connection closed.
    let mut over = 257u16.to_be_bytes().to_vec();
    over.extend_from_slice(&[b'0'; 257]);
    acquirer.send_raw(&over).await;
    acquirer.closed().await;
}

#[tokio::test]
async fn an_element_bound_admits_its_maximum_and_refuses_one_more() {
    let (_state, _id, addr) = start(vec![issuer_script()], json!({})).await;
    let f = framing(LengthHeader::TwoByteBinary, BitmapEncoding::Hex);
    let mut acquirer = Acquirer::connect(addr, f).await;
    // Field 2 is LLVAR up to 19 digits: 19 is answered.
    let pan19 = "4111111111111111111";
    let reply = acquirer
        .ask(&message(
            "0100",
            &[(2, pan19), (4, "000000000100"), (11, "000001")],
        ))
        .await;
    assert_eq!(reply.fields[&39], "00");
    // 20 declared: a format error naming nothing, the MTI still answered.
    let mut body = b"0100".to_vec();
    body.extend_from_slice(b"4000000000000000");
    body.extend_from_slice(b"20");
    body.extend_from_slice(&[b'4'; 20]);
    let mut frame = (body.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(&body);
    acquirer.send_raw(&frame).await;
    let reply = acquirer.recv().await;
    assert_eq!(reply.mti, "0110");
    assert_eq!(reply.fields[&39], "30");
    assert_eq!(reply.fields.len(), 1);
    // A declared length past the end of the message is the same format error.
    let mut body = b"0100".to_vec();
    body.extend_from_slice(b"4000000000000000");
    body.extend_from_slice(b"19411");
    let mut frame = (body.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(&body);
    acquirer.send_raw(&frame).await;
    assert_eq!(acquirer.recv().await.fields[&39], "30");
    // A letter in a numeric element, trailing bytes and field 65 are format errors too.
    for body in [
        b"010030000000000000000000A0000000000100".to_vec(),
        b"0100300000000000000000000000000000100junk".to_vec(),
        [
            b"0100C000000000000000".to_vec(),
            b"8000000000000000".to_vec(),
            b"0123456789ABCDEF".to_vec(),
        ]
        .concat(),
    ] {
        let mut frame = (body.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&body);
        acquirer.send_raw(&frame).await;
        assert_eq!(
            acquirer.recv().await.fields[&39],
            "30",
            "{}",
            String::from_utf8_lossy(&body)
        );
    }
    // No readable MTI: nothing to answer, the connection is closed.
    let mut frame = 4u16.to_be_bytes().to_vec();
    frame.extend_from_slice(b"ABCD");
    acquirer.send_raw(&frame).await;
    acquirer.closed().await;
}

#[tokio::test]
async fn network_management_is_answered_without_the_model() {
    // No handler and an unreachable model: an echo test is still answered 00.
    let (state, id, addr) = start(vec![], json!({})).await;
    let mut acquirer = Acquirer::connect(
        addr,
        framing(LengthHeader::TwoByteBinary, BitmapEncoding::Hex),
    )
    .await;
    let reply = acquirer
        .ask(&message(
            "0800",
            &[(7, "1214103000"), (11, "000001"), (70, "301")],
        ))
        .await;
    assert_eq!(reply.mti, "0810");
    assert_eq!(reply.fields[&39], "00");
    assert_eq!(reply.fields[&70], "301");
    assert_eq!(reply.fields[&11], "000001");
    assert!(events(&state, id, "iso8583_request").await.is_empty());
    // A response arriving at the host owes nothing: the next request is answered next.
    acquirer
        .send(&message("0210", &[(11, "000009"), (39, "00")]))
        .await;
    let reply = acquirer
        .ask(&message("0800", &[(11, "000002"), (70, "001")]))
        .await;
    assert_eq!(reply.fields[&11], "000002");
}

#[tokio::test]
async fn no_usable_answer_is_91_or_96_and_never_00() {
    let (state, id, addr) = start(
        vec![
            // Silence, an approval missing its code, and a field the handler may not set.
            json!({"event_pattern":"iso8583_request","handler":{"type":"script","language":"python","code":concat!(
                "import json,sys\n",
                "e=json.load(sys.stdin)['event']\n",
                "s=e['stan']\n",
                "a=[] if s=='000001' else [{'type':'iso8583_respond','fields':{'38':'ABCDEF'}}] if s=='000002' else [{'type':'iso8583_respond','fields':{'39':'00','2':'4111111111111111'}}]\n",
                "print(json.dumps({'actions':a}))\n"
            )}}),
        ],
        json!({}),
    )
    .await;
    let mut acquirer = Acquirer::connect(
        addr,
        framing(LengthHeader::TwoByteBinary, BitmapEncoding::Hex),
    )
    .await;
    for stan in ["000001", "000002", "000003"] {
        let reply = acquirer
            .ask(&message("0100", &[(4, "000000000100"), (11, stan)]))
            .await;
        assert_eq!(reply.mti, "0110");
        let code = &reply.fields[&39];
        assert!(code == "96" || code == "91", "stan {stan}: {code}");
        assert_eq!(reply.fields[&11], stan);
    }
    assert_eq!(events(&state, id, "iso8583_request").await.len(), 3);
    // No handler at all: the model is unreachable.
    let (_state, _id, addr) = start(vec![], json!({})).await;
    let mut acquirer = Acquirer::connect(
        addr,
        framing(LengthHeader::TwoByteBinary, BitmapEncoding::Hex),
    )
    .await;
    let reply = acquirer
        .ask(&message("0200", &[(4, "000000000100"), (11, "000004")]))
        .await;
    assert!(["91", "96"].contains(&reply.fields[&39].as_str()));
    assert!(printed().contains("decision=fail_closed_llm_error"));
}

#[tokio::test]
async fn startup_parameters_are_checked() {
    for params in [
        json!({"spec": "iso8583-1993-binary"}),
        json!({"length_header": "none"}),
        json!({"bitmap_encoding": "base64"}),
        json!({"max_message_bytes": 63}),
        json!({"max_message_bytes": 65536}),
        json!({"length_header": "4-byte-ascii", "max_message_bytes": 10000}),
        json!({"idle_timeout_secs": 0}),
    ] {
        assert!(
            try_start(vec![issuer_script()], params.clone())
                .await
                .is_err(),
            "{params} is refused"
        );
    }
    for params in [
        json!({"max_message_bytes": 64}),
        json!({"max_message_bytes": 65535}),
        json!({"length_header": "4-byte-ascii", "max_message_bytes": 9999}),
    ] {
        try_start(vec![issuer_script()], params.clone())
            .await
            .unwrap_or_else(|e| panic!("{params} starts: {e}"));
    }
}
