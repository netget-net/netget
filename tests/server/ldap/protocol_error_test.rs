//! What the LDAP server answers when the peer does something other than a request it
//! implements — from the wire, on a running server with no model behind it.
//!
//! Five defects, each asserted here and each verified by reverting its fix:
//!
//! - **Abandon was answered.** RFC 4511 §4.11 defines no response to an AbandonRequest; the
//!   server sent an ExtendedResponse carrying the abandon's own messageID, a reply to a request
//!   that has none, which arrived ahead of the answer to the client's next real request.
//! - **Compare and ModifyDN were refused under the ExtendedResponse tag**, so the client read a
//!   message of the wrong type on the operation's messageID. They are refused
//!   `unwillingToPerform` under CompareResponse (0x6F) and ModifyDNResponse (0x6D) now.
//! - **Bytes that are not LDAP closed the session in silence.** §4.1.1: a server that cannot
//!   recognise the envelope, the messageID or the protocolOp "SHOULD return the Notice of
//!   Disconnection with the resultCode set to protocolError and MUST immediately terminate the
//!   LDAP session". A protocolOp tag that is not a request (a client sending a *response*) was
//!   answered as if it were an unsupported request, and the session went on.
//! - **`MAX_LDAP_MESSAGE` was enforced with a silent close**, which a client reports as a reset.
//!   Both sides of the bound are driven: a message of exactly the bound is answered, one byte
//!   more is refused from its header, before its body is read.
//!
//! The server has a dead LLM endpoint, so every request it does handle is answered
//! `unavailable (52)` — which proves it was handled exactly as well as a success would.

use std::time::Duration;

use netget::cli::management::ServerForm;
use netget::server::ldap::MAX_LDAP_MESSAGE;
use netget::state::app_state::AppState;
use netget::state::ServerId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// The Notice of Disconnection with resultCode protocolError (2): messageID 0, ExtendedResponse,
/// OID 1.3.6.1.4.1.1466.20036.
const PROTOCOL_ERROR_NOTICE: &[u8] = &[
    0x30, 0x18, 0x02, 0x01, 0x00, 0x78, 0x13, 0x0A, 0x01, 0x02, 0x04, 0x00, 0x04, 0x00, 0x8A, 0x0A,
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x8B, 0x3A, 0x81, 0x9C, 0x44,
];

const RESULT_PROTOCOL_ERROR: u8 = 2;
const RESULT_UNAVAILABLE: u8 = 52;
const RESULT_UNWILLING_TO_PERFORM: u8 = 53;

/// A simple anonymous BindRequest, messageID 1.
const ANONYMOUS_BIND: &[u8] = &[
    0x30, 0x0C, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00,
];

fn ber_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        let bytes = n.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap();
        let mut out = vec![0x80 | (bytes.len() - first) as u8];
        out.extend_from_slice(&bytes[first..]);
        out
    }
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(ber_len(value.len()));
    out.extend_from_slice(value);
    out
}

/// An LDAPMessage: `SEQUENCE { messageID, protocolOp }`.
fn message(id: u8, op: Vec<u8>) -> Vec<u8> {
    let mut body = tlv(0x02, &[id]);
    body.extend(op);
    tlv(0x30, &body)
}

async fn new_state() -> AppState {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    state
        .set_llm_client(netget::llm::OllamaClient::new(
            "http://127.0.0.1:1".to_string(),
        ))
        .await;
    state
}

async fn start_server(state: &AppState) -> u16 {
    let (tx, _rx) = mpsc::unbounded_channel();
    let id: ServerId = ServerForm {
        protocol: "ldap".to_string(),
        port: Some(0),
        instruction: Some(String::new()),
        ..Default::default()
    }
    .create(state, tx)
    .await
    .expect("create ldap server");
    for _ in 0..200 {
        if let Some(s) = state.get_server(id).await {
            if let Some(addr) = s.local_addr {
                return addr.port();
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("LDAP server never bound a port");
}

/// Read one complete LDAPMessage (short- or long-form length).
async fn read_message(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(60), stream.read_exact(&mut head))
        .await
        .expect("no LDAP message within 60s")
        .expect("read message header");
    let mut out = head.to_vec();
    let content_len = if head[1] & 0x80 == 0 {
        head[1] as usize
    } else {
        let mut len_bytes = vec![0u8; (head[1] & 0x7F) as usize];
        stream
            .read_exact(&mut len_bytes)
            .await
            .expect("read length");
        out.extend_from_slice(&len_bytes);
        len_bytes
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | *b as usize)
    };
    let mut content = vec![0u8; content_len];
    stream.read_exact(&mut content).await.expect("read content");
    out.extend(content);
    out
}

/// `(messageID, protocolOp tag, resultCode)` of an LDAPResult-shaped response.
fn decode_result(msg: &[u8]) -> (i64, u8, u8) {
    let (id, tag, op) = netget::server::ldap::decode_ldap_message(msg)
        .unwrap_or_else(|e| panic!("not an LDAPMessage ({e}): {msg:02x?}"));
    // op = ENUMERATED resultCode first.
    assert_eq!(op[0], 0x0A, "resultCode is not first: {msg:02x?}");
    assert_eq!(op[1], 1, "a one-octet resultCode: {msg:02x?}");
    (i64::from(id), tag, op[2])
}

/// Everything the server writes until it closes, within 30s.
async fn read_to_close(stream: &mut TcpStream, what: &str) -> Vec<u8> {
    let mut all = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut all))
        .await
        .unwrap_or_else(|_| panic!("{what}: the server neither closed nor stopped writing"))
        .expect("read to EOF");
    all
}

#[tokio::test]
async fn an_abandon_is_not_answered() {
    let state = new_state().await;
    let port = start_server(&state).await;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

    // AbandonRequest ::= [APPLICATION 16] MessageID, on messageID 5, abandoning 3.
    stream
        .write_all(&message(5, tlv(0x50, &[3])))
        .await
        .unwrap();
    stream.write_all(ANONYMOUS_BIND).await.unwrap();

    let reply = read_message(&mut stream).await;
    let (id, tag, code) = decode_result(&reply);
    assert_eq!(
        (id, tag),
        (1, 0x61),
        "the first message back must answer the bind (messageID 1); the abandon was answered \
         instead: {reply:02x?}"
    );
    assert_eq!(
        code, RESULT_UNAVAILABLE,
        "no model: the bind is answered unavailable"
    );
}

#[tokio::test]
async fn compare_modify_dn_and_extended_are_refused_under_their_own_response_tags() {
    let state = new_state().await;
    let port = start_server(&state).await;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

    let dn = tlv(0x04, b"cn=alice,dc=example,dc=com");
    // CompareRequest ::= [APPLICATION 14] SEQUENCE { entry, ava SEQUENCE { desc, value } }
    let mut compare = dn.clone();
    compare.extend(tlv(0x30, &[tlv(0x04, b"cn"), tlv(0x04, b"alice")].concat()));
    // ModifyDNRequest ::= [APPLICATION 12] SEQUENCE { entry, newrdn, deleteoldrdn BOOLEAN }
    let mut modify_dn = dn.clone();
    modify_dn.extend(tlv(0x04, b"cn=bob"));
    modify_dn.extend(tlv(0x01, &[0xFF]));
    // ExtendedRequest ::= [APPLICATION 23] SEQUENCE { requestName [0] LDAPOID } — WhoAmI.
    let extended = tlv(0x80, b"1.3.6.1.4.1.4203.1.11.3");

    for (id, op, want_tag, want_code, what) in [
        (
            2u8,
            tlv(0x6E, &compare),
            0x6F,
            RESULT_UNWILLING_TO_PERFORM,
            "compare",
        ),
        (
            3,
            tlv(0x6C, &modify_dn),
            0x6D,
            RESULT_UNWILLING_TO_PERFORM,
            "modify DN",
        ),
        (
            4,
            tlv(0x77, &extended),
            0x78,
            RESULT_PROTOCOL_ERROR,
            "extended",
        ),
    ] {
        stream.write_all(&message(id, op)).await.unwrap();
        let reply = read_message(&mut stream).await;
        let (got_id, got_tag, got_code) = decode_result(&reply);
        assert_eq!(
            (got_id, got_tag, got_code),
            (i64::from(id), want_tag, want_code),
            "{what}: answered under the wrong tag or code: {reply:02x?}"
        );
    }

    // And the session is still usable.
    stream.write_all(ANONYMOUS_BIND).await.unwrap();
    let (id, tag, _) = decode_result(&read_message(&mut stream).await);
    assert_eq!((id, tag), (1, 0x61));
}

#[tokio::test]
async fn bytes_that_are_not_ldap_get_a_protocol_error_notice_and_the_session_ends() {
    let state = new_state().await;
    let port = start_server(&state).await;

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("an envelope that is not a SEQUENCE", vec![0x31, 0x00]),
        (
            "a long-form length of five octets",
            vec![0x30, 0x85, 0, 0, 0, 0, 1],
        ),
        (
            "a messageID that is not an INTEGER",
            tlv(0x30, &[tlv(0x04, b"1"), tlv(0x42, b"")].concat()),
        ),
        (
            "a BindResponse sent by the client",
            message(2, tlv(0x61, &[0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00])),
        ),
        ("a BindRequest with no version", message(3, tlv(0x60, b""))),
    ];
    for (what, bytes) in cases {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
        let written = read_to_close(&mut stream, what).await;
        assert_eq!(
            written, PROTOCOL_ERROR_NOTICE,
            "{what}: expected the protocolError Notice of Disconnection, then EOF"
        );
    }
}

#[tokio::test]
async fn a_message_of_exactly_the_bound_is_answered_and_one_byte_more_is_refused_from_its_header() {
    let state = new_state().await;
    let port = start_server(&state).await;

    // DelRequest ::= [APPLICATION 10] LDAPDN, with both lengths in the four-octet long form:
    // envelope 30 84 LLLLLLLL (6) + messageID 02 01 07 (3) + 4A 84 LLLLLLLL (6) + DN.
    let exactly = |total: usize| -> Vec<u8> {
        let dn_len = total - 15;
        let mut msg = vec![0x30, 0x84];
        msg.extend(((dn_len + 9) as u32).to_be_bytes());
        msg.extend([0x02, 0x01, 0x07, 0x4A, 0x84]);
        msg.extend((dn_len as u32).to_be_bytes());
        msg.extend(std::iter::repeat_n(b'a', dn_len));
        assert_eq!(msg.len(), total);
        msg
    };

    // The bound itself: read whole, decoded, and answered.
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let started = std::time::Instant::now();
    stream.write_all(&exactly(MAX_LDAP_MESSAGE)).await.unwrap();
    let reply = read_message(&mut stream).await;
    let (id, tag, code) = decode_result(&reply);
    assert_eq!(
        (id, tag, code),
        (7, 0x6B, RESULT_UNAVAILABLE),
        "a DelRequest of exactly MAX_LDAP_MESSAGE bytes must be handled: {reply:02x?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(45),
        "framing a 1 MiB message took {:?}",
        started.elapsed()
    );

    // One byte more: refused on its header, before any of the body is sent.
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let over = exactly(MAX_LDAP_MESSAGE + 1);
    stream.write_all(&over[..15]).await.unwrap();
    let written = read_to_close(&mut stream, "MAX_LDAP_MESSAGE + 1").await;
    assert_eq!(
        written, PROTOCOL_ERROR_NOTICE,
        "a message declaring MAX_LDAP_MESSAGE + 1 bytes must be refused with the protocolError \
         notice as soon as its length is read"
    );
}
