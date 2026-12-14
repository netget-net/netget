//! A KMIP server under the stateless script policy below, its certificates from the throwaway
//! CA in `tests/helpers/pki.rs`, and a raw TLS client that sends TTLV built here.
use crate::helpers::pki::*;
use netget::server::kmip::ttlv::{self, Item};
use netget::server::kmip::wire::{tag, Version};
use netget::state::{app_state::AppState, ServerId};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};

/// Create names a key `uid-<first name>` (`deny…` names are refused with Permission Denied);
/// Get returns SHA-256 of the identifier as an AES-256 key for any `uid-…` identifier and Item
/// Not Found otherwise; Locate finds `uid-<name>` for each name asked for, or three keys;
/// Destroy destroys any `uid-…` identifier.
pub(crate) const POLICY: &str = r#"import json,sys,hashlib
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
def out(a): print(json.dumps({'actions':[a]})); sys.exit()
if t=='kmip_create':
    n=(e.get('names') or ['anon'])[0]
    if n.startswith('deny'): out({'type':'kmip_fail','reason':'permission_denied','message':'names starting deny are refused'})
    out({'type':'kmip_created','unique_identifier':'uid-'+n})
uid=e.get('unique_identifier','')
if t=='kmip_locate':
    out({'type':'kmip_located','unique_identifiers':['uid-'+n for n in e['names']] or ['uid-a','uid-b','uid-c']})
if not uid.startswith('uid-'): out({'type':'kmip_fail','reason':'item_not_found','message':'no such key'})
if t=='kmip_get':
    out({'type':'kmip_key','encoding':'hex','key_material':hashlib.sha256(uid.encode()).hexdigest()})
out({'type':'kmip_destroyed'})
"#;

pub(crate) fn policy() -> Vec<Value> {
    vec![
        json!({"event_pattern": "*", "handler": {"type": "script", "language": "python", "code": POLICY}}),
    ]
}

pub(crate) fn sha256_hex(text: &str) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, text.as_bytes()).as_ref())
}

pub(crate) struct Fixture {
    pub(crate) _dir: tempfile::TempDir,
    pub(crate) ca: Ca,
    pub(crate) sid: ServerId,
    pub(crate) addr: SocketAddr,
}

/// A KMIP server presenting a certificate the test CA issued, asking for client certificates
/// the same CA issued (`client.pem` / `client.key` in the CA's directory).
pub(crate) async fn kmip_server(
    state: &AppState,
    instruction: &str,
    handlers: Vec<Value>,
    mut params: Value,
) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new(dir.path(), "NetGet KMIP test CA");
    let (cert, key) = ca.tls_pair("server", true);
    ca.tls_pair("client", false);
    params["tls_cert_path"] = json!(cert);
    params["tls_key_path"] = json!(key);
    params["client_ca_path"] = json!(ca.path("ca.pem"));
    let (sid, addr) = server_in(state, "kmip", instruction, handlers, params).await;
    Fixture {
        ca,
        sid,
        addr,
        _dir: dir,
    }
}

type Tls = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

/// A TLS connection to the server that speaks TTLV this test builds.
pub(crate) struct Raw {
    reader: ReadHalf<Tls>,
    writer: WriteHalf<Tls>,
}

impl Raw {
    pub(crate) async fn connect(f: &Fixture) -> Self {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        let pem = std::fs::read(f.ca.path("ca.pem")).unwrap();
        for c in rustls_pemfile::certs(&mut pem.as_slice()) {
            roots.add(c.unwrap()).unwrap();
        }
        let chain =
            rustls_pemfile::certs(&mut std::fs::read(f.ca.path("client.pem")).unwrap().as_slice())
                .map(|c| c.unwrap())
                .collect();
        let key = rustls_pemfile::private_key(
            &mut std::fs::read(f.ca.path("client.key")).unwrap().as_slice(),
        )
        .unwrap()
        .unwrap();
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, key)
            .unwrap();
        let tcp = tokio::net::TcpStream::connect(f.addr).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        let (reader, writer) = tokio::io::split(tls);
        Self { reader, writer }
    }

    pub(crate) async fn send_bytes(&mut self, bytes: &[u8]) {
        self.writer.write_all(bytes).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    /// The next response, or `None` when the server closed the connection.
    pub(crate) async fn read(&mut self) -> Option<Item> {
        match netget::server::kmip::read_message(
            &mut self.reader,
            std::time::Duration::from_secs(30),
        )
        .await
        {
            Ok(Some(Ok(item))) => Some(item),
            Ok(None) => None,
            Ok(Some(Err((e, _)))) => panic!("the server's response does not decode: {e}"),
            Err(e) if e.to_string().contains("reset") || e.to_string().contains("close") => None,
            Err(e) => panic!("reading the response: {e:#}"),
        }
    }

    pub(crate) async fn call(&mut self, message: &Item) -> Item {
        self.call_bytes(&ttlv::encode(message)).await
    }

    pub(crate) async fn call_bytes(&mut self, bytes: &[u8]) -> Item {
        self.send_bytes(bytes).await;
        self.read().await.expect("the server closed the connection")
    }
}

/// `levels` nested Structures as bytes, written without recursion (building them as nested
/// `Item`s would recurse to encode and to drop). The outer one is a Request Message.
pub(crate) fn nesting_bomb(levels: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(levels * 8);
    for i in 0..levels {
        let remaining = ((levels - i - 1) * 8) as u32;
        let t = if i == 0 {
            tag::REQUEST_MESSAGE
        } else {
            tag::ATTRIBUTES
        };
        bytes.extend_from_slice(&t.to_be_bytes()[1..]);
        bytes.push(ttlv::kind::STRUCTURE);
        bytes.extend_from_slice(&remaining.to_be_bytes());
    }
    bytes
}

pub(crate) const V1_4: Version = Version { major: 1, minor: 4 };
pub(crate) const V2_0: Version = Version { major: 2, minor: 0 };

/// A request message: one batch item per (operation, payload).
pub(crate) fn request(version: Version, items: Vec<(u32, Vec<Item>)>) -> Item {
    let mut message = vec![Item::structure(
        tag::REQUEST_HEADER,
        vec![
            version.item(),
            Item::integer(tag::BATCH_COUNT, items.len() as i32),
        ],
    )];
    for (operation, payload) in items {
        message.push(Item::structure(
            tag::BATCH_ITEM,
            vec![
                Item::enumeration(tag::OPERATION, operation),
                Item::structure(tag::REQUEST_PAYLOAD, payload),
            ],
        ));
    }
    Item::structure(tag::REQUEST_MESSAGE, message)
}

/// One batch item's result: (status, reason, message, payload).
pub(crate) fn result(response: &Item, index: usize) -> (u32, Option<u32>, String, Item) {
    assert_eq!(response.tag, tag::RESPONSE_MESSAGE, "{response:?}");
    let item = response
        .children(tag::BATCH_ITEM)
        .nth(index)
        .unwrap_or_else(|| panic!("no batch item {index}: {response:?}"));
    (
        item.child(tag::RESULT_STATUS)
            .and_then(Item::as_enum)
            .unwrap(),
        item.child(tag::RESULT_REASON).and_then(Item::as_enum),
        item.child(tag::RESULT_MESSAGE)
            .and_then(Item::as_text)
            .unwrap_or_default()
            .to_owned(),
        item.child(tag::RESPONSE_PAYLOAD)
            .cloned()
            .unwrap_or_else(|| Item::structure(tag::RESPONSE_PAYLOAD, vec![])),
    )
}
