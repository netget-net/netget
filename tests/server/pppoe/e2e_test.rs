//! PPPoE access concentrator, end to end, in-process over the udp test transport.
//!
//! The privilege gate in `server_startup` would refuse a raw-Ethernet start on this machine,
//! so — like `eapol` and `lldp` — these tests build a `SpawnContext` and call `Server::spawn`
//! with `transport: "udp"`. The host is played here with the same codec (`TestHost`), which
//! makes these tests about NetGet's decisions and state machine; interoperability is
//! `real_client_test.rs`'s job.
//!
//! LLM budget: four calls, all in `a_chap_session_is_admitted_on_a_verified_secret`.
//! Everything else uses static handlers (no call by construction) or `UNREACHABLE_LLM`, where
//! nothing listens, so an outcome there happened without any successful model call.

use netget::llm::actions::protocol_trait::{Protocol, Server};
use netget::llm::OllamaClient;
use netget::protocol::{SpawnContext, StartupParams};
use netget::server::pppoe::actions::PppoeProtocol;
use netget::server::pppoe::codec::{self, ControlPacket, EthernetFrame, PppoePacket, Tag};
use netget::state::app_state::AppState;
use netget::state::server::ServerInstance;
use netget::state::ServerId;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::UnboundedReceiver;

use crate::helpers::common::E2EResult;
use crate::helpers::mock_builder::MockLlmBuilder;
use crate::helpers::mock_ollama::MockOllamaServer;
use crate::helpers::pcap_oracle::PcapOracle;

const UNREACHABLE_LLM: &str = "http://127.0.0.1:1";
const AC_MAC: [u8; 6] = [0x02, 0x4e, 0, 0, 0, 0x01];

// ===========================================================================
// Harness
// ===========================================================================

pub struct Running {
    pub addr: SocketAddr,
    pub state: Arc<AppState>,
    pub server_id: ServerId,
    status_rx: UnboundedReceiver<String>,
    pub seen: Vec<String>,
    _mock: Option<MockOllamaServer>,
}

impl Running {
    pub async fn wait_for_status(&mut self, needle: &str, secs: u64) -> Option<String> {
        if let Some(l) = self.seen.iter().find(|l| l.contains(needle)) {
            return Some(l.clone());
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(line)) =
                tokio::time::timeout(Duration::from_millis(200), self.status_rx.recv()).await
            {
                self.seen.push(line.clone());
                if line.contains(needle) {
                    return Some(line);
                }
            }
        }
        println!(
            "status lines while waiting for {needle:?}: {:#?}",
            self.seen
        );
        None
    }

    pub fn drain(&mut self) -> Vec<String> {
        while let Ok(line) = self.status_rx.try_recv() {
            self.seen.push(line);
        }
        self.seen.clone()
    }

    pub async fn connection_ids(&self) -> Vec<u32> {
        self.state
            .with_server(self.server_id, |s| {
                s.connections.keys().map(|c| c.as_u32()).collect::<Vec<_>>()
            })
            .await
            .unwrap_or_default()
    }
}

/// Start the access concentrator in-process on the udp transport.
pub async fn start(
    instruction: &str,
    handlers: Option<Vec<Value>>,
    mut params: Value,
    llm_url: &str,
    mock: Option<MockOllamaServer>,
) -> E2EResult<Running> {
    let state = Arc::new(AppState::new());
    state.set_ollama_model(Some("mock-model".to_string())).await;
    let server_id = state
        .add_server(ServerInstance::new(
            ServerId::new(0),
            0,
            "PPPoE".to_string(),
            instruction.to_string(),
        ))
        .await;
    if let Some(handlers) = handlers {
        let config = netget::events::handler::EventHandler::parse_event_handlers(handlers)?;
        state
            .with_server_mut(server_id, |s| s.event_handler_config = Some(config))
            .await;
    }
    let protocol = PppoeProtocol::new();
    let obj = params.as_object_mut().expect("params object");
    obj.entry("transport").or_insert_with(|| json!("udp"));
    obj.entry("local_mac")
        .or_insert_with(|| json!("02:4e:00:00:00:01"));
    let params = StartupParams::new(params, protocol.get_startup_parameters())?;
    let (status_tx, status_rx) = tokio::sync::mpsc::unbounded_channel();
    #[allow(deprecated)]
    let ctx = SpawnContext {
        listen_addr: "127.0.0.1:0".parse()?,
        mac_address: None,
        interface: None,
        host: Some("127.0.0.1".to_string()),
        port: Some(0),
        llm_client: OllamaClient::new(llm_url),
        state: state.clone(),
        status_tx,
        server_id,
        startup_params: Some(params),
    };
    let addr = protocol.spawn(ctx).await?;
    Ok(Running {
        addr,
        state,
        server_id,
        status_rx,
        seen: Vec::new(),
        _mock: mock,
    })
}

/// One received frame, decoded.
pub struct Rx {
    pub eth: EthernetFrame,
    pub pppoe: PppoePacket,
}

impl Rx {
    pub fn tags(&self) -> Vec<Tag> {
        codec::parse_tags(&self.pppoe.payload).unwrap()
    }
    pub fn tag(&self, t: u16) -> Option<Vec<u8>> {
        codec::find_tag(&self.tags(), t).map(|t| t.value.clone())
    }
    /// The PPP protocol and control packet of a session frame.
    pub fn control(&self) -> Option<(u16, ControlPacket)> {
        let ppp = codec::parse_ppp(&self.pppoe.payload).ok()?;
        Some((ppp.protocol, codec::parse_control(&ppp.information).ok()?))
    }
}

/// A PPPoE host played with the codec, on the udp transport.
pub struct TestHost {
    socket: UdpSocket,
    server: SocketAddr,
    pub mac: [u8; 6],
    pub session: u16,
    backlog: Vec<Rx>,
    /// Every frame the concentrator sent this host, as received, for the pcap oracle.
    pub received: Vec<Vec<u8>>,
}

impl TestHost {
    pub async fn new(server: SocketAddr, last_octet: u8) -> E2EResult<Self> {
        Ok(Self {
            socket: UdpSocket::bind("127.0.0.1:0").await?,
            server,
            mac: [0x02, 0x48, 0, 0, 0, last_octet],
            session: 0,
            backlog: Vec::new(),
            received: Vec::new(),
        })
    }

    pub async fn send_raw(&self, frame: &[u8]) -> E2EResult<()> {
        self.socket.send_to(frame, self.server).await?;
        Ok(())
    }

    pub async fn discovery(
        &self,
        dst: [u8; 6],
        code: u8,
        session: u16,
        tags: &[Tag],
    ) -> E2EResult<()> {
        let pkt = codec::build_discovery(code, session, tags)?;
        let frame =
            codec::build_ethernet(dst, self.mac, None, codec::ETHERTYPE_PPPOE_DISCOVERY, &pkt)?;
        self.send_raw(&frame).await
    }

    pub async fn ppp(&self, protocol: u16, information: &[u8]) -> E2EResult<()> {
        let pkt = codec::build_session(self.session, protocol, information)?;
        let frame =
            codec::build_ethernet(AC_MAC, self.mac, None, codec::ETHERTYPE_PPPOE_SESSION, &pkt)?;
        self.send_raw(&frame).await
    }

    pub async fn control(&self, protocol: u16, code: u8, id: u8, data: &[u8]) -> E2EResult<()> {
        self.ppp(protocol, &codec::encode_control(code, id, data)?)
            .await
    }

    /// The next frame matching `want`, keeping the others for later calls.
    pub async fn expect(
        &mut self,
        what: &str,
        secs: u64,
        want: impl Fn(&Rx) -> bool,
    ) -> E2EResult<Rx> {
        if let Some(i) = self.backlog.iter().position(&want) {
            return Ok(self.backlog.remove(i));
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        let mut buf = vec![0u8; 2048];
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let (n, _) = match tokio::time::timeout(left, self.socket.recv_from(&mut buf)).await {
                Ok(r) => r?,
                Err(_) => return Err(format!("timed out waiting for {what}").into()),
            };
            self.received.push(buf[..n].to_vec());
            let eth = codec::parse_ethernet(&buf[..n])?;
            let pppoe = codec::parse_pppoe(&eth.payload)?;
            let rx = Rx { eth, pppoe };
            if want(&rx) {
                return Ok(rx);
            }
            self.backlog.push(rx);
        }
    }

    /// Nothing matching `want` arrives within `millis`.
    pub async fn expect_none(&mut self, millis: u64, want: impl Fn(&Rx) -> bool) -> E2EResult<()> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(millis);
        let mut buf = vec![0u8; 2048];
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(left, self.socket.recv_from(&mut buf)).await {
                Err(_) => return Ok(()),
                Ok(r) => {
                    let (n, _) = r?;
                    let eth = codec::parse_ethernet(&buf[..n])?;
                    let pppoe = codec::parse_pppoe(&eth.payload)?;
                    let rx = Rx { eth, pppoe };
                    assert!(
                        !want(&rx),
                        "an unexpected frame arrived: code {:#x}",
                        rx.pppoe.code
                    );
                    self.backlog.push(rx);
                }
            }
        }
    }

    pub async fn padi(&self, service: &str) -> E2EResult<()> {
        self.discovery(
            codec::BROADCAST_MAC,
            codec::CODE_PADI,
            0,
            &[
                Tag::new(codec::TAG_SERVICE_NAME, service.as_bytes().to_vec()),
                Tag::new(codec::TAG_HOST_UNIQ, vec![0xde, 0xad, 0xbe, 0xef]),
            ],
        )
        .await
    }

    pub async fn expect_pado(&mut self) -> E2EResult<Rx> {
        self.expect("PADO", 10, |r| r.pppoe.code == codec::CODE_PADO)
            .await
    }

    pub async fn padr(&self, service: &str, cookie: Option<Vec<u8>>) -> E2EResult<()> {
        let mut tags = vec![
            Tag::new(codec::TAG_SERVICE_NAME, service.as_bytes().to_vec()),
            Tag::new(codec::TAG_HOST_UNIQ, vec![0xde, 0xad, 0xbe, 0xef]),
        ];
        if let Some(c) = cookie {
            tags.push(Tag::new(codec::TAG_AC_COOKIE, c));
        }
        self.discovery(AC_MAC, codec::CODE_PADR, 0, &tags).await
    }

    /// PADI → PADO → PADR → PADS. Returns the PADS.
    pub async fn discover(&mut self, service: &str) -> E2EResult<Rx> {
        self.padi(service).await?;
        let pado = self.expect_pado().await?;
        self.padr(service, pado.tag(codec::TAG_AC_COOKIE)).await?;
        let pads = self
            .expect("PADS", 10, |r| r.pppoe.code == codec::CODE_PADS)
            .await?;
        self.session = pads.pppoe.session_id;
        Ok(pads)
    }

    /// LCP until both directions are acknowledged. Returns the concentrator's options.
    pub async fn open_lcp(&mut self) -> E2EResult<Vec<codec::ConfigOption>> {
        let theirs = self
            .expect("LCP Configure-Request", 10, |r| {
                matches!(r.control(), Some((codec::PPP_LCP, p)) if p.code == codec::CONFIGURE_REQUEST)
            })
            .await?;
        let (_, req) = theirs.control().unwrap();
        self.control(
            codec::PPP_LCP,
            codec::CONFIGURE_REQUEST,
            1,
            &codec::encode_options(&[
                codec::ConfigOption::new(codec::LCP_OPT_MRU, 1492u16.to_be_bytes().to_vec()),
                codec::ConfigOption::new(codec::LCP_OPT_MAGIC_NUMBER, vec![0x11, 0x22, 0x33, 0x44]),
            ])?,
        )
        .await?;
        self.control(
            codec::PPP_LCP,
            codec::CONFIGURE_ACK,
            req.identifier,
            &req.data,
        )
        .await?;
        self.expect("LCP Configure-Ack", 10, |r| {
            matches!(r.control(), Some((codec::PPP_LCP, p)) if p.code == codec::CONFIGURE_ACK && p.identifier == 1)
        })
        .await?;
        Ok(codec::parse_options(&req.data)?)
    }
}

pub fn session_frame(r: &Rx, protocol: u16, code: u8) -> bool {
    matches!(r.control(), Some((p, c)) if p == protocol && c.code == code)
}

fn static_handler(pattern: &str, actions: Value) -> Value {
    json!({"event_pattern": pattern, "handler": {"type": "static", "actions": actions}})
}

/// Rules that admit everyone through discovery, with `auth` answered by `auth_actions`.
fn admitting_rules(auth_actions: Value) -> Vec<Value> {
    vec![
        static_handler(
            "pppoe_padi",
            json!([{"type": "offer_pppoe_service", "service_names": ["internet"]}]),
        ),
        static_handler("pppoe_padr", json!([{"type": "accept_pppoe_session"}])),
        static_handler("pppoe_auth_request", auth_actions),
        static_handler(
            "pppoe_ipcp_request",
            json!([{"type": "assign_ip_address", "address": "10.64.0.2"}]),
        ),
    ]
}

// ===========================================================================
// The full session, through the model
// ===========================================================================

/// PADI → PADO → PADR → PADS → LCP → CHAP-MD5 → IPCP → operator terminate → PADT, with every
/// decision taken by the (mocked) model. The model never sees the CHAP response: it names
/// the secret for `alice`, and the mock answers from the event, so a server that mis-read the
/// peer name would get a refusal and fail here. Four model calls.
#[tokio::test]
async fn a_chap_session_is_admitted_on_a_verified_secret() -> E2EResult<()> {
    let mock = MockLlmBuilder::new()
        .on_event("pppoe_padi")
        .respond_with_actions_from_event(|e| {
            if e["service_name"] == "internet" {
                json!([{"type": "offer_pppoe_service", "service_names": ["internet", "voip"], "ac_name": "bras-1"}])
            } else {
                json!([{"type": "ignore_pppoe_discovery"}])
            }
        })
        .expect_calls(1)
        .and()
        .on_event("pppoe_padr")
        .respond_with_actions(json!([{"type": "accept_pppoe_session"}]))
        .expect_calls(1)
        .and()
        .on_event("pppoe_auth_request")
        .respond_with_actions_from_event(|e| {
            if e["peer_name"] == "alice" && e["method"] == "chap" {
                json!([{"type": "authenticate_peer", "secret": "s3cret"}])
            } else {
                json!([{"type": "reject_peer"}])
            }
        })
        .expect_calls(1)
        .and()
        .on_event("pppoe_ipcp_request")
        .respond_with_actions_from_event(|e| {
            if e["peer_name"] == "alice" {
                json!([{"type": "assign_ip_address", "address": "10.64.0.2", "primary_dns": "192.0.2.53", "secondary_dns": "192.0.2.54"}])
            } else {
                json!([{"type": "refuse_ip_address"}])
            }
        })
        .expect_calls(1)
        .and()
        .build();
    let mock = MockOllamaServer::start(mock).await?;
    let url = mock.base_url();
    let mut server = start(
        "Run a BRAS; admit alice (secret s3cret).",
        None,
        json!({"auth": "chap"}),
        &url,
        Some(mock),
    )
    .await?;
    let mut host = TestHost::new(server.addr, 1).await?;

    // Discovery: the PADO repeats the requested service first, names the AC, echoes Host-Uniq.
    host.padi("internet").await?;
    let pado = host.expect_pado().await?;
    assert_eq!(pado.eth.source, AC_MAC);
    assert_eq!(pado.eth.destination, host.mac);
    assert_eq!(pado.pppoe.session_id, 0);
    let services: Vec<Vec<u8>> = pado
        .tags()
        .iter()
        .filter(|t| t.tag_type == codec::TAG_SERVICE_NAME)
        .map(|t| t.value.clone())
        .collect();
    assert_eq!(services, vec![b"internet".to_vec(), b"voip".to_vec()]);
    assert_eq!(pado.tag(codec::TAG_AC_NAME), Some(b"bras-1".to_vec()));
    assert_eq!(
        pado.tag(codec::TAG_HOST_UNIQ),
        Some(vec![0xde, 0xad, 0xbe, 0xef])
    );
    let cookie = pado.tag(codec::TAG_AC_COOKIE).expect("an AC-Cookie");
    host.padr("internet", Some(cookie)).await?;
    let pads = host
        .expect("PADS", 10, |r| r.pppoe.code == codec::CODE_PADS)
        .await?;
    assert_ne!(pads.pppoe.session_id, 0);
    assert_eq!(
        pads.tag(codec::TAG_HOST_UNIQ),
        Some(vec![0xde, 0xad, 0xbe, 0xef])
    );
    host.session = pads.pppoe.session_id;

    // LCP: the concentrator asks for MRU 1492, CHAP-MD5 and a magic number.
    let options = host.open_lcp().await?;
    assert!(options.contains(&codec::ConfigOption::new(
        codec::LCP_OPT_MRU,
        vec![0x05, 0xd4]
    )));
    assert!(options.contains(&codec::ConfigOption::new(
        codec::LCP_OPT_AUTH_PROTOCOL,
        vec![0xc2, 0x23, 0x05]
    )));

    // CHAP: answer the challenge with MD5(id || secret || challenge).
    let challenge = host
        .expect("CHAP Challenge", 10, |r| {
            session_frame(r, codec::PPP_CHAP, codec::CHAP_CHALLENGE)
        })
        .await?;
    let (_, c) = challenge.control().unwrap();
    let value = codec::parse_chap_value(&c.data)?;
    assert_eq!(value.value.len(), 16);
    assert_eq!(value.name, b"netget".to_vec());
    let digest = codec::chap_md5_response(c.identifier, b"s3cret", &value.value);
    host.ppp(
        codec::PPP_CHAP,
        &codec::encode_chap_response(c.identifier, &digest, b"alice")?,
    )
    .await?;
    let success = host.expect("CHAP Success", 10, |r| matches!(r.control(), Some((codec::PPP_CHAP, p)) if p.code == codec::CHAP_SUCCESS || p.code == codec::CHAP_FAILURE)).await?;
    assert_eq!(success.control().unwrap().1.code, codec::CHAP_SUCCESS);

    // IPCP: the concentrator's own address, then a Nak into the assigned address and DNS.
    let theirs = host
        .expect("IPCP Configure-Request", 10, |r| {
            session_frame(r, codec::PPP_IPCP, codec::CONFIGURE_REQUEST)
        })
        .await?;
    let (_, req) = theirs.control().unwrap();
    assert_eq!(req.data, vec![0x03, 0x06, 10, 64, 0, 1]);
    host.control(
        codec::PPP_IPCP,
        codec::CONFIGURE_ACK,
        req.identifier,
        &req.data,
    )
    .await?;
    let ask = [
        0x03, 0x06, 0, 0, 0, 0, 0x81, 0x06, 0, 0, 0, 0, 0x83, 0x06, 0, 0, 0, 0,
    ];
    host.control(codec::PPP_IPCP, codec::CONFIGURE_REQUEST, 1, &ask)
        .await?;
    let nak = host
        .expect("IPCP Configure-Nak", 10, |r| {
            session_frame(r, codec::PPP_IPCP, codec::CONFIGURE_NAK)
        })
        .await?;
    let given = nak.control().unwrap().1.data;
    assert_eq!(
        given,
        vec![0x03, 0x06, 10, 64, 0, 2, 0x81, 0x06, 192, 0, 2, 53, 0x83, 0x06, 192, 0, 2, 54]
    );
    host.control(codec::PPP_IPCP, codec::CONFIGURE_REQUEST, 2, &given)
        .await?;
    host.expect("IPCP Configure-Ack", 10, |r| {
        session_frame(r, codec::PPP_IPCP, codec::CONFIGURE_ACK)
    })
    .await?;
    assert!(server
        .wait_for_status("IPCP open, peer 10.64.0.2", 10)
        .await
        .is_some());

    // LCP Echo from the host is answered with the concentrator's magic.
    host.control(
        codec::PPP_LCP,
        codec::ECHO_REQUEST,
        9,
        &[0x11, 0x22, 0x33, 0x44],
    )
    .await?;
    let reply = host
        .expect("Echo-Reply", 10, |r| {
            session_frame(r, codec::PPP_LCP, codec::ECHO_REPLY)
        })
        .await?;
    assert_eq!(reply.control().unwrap().1.identifier, 9);

    // The operator pushes an Echo-Request and then a terminate into the live session.
    let conns = server.connection_ids().await;
    assert_eq!(conns.len(), 1);
    let outcome = server
        .state
        .send_to_peer(
            server.server_id,
            conns[0],
            json!({"type": "send_lcp_echo_request"}),
            Duration::from_secs(5),
        )
        .await?;
    assert!(format!("{outcome:?}").contains("Sent"), "{outcome:?}");
    host.expect("pushed Echo-Request", 10, |r| {
        session_frame(r, codec::PPP_LCP, codec::ECHO_REQUEST)
    })
    .await?;
    server
        .state
        .send_to_peer(
            server.server_id,
            conns[0],
            json!({"type": "terminate_pppoe_session"}),
            Duration::from_secs(5),
        )
        .await?;
    let term = host
        .expect("Terminate-Request", 10, |r| {
            session_frame(r, codec::PPP_LCP, codec::TERMINATE_REQUEST)
        })
        .await?;
    host.control(
        codec::PPP_LCP,
        codec::TERMINATE_ACK,
        term.control().unwrap().1.identifier,
        &[],
    )
    .await?;
    let padt = host
        .expect("PADT", 10, |r| r.pppoe.code == codec::CODE_PADT)
        .await?;
    assert_eq!(padt.pppoe.session_id, host.session);
    assert!(server
        .wait_for_status("decision=model_admit", 5)
        .await
        .is_some());

    // tshark's PPPoE, PPP, LCP, CHAP and IPCP dissectors read every frame the concentrator sent.
    let mut oracle = PcapOracle::ethernet("pppoe");
    for frame in &host.received {
        oracle = oracle.frame(frame);
    }
    oracle.assert_clean();

    let mock = server._mock.take().unwrap();
    mock.wait_for_expectations(30).await;
    mock.verify_calls().await?;
    Ok(())
}

// ===========================================================================
// Fail closed
// ===========================================================================

/// A wrong PAP password is refused even though the rule named a secret: NetGet compares, the
/// rule does not admit. No model call.
#[tokio::test]
async fn a_wrong_pap_password_is_naked_and_the_session_terminated() -> E2EResult<()> {
    let rules = admitting_rules(json!([{"type": "authenticate_peer", "secret": "right"}]));
    let mut server = start(
        "",
        Some(rules),
        json!({"auth": "pap"}),
        UNREACHABLE_LLM,
        None,
    )
    .await?;
    let mut host = TestHost::new(server.addr, 2).await?;
    host.discover("internet").await?;
    host.open_lcp().await?;
    host.ppp(
        codec::PPP_PAP,
        &codec::encode_pap_request(5, b"alice", b"wrong")?,
    )
    .await?;
    let verdict = host
        .expect("PAP verdict", 10, |r| {
            matches!(r.control(), Some((codec::PPP_PAP, _)))
        })
        .await?;
    assert_eq!(
        verdict.control().unwrap().1.code,
        codec::PAP_AUTHENTICATE_NAK
    );
    host.expect("Terminate-Request", 10, |r| {
        session_frame(r, codec::PPP_LCP, codec::TERMINATE_REQUEST)
    })
    .await?;
    assert!(server
        .wait_for_status("decision=credentials_mismatch", 5)
        .await
        .is_some());
    host.expect_none(300, |r| {
        session_frame(r, codec::PPP_IPCP, codec::CONFIGURE_REQUEST)
    })
    .await?;
    Ok(())
}

/// The right PAP password through the same rule is admitted: the control for the test above.
#[tokio::test]
async fn the_right_pap_password_is_acked() -> E2EResult<()> {
    let rules = admitting_rules(json!([{"type": "authenticate_peer", "secret": "right"}]));
    let mut server = start(
        "",
        Some(rules),
        json!({"auth": "pap"}),
        UNREACHABLE_LLM,
        None,
    )
    .await?;
    let mut host = TestHost::new(server.addr, 3).await?;
    host.discover("internet").await?;
    host.open_lcp().await?;
    host.ppp(
        codec::PPP_PAP,
        &codec::encode_pap_request(5, b"alice", b"right")?,
    )
    .await?;
    let verdict = host
        .expect("PAP verdict", 10, |r| {
            matches!(r.control(), Some((codec::PPP_PAP, _)))
        })
        .await?;
    assert_eq!(
        verdict.control().unwrap().1.code,
        codec::PAP_AUTHENTICATE_ACK
    );
    host.expect("IPCP Configure-Request", 10, |r| {
        session_frame(r, codec::PPP_IPCP, codec::CONFIGURE_REQUEST)
    })
    .await?;
    assert!(server
        .wait_for_status("decision=model_admit", 5)
        .await
        .is_some());
    Ok(())
}

/// A rule that answers authentication with no action is silence: refused, and logged as
/// silence rather than as a decision.
#[tokio::test]
async fn silence_on_authentication_refuses_and_is_logged_as_silence() -> E2EResult<()> {
    let mut server = start(
        "",
        Some(admitting_rules(json!([]))),
        json!({"auth": "pap"}),
        UNREACHABLE_LLM,
        None,
    )
    .await?;
    let mut host = TestHost::new(server.addr, 4).await?;
    host.discover("internet").await?;
    host.open_lcp().await?;
    host.ppp(
        codec::PPP_PAP,
        &codec::encode_pap_request(1, b"alice", b"anything")?,
    )
    .await?;
    let verdict = host
        .expect("PAP verdict", 10, |r| {
            matches!(r.control(), Some((codec::PPP_PAP, _)))
        })
        .await?;
    assert_eq!(
        verdict.control().unwrap().1.code,
        codec::PAP_AUTHENTICATE_NAK
    );
    assert!(server
        .wait_for_status("decision=fail_closed_no_action", 5)
        .await
        .is_some());
    assert!(!server
        .drain()
        .iter()
        .any(|l| l.contains("decision=model_reject")));
    Ok(())
}

/// With the model unreachable, a PADR gets a PADS with no session and an error tag, and a PADI
/// gets nothing at all.
#[tokio::test]
async fn an_llm_outage_refuses_sessions_and_offers_nothing() -> E2EResult<()> {
    let rules = vec![static_handler(
        "pppoe_padi",
        json!([{"type": "offer_pppoe_service", "service_names": [""]}]),
    )];
    let mut server = start(
        "Decide sessions.",
        Some(rules),
        json!({}),
        UNREACHABLE_LLM,
        None,
    )
    .await?;
    let mut host = TestHost::new(server.addr, 5).await?;
    host.padi("anything").await?;
    let pado = host.expect_pado().await?;
    host.padr("anything", pado.tag(codec::TAG_AC_COOKIE))
        .await?;
    let pads = host
        .expect("PADS", 20, |r| r.pppoe.code == codec::CODE_PADS)
        .await?;
    assert_eq!(pads.pppoe.session_id, 0);
    assert!(
        pads.tag(codec::TAG_GENERIC_ERROR).is_some()
            || pads.tag(codec::TAG_AC_SYSTEM_ERROR).is_some()
    );
    assert!(server
        .wait_for_status("decision=fail_closed_llm_error", 5)
        .await
        .is_some());
    assert!(server.connection_ids().await.is_empty());

    // No PADI rule at all: the model is asked, cannot answer, and nothing is sent.
    let mut silent = start("Decide.", None, json!({}), UNREACHABLE_LLM, None).await?;
    let mut host = TestHost::new(silent.addr, 6).await?;
    host.padi("").await?;
    assert!(silent
        .wait_for_status("decision=fail_closed_llm_error", 20)
        .await
        .is_some());
    host.expect_none(300, |r| r.pppoe.code == codec::CODE_PADO)
        .await?;
    Ok(())
}

/// No address decision, no network: a refused IPCP terminates the session.
#[tokio::test]
async fn a_refused_address_terminates_the_session() -> E2EResult<()> {
    let mut rules = admitting_rules(json!([{"type": "authenticate_peer", "secret": "pw"}]));
    rules[3] = static_handler(
        "pppoe_ipcp_request",
        json!([{"type": "refuse_ip_address", "reason": "pool exhausted"}]),
    );
    let mut server = start(
        "",
        Some(rules),
        json!({"auth": "pap"}),
        UNREACHABLE_LLM,
        None,
    )
    .await?;
    let mut host = TestHost::new(server.addr, 7).await?;
    host.discover("internet").await?;
    host.open_lcp().await?;
    host.ppp(
        codec::PPP_PAP,
        &codec::encode_pap_request(1, b"bob", b"pw")?,
    )
    .await?;
    host.expect("Terminate-Request", 10, |r| {
        session_frame(r, codec::PPP_LCP, codec::TERMINATE_REQUEST)
    })
    .await?;
    assert!(server
        .wait_for_status("decision=model_reject", 5)
        .await
        .is_some());
    Ok(())
}

/// A PADR that does not carry this server's AC-Cookie is dropped without a model call, and
/// one for a service the PADO did not offer gets Service-Name-Error.
#[tokio::test]
async fn padr_needs_the_cookie_and_an_offered_service() -> E2EResult<()> {
    let mut server = start(
        "",
        Some(admitting_rules(json!([]))),
        json!({}),
        UNREACHABLE_LLM,
        None,
    )
    .await?;
    let mut host = TestHost::new(server.addr, 8).await?;
    host.padr("internet", Some(vec![0; 16])).await?;
    assert!(server
        .wait_for_status("decision=dropped_bad_cookie", 5)
        .await
        .is_some());
    host.padr("internet", None).await?;
    host.expect_none(300, |r| r.pppoe.code == codec::CODE_PADS)
        .await?;

    host.padi("internet").await?;
    let pado = host.expect_pado().await?;
    host.padr("other", pado.tag(codec::TAG_AC_COOKIE)).await?;
    let pads = host
        .expect("PADS", 10, |r| r.pppoe.code == codec::CODE_PADS)
        .await?;
    assert_eq!(pads.pppoe.session_id, 0);
    assert!(pads.tag(codec::TAG_SERVICE_NAME_ERROR).is_some());
    Ok(())
}

/// A Relay-Session-Id a relay added to the PADI comes back in the PADO unchanged.
#[tokio::test]
async fn relay_session_id_is_echoed() -> E2EResult<()> {
    let _server = start(
        "",
        Some(admitting_rules(json!([]))),
        json!({}),
        UNREACHABLE_LLM,
        None,
    )
    .await?;
    let mut host = TestHost::new(_server.addr, 9).await?;
    host.discovery(
        codec::BROADCAST_MAC,
        codec::CODE_PADI,
        0,
        &[
            Tag::new(codec::TAG_SERVICE_NAME, Vec::new()),
            Tag::new(codec::TAG_RELAY_SESSION_ID, vec![1, 2, 3, 4, 5]),
        ],
    )
    .await?;
    let pado = host.expect_pado().await?;
    assert_eq!(
        pado.tag(codec::TAG_RELAY_SESSION_ID),
        Some(vec![1, 2, 3, 4, 5])
    );
    assert_eq!(pado.tag(codec::TAG_HOST_UNIQ), None);
    Ok(())
}

// ===========================================================================
// Bounds
// ===========================================================================

/// `discovery_per_mac` 2: the third PADI from one MAC inside the window is dropped, while
/// another MAC is still answered.
#[tokio::test]
async fn discovery_is_rate_limited_per_mac() -> E2EResult<()> {
    let mut server = start(
        "",
        Some(admitting_rules(json!([]))),
        json!({"discovery_per_mac": 2, "discovery_window_secs": 60}),
        UNREACHABLE_LLM,
        None,
    )
    .await?;
    let mut host = TestHost::new(server.addr, 10).await?;
    host.padi("").await?;
    host.expect_pado().await?;
    host.padi("").await?;
    host.expect_pado().await?;
    host.padi("").await?;
    host.expect_none(500, |r| r.pppoe.code == codec::CODE_PADO)
        .await?;
    assert!(server
        .wait_for_status("decision=dropped_rate_limit", 5)
        .await
        .is_some());
    let mut other = TestHost::new(server.addr, 11).await?;
    other.padi("").await?;
    other.expect_pado().await?;
    Ok(())
}

/// `max_sessions` 1: with one session open, a PADI goes unanswered and a PADR gets
/// AC-System-Error.
#[tokio::test]
async fn the_session_cap_holds() -> E2EResult<()> {
    let mut server = start(
        "",
        Some(admitting_rules(json!([]))),
        json!({"max_sessions": 1}),
        UNREACHABLE_LLM,
        None,
    )
    .await?;
    let mut first = TestHost::new(server.addr, 12).await?;
    let mut second = TestHost::new(server.addr, 13).await?;
    // The second host gets its offer while there is still room.
    second.padi("internet").await?;
    let offer = second.expect_pado().await?;
    first.discover("internet").await?;
    second
        .padr("internet", offer.tag(codec::TAG_AC_COOKIE))
        .await?;
    let pads = second
        .expect("PADS", 10, |r| r.pppoe.code == codec::CODE_PADS)
        .await?;
    assert_eq!(pads.pppoe.session_id, 0);
    assert!(pads.tag(codec::TAG_AC_SYSTEM_ERROR).is_some());
    second.padi("internet").await?;
    second
        .expect_none(300, |r| r.pppoe.code == codec::CODE_PADO)
        .await?;
    assert!(server
        .wait_for_status("decision=at_capacity", 5)
        .await
        .is_some());
    Ok(())
}

/// A session frame whose PPP information exceeds the 1492-octet MRU is dropped; one at the
/// MRU is processed.
#[tokio::test]
async fn frames_over_the_mru_are_dropped() -> E2EResult<()> {
    let mut server = start(
        "",
        Some(admitting_rules(json!([]))),
        json!({"auth": "none"}),
        UNREACHABLE_LLM,
        None,
    )
    .await?;
    let mut host = TestHost::new(server.addr, 14).await?;
    host.discover("internet").await?;
    host.open_lcp().await?;
    // An Echo-Request of exactly 1492 octets of information is answered…
    let mut data = vec![0x11, 0x22, 0x33, 0x44];
    data.resize(1492 - 4, 0xaa);
    host.control(codec::PPP_LCP, codec::ECHO_REQUEST, 1, &data)
        .await?;
    host.expect("Echo-Reply at the MRU", 10, |r| {
        session_frame(r, codec::PPP_LCP, codec::ECHO_REPLY)
    })
    .await?;
    // …one octet more is not. 1493 octets of information do not fit a 1500-octet payload, so
    // the frame is written by hand as an untagged frame using the four octets a VLAN tag
    // would have taken (1515 octets, under the 1518 the transport accepts).
    let mut info = codec::encode_control(codec::ECHO_REQUEST, 2, &data)?;
    info.push(0);
    let len = (info.len() as u16).to_be_bytes();
    info[2] = len[0];
    info[3] = len[1];
    let mut frame = AC_MAC.to_vec();
    frame.extend_from_slice(&host.mac);
    frame.extend_from_slice(&[0x88, 0x64, 0x11, 0x00]);
    frame.extend_from_slice(&host.session.to_be_bytes());
    frame.extend_from_slice(&((info.len() + 2) as u16).to_be_bytes());
    frame.extend_from_slice(&[0xc0, 0x21]);
    frame.extend_from_slice(&info);
    assert_eq!(frame.len(), 1515);
    host.send_raw(&frame).await?;
    host.expect_none(400, |r| session_frame(r, codec::PPP_LCP, codec::ECHO_REPLY))
        .await?;
    assert!(server
        .wait_for_status("decision=dropped_oversize", 5)
        .await
        .is_some());
    Ok(())
}

/// A host that opens LCP and never authenticates is terminated after `auth_timeout_secs`.
#[tokio::test]
async fn an_unauthenticated_session_times_out() -> E2EResult<()> {
    let mut server = start(
        "",
        Some(admitting_rules(json!([]))),
        json!({"auth": "pap", "auth_timeout_secs": 1}),
        UNREACHABLE_LLM,
        None,
    )
    .await?;
    let mut host = TestHost::new(server.addr, 15).await?;
    host.discover("internet").await?;
    host.open_lcp().await?;
    host.expect("Terminate-Request", 10, |r| {
        session_frame(r, codec::PPP_LCP, codec::TERMINATE_REQUEST)
    })
    .await?;
    assert!(server
        .wait_for_status("decision=fail_closed_auth_timeout", 5)
        .await
        .is_some());
    Ok(())
}

/// With no answer to its Configure-Requests the concentrator sends Max-Configure of them,
/// `restart_timer_secs` apart, and then gives the session up with a PADT.
#[tokio::test]
async fn max_configure_then_padt() -> E2EResult<()> {
    let _server = start(
        "",
        Some(admitting_rules(json!([]))),
        json!({"restart_timer_secs": 1, "max_configure": 2}),
        UNREACHABLE_LLM,
        None,
    )
    .await?;
    let mut host = TestHost::new(_server.addr, 16).await?;
    host.discover("internet").await?;
    let start = tokio::time::Instant::now();
    host.expect("first Configure-Request", 5, |r| {
        session_frame(r, codec::PPP_LCP, codec::CONFIGURE_REQUEST)
    })
    .await?;
    host.expect("second Configure-Request", 5, |r| {
        session_frame(r, codec::PPP_LCP, codec::CONFIGURE_REQUEST)
    })
    .await?;
    host.expect("PADT", 5, |r| r.pppoe.code == codec::CODE_PADT)
        .await?;
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(1500),
        "two restart intervals, got {elapsed:?}"
    );
    host.expect_none(300, |r| {
        session_frame(r, codec::PPP_LCP, codec::CONFIGURE_REQUEST)
    })
    .await?;
    Ok(())
}
