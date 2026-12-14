//! PPPoE host (RFC 2516): NetGet dials an access concentrator.
//!
//! Discovery, LCP, PAP/CHAP-MD5 and IPCP run in Rust on the server's codec and RFC 1661
//! automaton (`src/server/pppoe/`). The model is asked three things: which access
//! concentrator to dial once the PADOs are in, and what to do when the session comes up and
//! when an LCP Echo-Reply arrives. Its answers are carried out on the wire; injected actions
//! (`send_to_client`) take the same path.

pub mod actions;

use crate::client::llm_budget::call_llm_for_client;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event};
use crate::server::pppoe::codec::{self, AuthProtocol, Tag};
use crate::server::pppoe::fsm::{Fsm, Out, Timers};
use crate::server::pppoe::link::{self, Link, LinkTx};
use crate::server::pppoe::negotiation::{IpcpHost, LcpPolicy};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::ClientStatus;
use crate::utils::clock::Instant;
pub use actions::PppoeClientProtocol;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::sync::mpsc;

/// How many model turns may follow from one another (an Echo-Reply answered with another
/// Echo-Request is one more) before the chain stops.
pub const MAX_FOLLOWUP_DEPTH: u32 = 8;
pub const DEFAULT_SERVICE_NAME: &str = "";
pub const REQUEST_DNS: bool = true;
pub const DISCOVERY_ATTEMPTS: u64 = 4;
pub const OFFER_WINDOW: Duration = Duration::from_millis(1000);
/// PADOs kept per discovery.
pub const MAX_OFFERS: usize = 16;
/// Time allowed for authentication after LCP opens.
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(30);

struct Config {
    service: String,
    username: Option<String>,
    password: Option<String>,
    request_dns: bool,
    attempts: u32,
    offer_window: Duration,
    timers: Timers,
}

#[derive(Clone)]
struct OfferSeen {
    mac: [u8; 6],
    vlan: Option<u16>,
    ac_name: String,
    services: Vec<String>,
    cookie: Option<Vec<u8>>,
    relay: Option<Vec<u8>>,
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    let params = ctx.startup_params.as_ref();
    let get_s = |k: &str| -> Result<Option<String>> {
        Ok(params
            .map(|p| p.get_optional_string(k))
            .transpose()?
            .flatten())
    };
    let get_u = |k: &str| -> Result<Option<u64>> {
        Ok(params.map(|p| p.get_optional_u64(k)).transpose()?.flatten())
    };
    let transport = get_s("transport")?
        .unwrap_or_else(|| link::TRANSPORT_RAW.to_string())
        .to_ascii_lowercase();
    let restart = match get_u("restart_timer_secs")? {
        Some(0) => anyhow::bail!("restart_timer_secs must be at least 1"),
        Some(s) => Duration::from_secs(s),
        None => crate::server::pppoe::fsm::RESTART_TIMER,
    };
    let cap = |v: Option<u64>, d: u32| v.map(|n| n.clamp(1, 255) as u32).unwrap_or(d);
    let cfg = Config {
        service: get_s("service_name")?.unwrap_or_else(|| DEFAULT_SERVICE_NAME.to_string()),
        username: get_s("username")?,
        password: get_s("password")?,
        request_dns: params
            .map(|p| p.get_optional_bool("request_dns"))
            .transpose()?
            .flatten()
            .unwrap_or(REQUEST_DNS),
        attempts: cap(get_u("discovery_attempts")?, DISCOVERY_ATTEMPTS as u32),
        offer_window: get_u("offer_window_ms")?
            .map(Duration::from_millis)
            .unwrap_or(OFFER_WINDOW),
        timers: Timers {
            restart,
            max_configure: cap(
                get_u("max_configure")?,
                crate::server::pppoe::fsm::MAX_CONFIGURE,
            ),
            max_terminate: cap(
                get_u("max_terminate")?,
                crate::server::pppoe::fsm::MAX_TERMINATE,
            ),
            max_failure: cap(
                get_u("max_failure")?,
                crate::server::pppoe::fsm::MAX_FAILURE,
            ),
        },
    };
    anyhow::ensure!(
        cfg.service.len() <= 255 && !crate::utils::sanitize::has_controls(&cfg.service),
        "service_name must be at most 255 printable octets"
    );
    let local_mac = get_s("local_mac")?;
    let link = match transport.as_str() {
        link::TRANSPORT_UDP => {
            let remote = tokio::net::lookup_host(ctx.remote_addr.trim())
                .await
                .with_context(|| {
                    format!(
                        "with transport udp, remote_addr is HOST:PORT of the Ethernet-over-UDP \
                         link; cannot resolve {:?}",
                        ctx.remote_addr
                    )
                })?
                .next()
                .context("remote_addr resolved to no address")?;
            let mac = match local_mac {
                Some(m) => link::parse_mac(&m)?,
                None => link::test_mac(0x48, ctx.client_id.as_u32()),
            };
            let bind: SocketAddr = if remote.is_ipv4() {
                "0.0.0.0:0".parse()?
            } else {
                "[::]:0".parse()?
            };
            Link::open_udp(bind, mac, Some(remote)).await?
        }
        link::TRANSPORT_RAW => {
            anyhow::ensure!(
                local_mac.is_none(),
                "local_mac applies to the udp transport only"
            );
            Link::open_raw(ctx.remote_addr.trim())?
        }
        other => anyhow::bail!("Unknown PPPoE transport '{other}': use 'raw' or 'udp'"),
    };
    let local = link
        .local_addr()
        .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    Log::new(Some(&ctx.status_tx)).info(format!(
        "PPPoE client {} dialling on {} as {}",
        ctx.client_id,
        link.describe(),
        codec::format_mac(&link.mac())
    ));
    ctx.state
        .update_client_status(ctx.client_id, ClientStatus::Connected)
        .await;
    let commands =
        crate::client::command_support::register_command_channel(&ctx.state, ctx.client_id).await;
    let task_ctx = ctx.clone();
    let task = tokio::spawn(async move {
        let mut host = Host::new(task_ctx.clone(), cfg, link);
        let reason = host.run(commands).await;
        host.log().info(format!(
            "PPPoE client {} ended: {reason}",
            task_ctx.client_id
        ));
        task_ctx
            .state
            .update_client_status(task_ctx.client_id, ClientStatus::Disconnected)
            .await;
        task_ctx
            .state
            .remove_client_handle(task_ctx.client_id)
            .await;
        let _ = task_ctx.status_tx.send("__UPDATE_UI__".into());
    });
    ctx.state.register_client_task(ctx.client_id, task).await;
    Ok(local)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Discovering,
    Requesting,
    Establish,
    Authenticate,
    Network,
    Terminating,
    Done,
}

struct Host {
    ctx: ConnectContext,
    cfg: Config,
    link: Link,
    tx: LinkTx,
    mac: [u8; 6],
    host_uniq: Vec<u8>,
    phase: Phase,
    offers: Vec<OfferSeen>,
    first_offer_at: Option<Instant>,
    chosen: Option<OfferSeen>,
    chosen_service: String,
    discovery_deadline: Instant,
    discovery_wait: Duration,
    sends_left: u32,
    session_id: u16,
    lcp: Fsm,
    lcp_policy: LcpPolicy,
    ipcp: Fsm,
    ipcp_policy: IpcpHost,
    auth: Option<AuthProtocol>,
    pap_id: u8,
    pap_sends_left: u32,
    pap_deadline: Option<Instant>,
    auth_deadline: Option<Instant>,
    next_echo_id: u8,
    end_reason: String,
    padt_from_peer: bool,
    /// The turn depth of the last Echo-Request sent, which its Echo-Reply continues.
    echo_depth: u32,
    /// Model turns waiting to be asked: the event and how deep in a chain it is.
    turns: Vec<(Event, u32)>,
}

impl Host {
    fn new(ctx: ConnectContext, cfg: Config, link: Link) -> Self {
        let accept_auth = if cfg.password.is_some() {
            vec![AuthProtocol::ChapMd5, AuthProtocol::Pap]
        } else {
            Vec::new()
        };
        let timers = cfg.timers;
        let request_dns = cfg.request_dns;
        let tx = link.sender();
        let mac = link.mac();
        Self {
            ctx,
            link,
            tx,
            mac,
            host_uniq: rand::random::<[u8; 8]>().to_vec(),
            phase: Phase::Discovering,
            offers: Vec::new(),
            first_offer_at: None,
            chosen: None,
            chosen_service: cfg.service.clone(),
            discovery_deadline: Instant::now(),
            discovery_wait: timers.restart,
            sends_left: cfg.attempts,
            session_id: 0,
            lcp: Fsm::new(codec::PPP_LCP, timers),
            lcp_policy: LcpPolicy::host(accept_auth),
            ipcp: Fsm::new(codec::PPP_IPCP, timers),
            ipcp_policy: IpcpHost::new(request_dns),
            auth: None,
            pap_id: 1,
            pap_sends_left: 0,
            pap_deadline: None,
            auth_deadline: None,
            next_echo_id: 1,
            end_reason: String::new(),
            padt_from_peer: false,
            echo_depth: 0,
            turns: Vec::new(),
            cfg,
        }
    }

    fn log(&self) -> Log<'_> {
        Log::new(Some(&self.ctx.status_tx))
    }

    fn label(&self) -> String {
        format!("PPPoE client {}", self.ctx.client_id)
    }

    fn end(&mut self, reason: impl Into<String>) {
        if self.phase != Phase::Done {
            self.end_reason = reason.into();
            self.phase = Phase::Done;
        }
    }

    fn send_frame(&self, dst: [u8; 6], vlan: Option<u16>, ethertype: u16, pppoe: &[u8]) -> usize {
        match codec::build_ethernet(dst, self.mac, vlan, ethertype, pppoe)
            .map_err(anyhow::Error::from)
            .and_then(|f| self.tx.send(dst, &f).map(|_| f.len()))
        {
            Ok(n) => n,
            Err(e) => {
                self.log()
                    .warn(format!("{}: send failed: {e:#}", self.label()));
                0
            }
        }
    }

    fn send_discovery(
        &self,
        dst: [u8; 6],
        vlan: Option<u16>,
        code: u8,
        session: u16,
        tags: &[Tag],
    ) {
        if let Ok(pkt) = codec::build_discovery(code, session, tags) {
            self.send_frame(dst, vlan, codec::ETHERTYPE_PPPOE_DISCOVERY, &pkt);
        }
    }

    fn send_ppp(&self, protocol: u16, information: &[u8]) -> usize {
        let Some(ac) = self.chosen.as_ref() else {
            return 0;
        };
        match codec::build_session(self.session_id, protocol, information) {
            Ok(pkt) => self.send_frame(ac.mac, ac.vlan, codec::ETHERTYPE_PPPOE_SESSION, &pkt),
            Err(_) => 0,
        }
    }

    fn send_padi(&mut self) {
        let tags = [
            Tag::new(
                codec::TAG_SERVICE_NAME,
                self.cfg.service.clone().into_bytes(),
            ),
            Tag::new(codec::TAG_HOST_UNIQ, self.host_uniq.clone()),
        ];
        self.send_discovery(codec::BROADCAST_MAC, None, codec::CODE_PADI, 0, &tags);
        self.sends_left = self.sends_left.saturating_sub(1);
        self.discovery_deadline = Instant::now() + self.discovery_wait;
        self.discovery_wait *= 2;
    }

    fn send_padr(&mut self) {
        let Some(ac) = self.chosen.clone() else {
            return;
        };
        let mut tags = vec![
            Tag::new(
                codec::TAG_SERVICE_NAME,
                self.chosen_service.clone().into_bytes(),
            ),
            Tag::new(codec::TAG_HOST_UNIQ, self.host_uniq.clone()),
        ];
        if let Some(c) = &ac.cookie {
            tags.push(Tag::new(codec::TAG_AC_COOKIE, c.clone()));
        }
        if let Some(r) = &ac.relay {
            tags.push(Tag::new(codec::TAG_RELAY_SESSION_ID, r.clone()));
        }
        self.send_discovery(ac.mac, ac.vlan, codec::CODE_PADR, 0, &tags);
        self.sends_left = self.sends_left.saturating_sub(1);
        self.discovery_deadline = Instant::now() + self.discovery_wait;
        self.discovery_wait *= 2;
    }

    fn next_deadline(&self) -> Option<Instant> {
        let discovery = match self.phase {
            Phase::Discovering => Some(match self.first_offer_at {
                // Once an offer is in, no more PADIs: only the offer window matters.
                Some(t) => t + self.cfg.offer_window,
                None => self.discovery_deadline,
            }),
            Phase::Requesting => Some(self.discovery_deadline),
            _ => None,
        };
        [
            discovery,
            self.lcp.deadline,
            self.ipcp.deadline,
            self.pap_deadline,
            self.auth_deadline,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    async fn run(&mut self, mut commands: mpsc::Receiver<ClientCommand>) -> String {
        self.send_padi();
        let mut commands_open = true;
        while self.phase != Phase::Done {
            if let Some((event, depth)) = (!self.turns.is_empty()).then(|| self.turns.remove(0)) {
                self.ask(event, depth).await;
                continue;
            }
            let wait = self
                .next_deadline()
                .map(|d| d.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::from_secs(3600));
            tokio::select! {
                received = self.link.recv() => match received {
                    Some(r) => self.on_frame(r.frame).await,
                    None => self.end("the link closed"),
                },
                command = commands.recv(), if commands_open => match command {
                    Some(c) => self.on_command(c),
                    None => commands_open = false,
                },
                _ = tokio::time::sleep(wait) => self.on_timer(),
            }
        }
        if self.session_id != 0 && !self.padt_from_peer {
            if let Some(ac) = self.chosen.clone() {
                self.send_discovery(ac.mac, ac.vlan, codec::CODE_PADT, self.session_id, &[]);
            }
        }
        self.end_reason.clone()
    }

    // ----- The model -------------------------------------------------------------------

    async fn ask(&mut self, event: Event, depth: u32) {
        if depth >= MAX_FOLLOWUP_DEPTH {
            tracing::warn!(
                "{}: not asking about {}: {depth} turns deep decision=followup_depth",
                self.label(),
                event.id()
            );
            return;
        }
        let state = self.ctx.state.clone();
        let instruction = state
            .get_instruction_for_client(self.ctx.client_id)
            .await
            .unwrap_or_default();
        let memory = state
            .get_memory_for_client(self.ctx.client_id)
            .await
            .unwrap_or_default();
        let result = call_llm_for_client(
            &self.ctx.llm_client,
            &state,
            self.ctx.client_id.to_string(),
            &instruction,
            &memory,
            Some(&event),
            &PppoeClientProtocol,
            &self.ctx.status_tx,
        )
        .await;
        let is_offers = event.id() == "pppoe_offers_received";
        match result {
            Ok(result) => {
                if let Some(m) = result.memory_updates {
                    state.set_memory_for_client(self.ctx.client_id, m).await;
                }
                let mut acted = false;
                for action in result.actions {
                    match self.act(&action, depth + 1) {
                        Ok(()) => acted = true,
                        Err(e) => self.log().warn(format!(
                            "{}: refused {}: {e:#}",
                            self.label(),
                            action["type"]
                        )),
                    }
                }
                if is_offers && !acted && self.phase == Phase::Discovering {
                    self.end("no access concentrator was chosen decision=fail_closed_no_action");
                }
            }
            Err(e) => {
                self.log()
                    .warn(format!("{}: model unavailable: {e}", self.label()));
                if is_offers {
                    self.end("the model could not choose an access concentrator decision=fail_closed_llm_error");
                }
            }
        }
    }

    /// Carry out one action, from the model or injected.
    fn act(&mut self, action: &Value, depth: u32) -> Result<()> {
        match PppoeClientProtocol.execute_action(action.clone())? {
            ClientActionResult::Disconnect => {
                if self.lcp.is_opened() {
                    self.terminate("disconnect");
                } else {
                    self.end("disconnect requested");
                }
                Ok(())
            }
            ClientActionResult::Custom { name, data } => match name.as_str() {
                "choose_access_concentrator" => {
                    anyhow::ensure!(
                        self.phase == Phase::Discovering,
                        "an access concentrator is already chosen"
                    );
                    let index = data["index"].as_u64().unwrap_or(u64::MAX) as usize;
                    let offer = self
                        .offers
                        .get(index)
                        .cloned()
                        .with_context(|| format!("there is no offer {index}"))?;
                    let service = match data["service_name"].as_str() {
                        Some(s) => {
                            anyhow::ensure!(
                                offer.services.iter().any(|o| o == s),
                                "offer {index} does not include service {s:?}"
                            );
                            s.to_string()
                        }
                        None => self.cfg.service.clone(),
                    };
                    self.log().info(format!(
                        "{}: dialling {} ({}) for service {service:?} decision=model_choose",
                        self.label(),
                        offer.ac_name,
                        codec::format_mac(&offer.mac)
                    ));
                    self.chosen = Some(offer);
                    self.chosen_service = service;
                    self.phase = Phase::Requesting;
                    self.sends_left = self.cfg.attempts;
                    self.discovery_wait = self.cfg.timers.restart;
                    self.send_padr();
                    Ok(())
                }
                "send_lcp_echo_request" => {
                    anyhow::ensure!(self.lcp.is_opened(), "LCP is not open");
                    let mut body = self
                        .lcp_policy
                        .our_magic
                        .unwrap_or(0)
                        .to_be_bytes()
                        .to_vec();
                    body.extend_from_slice(data["data"].as_str().unwrap_or_default().as_bytes());
                    let id = self.next_echo_id;
                    self.next_echo_id = self.next_echo_id.wrapping_add(1);
                    let p = codec::encode_control(codec::ECHO_REQUEST, id, &body)?;
                    self.echo_depth = depth;
                    self.send_ppp(codec::PPP_LCP, &p);
                    self.log()
                        .info(format!("{}: LCP Echo-Request id {id}", self.label()));
                    Ok(())
                }
                "terminate_pppoe_session" => {
                    anyhow::ensure!(self.session_id != 0, "there is no session to terminate");
                    let reason = data["reason"].as_str().unwrap_or("terminated").to_string();
                    self.log().info(format!(
                        "{}: terminating the session decision=model_terminate",
                        self.label()
                    ));
                    self.terminate(&reason);
                    Ok(())
                }
                other => anyhow::bail!("unexpected action {other}"),
            },
            _ => Ok(()),
        }
    }

    fn on_command(&mut self, command: ClientCommand) {
        let action = command.action.clone();
        let outcome = match self.act(&action, 0) {
            Ok(()) if self.phase == Phase::Done => ClientSendOutcome::Disconnected,
            Ok(()) => ClientSendOutcome::Executed {
                detail: format!("{} carried out", action["type"]),
            },
            Err(e) => ClientSendOutcome::Rejected {
                error: e.to_string(),
            },
        };
        crate::client::command_support::reply(command, Ok(outcome));
    }

    // ----- Frames ----------------------------------------------------------------------

    async fn on_frame(&mut self, frame: codec::EthernetFrame) {
        if frame.destination != self.mac {
            return;
        }
        let Ok(packet) = codec::parse_pppoe(&frame.payload) else {
            return;
        };
        match frame.ethertype {
            codec::ETHERTYPE_PPPOE_DISCOVERY => self.on_discovery(&frame, packet),
            codec::ETHERTYPE_PPPOE_SESSION => {
                let from_ac = self.chosen.as_ref().is_some_and(|a| a.mac == frame.source);
                if from_ac
                    && packet.code == codec::CODE_SESSION_DATA
                    && packet.session_id == self.session_id
                    && self.session_id != 0
                {
                    self.on_ppp(&packet.payload).await;
                }
            }
            _ => {}
        }
    }

    fn on_discovery(&mut self, frame: &codec::EthernetFrame, packet: codec::PppoePacket) {
        let Ok(tags) = codec::parse_tags(&packet.payload) else {
            return;
        };
        let ours =
            codec::find_tag(&tags, codec::TAG_HOST_UNIQ).is_some_and(|t| t.value == self.host_uniq);
        let text = |t: u16| {
            codec::find_tag(&tags, t)
                .map(|t| crate::utils::sanitize::line_field(&String::from_utf8_lossy(&t.value)))
        };
        match packet.code {
            codec::CODE_PADO if ours && self.phase == Phase::Discovering => {
                if self.offers.len() >= MAX_OFFERS
                    || self.offers.iter().any(|o| o.mac == frame.source)
                {
                    return;
                }
                let services: Vec<String> = tags
                    .iter()
                    .filter(|t| t.tag_type == codec::TAG_SERVICE_NAME)
                    .map(|t| String::from_utf8_lossy(&t.value).into_owned())
                    .collect();
                // RFC 2516 §5.2: a PADO must carry an AC-Name and the Service-Name asked for.
                let Some(ac_name) = text(codec::TAG_AC_NAME) else {
                    return;
                };
                if !self.cfg.service.is_empty() && !services.contains(&self.cfg.service) {
                    return;
                }
                self.offers.push(OfferSeen {
                    mac: frame.source,
                    vlan: frame.vlan_tci,
                    ac_name,
                    services,
                    cookie: codec::find_tag(&tags, codec::TAG_AC_COOKIE).map(|t| t.value.clone()),
                    relay: codec::find_tag(&tags, codec::TAG_RELAY_SESSION_ID)
                        .map(|t| t.value.clone()),
                });
                self.first_offer_at.get_or_insert_with(Instant::now);
            }
            codec::CODE_PADS
                if ours
                    && self.phase == Phase::Requesting
                    && self.chosen.as_ref().is_some_and(|a| a.mac == frame.source) =>
            {
                for (tag, what) in [
                    (codec::TAG_SERVICE_NAME_ERROR, "Service-Name-Error"),
                    (codec::TAG_AC_SYSTEM_ERROR, "AC-System-Error"),
                    (codec::TAG_GENERIC_ERROR, "Generic-Error"),
                ] {
                    if let Some(t) = text(tag) {
                        self.end(format!(
                            "the access concentrator refused the session: {what} {t:?}"
                        ));
                        return;
                    }
                }
                if packet.session_id == 0 {
                    self.end("the access concentrator sent a PADS with no session");
                    return;
                }
                self.session_id = packet.session_id;
                self.phase = Phase::Establish;
                self.log().info(format!(
                    "{}: session {} with {}",
                    self.label(),
                    self.session_id,
                    codec::format_mac(&frame.source)
                ));
                let outs = self.lcp.open(&self.lcp_policy);
                self.apply_lcp(outs);
            }
            codec::CODE_PADT
                if self.session_id != 0
                    && packet.session_id == self.session_id
                    && self.chosen.as_ref().is_some_and(|a| a.mac == frame.source) =>
            {
                self.padt_from_peer = true;
                self.end("the access concentrator sent PADT");
            }
            _ => {}
        }
    }

    fn on_timer(&mut self) {
        let now = Instant::now();
        match self.phase {
            Phase::Discovering => {
                if let Some(first) = self.first_offer_at {
                    if now >= first + self.cfg.offer_window {
                        self.first_offer_at = None;
                        self.discovery_deadline = now + Duration::from_secs(3600);
                        let offers: Vec<Value> = self
                            .offers
                            .iter()
                            .enumerate()
                            .map(|(i, o)| {
                                json!({"index": i, "ac_name": o.ac_name,
                                       "ac_mac": codec::format_mac(&o.mac),
                                       "service_names": o.services.iter()
                                           .map(|s| crate::utils::sanitize::line_field(s))
                                           .collect::<Vec<_>>()})
                            })
                            .collect();
                        self.log().info(format!(
                            "{}: {} access concentrator(s) answered",
                            self.label(),
                            offers.len()
                        ));
                        self.turns.push((
                            Event::new(
                                &actions::PPPOE_OFFERS_EVENT,
                                json!({"offers": offers, "requested_service": self.cfg.service}),
                            ),
                            0,
                        ));
                        return;
                    }
                }
                if self.first_offer_at.is_none()
                    && self.offers.is_empty()
                    && now >= self.discovery_deadline
                {
                    if self.sends_left == 0 {
                        self.end(format!("no PADO after {} PADIs", self.cfg.attempts));
                    } else {
                        self.send_padi();
                    }
                }
            }
            Phase::Requesting if now >= self.discovery_deadline => {
                if self.sends_left == 0 {
                    self.end(format!("no PADS after {} PADRs", self.cfg.attempts));
                } else {
                    self.send_padr();
                }
            }
            _ => {}
        }
        if self.lcp.deadline.is_some_and(|d| now >= d) {
            let outs = self.lcp.timeout(&self.lcp_policy);
            self.apply_lcp(outs);
        }
        if self.ipcp.deadline.is_some_and(|d| now >= d) {
            let outs = self.ipcp.timeout(&self.ipcp_policy);
            self.apply_ipcp(outs);
        }
        if self.pap_deadline.is_some_and(|d| now >= d) {
            if self.pap_sends_left == 0 {
                self.terminate("no answer to PAP");
            } else {
                self.send_pap();
            }
        }
        if self.auth_deadline.is_some_and(|d| now >= d) {
            self.terminate("authentication timed out");
        }
    }

    // ----- PPP -------------------------------------------------------------------------

    fn terminate(&mut self, reason: &str) {
        if matches!(self.phase, Phase::Terminating | Phase::Done) {
            return;
        }
        if !self.lcp.is_opened()
            && !matches!(
                self.phase,
                Phase::Establish | Phase::Authenticate | Phase::Network
            )
        {
            self.end(reason.to_string());
            return;
        }
        self.end_reason = reason.to_string();
        self.phase = Phase::Terminating;
        self.pap_deadline = None;
        self.auth_deadline = None;
        let outs = self.lcp.close(reason);
        self.apply_lcp(outs);
    }

    fn apply_lcp(&mut self, outs: Vec<Out>) {
        for out in outs {
            match out {
                Out::Send(p) => {
                    self.send_ppp(codec::PPP_LCP, &p);
                }
                Out::Up => self.lcp_up(),
                Out::Down => {
                    if self.phase != Phase::Terminating {
                        self.phase = Phase::Establish;
                    }
                    self.ipcp = Fsm::new(codec::PPP_IPCP, self.cfg.timers);
                    self.pap_deadline = None;
                }
                Out::Finished(reason) => {
                    let reason = if self.end_reason.is_empty() {
                        format!("LCP: {reason}")
                    } else {
                        self.end_reason.clone()
                    };
                    self.end(reason);
                }
            }
        }
    }

    fn lcp_up(&mut self) {
        self.auth = self.lcp_policy.peer_auth;
        self.log().info(format!(
            "{}: LCP open (auth {})",
            self.label(),
            self.auth.map(|a| a.name()).unwrap_or("none")
        ));
        match self.auth {
            None => self.enter_network(),
            Some(method) => {
                self.phase = Phase::Authenticate;
                self.auth_deadline = Some(Instant::now() + AUTH_TIMEOUT);
                if method == AuthProtocol::Pap {
                    self.pap_sends_left = self.cfg.timers.max_configure;
                    self.send_pap();
                }
            }
        }
    }

    fn send_pap(&mut self) {
        let user = self.cfg.username.clone().unwrap_or_default();
        let password = self.cfg.password.clone().unwrap_or_default();
        if let Ok(p) = codec::encode_pap_request(self.pap_id, user.as_bytes(), password.as_bytes())
        {
            self.send_ppp(codec::PPP_PAP, &p);
        }
        self.pap_sends_left = self.pap_sends_left.saturating_sub(1);
        self.pap_deadline = Some(Instant::now() + self.cfg.timers.restart);
    }

    fn enter_network(&mut self) {
        self.phase = Phase::Network;
        self.auth_deadline = None;
        self.pap_deadline = None;
        let outs = self.ipcp.open(&self.ipcp_policy);
        self.apply_ipcp(outs);
    }

    fn apply_ipcp(&mut self, outs: Vec<Out>) {
        for out in outs {
            match out {
                Out::Send(p) => {
                    self.send_ppp(codec::PPP_IPCP, &p);
                }
                Out::Up => self.session_up(),
                Out::Down => {}
                Out::Finished(reason) => self.terminate(&format!("IPCP: {reason}")),
            }
        }
    }

    fn session_up(&mut self) {
        let ip = |a: Option<Ipv4Addr>| a.filter(|a| !a.is_unspecified()).map(|a| a.to_string());
        let ac = self.chosen.clone();
        let data = json!({
            "session_id": self.session_id,
            "ac_mac": ac.as_ref().map(|a| codec::format_mac(&a.mac)).unwrap_or_default(),
            "ac_name": ac.as_ref().map(|a| a.ac_name.clone()).unwrap_or_default(),
            "local_ip": ip(self.ipcp_policy.address).unwrap_or_default(),
            "peer_ip": ip(self.ipcp_policy.peer_address),
            "primary_dns": ip(self.ipcp_policy.dns[0]),
            "secondary_dns": ip(self.ipcp_policy.dns[1]),
            "auth": self.auth.map(|a| a.name()).unwrap_or("none"),
        });
        self.log().info(format!(
            "{}: session up, address {} (DNS {} {})",
            self.label(),
            data["local_ip"].as_str().unwrap_or_default(),
            data["primary_dns"].as_str().unwrap_or("-"),
            data["secondary_dns"].as_str().unwrap_or("-")
        ));
        self.turns
            .push((Event::new(&actions::PPPOE_SESSION_UP_EVENT, data), 0));
    }

    async fn on_ppp(&mut self, payload: &[u8]) {
        let Ok(frame) = codec::parse_ppp(payload) else {
            return;
        };
        if frame.information.len() > usize::from(self.lcp_policy.receive_mru()) {
            tracing::debug!(
                "{}: frame over the MRU dropped decision=dropped_oversize",
                self.label()
            );
            return;
        }
        match frame.protocol {
            codec::PPP_LCP => self.on_lcp(&frame.information),
            codec::PPP_PAP
                if self.phase == Phase::Authenticate && self.auth == Some(AuthProtocol::Pap) =>
            {
                let Ok(p) = codec::parse_control(&frame.information) else {
                    return;
                };
                if p.identifier != self.pap_id {
                    return;
                }
                match p.code {
                    codec::PAP_AUTHENTICATE_ACK => {
                        self.log().info(format!("{}: PAP accepted", self.label()));
                        self.enter_network();
                    }
                    codec::PAP_AUTHENTICATE_NAK => {
                        self.log().warn(format!("{}: PAP refused", self.label()));
                        self.terminate("PAP authentication refused");
                    }
                    _ => {}
                }
            }
            codec::PPP_CHAP
                if self.phase == Phase::Authenticate
                    && self.auth == Some(AuthProtocol::ChapMd5) =>
            {
                let Ok(p) = codec::parse_control(&frame.information) else {
                    return;
                };
                match p.code {
                    codec::CHAP_CHALLENGE => {
                        let Ok(challenge) = codec::parse_chap_value(&p.data) else {
                            return;
                        };
                        let secret = self.cfg.password.clone().unwrap_or_default();
                        let user = self.cfg.username.clone().unwrap_or_default();
                        let digest = codec::chap_md5_response(
                            p.identifier,
                            secret.as_bytes(),
                            &challenge.value,
                        );
                        if let Ok(r) =
                            codec::encode_chap_response(p.identifier, &digest, user.as_bytes())
                        {
                            self.send_ppp(codec::PPP_CHAP, &r);
                        }
                    }
                    codec::CHAP_SUCCESS => {
                        self.log().info(format!("{}: CHAP accepted", self.label()));
                        self.enter_network();
                    }
                    codec::CHAP_FAILURE => {
                        self.log().warn(format!("{}: CHAP refused", self.label()));
                        self.terminate("CHAP authentication refused");
                    }
                    _ => {}
                }
            }
            codec::PPP_IPCP if self.phase == Phase::Network => {
                let Ok(p) = codec::parse_control(&frame.information) else {
                    return;
                };
                if p.code <= codec::TERMINATE_ACK {
                    let outs = self.ipcp.input(&p, &mut self.ipcp_policy);
                    self.apply_ipcp(outs);
                }
            }
            codec::PPP_IPV4 => tracing::debug!("{}: IPv4 packet counted and dropped", self.label()),
            other
                if self.lcp.is_opened()
                    && other != codec::PPP_PAP
                    && other != codec::PPP_CHAP
                    && other != codec::PPP_IPCP =>
            {
                let mut data = other.to_be_bytes().to_vec();
                data.extend_from_slice(&frame.information);
                data.truncate(usize::from(self.lcp_policy.peer_mru).saturating_sub(4));
                let id = self.next_echo_id;
                self.next_echo_id = self.next_echo_id.wrapping_add(1);
                if let Ok(p) = codec::encode_control(codec::PROTOCOL_REJECT, id, &data) {
                    self.send_ppp(codec::PPP_LCP, &p);
                }
            }
            _ => {}
        }
    }

    fn on_lcp(&mut self, information: &[u8]) {
        let Ok(packet) = codec::parse_control(information) else {
            return;
        };
        match packet.code {
            codec::CONFIGURE_REQUEST..=codec::TERMINATE_ACK => {
                let outs = self.lcp.input(&packet, &mut self.lcp_policy);
                self.apply_lcp(outs);
            }
            codec::ECHO_REQUEST if self.lcp.is_opened() => {
                let mut data = self
                    .lcp_policy
                    .our_magic
                    .unwrap_or(0)
                    .to_be_bytes()
                    .to_vec();
                data.extend_from_slice(packet.data.get(4..).unwrap_or_default());
                if let Ok(p) = codec::encode_control(codec::ECHO_REPLY, packet.identifier, &data) {
                    self.send_ppp(codec::PPP_LCP, &p);
                }
            }
            codec::ECHO_REPLY if self.lcp.is_opened() => {
                self.log().info(format!(
                    "{}: LCP Echo-Reply id {}",
                    self.label(),
                    packet.identifier
                ));
                let text =
                    String::from_utf8_lossy(packet.data.get(4..).unwrap_or_default()).into_owned();
                self.turns.push((
                    Event::new(
                        &actions::PPPOE_ECHO_REPLY_EVENT,
                        json!({"session_id": self.session_id, "identifier": packet.identifier,
                               "data": crate::utils::sanitize::line_field(&text)}),
                    ),
                    self.echo_depth,
                ));
            }
            codec::CODE_REJECT
            | codec::PROTOCOL_REJECT
            | codec::ECHO_REQUEST
            | codec::ECHO_REPLY
            | codec::DISCARD_REQUEST => {}
            _ => {
                let mut data = information.to_vec();
                data.truncate(usize::from(self.lcp_policy.peer_mru).saturating_sub(4));
                let id = self.next_echo_id;
                self.next_echo_id = self.next_echo_id.wrapping_add(1);
                if let Ok(p) = codec::encode_control(codec::CODE_REJECT, id, &data) {
                    self.send_ppp(codec::PPP_LCP, &p);
                }
            }
        }
    }
}
