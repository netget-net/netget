//! The PTP grandmaster against a hand-written unicast slave: negotiation granted, renewed,
//! denied and cancelled; Announce, two-step Sync/Follow_Up and Delay_Resp; the model-failure
//! denial; and the bounds on both sides (message rate, grant count, grant duration, datagram
//! size).
use crate::helpers::in_process::{start_server, try_start_server};
use netget::server::ptp::codec::{self, message, Negotiation, Origin, PortIdentity, Timestamp};
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::net::UdpSocket;

const WAIT: Duration = Duration::from_secs(15);

pub fn granting(duration: u32) -> Vec<Value> {
    vec![
        json!({"event_pattern":"ptp_unicast_request","handler":{"type":"static","actions":[{"type":"ptp_grant_unicast","duration":duration}]}}),
    ]
}

/// A unicast slave: an event socket and a general socket on the next port.
pub struct Slave {
    pub event: UdpSocket,
    pub general: UdpSocket,
    pub me: Origin,
    pub master_event: SocketAddr,
    pub master_general: SocketAddr,
    sequence: u16,
}

impl Slave {
    pub async fn new(master: SocketAddr) -> Slave {
        for _ in 0..64 {
            let event = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = event.local_addr().unwrap().port() + 1;
            if let Ok(general) = UdpSocket::bind(("127.0.0.1", port)).await {
                return Slave {
                    event,
                    general,
                    me: Origin {
                        domain: 0,
                        source: PortIdentity {
                            clock: [0x02, 0x11, 0x22, 0xff, 0xfe, 0x33, 0x44, 0x55],
                            port: 1,
                        },
                    },
                    master_event: master,
                    master_general: SocketAddr::new(master.ip(), master.port() + 1),
                    sequence: 0,
                };
            }
        }
        panic!("no adjacent pair of ports for the slave");
    }

    pub async fn signal(&mut self, tlvs: &[Negotiation]) {
        self.signal_padded(tlvs, 0).await;
    }

    /// Signaling to the master, with an unknown TLV of `pad` bytes when `pad` > 0.
    pub async fn signal_padded(&mut self, tlvs: &[Negotiation], pad: usize) {
        self.sequence += 1;
        let mut body = codec::signaling_body(PortIdentity::ALL, tlvs);
        if pad > 0 {
            body.extend_from_slice(&0x7ff0u16.to_be_bytes());
            body.extend_from_slice(&(pad as u16 - 4).to_be_bytes());
            body.resize(body.len() + pad - 4, 0);
        }
        let m = codec::encode(
            &self.me,
            message::SIGNALING,
            codec::FLAG_UNICAST,
            self.sequence,
            0x7f,
            &body,
        );
        self.general.send_to(&m, self.master_general).await.unwrap();
    }

    /// The next general message of `kind`, skipping others.
    pub async fn general_of(&self, kind: u8) -> Vec<u8> {
        recv_of(&self.general, kind).await
    }

    pub async fn event_of(&self, kind: u8) -> Vec<u8> {
        recv_of(&self.event, kind).await
    }

    /// The grants (or acknowledgements) of the next Signaling message.
    pub async fn answer(&self) -> Vec<Negotiation> {
        codec::decode_signaling(&self.general_of(message::SIGNALING).await)
            .unwrap()
            .tlvs
    }
}

async fn recv_of(socket: &UdpSocket, kind: u8) -> Vec<u8> {
    let mut buf = vec![0u8; 1024];
    tokio::time::timeout(WAIT, async {
        loop {
            let (n, _) = socket.recv_from(&mut buf).await.unwrap();
            if codec::decode_header(&buf[..n]).map(|h| h.kind).ok() == Some(kind) {
                break buf[..n].to_vec();
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {} arrived", codec::message_name(kind)))
}

pub fn request(kind: u8, log_period: i8, duration: u32) -> Negotiation {
    Negotiation::Request {
        kind,
        log_period,
        duration,
    }
}

fn duration_of(n: &Negotiation) -> u32 {
    match n {
        Negotiation::Grant { duration, .. } => *duration,
        other => panic!("not a grant: {other:?}"),
    }
}

#[tokio::test]
async fn unicast_service_announce_sync_follow_up_and_delay_resp() {
    let server = start_server(
        "ptp",
        granting(60),
        json!({"priority1": 7, "clock_class": 6}),
    )
    .await;
    let mut slave = Slave::new(server.addr).await;
    slave.signal(&[request(message::ANNOUNCE, 0, 120)]).await;
    let grant = slave.answer().await;
    assert_eq!(
        grant,
        [Negotiation::Grant {
            kind: message::ANNOUNCE,
            log_period: 0,
            duration: 60,
            renewal: false
        }]
    );
    let announce = slave.general_of(message::ANNOUNCE).await;
    assert_eq!(announce[34 + 13], 7, "grandmasterPriority1");
    assert_eq!(announce[34 + 14], 6, "clockClass");

    slave.signal(&[request(message::SYNC, -2, 30)]).await;
    assert_eq!(duration_of(&slave.answer().await[0]), 30);
    let sync = codec::decode_header(&slave.event_of(message::SYNC).await).unwrap();
    assert_ne!(sync.flags & codec::FLAG_TWO_STEP, 0);
    let follow_up = slave.general_of(message::FOLLOW_UP).await;
    let follow = codec::decode_header(&follow_up).unwrap();
    assert!(follow.sequence >= sync.sequence);
    let precise = Timestamp::read(&follow_up[34..44]);
    let tai_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 37;
    assert!(
        precise.seconds.abs_diff(tai_now) <= 2,
        "TAI time from the system clock"
    );

    slave.signal(&[request(message::DELAY_RESP, 0, 30)]).await;
    assert_eq!(duration_of(&slave.answer().await[0]), 30);
    let req = codec::encode(
        &slave.me,
        message::DELAY_REQ,
        codec::FLAG_UNICAST,
        77,
        0x7f,
        &codec::timestamp_body(Timestamp::default()),
    );
    slave.event.send_to(&req, slave.master_event).await.unwrap();
    let resp = slave.general_of(message::DELAY_RESP).await;
    let header = codec::decode_header(&resp).unwrap();
    assert_eq!(header.sequence, 77);
    assert_eq!(
        &resp[44..52],
        &slave.me.source.clock,
        "requestingPortIdentity"
    );

    // A renewal of the Announce grant is answered without asking.
    slave.signal(&[request(message::ANNOUNCE, 0, 120)]).await;
    let renewal = slave.answer().await;
    assert!(matches!(
        renewal[0],
        Negotiation::Grant {
            renewal: true,
            duration: 60,
            ..
        }
    ));
    assert_eq!(server.events("ptp_unicast_request").await.len(), 3);

    // Cancel: acknowledged.
    slave
        .signal(&[Negotiation::Cancel {
            kind: message::SYNC,
        }])
        .await;
    assert_eq!(
        slave.answer().await,
        [Negotiation::AckCancel {
            kind: message::SYNC
        }]
    );
}

#[tokio::test]
async fn denial_model_failure_and_delay_req_without_a_grant() {
    let server = start_server(
        "ptp",
        vec![json!({"event_pattern":"ptp_unicast_request","handler":{"type":"static","actions":[{"type":"ptp_deny_unicast"}]}})],
        json!({}),
    )
    .await;
    let mut slave = Slave::new(server.addr).await;
    slave.signal(&[request(message::SYNC, 0, 60)]).await;
    assert_eq!(duration_of(&slave.answer().await[0]), 0);
    server.log_line("decision=model_reject").await;
    let req = codec::encode(
        &slave.me,
        message::DELAY_REQ,
        codec::FLAG_UNICAST,
        1,
        0x7f,
        &codec::timestamp_body(Timestamp::default()),
    );
    slave.event.send_to(&req, slave.master_event).await.unwrap();
    server.log_line("without a Delay_Resp grant").await;

    let server = start_server("ptp", vec![], json!({})).await;
    let mut slave = Slave::new(server.addr).await;
    slave.signal(&[request(message::ANNOUNCE, 0, 60)]).await;
    assert_eq!(
        duration_of(&slave.answer().await[0]),
        0,
        "a failed decision is a denial"
    );
    server.log_line("decision=fail_closed_llm").await;
}

#[tokio::test]
async fn the_rate_and_grant_count_bounds() {
    let server = start_server("ptp", granting(60), json!({"max_grants": 1})).await;
    let mut slave = Slave::new(server.addr).await;
    slave.signal(&[request(message::SYNC, -5, 60)]).await;
    assert_eq!(
        duration_of(&slave.answer().await[0]),
        0,
        "faster than 16/s is denied"
    );
    server.log_line("decision=fail_closed_rate").await;
    assert!(server.events("ptp_unicast_request").await.is_empty());
    slave.signal(&[request(message::SYNC, -4, 60)]).await;
    assert_eq!(
        duration_of(&slave.answer().await[0]),
        60,
        "16/s itself is granted"
    );
    slave.signal(&[request(message::ANNOUNCE, 0, 60)]).await;
    assert_eq!(
        duration_of(&slave.answer().await[0]),
        0,
        "one grant over max_grants"
    );
    server.log_line("decision=fail_closed_capacity").await;
    for bad in [
        json!({"max_grants": 0}),
        json!({"max_grant_secs": 3601}),
        json!({"domain": 256}),
    ] {
        assert!(
            try_start_server("ptp", vec![], bad.clone()).await.is_err(),
            "{bad} must be refused"
        );
    }
}

#[tokio::test]
async fn the_grant_duration_bound() {
    let server = start_server("ptp", granting(100_000), json!({"max_grant_secs": 5})).await;
    let mut slave = Slave::new(server.addr).await;
    slave.signal(&[request(message::ANNOUNCE, -1, 60)]).await;
    assert_eq!(
        duration_of(&slave.answer().await[0]),
        5,
        "capped at max_grant_secs"
    );
    slave.general_of(message::ANNOUNCE).await;
    // After the grant runs out the Announces stop: drain, then wait out a quiet period.
    let started = std::time::Instant::now();
    let mut buf = vec![0u8; 1024];
    loop {
        match tokio::time::timeout(Duration::from_secs(2), slave.general.recv_from(&mut buf)).await
        {
            Ok(_) => assert!(
                started.elapsed() < Duration::from_secs(10),
                "Announces outlived the grant"
            ),
            Err(_) => break,
        }
    }
    assert!(
        started.elapsed() >= Duration::from_secs(3),
        "the grant ended early"
    );
}

#[tokio::test]
async fn the_datagram_size_bound() {
    let server = start_server("ptp", granting(60), json!({})).await;
    let mut slave = Slave::new(server.addr).await;
    let base = 34 + 10 + 10; // header, target, one request TLV
    slave
        .signal_padded(
            &[request(message::ANNOUNCE, 0, 60)],
            codec::MAX_MESSAGE - base,
        )
        .await;
    assert_eq!(
        duration_of(&slave.answer().await[0]),
        60,
        "exactly the bound is read"
    );
    slave
        .signal_padded(
            &[request(message::SYNC, 0, 60)],
            codec::MAX_MESSAGE - base + 4,
        )
        .await;
    server.log_line("decision=fail_closed_oversized").await;
}
