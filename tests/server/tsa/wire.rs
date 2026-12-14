//! A raw time-stamp client for the wire-level suites: requests built field by field, sent with
//! reqwest, and the answer decoded far enough to assert on.
use cms::signed_data::SignedData;
use der::asn1::{Any, Int, ObjectIdentifier, OctetString};
use der::{Decode, Encode};
use netget::server::tsa::token::{
    self, MessageImprint, TimeStampReq, TimeStampResp, TstInfo, ID_CT_TST_INFO, ID_SIGNED_DATA,
};
use spki::AlgorithmIdentifierOwned;
use std::net::SocketAddr;

pub const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");

pub fn sha256(data: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, data)
        .as_ref()
        .to_vec()
}

/// A version 1 request for a SHA-256 digest with nothing optional in it.
pub fn plain(digest: Vec<u8>) -> TimeStampReq {
    TimeStampReq {
        version: 1,
        message_imprint: MessageImprint {
            hash_algorithm: AlgorithmIdentifierOwned {
                oid: SHA256,
                parameters: Some(Any::null()),
            },
            hashed_message: OctetString::new(digest).unwrap(),
        },
        req_policy: None,
        nonce: None,
        cert_req: false,
        extensions: None,
    }
}

/// A positive nonce of exactly `len` octets.
pub fn nonce(len: usize) -> Int {
    let mut bytes = vec![0x5a; len];
    bytes[0] = 0x41;
    Int::new(&bytes).unwrap()
}

pub struct Answer {
    pub http: u16,
    pub content_type: String,
    pub response: Option<TimeStampResp>,
}

impl Answer {
    fn response(&self) -> &TimeStampResp {
        self.response
            .as_ref()
            .unwrap_or_else(|| panic!("HTTP {} carried no TimeStampResp", self.http))
    }
    /// The PKIStatus name.
    pub fn status(&self) -> &'static str {
        token::STATUSES[usize::from(self.response().status.status)]
    }
    pub fn failures(&self) -> Vec<&'static str> {
        self.response()
            .status
            .fail_info
            .as_ref()
            .map(token::failure_names)
            .unwrap_or_default()
    }
    pub fn text(&self) -> Option<&str> {
        self.response()
            .status
            .status_string
            .as_ref()
            .and_then(|t| t.first())
            .map(String::as_str)
    }
    pub fn has_token(&self) -> bool {
        self.response().time_stamp_token.is_some()
    }
    pub fn signed(&self) -> SignedData {
        let token = self
            .response()
            .time_stamp_token
            .as_ref()
            .unwrap_or_else(|| panic!("no token: {} {:?}", self.status(), self.failures()));
        assert_eq!(token.content_type, ID_SIGNED_DATA);
        SignedData::from_der(&token.content.to_der().unwrap()).unwrap()
    }
    pub fn tst(&self) -> TstInfo {
        let signed = self.signed();
        assert_eq!(signed.encap_content_info.econtent_type, ID_CT_TST_INFO);
        TstInfo::from_der(signed.encap_content_info.econtent.unwrap().value()).unwrap()
    }
}

pub async fn post(addr: SocketAddr, der: Vec<u8>) -> Answer {
    let reply = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("http://{addr}/"))
        .header("content-type", "application/timestamp-query")
        .body(der)
        .send()
        .await
        .unwrap();
    let http = reply.status().as_u16();
    let content_type = reply
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let body = reply.bytes().await.unwrap();
    Answer {
        http,
        content_type,
        response: TimeStampResp::from_der(&body).ok(),
    }
}

pub async fn ask(addr: SocketAddr, request: &TimeStampReq) -> Answer {
    post(addr, request.to_der().unwrap()).await
}
