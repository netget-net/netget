//! A raw OCSP client for the wire-level suites: requests built field by field, sent with
//! reqwest, and the answer decoded far enough to assert on.
use der::asn1::{Any, ObjectIdentifier, OctetString};
use der::{Decode, Encode};
use spki::AlgorithmIdentifierOwned;
use std::net::SocketAddr;
use x509_cert::ext::Extension;
use x509_cert::serial_number::SerialNumber;
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspRequest, OcspResponse, OcspResponseStatus, Request,
    TbsRequest, Version,
};

pub const NONCE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.2");
const SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");

/// A CertID for `serial` under a made-up issuer, with `parameters` on its hash algorithm.
pub fn cert_id(serial: &[u8], parameters: Option<Any>) -> CertId {
    CertId {
        hash_algorithm: AlgorithmIdentifierOwned {
            oid: SHA1,
            parameters,
        },
        issuer_name_hash: OctetString::new(vec![0x11; 20]).unwrap(),
        issuer_key_hash: OctetString::new(vec![0x22; 20]).unwrap(),
        serial_number: SerialNumber::new(serial).unwrap(),
    }
}

/// An OCSPRequest for these CertIDs; `nonce` is the extension value as it goes on the wire.
pub fn request_for(ids: Vec<CertId>, nonce: Option<Vec<u8>>) -> Vec<u8> {
    OcspRequest {
        tbs_request: TbsRequest {
            version: Version::V1,
            requestor_name: None,
            request_list: ids
                .into_iter()
                .map(|req_cert| Request {
                    req_cert,
                    single_request_extensions: None,
                })
                .collect(),
            request_extensions: nonce.map(|value| {
                vec![Extension {
                    extn_id: NONCE,
                    critical: false,
                    extn_value: OctetString::new(value).unwrap(),
                }]
            }),
        },
        optional_signature: None,
    }
    .to_der()
    .unwrap()
}

/// A request for these serials with a `len`-octet nonce wrapped as RFC 8954 says.
pub fn request(serials: &[&[u8]], nonce_len: Option<usize>) -> Vec<u8> {
    request_for(
        serials.iter().map(|s| cert_id(s, None)).collect(),
        nonce_len.map(|n| OctetString::new(vec![0x5a; n]).unwrap().to_der().unwrap()),
    )
}

pub struct Answer {
    pub http: u16,
    pub content_type: String,
    pub status: Option<OcspResponseStatus>,
    pub basic: Option<BasicOcspResponse>,
    /// The BasicOCSPResponse as sent.
    pub basic_der: Vec<u8>,
}

impl Answer {
    pub fn status(&self) -> OcspResponseStatus {
        self.status
            .unwrap_or_else(|| panic!("HTTP {} carried no OCSPResponse", self.http))
    }
    pub fn basic(&self) -> &BasicOcspResponse {
        self.basic
            .as_ref()
            .unwrap_or_else(|| panic!("no signed response: {:?}", self.status))
    }
    /// (serial hex, status name) for each single response, in order.
    pub fn statuses(&self) -> Vec<(String, &'static str)> {
        self.basic()
            .tbs_response_data
            .responses
            .iter()
            .map(|r| {
                (
                    netget::utils::pki::serial_hex(r.cert_id.serial_number.as_bytes()),
                    match r.cert_status {
                        CertStatus::Good(_) => "good",
                        CertStatus::Revoked(_) => "revoked",
                        CertStatus::Unknown(_) => "unknown",
                    },
                )
            })
            .collect()
    }
}

fn read(http: u16, content_type: String, body: &[u8]) -> Answer {
    let response = OcspResponse::from_der(body).ok();
    let basic_der = response
        .as_ref()
        .and_then(|r| r.response_bytes.as_ref())
        .map(|b| b.response.as_bytes().to_vec())
        .unwrap_or_default();
    Answer {
        http,
        content_type,
        status: response.as_ref().map(|r| r.response_status),
        basic: (!basic_der.is_empty()).then(|| BasicOcspResponse::from_der(&basic_der).unwrap()),
        basic_der,
    }
}

async fn finish(reply: reqwest::Response) -> Answer {
    let http = reply.status().as_u16();
    let content_type = reply
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    read(http, content_type, &reply.bytes().await.unwrap())
}

fn http() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

pub async fn post(addr: SocketAddr, der: Vec<u8>) -> Answer {
    finish(
        http()
            .post(format!("http://{addr}/"))
            .header("content-type", "application/ocsp-request")
            .body(der)
            .send()
            .await
            .unwrap(),
    )
    .await
}

pub async fn get(addr: SocketAddr, path: &str) -> Answer {
    finish(
        http()
            .get(format!("http://{addr}/{path}"))
            .send()
            .await
            .unwrap(),
    )
    .await
}

/// Whether the response's signature verifies under the certificate it carries.
pub fn signed_by_its_own_certificate(answer: &Answer) -> bool {
    let basic = answer.basic();
    let cert = &basic.certs.as_ref().expect("the responder certificate")[0];
    netget::utils::pki::verify(
        &cert.tbs_certificate.subject_public_key_info,
        &basic.signature_algorithm,
        netget::utils::pki::first_element(&answer.basic_der).unwrap(),
        basic.signature.raw_bytes(),
    )
    .is_ok()
}
