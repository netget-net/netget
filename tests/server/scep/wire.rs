//! A SCEP requester written with NetGet's own message code (`netget::server::scep::message`),
//! for the suites that check what the server decides rather than whether an independent
//! client agrees: it builds PKCSReq, RenewalReq, CertPoll and GetCert messages and reads the
//! CertRep back.
#![allow(dead_code)]
use der::{Decode, Encode};
use netget::server::scep::message::{
    self, Cipher, Fields, Identity, IssuerAndSubject, MessageType, PkiMessage, PkiStatus,
};
use std::net::SocketAddr;
use x509_cert::Certificate;

pub(crate) fn rsa() -> rsa::RsaPrivateKey {
    message::generate_rsa(2048).unwrap()
}

fn dn(cn: &str) -> rcgen::DistinguishedName {
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, cn);
    dn
}

/// A PKCS#10 request for `key`: CN, DNS names and a challengePassword.
pub(crate) fn csr(
    key: &rsa::RsaPrivateKey,
    cn: &str,
    dns: &[&str],
    password: Option<&str>,
) -> Vec<u8> {
    let pair = message::key_pair(key).unwrap();
    let mut params =
        rcgen::CertificateParams::new(dns.iter().map(|d| d.to_string()).collect::<Vec<_>>())
            .unwrap();
    params.distinguished_name = dn(cn);
    let mut attrs = Vec::new();
    if let Some(p) = password {
        let value = der::asn1::Utf8StringRef::new(p).unwrap().to_der().unwrap();
        let mut set = vec![0x31, value.len() as u8];
        set.extend(value);
        attrs.push(rcgen::Attribute {
            oid: &[1, 2, 840, 113549, 1, 9, 7],
            values: set,
        });
    }
    params
        .serialize_request_with_attributes(&pair, attrs)
        .unwrap()
        .der()
        .to_vec()
}

pub(crate) struct Reply {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

pub(crate) struct Scep {
    pub base: String,
    http: reqwest::Client,
}

/// A CertRep, read.
pub(crate) struct CertRep {
    pub status: PkiStatus,
    pub fail_info: Option<String>,
    pub fail_info_text: Option<String>,
    pub transaction_matches: bool,
    pub nonce_matches: bool,
    pub signed_by_ca: bool,
    pub certificates: Vec<Certificate>,
    pub cipher: Option<Cipher>,
}

impl Scep {
    pub fn new(addr: SocketAddr) -> Self {
        Self {
            base: format!("http://{addr}/cgi-bin/pkiclient.exe"),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
        }
    }

    pub async fn get(&self, query: &str) -> Reply {
        let r = self
            .http
            .get(format!("{}?{query}", self.base))
            .send()
            .await
            .unwrap();
        Self::reply(r).await
    }

    pub async fn post(&self, body: Vec<u8>) -> Reply {
        let r = self
            .http
            .post(format!("{}?operation=PKIOperation", self.base))
            .header("content-type", "application/x-pki-message")
            .body(body)
            .send()
            .await
            .unwrap();
        Self::reply(r).await
    }

    async fn reply(r: reqwest::Response) -> Reply {
        let status = r.status().as_u16();
        let content_type = r
            .headers()
            .get("content-type")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        Reply {
            status,
            content_type,
            body: r.bytes().await.unwrap().to_vec(),
        }
    }

    pub async fn ca(&self) -> Certificate {
        let r = self.get("operation=GetCACert").await;
        assert_eq!(r.status, 200, "{}", r.text());
        Certificate::from_der(&r.body).unwrap()
    }
}

/// A requester: its identity (self-signed unless given) and the transactionID it uses.
pub(crate) struct Requester {
    pub identity: Identity,
    pub transaction_id: String,
}

impl Requester {
    pub fn self_signed(cn: &str, key: rsa::RsaPrivateKey) -> Self {
        let identity = Identity::self_signed(dn(cn), key).unwrap();
        Self::with(identity)
    }

    pub fn with(identity: Identity) -> Self {
        let spki = identity
            .leaf()
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .unwrap();
        let hash = netget::utils::pki::hash_by_name("sha256").unwrap();
        Self {
            transaction_id: hex::encode(hash.digest(&spki)),
            identity,
        }
    }

    /// A pkiMessage of `kind` carrying `content`, encrypted to `ca` with `cipher`; the sender
    /// nonce is returned beside it.
    pub fn message(
        &self,
        kind: MessageType,
        content: &[u8],
        ca: &Certificate,
        cipher: Cipher,
    ) -> (Vec<u8>, Vec<u8>) {
        let envelope = message::seal(content, &message::Recipient::of(ca), cipher).unwrap();
        self.signed(kind, Some(&envelope))
    }

    pub fn signed(&self, kind: MessageType, envelope: Option<&[u8]>) -> (Vec<u8>, Vec<u8>) {
        let nonce = message::nonce().unwrap();
        let der = message::sign(
            &self.identity.signer,
            envelope,
            Fields {
                message_type: kind,
                transaction_id: message::printable(&self.transaction_id).unwrap(),
                sender_nonce: &nonce,
                recipient_nonce: None,
                pki_status: None,
                fail_info: None,
                fail_info_text: None,
            },
            std::slice::from_ref(self.identity.leaf()),
        )
        .unwrap();
        (der, nonce)
    }

    pub fn poll(&self, ca: &Certificate, subject: &str) -> (Vec<u8>, Vec<u8>) {
        let content = IssuerAndSubject {
            issuer: ca.tbs_certificate.subject.clone(),
            subject: subject.parse().unwrap(),
        }
        .to_der()
        .unwrap();
        self.message(MessageType::CertPoll, &content, ca, Cipher::Aes128)
    }

    pub fn get_cert(
        &self,
        ca: &Certificate,
        serial: &x509_cert::serial_number::SerialNumber,
    ) -> (Vec<u8>, Vec<u8>) {
        let content = cms::cert::IssuerAndSerialNumber {
            issuer: ca.tbs_certificate.subject.clone(),
            serial_number: serial.clone(),
        }
        .to_der()
        .unwrap();
        self.message(MessageType::GetCert, &content, ca, Cipher::Aes256)
    }

    /// Read a CertRep answering the message whose nonce is `nonce`.
    pub fn read(&self, reply: &Reply, nonce: &[u8], ca: &Certificate) -> CertRep {
        assert_eq!(reply.status, 200, "{}", reply.text());
        assert_eq!(reply.content_type, "application/x-pki-message");
        let rep = PkiMessage::decode(&reply.body).unwrap();
        assert_eq!(rep.message_type, Some(MessageType::CertRep));
        let status = rep.pki_status.unwrap();
        let signed_by_ca = rep.names_signer_cert(ca)
            && rep
                .verify(&ca.tbs_certificate.subject_public_key_info)
                .is_ok();
        let mut certificates = Vec::new();
        let mut cipher = None;
        if status == PkiStatus::Success {
            let envelope = message::read_envelope(rep.content.as_deref().unwrap()).unwrap();
            let (inner, c) =
                message::open(&envelope, self.identity.leaf(), &self.identity.key, true).unwrap();
            cipher = Some(c);
            certificates = message::read_certs_only(&inner).unwrap();
        }
        CertRep {
            status,
            fail_info: rep.fail_info.map(|f| f.name().to_owned()),
            fail_info_text: rep.fail_info_text.clone(),
            transaction_matches: rep
                .transaction_id
                .as_ref()
                .is_some_and(|(_, t)| *t == self.transaction_id),
            nonce_matches: rep.recipient_nonce.as_deref() == Some(nonce),
            signed_by_ca,
            certificates,
            cipher,
        }
    }

    /// Enroll: send a PKCSReq (or `kind`) for `csr` and read the answer.
    pub async fn enroll(
        &self,
        scep: &Scep,
        ca: &Certificate,
        kind: MessageType,
        csr: &[u8],
        cipher: Cipher,
    ) -> CertRep {
        let (der, nonce) = self.message(kind, csr, ca, cipher);
        let reply = scep.post(der).await;
        self.read(&reply, &nonce, ca)
    }
}

pub(crate) fn days(cert: &Certificate) -> u64 {
    let v = &cert.tbs_certificate.validity;
    (v.not_after.to_unix_duration() - v.not_before.to_unix_duration()).as_secs() / 86_400
}

/// `depth` SEQUENCEs, each holding the next.
pub(crate) fn nested_sequences(depth: usize) -> Vec<u8> {
    let mut der = vec![0x30, 0x00];
    for _ in 1..depth {
        let mut outer = vec![0x30];
        match der.len() {
            n if n < 0x80 => outer.push(n as u8),
            n if n < 0x100 => outer.extend([0x81, n as u8]),
            n => outer.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        outer.extend(der);
        der = outer;
    }
    der
}
