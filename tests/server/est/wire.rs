//! A raw EST client for the wire-level suites: PKCS#10 requests from rcgen, reqwest over
//! rustls trusting the test CA (with a client certificate when asked), and the PKCS#7 answer
//! decoded with the cms crate.
use base64::Engine;
use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use der::{Decode, Encode};
use std::net::SocketAddr;
use x509_cert::Certificate;

pub struct Est {
    http: reqwest::Client,
    base: String,
}

pub struct Reply {
    pub status: u16,
    pub content_type: String,
    pub transfer_encoding: String,
    pub retry_after: Option<String>,
    pub www_authenticate: Option<String>,
    pub body: String,
}

impl Reply {
    /// The certificates of a base64 PKCS#7 certs-only body.
    pub fn certificates(&self) -> Vec<Certificate> {
        assert_eq!(self.status, 200, "{}", self.body);
        assert_eq!(self.transfer_encoding, "base64");
        let der = base64::engine::general_purpose::STANDARD
            .decode(self.body.trim())
            .expect("base64 body");
        let info = ContentInfo::from_der(&der).expect("ContentInfo");
        let signed = SignedData::from_der(&info.content.to_der().unwrap()).expect("SignedData");
        assert!(
            signed.signer_infos.0.is_empty(),
            "certs-only has no signers"
        );
        signed
            .certificates
            .expect("certificates")
            .0
            .into_vec()
            .into_iter()
            .map(|c| match c {
                CertificateChoices::Certificate(c) => c,
                other => panic!("{other:?}"),
            })
            .collect()
    }
}

impl Est {
    /// A client of the server at `addr` trusting `ca_pem`, presenting `identity` (certificate
    /// then key, PEM) when given.
    pub fn new(addr: SocketAddr, ca_pem: &str, identity: Option<String>) -> Self {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .use_rustls_tls()
            .add_root_certificate(reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap());
        if let Some(pem) = identity {
            builder = builder.identity(reqwest::Identity::from_pem(pem.as_bytes()).unwrap());
        }
        Self {
            http: builder.build().unwrap(),
            base: format!("https://127.0.0.1:{}/.well-known/est", addr.port()),
        }
    }

    async fn finish(response: reqwest::Response) -> Reply {
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .map(|v| v.to_str().unwrap().to_owned())
        };
        let (status, content_type, transfer_encoding, retry_after, www_authenticate) = (
            response.status().as_u16(),
            header("content-type").unwrap_or_default(),
            header("content-transfer-encoding").unwrap_or_default(),
            header("retry-after"),
            header("www-authenticate"),
        );
        Reply {
            status,
            content_type,
            transfer_encoding,
            retry_after,
            www_authenticate,
            body: response.text().await.unwrap(),
        }
    }

    pub async fn get(&self, path: &str) -> Reply {
        Self::finish(
            self.http
                .get(format!("{}{path}", self.base))
                .send()
                .await
                .unwrap(),
        )
        .await
    }

    /// POST `body` as application/pkcs10 to `path`, with Basic credentials when given.
    pub async fn post(&self, path: &str, body: Vec<u8>, basic: Option<(&str, &str)>) -> Reply {
        let mut request = self
            .http
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/pkcs10")
            .header("content-transfer-encoding", "base64")
            .body(body);
        if let Some((user, pass)) = basic {
            request = request.basic_auth(user, Some(pass));
        }
        Self::finish(request.send().await.unwrap()).await
    }

    /// POST a DER request, base64-encoded with line breaks as RFC 7030 shows them.
    pub async fn enroll(&self, path: &str, der: &[u8], basic: Option<(&str, &str)>) -> Reply {
        self.post(path, wrapped_base64(der), basic).await
    }
}

/// Base64 with a line break every 64 characters.
pub fn wrapped_base64(der: &[u8]) -> Vec<u8> {
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    text.as_bytes()
        .chunks(64)
        .flat_map(|l| l.iter().copied().chain(*b"\r\n"))
        .collect()
}

/// A PKCS#10 request for `cn` and these DNS names, and its key.
pub fn csr(cn: &str, dns: &[&str]) -> (Vec<u8>, rcgen::KeyPair) {
    csr_with(cn, dns, vec![])
}

pub fn csr_with(
    cn: &str,
    dns: &[&str],
    attributes: Vec<rcgen::Attribute>,
) -> (Vec<u8>, rcgen::KeyPair) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params =
        rcgen::CertificateParams::new(dns.iter().map(|d| d.to_string()).collect::<Vec<_>>())
            .unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let der = params
        .serialize_request_with_attributes(&key, attributes)
        .unwrap()
        .der()
        .to_vec();
    (der, key)
}

/// The DNS names in a certificate's subjectAltName.
pub fn dns_names(cert: &Certificate) -> Vec<String> {
    netget::server::est::csr::sans_of(
        cert.tbs_certificate
            .extensions
            .iter()
            .flatten()
            .find(|e| e.extn_id.to_string() == "2.5.29.17")
            .map(|e| e.extn_value.as_bytes())
            .unwrap_or_default(),
    )
    .unwrap_or_default()
    .into_iter()
    .filter_map(|s| match s {
        netget::server::est::csr::San::Dns(d) => Some(d),
        _ => None,
    })
    .collect()
}

/// PEM of a certificate followed by a key, for [`Est::new`]'s identity.
pub fn identity(cert: &Certificate, key: &rcgen::KeyPair) -> String {
    format!(
        "{}{}",
        netget::utils::pki::pem("CERTIFICATE", &cert.to_der().unwrap()),
        key.serialize_pem()
    )
}
