//! PKCS#10 certification requests (RFC 2986) as EST and SCEP receive them: decoded with
//! RustCrypto's typed `x509-cert`, the self-signature verified with ring, and reduced to what a
//! handler decides on. Attributes other than extensionRequest and challengePassword are
//! refused before anything else looks at the request.
use crate::utils::pki;
use anyhow::{anyhow, bail, ensure, Context, Result};
use der::asn1::{Ia5String, ObjectIdentifier, PrintableString, Utf8StringRef};
use der::{Decode, Encode, Tag, Tagged};
use serde_json::{json, Value};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::name::Name;
use x509_cert::request::CertReq;

/// The largest DER request accepted.
pub const MAX_CSR_BYTES: usize = 16 * 1024;
/// The most subject alternative names a request may carry.
pub const MAX_SANS: usize = 100;

const EXTENSION_REQUEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.14");
const CHALLENGE_PASSWORD: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.7");
const SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");

/// One subject alternative name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum San {
    Dns(String),
    Ip(std::net::IpAddr),
    Email(String),
    Uri(String),
}

impl San {
    pub fn to_json(&self) -> Value {
        match self {
            San::Dns(v) => json!({"type": "dns", "value": v}),
            San::Ip(v) => json!({"type": "ip", "value": v.to_string()}),
            San::Email(v) => json!({"type": "email", "value": v}),
            San::Uri(v) => json!({"type": "uri", "value": v}),
        }
    }
    fn to_rcgen(&self) -> Result<rcgen::SanType> {
        let ia5 = |s: &str| {
            rcgen::string::Ia5String::try_from(s).map_err(|_| anyhow!("{s:?} is not IA5"))
        };
        Ok(match self {
            San::Dns(v) => rcgen::SanType::DnsName(ia5(v)?),
            San::Ip(v) => rcgen::SanType::IpAddress(*v),
            San::Email(v) => rcgen::SanType::Rfc822Name(ia5(v)?),
            San::Uri(v) => rcgen::SanType::URI(ia5(v)?),
        })
    }
}

/// A verified request.
pub struct Csr {
    pub subject: Name,
    /// RFC 4514 form, control characters removed.
    pub subject_text: String,
    pub sans: Vec<San>,
    /// P-256, P-384, RSA or Ed25519.
    pub key_type: &'static str,
    /// Object identifiers of the requested extensions other than subjectAltName.
    pub other_extensions: Vec<String>,
    pub challenge_password: Option<String>,
    spki_der: Vec<u8>,
}

fn printable(text: &str) -> String {
    crate::utils::truncate_str(&crate::utils::sanitize::line_field(text), 512).to_owned()
}

fn ia5(name: &Ia5String) -> Result<String> {
    let text = name.to_string();
    ensure!(
        !text.is_empty() && text.len() <= 253 && !crate::utils::sanitize::has_controls(&text),
        "a subject alternative name is 1 to 253 printable characters"
    );
    Ok(text)
}

/// The names in a subjectAltName extension value.
pub fn sans_of(value: &[u8]) -> Result<Vec<San>> {
    let names = SubjectAltName::from_der(value).map_err(|e| anyhow!("subjectAltName: {e}"))?;
    ensure!(
        names.0.len() <= MAX_SANS,
        "more than {MAX_SANS} subject alternative names"
    );
    names
        .0
        .iter()
        .map(|n| {
            Ok(match n {
                GeneralName::DnsName(v) => San::Dns(ia5(v)?.to_ascii_lowercase()),
                GeneralName::Rfc822Name(v) => San::Email(ia5(v)?),
                GeneralName::UniformResourceIdentifier(v) => San::Uri(ia5(v)?),
                GeneralName::IpAddress(v) => San::Ip(match v.as_bytes() {
                    [a, b, c, d] => std::net::IpAddr::from([*a, *b, *c, *d]),
                    bytes if bytes.len() == 16 => {
                        let mut o = [0u8; 16];
                        o.copy_from_slice(bytes);
                        std::net::IpAddr::from(o)
                    }
                    _ => bail!("an IP address SAN of {} octets", v.as_bytes().len()),
                }),
                _ => bail!("only DNS, IP, email and URI subject alternative names are supported"),
            })
        })
        .collect()
}

/// A challengePassword value: any of the DirectoryString forms PKCS#9 allows.
fn directory_string(value: &der::Any) -> Option<String> {
    match value.tag() {
        Tag::Utf8String => value
            .decode_as::<Utf8StringRef<'_>>()
            .ok()
            .map(|s| s.to_string()),
        Tag::PrintableString => value
            .decode_as::<PrintableString>()
            .ok()
            .map(|s| s.to_string()),
        Tag::Ia5String => value.decode_as::<Ia5String>().ok().map(|s| s.to_string()),
        _ => std::str::from_utf8(value.value()).ok().map(str::to_owned),
    }
}

/// A decoded name as rcgen writes it, attribute by attribute.
pub fn distinguished_name(name: &Name) -> Result<rcgen::DistinguishedName> {
    let mut dn = rcgen::DistinguishedName::new();
    for rdn in name.0.iter() {
        for atv in rdn.0.iter() {
            let arcs: Vec<u64> = atv.oid.arcs().map(u64::from).collect();
            let text =
                directory_string(&atv.value).context("a subject attribute is not a string")?;
            // Keep a PrintableString printable (countryName must be one, RFC 5280 A.1).
            let value = match atv.value.tag() {
                Tag::PrintableString => rcgen::string::PrintableString::try_from(text.as_str())
                    .map(rcgen::DnValue::PrintableString)
                    .unwrap_or(rcgen::DnValue::Utf8String(text)),
                _ => rcgen::DnValue::Utf8String(text),
            };
            dn.push(rcgen::DnType::from_oid(&arcs), value);
        }
    }
    Ok(dn)
}

fn key_type(spki: &spki::SubjectPublicKeyInfoOwned) -> Result<&'static str> {
    let alg = spki.algorithm.oid;
    if alg == EC_PUBLIC_KEY {
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as::<ObjectIdentifier>().ok());
        return match curve {
            Some(c) if c == pki::oid::CURVE_P256 => Ok("P-256"),
            Some(c) if c == pki::oid::CURVE_P384 => Ok("P-384"),
            _ => bail!("only the P-256 and P-384 curves are supported"),
        };
    }
    if alg == pki::oid::RSA_ENCRYPTION {
        return Ok("RSA");
    }
    if alg == pki::oid::ED25519 {
        return Ok("Ed25519");
    }
    bail!("unsupported public key algorithm {alg}")
}

impl Csr {
    /// Decode a DER request and verify its signature.
    pub fn parse(der: &[u8]) -> Result<Self> {
        ensure!(
            der.len() <= MAX_CSR_BYTES,
            "a request is at most {MAX_CSR_BYTES} bytes"
        );
        let req = CertReq::from_der(der).map_err(|_| anyhow!("not a DER PKCS#10 request"))?;
        pki::verify(
            &req.info.public_key,
            &req.algorithm,
            pki::first_element(der)?,
            req.signature.raw_bytes(),
        )
        .context("the request's signature does not verify")?;
        let mut found_sans = Vec::new();
        let mut other_extensions = Vec::new();
        let mut challenge_password = None;
        for attribute in req.info.attributes.iter() {
            let value = attribute
                .values
                .get(0)
                .filter(|_| attribute.values.len() == 1)
                .context("an attribute must carry exactly one value")?;
            if attribute.oid == EXTENSION_REQUEST {
                let extensions = Vec::<x509_cert::ext::Extension>::from_der(&value.to_der()?)
                    .map_err(|e| anyhow!("extensionRequest: {e}"))?;
                ensure!(extensions.len() <= 32, "more than 32 requested extensions");
                for e in extensions {
                    if e.extn_id == SUBJECT_ALT_NAME {
                        found_sans = sans_of(e.extn_value.as_bytes())?;
                    } else {
                        other_extensions.push(e.extn_id.to_string());
                    }
                }
            } else if attribute.oid == CHALLENGE_PASSWORD {
                let text = directory_string(value).context("challengePassword is not a string")?;
                ensure!(
                    text.len() <= 255 && !crate::utils::sanitize::has_controls(&text),
                    "challengePassword is at most 255 printable characters"
                );
                challenge_password = Some(text);
            } else {
                bail!(
                    "request attribute {} is not supported (only extensionRequest and challengePassword)",
                    attribute.oid
                );
            }
        }
        Ok(Self {
            subject_text: printable(&req.info.subject.to_string()),
            subject: req.info.subject.clone(),
            sans: found_sans,
            key_type: key_type(&req.info.public_key)?,
            other_extensions,
            challenge_password,
            spki_der: req.info.public_key.to_der()?,
        })
    }

    /// The requested key's SubjectPublicKeyInfo, DER.
    pub fn public_key_der(&self) -> &[u8] {
        &self.spki_der
    }

    pub fn sans_json(&self) -> Vec<Value> {
        self.sans.iter().map(San::to_json).collect()
    }

    /// The certificate parameters this request asks for: its subject, copied attribute by
    /// attribute, and its subject alternative names.
    pub fn certificate_params(
        &self,
    ) -> Result<(rcgen::CertificateParams, rcgen::SubjectPublicKeyInfo)> {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name = distinguished_name(&self.subject)?;
        params.subject_alt_names = self.sans.iter().map(San::to_rcgen).collect::<Result<_>>()?;
        let key = rcgen::SubjectPublicKeyInfo::from_der(&self.spki_der)
            .map_err(|e| anyhow!("the request's public key: {e}"))?;
        Ok((params, key))
    }
}
