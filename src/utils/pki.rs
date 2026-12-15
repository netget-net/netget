//! X.509 plumbing shared by the certificate-infrastructure protocols (OCSP, TSA, SCEP): a signing
//! identity (certificate chain and key), signature verification, digests, and the conversions
//! between what a handler sees (hex serials, RFC 3339 times, names) and what DER carries.
//!
//! Decoding is RustCrypto's `der` over typed structures, which descends only as deep as the
//! type it decodes: an unknown extension stays an OCTET STRING and an `Any` stays opaque, so
//! nesting in a peer's message costs no stack.
use anyhow::{anyhow, bail, ensure, Context, Result};
use der::asn1::{Any, GeneralizedTime, ObjectIdentifier};
use der::{Decode, Encode};
use rcgen::{KeyPair, PublicKeyData, SigningKey};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use std::time::Duration;
use x509_cert::Certificate;

/// The object identifiers this module and its users name.
pub mod oid {
    use der::asn1::ObjectIdentifier;
    pub const SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
    pub const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
    pub const SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
    pub const SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
    pub const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
    pub const ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
    pub const RSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5");
    pub const RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
    pub const RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
    pub const RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
    pub const RSA_ENCRYPTION: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
    pub const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
    pub const CURVE_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
    pub const CURVE_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
    pub const EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
    pub const KP_OCSP_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9");
    pub const KP_TIME_STAMPING: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
}

/// The largest PEM file read at startup.
const MAX_PEM_BYTES: u64 = 256 * 1024;
/// The longest certificate chain a signer carries.
const MAX_CHAIN: usize = 8;

/// A digest algorithm a peer may name: its handler-facing name, OID and implementation.
pub struct Hash {
    pub name: &'static str,
    pub oid: ObjectIdentifier,
    pub algorithm: &'static ring::digest::Algorithm,
}

static HASHES: [Hash; 4] = [
    Hash {
        name: "sha1",
        oid: oid::SHA1,
        algorithm: &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
    },
    Hash {
        name: "sha256",
        oid: oid::SHA256,
        algorithm: &ring::digest::SHA256,
    },
    Hash {
        name: "sha384",
        oid: oid::SHA384,
        algorithm: &ring::digest::SHA384,
    },
    Hash {
        name: "sha512",
        oid: oid::SHA512,
        algorithm: &ring::digest::SHA512,
    },
];

pub fn hash_by_oid(oid: &ObjectIdentifier) -> Option<&'static Hash> {
    HASHES.iter().find(|h| h.oid == *oid)
}

pub fn hash_by_name(name: &str) -> Option<&'static Hash> {
    HASHES.iter().find(|h| h.name == name)
}

impl Hash {
    pub fn digest(&self, data: &[u8]) -> Vec<u8> {
        ring::digest::digest(self.algorithm, data).as_ref().to_vec()
    }
    /// The AlgorithmIdentifier, with the NULL parameters OpenSSL and RFC 6960's examples write.
    pub fn identifier(&self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: self.oid,
            parameters: Some(Any::null()),
        }
    }
}

/// The handler-facing name of a digest: `sha256`, or the dotted OID when it is not one of ours.
pub fn hash_name(oid: &ObjectIdentifier) -> String {
    hash_by_oid(oid)
        .map(|h| h.name.to_owned())
        .unwrap_or_else(|| oid.to_string())
}

/// A certificate chain (leaf first) and the private key of its leaf.
pub struct Signer {
    key: KeyPair,
    chain: Vec<Certificate>,
}

fn read_pem(path: &str, what: &str) -> Result<Vec<u8>> {
    let meta = std::fs::metadata(path).with_context(|| format!("reading {what} {path}"))?;
    ensure!(
        meta.len() <= MAX_PEM_BYTES,
        "{what} {path} is over {} KiB",
        MAX_PEM_BYTES / 1024
    );
    std::fs::read(path).with_context(|| format!("reading {what} {path}"))
}

/// The certificates in a PEM file, at most [`MAX_CHAIN`].
pub fn load_certificates(path: &str, what: &str) -> Result<Vec<Certificate>> {
    let pem = read_pem(path, what)?;
    let chain = Certificate::load_pem_chain(&pem)
        .map_err(|e| anyhow!("{what} {path} holds no PEM certificate: {e}"))?;
    ensure!(!chain.is_empty(), "{what} {path} holds no PEM certificate");
    ensure!(
        chain.len() <= MAX_CHAIN,
        "{what} {path} holds more than {MAX_CHAIN} certificates"
    );
    Ok(chain)
}

impl Signer {
    /// A certificate chain (leaf first) and its unencrypted PKCS#8 key from PEM files.
    pub fn from_pem_files(cert_path: &str, key_path: &str) -> Result<Self> {
        let chain = load_certificates(cert_path, "cert_path")?;
        let key_pem = String::from_utf8(read_pem(key_path, "key_path")?)
            .map_err(|_| anyhow!("key_path {key_path} is not PEM text"))?;
        let key = KeyPair::from_pem(&key_pem).map_err(|_| {
            anyhow!("key_path {key_path} must hold an unencrypted PKCS#8 key (BEGIN PRIVATE KEY): ECDSA P-256 or P-384, Ed25519 or RSA")
        })?;
        Self::new(chain, key)
    }

    /// A generated certificate and its key.
    pub fn from_der(cert_der: &[u8], key: KeyPair) -> Result<Self> {
        let cert =
            Certificate::from_der(cert_der).map_err(|e| anyhow!("generated certificate: {e}"))?;
        Self::new(vec![cert], key)
    }

    /// A certificate chain (leaf first) and the key of its leaf.
    pub fn from_chain(chain: Vec<Certificate>, key: KeyPair) -> Result<Self> {
        ensure!(!chain.is_empty(), "a signer needs a certificate");
        Self::new(chain, key)
    }

    fn new(chain: Vec<Certificate>, key: KeyPair) -> Result<Self> {
        let signer = Self { key, chain };
        ensure!(
            signer.key.der_bytes()
                == signer
                    .leaf()
                    .tbs_certificate
                    .subject_public_key_info
                    .subject_public_key
                    .raw_bytes(),
            "the private key does not belong to the first certificate"
        );
        signer.algorithm()?;
        Ok(signer)
    }

    pub fn leaf(&self) -> &Certificate {
        &self.chain[0]
    }

    pub fn chain(&self) -> &[Certificate] {
        &self.chain
    }

    /// The leaf's public key as the BIT STRING carries it (what a key hash is taken over).
    pub fn public_key(&self) -> &[u8] {
        self.leaf()
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes()
    }

    /// The signature AlgorithmIdentifier this key signs with.
    pub fn algorithm(&self) -> Result<AlgorithmIdentifierOwned> {
        let alg = self.key.algorithm();
        let (oid, parameters) = if alg == &rcgen::PKCS_ECDSA_P256_SHA256 {
            (oid::ECDSA_SHA256, None)
        } else if alg == &rcgen::PKCS_ECDSA_P384_SHA384 {
            (oid::ECDSA_SHA384, None)
        } else if alg == &rcgen::PKCS_RSA_SHA256 {
            (oid::RSA_SHA256, Some(Any::null()))
        } else if alg == &rcgen::PKCS_RSA_SHA384 {
            (oid::RSA_SHA384, Some(Any::null()))
        } else if alg == &rcgen::PKCS_RSA_SHA512 {
            (oid::RSA_SHA512, Some(Any::null()))
        } else if alg == &rcgen::PKCS_ED25519 {
            (oid::ED25519, None)
        } else {
            bail!("the key's signature algorithm is not supported: use ECDSA P-256 or P-384, Ed25519 or RSA")
        };
        Ok(AlgorithmIdentifierOwned { oid, parameters })
    }

    /// The digest a CMS SignerInfo names beside [`Self::algorithm`].
    pub fn digest(&self) -> Result<&'static Hash> {
        let oid = self.algorithm()?.oid;
        let name = if oid == oid::ECDSA_SHA384 || oid == oid::RSA_SHA384 {
            "sha384"
        } else if oid == oid::RSA_SHA512 || oid == oid::ED25519 {
            "sha512"
        } else {
            "sha256"
        };
        hash_by_name(name).context("digest table")
    }

    /// Sign `message` (the DER the signature covers); ECDSA signatures are ASN.1 encoded.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.key
            .sign(message)
            .map_err(|e| anyhow!("signing failed: {e}"))
    }

    pub fn leaf_pem(&self) -> Result<String> {
        Ok(pem("CERTIFICATE", &self.leaf().to_der()?))
    }
}

/// PEM text for one DER object.
pub fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Verify `signature` over `message` with a certificate's public key.
pub fn verify(
    key: &SubjectPublicKeyInfoOwned,
    algorithm: &AlgorithmIdentifierOwned,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    use ring::signature as rs;
    let curve = key
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<ObjectIdentifier>().ok());
    let a = algorithm.oid;
    let alg: &dyn rs::VerificationAlgorithm = if a == oid::ECDSA_SHA256 {
        match curve {
            Some(c) if c == oid::CURVE_P256 => &rs::ECDSA_P256_SHA256_ASN1,
            Some(c) if c == oid::CURVE_P384 => &rs::ECDSA_P384_SHA256_ASN1,
            _ => bail!("unsupported ECDSA curve"),
        }
    } else if a == oid::ECDSA_SHA384 {
        match curve {
            Some(c) if c == oid::CURVE_P256 => &rs::ECDSA_P256_SHA384_ASN1,
            Some(c) if c == oid::CURVE_P384 => &rs::ECDSA_P384_SHA384_ASN1,
            _ => bail!("unsupported ECDSA curve"),
        }
    } else if a == oid::RSA_SHA256 {
        &rs::RSA_PKCS1_2048_8192_SHA256
    } else if a == oid::RSA_SHA384 {
        &rs::RSA_PKCS1_2048_8192_SHA384
    } else if a == oid::RSA_SHA512 {
        &rs::RSA_PKCS1_2048_8192_SHA512
    } else if a == oid::RSA_SHA1 {
        &rs::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY
    } else if a == oid::ED25519 {
        &rs::ED25519
    } else {
        bail!("unsupported signature algorithm {a}")
    };
    rs::UnparsedPublicKey::new(alg, key.subject_public_key.raw_bytes())
        .verify(message, signature)
        .map_err(|_| anyhow!("the signature does not verify"))
}

/// The first element of a DER SEQUENCE exactly as it was sent: the bytes a signature over a
/// "to be signed" structure covers, which re-encoding the decoded value need not reproduce.
pub fn first_element(sequence_der: &[u8]) -> Result<&[u8]> {
    use der::Reader;
    let mut reader = der::SliceReader::new(sequence_der).map_err(|e| anyhow!("{e}"))?;
    let header = der::Header::decode(&mut reader).map_err(|e| anyhow!("{e}"))?;
    ensure!(header.tag == der::Tag::Sequence, "not a SEQUENCE");
    reader.tlv_bytes().map_err(|e| anyhow!("{e}"))
}

/// Whether `cert` was signed by `issuer`'s key.
pub fn issued_by(cert: &Certificate, issuer: &Certificate) -> bool {
    let Ok(tbs) = cert.tbs_certificate.to_der() else {
        return false;
    };
    cert.tbs_certificate.issuer == issuer.tbs_certificate.subject
        && verify(
            &issuer.tbs_certificate.subject_public_key_info,
            &cert.signature_algorithm,
            &tbs,
            cert.signature.raw_bytes(),
        )
        .is_ok()
}

/// Whether a certificate's extended key usage lists `purpose`.
pub fn has_extended_key_usage(cert: &Certificate, purpose: &ObjectIdentifier) -> bool {
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .filter(|e| e.extn_id == oid::EXT_KEY_USAGE)
        .any(|e| {
            Vec::<ObjectIdentifier>::from_der(e.extn_value.as_bytes())
                .is_ok_and(|list| list.contains(purpose))
        })
}

/// An extended key usage extension naming one purpose and marked critical, for rcgen. RFC 3161
/// §2.3 requires exactly that of a TSA certificate, and rcgen writes the extension non-critical.
pub fn critical_extended_key_usage(purpose: ObjectIdentifier) -> Result<rcgen::CustomExtension> {
    let mut ext =
        rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 37], vec![purpose].to_der()?);
    ext.set_criticality(true);
    Ok(ext)
}

/// A serial number as a handler sees it: lower-case hex, no leading zero bytes.
pub fn serial_hex(bytes: &[u8]) -> String {
    let first = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    hex::encode(&bytes[first.min(bytes.len())..])
}

/// A handler's serial number: hex digits, an optional `0x`, at most 20 bytes; normalised as
/// [`serial_hex`] writes it so the two compare.
pub fn parse_serial(text: &str) -> Result<String> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    ensure!(
        !digits.is_empty() && digits.len() <= 42 && digits.bytes().all(|b| b.is_ascii_hexdigit()),
        "a serial number is 1 to 40 hex digits"
    );
    let padded = if digits.len() % 2 == 1 {
        format!("0{digits}")
    } else {
        digits.to_owned()
    };
    let bytes = hex::decode(&padded)?;
    let normal = serial_hex(&bytes);
    ensure!(normal.len() <= 40, "a serial number is at most 20 bytes");
    Ok(normal)
}

/// Seconds since the Unix epoch.
pub fn now_unix() -> u64 {
    crate::utils::clock::SystemTime::now()
        .duration_since(crate::utils::clock::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// An RFC 3339 time as seconds since the epoch (fractions dropped; nothing before 1970).
pub fn parse_rfc3339(text: &str) -> Result<u64> {
    let t = chrono::DateTime::parse_from_rfc3339(text)
        .map_err(|_| anyhow!("{text:?} is not an RFC 3339 time such as 2026-01-31T12:00:00Z"))?;
    u64::try_from(t.timestamp()).map_err(|_| anyhow!("{text:?} is before 1970"))
}

pub fn rfc3339(unix: u64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(unix as i64, 0)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

pub fn generalized_time(unix: u64) -> Result<GeneralizedTime> {
    GeneralizedTime::from_unix_duration(Duration::from_secs(unix))
        .map_err(|e| anyhow!("time out of range: {e}"))
}

/// The settings every PKI client starts from: no redirects, and the process's endpoint
/// short-circuits (`configured_for_endpoint`: no resolver for a literal IP, no proxy for a
/// loopback target).
///
/// A PKI client is built per client session, not per request, and only because its TLS
/// configuration is its own: `ca_file` trust anchors, or (EST) a TLS client certificate. The
/// one client built per request is EST's for `simplereenroll`, where the certificate being
/// renewed must be the TLS client certificate and reqwest fixes the identity at build time.
pub fn http_client_builder(
    remote_addr: &str,
    timeout: Duration,
    user_agent: &str,
) -> reqwest::ClientBuilder {
    crate::llm::ollama_client::configured_for_endpoint(
        reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(user_agent),
        remote_addr,
    )
}

/// An HTTP client for a PKI endpoint (`http_client_builder`) with `ca_file` trusted beside the
/// system roots.
pub fn http_client(
    remote_addr: &str,
    timeout: Duration,
    user_agent: &str,
    ca_file: Option<&str>,
) -> Result<reqwest::Client> {
    let mut builder = http_client_builder(remote_addr, timeout, user_agent);
    if let Some(file) = ca_file {
        let pem = read_pem(file, "ca_file")?;
        for cert in reqwest::Certificate::from_pem_bundle(&pem)
            .context("ca_file holds no PEM certificate")?
        {
            builder = builder.add_root_certificate(cert);
        }
    }
    Ok(builder.build()?)
}
