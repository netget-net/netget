//! SCEP (RFC 8894) messages, as both NetGet roles build and read them: the pkiMessage (a CMS
//! SignedData whose signed attributes carry the SCEP fields), the pkcsPKIEnvelope inside it
//! (a CMS EnvelopedData, RSA key transport, AES or Triple-DES in CBC mode) and the small
//! structures a decrypted envelope holds.
//!
//! Every decode is bounded twice before RustCrypto's typed decoders see the bytes: at most
//! [`MAX_MESSAGE_BYTES`], and [`der_depth`] walks the TLVs iteratively and refuses nesting
//! deeper than [`MAX_DEPTH`]. The typed decoders keep unknown values as opaque `Any`, so they
//! do not recurse on a peer's nesting either; the screen is what bounds the walk, and it runs
//! again on what an envelope decrypts to.
use crate::utils::pki::{self, Signer};
use anyhow::{anyhow, bail, ensure, Context, Result};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::enveloped_data::{
    EncryptedContentInfo, EnvelopedData, KeyTransRecipientInfo, RecipientIdentifier, RecipientInfo,
};
use cms::signed_data::{
    CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use der::asn1::{Any, ObjectIdentifier, OctetString, SetOfVec, UtcTime};
use der::{Decode, Encode, Sequence, Tag, Tagged};
use ring::rand::SecureRandom;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey};
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::attr::Attribute;
use x509_cert::name::Name;
use x509_cert::Certificate;

/// The largest pkiMessage (DER) read, and the largest plaintext an envelope may open to.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;
/// The deepest nesting of constructed values accepted anywhere in a message. A CSR inside an
/// envelope inside a SignedData is about ten levels deep.
pub const MAX_DEPTH: usize = 32;
/// senderNonce and recipientNonce are 16 octets (RFC 8894 §3.2.1.5).
pub const NONCE_BYTES: usize = 16;
/// The longest transactionID accepted.
pub const MAX_TRANSACTION_ID: usize = 128;
/// The longest failInfoText accepted or written.
pub const MAX_FAIL_TEXT: usize = 200;

pub mod oid {
    use der::asn1::ObjectIdentifier;
    pub const DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
    pub const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
    pub const ENVELOPED_DATA: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.3");
    pub const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
    pub const MESSAGE_DIGEST: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
    pub const SIGNING_TIME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5");
    pub const MESSAGE_TYPE: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("2.16.840.1.113733.1.9.2");
    pub const PKI_STATUS: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("2.16.840.1.113733.1.9.3");
    pub const FAIL_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.113733.1.9.4");
    pub const SENDER_NONCE: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("2.16.840.1.113733.1.9.5");
    pub const RECIPIENT_NONCE: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("2.16.840.1.113733.1.9.6");
    pub const TRANSACTION_ID: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("2.16.840.1.113733.1.9.7");
    pub const FAIL_INFO_TEXT: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.24.1");
    pub const MD5: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.5");
    pub const MD5_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.4");
    pub const RSAES_OAEP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.7");
    pub const AES128_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.2");
    pub const AES192_CBC: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.22");
    pub const AES256_CBC: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.42");
    pub const DES_EDE3_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.3.7");
    pub const DES_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.7");
}

/// The pkiMessage types (RFC 8894 §3.2.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageType {
    CertRep,
    RenewalReq,
    PkcsReq,
    CertPoll,
    GetCert,
    GetCrl,
}

impl MessageType {
    pub const ALL: [MessageType; 6] = [
        MessageType::CertRep,
        MessageType::RenewalReq,
        MessageType::PkcsReq,
        MessageType::CertPoll,
        MessageType::GetCert,
        MessageType::GetCrl,
    ];
    pub fn number(self) -> u8 {
        match self {
            MessageType::CertRep => 3,
            MessageType::RenewalReq => 17,
            MessageType::PkcsReq => 19,
            MessageType::CertPoll => 20,
            MessageType::GetCert => 21,
            MessageType::GetCrl => 22,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            MessageType::CertRep => "CertRep",
            MessageType::RenewalReq => "RenewalReq",
            MessageType::PkcsReq => "PKCSReq",
            MessageType::CertPoll => "CertPoll",
            MessageType::GetCert => "GetCert",
            MessageType::GetCrl => "GetCRL",
        }
    }
    pub fn from_number(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|t| t.number().to_string() == text)
    }
}

/// pkiStatus (RFC 8894 §3.2.1.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PkiStatus {
    Success,
    Failure,
    Pending,
}

impl PkiStatus {
    pub fn code(self) -> &'static str {
        match self {
            PkiStatus::Success => "0",
            PkiStatus::Failure => "2",
            PkiStatus::Pending => "3",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            PkiStatus::Success => "success",
            PkiStatus::Failure => "failure",
            PkiStatus::Pending => "pending",
        }
    }
    pub fn from_code(code: &str) -> Option<Self> {
        [PkiStatus::Success, PkiStatus::Failure, PkiStatus::Pending]
            .into_iter()
            .find(|s| s.code() == code)
    }
}

/// failInfo (RFC 8894 §3.2.1.4), named as the RFC names them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailInfo {
    BadAlg,
    BadMessageCheck,
    BadRequest,
    BadTime,
    BadCertId,
}

impl FailInfo {
    pub const ALL: [FailInfo; 5] = [
        FailInfo::BadAlg,
        FailInfo::BadMessageCheck,
        FailInfo::BadRequest,
        FailInfo::BadTime,
        FailInfo::BadCertId,
    ];
    pub fn code(self) -> &'static str {
        match self {
            FailInfo::BadAlg => "0",
            FailInfo::BadMessageCheck => "1",
            FailInfo::BadRequest => "2",
            FailInfo::BadTime => "3",
            FailInfo::BadCertId => "4",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            FailInfo::BadAlg => "badAlg",
            FailInfo::BadMessageCheck => "badMessageCheck",
            FailInfo::BadRequest => "badRequest",
            FailInfo::BadTime => "badTime",
            FailInfo::BadCertId => "badCertId",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.name() == name)
    }
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.code() == code)
    }
}

/// Why a message is refused: the failInfo a CertRep carries, and the reason for the log.
#[derive(Debug)]
pub struct Refusal {
    pub fail_info: FailInfo,
    pub reason: String,
}

impl Refusal {
    pub fn new(fail_info: FailInfo, reason: impl Into<String>) -> Self {
        Self {
            fail_info,
            reason: reason.into(),
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.fail_info.name(), self.reason)
    }
}

/// The content-encryption algorithms of a pkcsPKIEnvelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cipher {
    Aes128,
    Aes192,
    Aes256,
    DesEde3,
    /// Single DES: read only where the caller allows it, never written by choice.
    Des,
}

impl Cipher {
    pub const ALL: [Cipher; 5] = [
        Cipher::Aes128,
        Cipher::Aes192,
        Cipher::Aes256,
        Cipher::DesEde3,
        Cipher::Des,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Cipher::Aes128 => "aes128-cbc",
            Cipher::Aes192 => "aes192-cbc",
            Cipher::Aes256 => "aes256-cbc",
            Cipher::DesEde3 => "des-ede3-cbc",
            Cipher::Des => "des-cbc",
        }
    }
    pub fn oid(self) -> ObjectIdentifier {
        match self {
            Cipher::Aes128 => oid::AES128_CBC,
            Cipher::Aes192 => oid::AES192_CBC,
            Cipher::Aes256 => oid::AES256_CBC,
            Cipher::DesEde3 => oid::DES_EDE3_CBC,
            Cipher::Des => oid::DES_CBC,
        }
    }
    pub fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.oid() == *oid)
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.name() == name)
    }
    pub fn key_len(self) -> usize {
        match self {
            Cipher::Aes128 => 16,
            Cipher::Aes192 => 24,
            Cipher::Aes256 => 32,
            Cipher::DesEde3 => 24,
            Cipher::Des => 8,
        }
    }
    pub fn iv_len(self) -> usize {
        match self {
            Cipher::Aes128 | Cipher::Aes192 | Cipher::Aes256 => 16,
            Cipher::DesEde3 | Cipher::Des => 8,
        }
    }

    fn encrypt(self, key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        use cbc::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
        macro_rules! enc {
            ($c:ty) => {
                cbc::Encryptor::<$c>::new_from_slices(key, iv)
                    .map_err(|_| anyhow!("key or IV length"))?
                    .encrypt_padded_vec_mut::<Pkcs7>(data)
            };
        }
        Ok(match self {
            Cipher::Aes128 => enc!(aes::Aes128),
            Cipher::Aes192 => enc!(aes::Aes192),
            Cipher::Aes256 => enc!(aes::Aes256),
            Cipher::DesEde3 => enc!(des::TdesEde3),
            Cipher::Des => enc!(des::Des),
        })
    }

    fn decrypt(self, key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
        macro_rules! dec {
            ($c:ty) => {
                cbc::Decryptor::<$c>::new_from_slices(key, iv)
                    .map_err(|_| anyhow!("key or IV length"))?
                    .decrypt_padded_vec_mut::<Pkcs7>(data)
                    .map_err(|_| anyhow!("the content does not decrypt"))?
            };
        }
        Ok(match self {
            Cipher::Aes128 => dec!(aes::Aes128),
            Cipher::Aes192 => dec!(aes::Aes192),
            Cipher::Aes256 => dec!(aes::Aes256),
            Cipher::DesEde3 => dec!(des::TdesEde3),
            Cipher::Des => dec!(des::Des),
        })
    }
}

fn random(len: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![0u8; len];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .ok()
        .context("no randomness")?;
    Ok(bytes)
}

/// A fresh senderNonce.
pub fn nonce() -> Result<Vec<u8>> {
    random(NONCE_BYTES)
}

// ---------------------------------------------------------------------------------------------
// The depth screen and a minimal TLV reader over bytes it has accepted.
// ---------------------------------------------------------------------------------------------

/// One TLV: its tag octet, the whole encoding and the value.
struct Tlv<'a> {
    tag: u8,
    whole: &'a [u8],
    value: &'a [u8],
}

/// The first TLV of `bytes` and what follows it. Definite lengths of at most four octets and
/// low tag numbers only (what DER and the decoders behind this accept).
fn tlv(bytes: &[u8]) -> Result<(Tlv<'_>, &[u8])> {
    let tag = *bytes.first().context("truncated")?;
    ensure!(tag & 0x1f != 0x1f, "high tag numbers are not accepted");
    let first = *bytes.get(1).context("truncated length")?;
    let (len, header) = if first < 0x80 {
        (usize::from(first), 2usize)
    } else {
        let n = usize::from(first & 0x7f);
        ensure!(
            (1..=4).contains(&n),
            "indefinite and over-long lengths are not accepted"
        );
        let digits = bytes.get(2..2 + n).context("truncated length")?;
        (
            digits
                .iter()
                .fold(0usize, |l, b| (l << 8) | usize::from(*b)),
            2 + n,
        )
    };
    let end = header
        .checked_add(len)
        .filter(|end| *end <= bytes.len())
        .context("a value runs past the end of its container")?;
    Ok((
        Tlv {
            tag,
            whole: &bytes[..end],
            value: &bytes[header..end],
        },
        &bytes[end..],
    ))
}

fn tlvs(mut bytes: &[u8]) -> Result<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let (t, rest) = tlv(bytes)?;
        out.push(t);
        bytes = rest;
    }
    Ok(out)
}

/// The deepest nesting of constructed values in `der`, walked iteratively (no recursion);
/// refused once it would pass `limit`, and when the bytes are not definite-length TLVs that
/// each fit their container.
pub fn der_depth(der: &[u8], limit: usize) -> Result<usize> {
    // End offsets of the constructed values the walk is inside.
    let mut open: Vec<usize> = Vec::new();
    let mut pos = 0usize;
    let mut deepest = 0usize;
    loop {
        while open.last() == Some(&pos) {
            open.pop();
        }
        let end = open.last().copied().unwrap_or(der.len());
        if pos == der.len() {
            break;
        }
        let (t, _) = tlv(&der[pos..end])?;
        let header = t.whole.len() - t.value.len();
        if t.tag & 0x20 != 0 {
            ensure!(
                open.len() < limit,
                "nested deeper than {limit} constructed values"
            );
            open.push(pos + t.whole.len());
            deepest = deepest.max(open.len());
            pos += header;
        } else {
            pos += t.whole.len();
        }
    }
    Ok(deepest)
}

/// Both bounds, before any typed decode.
pub fn screen(der: &[u8]) -> Result<()> {
    ensure!(
        der.len() <= MAX_MESSAGE_BYTES,
        "over {MAX_MESSAGE_BYTES} bytes"
    );
    der_depth(der, MAX_DEPTH)?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Attribute values.
// ---------------------------------------------------------------------------------------------

fn is_printable(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&b))
}

/// A PrintableString value.
pub fn printable(text: &str) -> Result<Any> {
    ensure!(is_printable(text), "{text:?} is not a PrintableString");
    Ok(Any::new(Tag::PrintableString, text.as_bytes())?)
}

fn octets(bytes: &[u8]) -> Result<Any> {
    Ok(Any::new(Tag::OctetString, bytes)?)
}

fn attribute(oid: ObjectIdentifier, value: Any) -> Result<Attribute> {
    Ok(Attribute {
        oid,
        values: SetOfVec::try_from(vec![value])?,
    })
}

/// A string-valued attribute (PrintableString, UTF8String or IA5String): every SCEP
/// implementation writes one of those.
fn text_value(value: &Any) -> Option<String> {
    matches!(
        value.tag(),
        Tag::PrintableString | Tag::Utf8String | Tag::Ia5String
    )
    .then(|| std::str::from_utf8(value.value()).ok().map(str::to_owned))
    .flatten()
}

// ---------------------------------------------------------------------------------------------
// The pkiMessage.
// ---------------------------------------------------------------------------------------------

/// A certificate as a requester sent it, decoded without RFC 5280's 20-octet limit on the
/// serial number: sscep, for one, signs with a self-signed certificate whose serial is 32
/// octets of its transaction ID.
pub type PeerCertificate = x509_cert::certificate::CertificateInner<x509_cert::certificate::Raw>;

/// An INTEGER's content octets without leading zero octets, for comparing serial numbers.
fn serial_digits(bytes: &[u8]) -> &[u8] {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    &bytes[first..]
}

/// Whether `cert` was signed by `issuer`'s key.
pub fn peer_issued_by(cert: &PeerCertificate, issuer: &Certificate) -> bool {
    let Ok(tbs) = cert.tbs_certificate.to_der() else {
        return false;
    };
    cert.tbs_certificate.issuer == issuer.tbs_certificate.subject
        && pki::verify(
            &issuer.tbs_certificate.subject_public_key_info,
            &cert.signature_algorithm,
            &tbs,
            cert.signature.raw_bytes(),
        )
        .is_ok()
}

/// Whether `cert` names itself as issuer and verifies with its own key.
pub fn self_signed(cert: &PeerCertificate) -> bool {
    let tbs = &cert.tbs_certificate;
    tbs.subject == tbs.issuer
        && tbs.to_der().is_ok_and(|der| {
            pki::verify(
                &tbs.subject_public_key_info,
                &cert.signature_algorithm,
                &der,
                cert.signature.raw_bytes(),
            )
            .is_ok()
        })
}

/// The SignerInfo's signer identifier.
pub enum Sid {
    /// issuerAndSerialNumber: the issuer, and the serial number's INTEGER content octets.
    IssuerAndSerial(Name, Vec<u8>),
    SubjectKeyIdentifier(Vec<u8>),
}

/// A decoded pkiMessage. Attribute values are as the sender wrote them; nothing here has been
/// verified until [`PkiMessage::verify`] says so.
///
/// The SignedData is walked field by field over bytes [`screen`] accepted, and each field is
/// decoded on its own: the certificates with [`PeerCertificate`]'s lenient profile, the rest
/// with RustCrypto's types.
pub struct PkiMessage {
    pub certificates: Vec<PeerCertificate>,
    pub sid: Sid,
    pub digest_alg: AlgorithmIdentifierOwned,
    pub signature_alg: AlgorithmIdentifierOwned,
    pub signature: Vec<u8>,
    pub attributes: Vec<Attribute>,
    /// The signed attributes as the signature covers them: the SET OF as sent (RFC 5652 §5.4).
    pub signed_attrs: Vec<u8>,
    pub econtent_type: ObjectIdentifier,
    pub message_type: Option<MessageType>,
    pub message_type_text: Option<String>,
    /// The transactionID exactly as sent (echoed in a CertRep), and as text.
    pub transaction_id: Option<(Any, String)>,
    pub sender_nonce: Option<Vec<u8>>,
    pub recipient_nonce: Option<Vec<u8>>,
    pub pki_status: Option<PkiStatus>,
    pub fail_info: Option<FailInfo>,
    pub fail_info_text: Option<String>,
    /// The encapsulated content's octets (the DER pkcsPKIEnvelope), when there are any.
    pub content: Option<Vec<u8>>,
}

fn single_value(attributes: &[Attribute], oid: ObjectIdentifier) -> Option<&Any> {
    attributes
        .iter()
        .find(|a| a.oid == oid)
        .and_then(|a| a.values.get(0))
}

fn decode_field<'a, T: Decode<'a>>(t: &Tlv<'a>, what: &str) -> Result<T> {
    T::from_der(t.whole).map_err(|e| anyhow!("{what} does not decode: {e}"))
}

impl PkiMessage {
    /// Decode a ContentInfo(SignedData) with one SignerInfo. Size and depth are screened first.
    pub fn decode(der: &[u8]) -> Result<Self> {
        screen(der)?;
        let (content_info, rest) = tlv(der)?;
        ensure!(
            content_info.tag == 0x30 && rest.is_empty(),
            "not a CMS ContentInfo"
        );
        let parts = tlvs(content_info.value)?;
        let [content_type, explicit] = parts.as_slice() else {
            bail!("not a CMS ContentInfo");
        };
        ensure!(
            decode_field::<ObjectIdentifier>(content_type, "the content type")? == oid::SIGNED_DATA
                && explicit.tag == 0xa0,
            "the pkiMessage is not SignedData"
        );
        let (signed, rest) = tlv(explicit.value)?;
        ensure!(
            signed.tag == 0x30 && rest.is_empty(),
            "the SignedData is not a SEQUENCE"
        );
        let fields = tlvs(signed.value)?;
        // version, digestAlgorithms, encapContentInfo, [0] certificates, [1] crls, signerInfos
        ensure!(
            fields.len() >= 4
                && fields[0].tag == 0x02
                && fields[1].tag == 0x31
                && fields[2].tag == 0x30,
            "the SignedData's fields are not version, digestAlgorithms, encapContentInfo"
        );
        let infos = fields
            .last()
            .filter(|t| t.tag == 0x31)
            .context("no signerInfos")?;
        let mut certificates = Vec::new();
        for field in &fields[3..fields.len() - 1] {
            match field.tag {
                0xa0 => {
                    for cert in tlvs(field.value)? {
                        if cert.tag == 0x30 {
                            certificates
                                .push(decode_field::<PeerCertificate>(&cert, "a certificate")?);
                        }
                    }
                }
                0xa1 => {}
                other => bail!("unexpected SignedData field with tag {other:#04x}"),
            }
        }
        let encap = tlvs(fields[2].value)?;
        let econtent_type: ObjectIdentifier = decode_field(
            encap
                .first()
                .context("the encapsulated content has no type")?,
            "the encapsulated content type",
        )?;
        let content = match encap.get(1) {
            None => None,
            Some(t) => {
                ensure!(
                    t.tag == 0xa0 && encap.len() == 2,
                    "the encapsulated content is malformed"
                );
                let (octets, rest) = tlv(t.value)?;
                ensure!(
                    octets.tag == 0x04 && rest.is_empty(),
                    "the encapsulated content is not an OCTET STRING"
                );
                Some(octets.value.to_vec())
            }
        };
        let infos = tlvs(infos.value)?;
        let [info] = infos.as_slice() else {
            bail!("a pkiMessage has exactly one SignerInfo");
        };
        ensure!(info.tag == 0x30, "the SignerInfo is not a SEQUENCE");
        let f = tlvs(info.value)?;
        // version, sid, digestAlgorithm, [0] signedAttrs, signatureAlgorithm, signature, [1]?
        ensure!(
            (6..=7).contains(&f.len()) && f[0].tag == 0x02 && f[3].tag == 0xa0 && f[5].tag == 0x04,
            "the SignerInfo's fields are not version, sid, digestAlgorithm, signedAttrs, signatureAlgorithm, signature"
        );
        let sid = match f[1].tag {
            0x30 => {
                let id = tlvs(f[1].value)?;
                let [issuer, serial] = id.as_slice() else {
                    bail!("the signer's issuerAndSerialNumber is malformed");
                };
                ensure!(
                    serial.tag == 0x02,
                    "the signer's serial number is not an INTEGER"
                );
                Sid::IssuerAndSerial(
                    decode_field(issuer, "the signer's issuer")?,
                    serial.value.to_vec(),
                )
            }
            0x80 => Sid::SubjectKeyIdentifier(f[1].value.to_vec()),
            _ => {
                bail!("the signer identifier is neither issuerAndSerialNumber nor a key identifier")
            }
        };
        let mut signed_attrs = f[3].whole.to_vec();
        signed_attrs[0] = 0x31;
        let attributes = x509_cert::attr::Attributes::from_der(&signed_attrs)
            .map_err(|e| anyhow!("the signed attributes do not decode: {e}"))?
            .into_vec();
        let text = |oid| single_value(&attributes, oid).and_then(text_value);
        let bytes = |oid| {
            single_value(&attributes, oid)
                .filter(|v| v.tag() == Tag::OctetString)
                .map(|v| v.value().to_vec())
        };
        let message_type_text = text(oid::MESSAGE_TYPE);
        let transaction_id = single_value(&attributes, oid::TRANSACTION_ID).and_then(|v| {
            let t = text_value(v)?;
            (!t.is_empty()
                && t.len() <= MAX_TRANSACTION_ID
                && !crate::utils::sanitize::has_controls(&t))
            .then(|| (v.clone(), t))
        });
        Ok(Self {
            message_type: message_type_text
                .as_deref()
                .and_then(MessageType::from_number),
            message_type_text,
            transaction_id,
            sender_nonce: bytes(oid::SENDER_NONCE),
            recipient_nonce: bytes(oid::RECIPIENT_NONCE),
            pki_status: text(oid::PKI_STATUS)
                .as_deref()
                .and_then(PkiStatus::from_code),
            fail_info: text(oid::FAIL_INFO)
                .as_deref()
                .and_then(FailInfo::from_code),
            fail_info_text: text(oid::FAIL_INFO_TEXT).map(|t| {
                crate::utils::truncate_str(&crate::utils::sanitize::line_field(&t), MAX_FAIL_TEXT)
                    .to_owned()
            }),
            certificates,
            sid,
            digest_alg: decode_field(&f[2], "the digest algorithm")?,
            signature_alg: decode_field(&f[4], "the signature algorithm")?,
            signature: f[5].value.to_vec(),
            attributes,
            signed_attrs,
            econtent_type,
            content,
        })
    }

    /// Whether the SignerInfo names the certificate with this issuer and serial number.
    pub fn names_signer(&self, issuer: &Name, serial: &[u8]) -> bool {
        match &self.sid {
            Sid::IssuerAndSerial(i, s) => i == issuer && serial_digits(s) == serial_digits(serial),
            Sid::SubjectKeyIdentifier(_) => false,
        }
    }

    /// [`Self::names_signer`] for a certificate.
    pub fn names_signer_cert(&self, cert: &Certificate) -> bool {
        self.names_signer(
            &cert.tbs_certificate.issuer,
            cert.tbs_certificate.serial_number.as_bytes(),
        )
    }

    /// The signer's certificate among those the message carries.
    pub fn signer_certificate(&self) -> Option<&PeerCertificate> {
        self.certificates.iter().find(|c| {
            self.names_signer(
                &c.tbs_certificate.issuer,
                c.tbs_certificate.serial_number.as_bytes(),
            )
        })
    }

    /// The digest and signature algorithms, refused as `badAlg` when NetGet cannot check them
    /// (MD5 among them).
    fn algorithms(&self) -> Result<(&'static pki::Hash, AlgorithmIdentifierOwned), Refusal> {
        let digest = &self.digest_alg.oid;
        let hash = if *digest == oid::MD5 {
            return Err(Refusal::new(FailInfo::BadAlg, "MD5 is not accepted"));
        } else {
            pki::hash_by_oid(digest).ok_or_else(|| {
                Refusal::new(FailInfo::BadAlg, format!("digest algorithm {digest}"))
            })?
        };
        let mut alg = self.signature_alg.clone();
        if alg.oid == oid::MD5_RSA {
            return Err(Refusal::new(FailInfo::BadAlg, "MD5 is not accepted"));
        }
        // CMS signers using RSA often name plain rsaEncryption and leave the hash to the
        // digest algorithm.
        if alg.oid == pki::oid::RSA_ENCRYPTION {
            alg.oid = match hash.name {
                "sha1" => pki::oid::RSA_SHA1,
                "sha384" => pki::oid::RSA_SHA384,
                "sha512" => pki::oid::RSA_SHA512,
                _ => pki::oid::RSA_SHA256,
            };
        }
        let known = [
            pki::oid::RSA_SHA1,
            pki::oid::RSA_SHA256,
            pki::oid::RSA_SHA384,
            pki::oid::RSA_SHA512,
            pki::oid::ECDSA_SHA256,
            pki::oid::ECDSA_SHA384,
            pki::oid::ED25519,
        ];
        if !known.contains(&alg.oid) {
            return Err(Refusal::new(
                FailInfo::BadAlg,
                format!("signature algorithm {}", alg.oid),
            ));
        }
        Ok((hash, alg))
    }

    /// The signature (over the signed attributes as sent), the messageDigest and the content
    /// type, with the signer's public key.
    pub fn verify(&self, key: &SubjectPublicKeyInfoOwned) -> Result<(), Refusal> {
        let (hash, alg) = self.algorithms()?;
        let content = self.content.as_deref().unwrap_or_default();
        let digest_ok = single_value(&self.attributes, oid::MESSAGE_DIGEST)
            .filter(|v| v.tag() == Tag::OctetString)
            .is_some_and(|v| v.value() == hash.digest(content).as_slice());
        if !digest_ok {
            return Err(Refusal::new(
                FailInfo::BadMessageCheck,
                "the messageDigest attribute does not match the content",
            ));
        }
        let type_ok = single_value(&self.attributes, oid::CONTENT_TYPE)
            .and_then(|v| v.decode_as::<ObjectIdentifier>().ok())
            .is_some_and(|o| o == self.econtent_type);
        if !type_ok {
            return Err(Refusal::new(
                FailInfo::BadMessageCheck,
                "the contentType attribute does not match the content",
            ));
        }
        pki::verify(key, &alg, &self.signed_attrs, &self.signature).map_err(|_| {
            Refusal::new(
                FailInfo::BadMessageCheck,
                "the signature does not verify with the signer's certificate",
            )
        })
    }

    /// The digest algorithm the sender signed with, by name.
    pub fn digest_name(&self) -> String {
        pki::hash_name(&self.digest_alg.oid)
    }
}

/// What a pkiMessage carries besides the attributes every one has.
pub struct Fields<'a> {
    pub message_type: MessageType,
    /// The transactionID value: a request's own, or the one a CertRep echoes.
    pub transaction_id: Any,
    pub sender_nonce: &'a [u8],
    pub recipient_nonce: Option<&'a [u8]>,
    pub pki_status: Option<PkiStatus>,
    pub fail_info: Option<FailInfo>,
    pub fail_info_text: Option<&'a str>,
}

/// A pkiMessage: `content` (the DER pkcsPKIEnvelope, or nothing) as id-data, signed by
/// `signer` with SHA-256 or what its key implies, carrying `certificates`.
pub fn sign(
    signer: &Signer,
    content: Option<&[u8]>,
    fields: Fields<'_>,
    certificates: &[Certificate],
) -> Result<Vec<u8>> {
    let hash = signer.digest()?;
    let content = content.unwrap_or_default();
    let mut attributes = vec![
        attribute(oid::CONTENT_TYPE, Any::encode_from(&oid::DATA)?)?,
        attribute(oid::MESSAGE_DIGEST, octets(&hash.digest(content))?)?,
        attribute(
            oid::MESSAGE_TYPE,
            printable(&fields.message_type.number().to_string())?,
        )?,
        attribute(oid::TRANSACTION_ID, fields.transaction_id)?,
        attribute(oid::SENDER_NONCE, octets(fields.sender_nonce)?)?,
    ];
    if let Ok(time) = UtcTime::from_unix_duration(std::time::Duration::from_secs(pki::now_unix())) {
        attributes.push(attribute(oid::SIGNING_TIME, Any::encode_from(&time)?)?);
    }
    if let Some(n) = fields.recipient_nonce {
        attributes.push(attribute(oid::RECIPIENT_NONCE, octets(n)?)?);
    }
    if let Some(s) = fields.pki_status {
        attributes.push(attribute(oid::PKI_STATUS, printable(s.code())?)?);
    }
    if let Some(f) = fields.fail_info {
        attributes.push(attribute(oid::FAIL_INFO, printable(f.code())?)?);
    }
    if let Some(text) = fields.fail_info_text {
        let text = crate::utils::truncate_str(text, MAX_FAIL_TEXT);
        attributes.push(attribute(
            oid::FAIL_INFO_TEXT,
            Any::new(Tag::Utf8String, text.as_bytes())?,
        )?);
    }
    let signed_attrs = SetOfVec::try_from(attributes)?;
    let signature = signer.sign(&signed_attrs.to_der()?)?;
    let leaf = signer.leaf();
    let info = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: leaf.tbs_certificate.issuer.clone(),
            serial_number: leaf.tbs_certificate.serial_number.clone(),
        }),
        digest_alg: hash.identifier(),
        signed_attrs: Some(signed_attrs),
        signature_algorithm: signer.algorithm()?,
        signature: OctetString::new(signature)?,
        unsigned_attrs: None,
    };
    let certificates = (!certificates.is_empty())
        .then(|| {
            CertificateSet::try_from(
                certificates
                    .iter()
                    .cloned()
                    .map(CertificateChoices::Certificate)
                    .collect::<Vec<_>>(),
            )
        })
        .transpose()?;
    let signed = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: SetOfVec::try_from(vec![hash.identifier()])?,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: oid::DATA,
            econtent: Some(octets(content)?),
        },
        certificates,
        crls: None,
        signer_infos: SignerInfos::try_from(vec![info])?,
    };
    Ok(ContentInfo {
        content_type: oid::SIGNED_DATA,
        content: Any::from_der(&signed.to_der()?)?,
    }
    .to_der()?)
}

// ---------------------------------------------------------------------------------------------
// The pkcsPKIEnvelope.
// ---------------------------------------------------------------------------------------------

/// Decode a ContentInfo(EnvelopedData). Size and depth are screened first.
pub fn read_envelope(der: &[u8]) -> Result<EnvelopedData> {
    screen(der)?;
    let info = ContentInfo::from_der(der)
        .map_err(|e| anyhow!("the envelope is not a ContentInfo: {e}"))?;
    ensure!(
        info.content_type == oid::ENVELOPED_DATA,
        "the envelope is not EnvelopedData"
    );
    EnvelopedData::from_der(&info.content.to_der()?)
        .map_err(|e| anyhow!("the EnvelopedData does not decode: {e}"))
}

/// The content-encryption algorithm an envelope names; `badAlg` when it is none of ours.
pub fn envelope_cipher(envelope: &EnvelopedData) -> Result<Cipher, Refusal> {
    let alg = &envelope.encrypted_content.content_enc_alg.oid;
    Cipher::from_oid(alg)
        .ok_or_else(|| Refusal::new(FailInfo::BadAlg, format!("content encryption {alg}")))
}

/// Decrypt an envelope addressed to `recipient` (its key in `key`). Single DES is `badAlg`
/// unless `allow_single_des`. A key-transport failure and a content failure are the same
/// `badMessageCheck`: a wrong key is replaced by a random one rather than refused early, so
/// the answer says nothing about the RSA padding.
pub fn open(
    envelope: &EnvelopedData,
    recipient: &Certificate,
    key: &RsaPrivateKey,
    allow_single_des: bool,
) -> Result<(Vec<u8>, Cipher), Refusal> {
    let cipher = envelope_cipher(envelope)?;
    if cipher == Cipher::Des && !allow_single_des {
        return Err(Refusal::new(FailInfo::BadAlg, "single DES is not accepted"));
    }
    let transports: Vec<&KeyTransRecipientInfo> = envelope
        .recip_infos
        .0
        .iter()
        .filter_map(|r| match r {
            RecipientInfo::Ktri(k) => Some(k),
            _ => None,
        })
        .collect();
    let ours = |k: &&KeyTransRecipientInfo| match &k.rid {
        RecipientIdentifier::IssuerAndSerialNumber(id) => {
            id.issuer == recipient.tbs_certificate.issuer
                && id.serial_number == recipient.tbs_certificate.serial_number
        }
        RecipientIdentifier::SubjectKeyIdentifier(_) => false,
    };
    let ktri = match transports.iter().find(|k| ours(*k)) {
        Some(k) => *k,
        None if transports.len() == 1 => transports[0],
        None => {
            return Err(Refusal::new(
                FailInfo::BadMessageCheck,
                "the envelope is not addressed to this certificate",
            ))
        }
    };
    if ktri.key_enc_alg.oid != pki::oid::RSA_ENCRYPTION {
        return Err(Refusal::new(
            FailInfo::BadAlg,
            format!("key transport {}", ktri.key_enc_alg.oid),
        ));
    }
    let iv = envelope
        .encrypted_content
        .content_enc_alg
        .parameters
        .as_ref()
        .filter(|p| p.tag() == Tag::OctetString && p.value().len() == cipher.iv_len())
        .map(|p| p.value().to_vec())
        .ok_or_else(|| Refusal::new(FailInfo::BadMessageCheck, "the IV is missing"))?;
    let encrypted = envelope
        .encrypted_content
        .encrypted_content
        .as_ref()
        .ok_or_else(|| Refusal::new(FailInfo::BadMessageCheck, "the envelope has no content"))?;
    let content_key = key
        .decrypt(Pkcs1v15Encrypt, ktri.enc_key.as_bytes())
        .ok()
        .filter(|k| k.len() == cipher.key_len())
        .map_or_else(|| random(cipher.key_len()), Ok)
        .map_err(|e| Refusal::new(FailInfo::BadMessageCheck, e.to_string()))?;
    let plain = cipher
        .decrypt(&content_key, &iv, encrypted.as_bytes())
        .map_err(|_| Refusal::new(FailInfo::BadMessageCheck, "the envelope does not decrypt"))?;
    if plain.len() > MAX_MESSAGE_BYTES {
        return Err(Refusal::new(
            FailInfo::BadRequest,
            format!("the envelope holds over {MAX_MESSAGE_BYTES} bytes"),
        ));
    }
    Ok((plain, cipher))
}

/// An RSA public key, for key transport.
pub fn rsa_key_of(spki: &SubjectPublicKeyInfoOwned) -> Result<RsaPublicKey> {
    RsaPublicKey::from_public_key_der(&spki.to_der()?).map_err(|_| anyhow!("the key is not RSA"))
}

/// The RSA public key of a certificate, for key transport.
pub fn rsa_public_key(cert: &Certificate) -> Result<RsaPublicKey> {
    rsa_key_of(&cert.tbs_certificate.subject_public_key_info)
        .map_err(|_| anyhow!("the certificate's key is not RSA"))
}

/// Who an envelope is for: the certificate's issuer and serial number (its INTEGER content
/// octets, written back exactly as the certificate carries them) and its RSA key.
pub struct Recipient<'a> {
    pub issuer: &'a Name,
    pub serial: &'a [u8],
    pub key: &'a SubjectPublicKeyInfoOwned,
}

impl<'a> Recipient<'a> {
    pub fn of(cert: &'a Certificate) -> Self {
        Self {
            issuer: &cert.tbs_certificate.issuer,
            serial: cert.tbs_certificate.serial_number.as_bytes(),
            key: &cert.tbs_certificate.subject_public_key_info,
        }
    }
    pub fn of_peer(cert: &'a PeerCertificate) -> Self {
        Self {
            issuer: &cert.tbs_certificate.issuer,
            serial: cert.tbs_certificate.serial_number.as_bytes(),
            key: &cert.tbs_certificate.subject_public_key_info,
        }
    }
}

/// KeyTransRecipientInfo with its recipient identifier as raw DER, so a serial number over
/// RFC 5280's 20 octets is written back as the requester's certificate carries it.
#[derive(Sequence)]
struct KeyTransport {
    version: CmsVersion,
    rid: Any,
    key_enc_alg: AlgorithmIdentifierOwned,
    enc_key: OctetString,
}

/// EnvelopedData with one recipient, written as [`KeyTransport`] allows.
#[derive(Sequence)]
struct Envelope {
    version: CmsVersion,
    recip_infos: SetOfVec<Any>,
    encrypted_content: EncryptedContentInfo,
}

/// A ContentInfo(EnvelopedData) holding `content` for `recipient`.
pub fn seal(content: &[u8], recipient: &Recipient<'_>, cipher: Cipher) -> Result<Vec<u8>> {
    let public = rsa_key_of(recipient.key)?;
    let key = random(cipher.key_len())?;
    let iv = random(cipher.iv_len())?;
    let mut rng = rand::rngs::OsRng;
    let encrypted_key = public
        .encrypt(&mut rng, Pkcs1v15Encrypt, &key)
        .map_err(|e| anyhow!("key transport: {e}"))?;
    let mut rid = recipient.issuer.to_der()?;
    rid.extend(Any::new(Tag::Integer, recipient.serial)?.to_der()?);
    let transport = KeyTransport {
        version: CmsVersion::V0,
        rid: Any::new(Tag::Sequence, rid)?,
        key_enc_alg: AlgorithmIdentifierOwned {
            oid: pki::oid::RSA_ENCRYPTION,
            parameters: Some(Any::null()),
        },
        enc_key: OctetString::new(encrypted_key)?,
    };
    let envelope = Envelope {
        version: CmsVersion::V0,
        recip_infos: SetOfVec::try_from(vec![Any::from_der(&transport.to_der()?)?])?,
        encrypted_content: EncryptedContentInfo {
            content_type: oid::DATA,
            content_enc_alg: AlgorithmIdentifierOwned {
                oid: cipher.oid(),
                parameters: Some(octets(&iv)?),
            },
            encrypted_content: Some(OctetString::new(cipher.encrypt(&key, &iv, content)?)?),
        },
    };
    Ok(ContentInfo {
        content_type: oid::ENVELOPED_DATA,
        content: Any::from_der(&envelope.to_der()?)?,
    }
    .to_der()?)
}

// ---------------------------------------------------------------------------------------------
// What an envelope holds.
// ---------------------------------------------------------------------------------------------

/// CertPoll's content (RFC 8894 §3.3.3).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct IssuerAndSubject {
    pub issuer: Name,
    pub subject: Name,
}

pub fn read_issuer_and_subject(der: &[u8]) -> Result<IssuerAndSubject> {
    screen(der)?;
    IssuerAndSubject::from_der(der).map_err(|e| anyhow!("not an IssuerAndSubject: {e}"))
}

/// GetCert's and GetCRL's content.
pub fn read_issuer_and_serial(der: &[u8]) -> Result<IssuerAndSerialNumber> {
    screen(der)?;
    IssuerAndSerialNumber::from_der(der).map_err(|e| anyhow!("not an IssuerAndSerialNumber: {e}"))
}

/// The certificates of a certs-only SignedData (what a successful CertRep's envelope holds,
/// and GetCACert's chain).
pub fn read_certs_only(der: &[u8]) -> Result<Vec<Certificate>> {
    screen(der)?;
    let info = ContentInfo::from_der(der).map_err(|e| anyhow!("not a ContentInfo: {e}"))?;
    ensure!(
        info.content_type == oid::SIGNED_DATA,
        "not a certs-only SignedData"
    );
    let signed = SignedData::from_der(&info.content.to_der()?)
        .map_err(|e| anyhow!("the SignedData does not decode: {e}"))?;
    let certs: Vec<Certificate> = signed
        .certificates
        .iter()
        .flat_map(|set| set.0.iter())
        .filter_map(|c| match c {
            CertificateChoices::Certificate(cert) => Some(cert.clone()),
            _ => None,
        })
        .collect();
    ensure!(!certs.is_empty(), "the SignedData carries no certificate");
    Ok(certs)
}

/// A certs-only SignedData carrying `certs`.
pub fn certs_only(certs: Vec<Certificate>) -> Result<Vec<u8>> {
    Ok(ContentInfo::try_from(certs)?.to_der()?)
}

// ---------------------------------------------------------------------------------------------
// RSA identities.
// ---------------------------------------------------------------------------------------------

/// An RSA private key from PEM: PKCS#8 (`BEGIN PRIVATE KEY`) or PKCS#1 (`BEGIN RSA PRIVATE
/// KEY`), unencrypted.
pub fn rsa_key_from_pem(pem: &str) -> Result<RsaPrivateKey> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    RsaPrivateKey::from_pkcs8_pem(pem)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
        .map_err(|_| {
            anyhow!("the key must be an unencrypted RSA key (BEGIN PRIVATE KEY or BEGIN RSA PRIVATE KEY)")
        })
}

/// The same key as rcgen signs with.
pub fn key_pair(key: &RsaPrivateKey) -> Result<rcgen::KeyPair> {
    let der = key
        .to_pkcs8_der()
        .map_err(|e| anyhow!("encoding the RSA key: {e}"))?;
    rcgen::KeyPair::try_from(der.as_bytes()).map_err(|e| anyhow!("the RSA key: {e}"))
}

/// A fresh RSA key of `bits`.
pub fn generate_rsa(bits: usize) -> Result<RsaPrivateKey> {
    RsaPrivateKey::new(&mut rand::rngs::OsRng, bits).map_err(|e| anyhow!("RSA key generation: {e}"))
}

/// A certificate chain (leaf first) and the RSA key of its leaf: what signs pkiMessages and
/// opens the envelopes addressed to it.
pub struct Identity {
    pub signer: Signer,
    pub key: RsaPrivateKey,
}

impl Identity {
    pub fn new(chain: Vec<Certificate>, key: RsaPrivateKey) -> Result<Self> {
        Ok(Self {
            signer: Signer::from_chain(chain, key_pair(&key)?)?,
            key,
        })
    }

    pub fn leaf(&self) -> &Certificate {
        self.signer.leaf()
    }

    /// A self-signed certificate for `key` naming `subject`: what a requester without a
    /// certificate signs its first request with (RFC 8894 §2.3).
    pub fn self_signed(subject: rcgen::DistinguishedName, key: RsaPrivateKey) -> Result<Self> {
        let pair = key_pair(&key)?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name = subject;
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::minutes(5);
        params.not_after = now + time::Duration::days(30);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyEncipherment,
        ];
        let cert = params.self_signed(&pair)?;
        Self::new(
            vec![Certificate::from_der(cert.der()).map_err(|e| anyhow!("{e}"))?],
            key,
        )
    }
}
