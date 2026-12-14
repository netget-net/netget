//! RFC 3161 structures and the CMS time-stamp token (RFC 5652 SignedData around a TSTInfo,
//! with the ESS signing-certificate attribute RFC 5816 asks for). The server builds tokens
//! here; the client reads them with the same types.
use crate::utils::pki::{self, Signer};
use anyhow::{anyhow, Result};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use der::asn1::{
    Any, BitString, GeneralizedTime, Int, ObjectIdentifier, OctetString, SetOfVec, UtcTime,
};
use der::{Decode, Encode, Sequence, Tag};
use spki::AlgorithmIdentifierOwned;
use std::time::Duration;
use x509_cert::attr::Attribute;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::Extensions;

pub const ID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
pub const ID_CT_TST_INFO: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
pub const ID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
pub const ID_MESSAGE_DIGEST: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
pub const ID_SIGNING_TIME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5");
pub const ID_AA_SIGNING_CERTIFICATE_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct MessageImprint {
    pub hash_algorithm: AlgorithmIdentifierOwned,
    pub hashed_message: OctetString,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct TimeStampReq {
    pub version: u8,
    pub message_imprint: MessageImprint,
    #[asn1(optional = "true")]
    pub req_policy: Option<ObjectIdentifier>,
    #[asn1(optional = "true")]
    pub nonce: Option<Int>,
    #[asn1(default = "Default::default")]
    pub cert_req: bool,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub extensions: Option<Extensions>,
}

/// PKIStatusInfo (RFC 3161 §2.4.2): `status` 0 granted, 1 grantedWithMods, 2 rejection,
/// 3 waiting, 4 revocationWarning, 5 revocationNotification.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct PkiStatusInfo {
    pub status: u8,
    #[asn1(optional = "true")]
    pub status_string: Option<Vec<String>>,
    #[asn1(optional = "true")]
    pub fail_info: Option<BitString>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct TimeStampResp {
    pub status: PkiStatusInfo,
    #[asn1(optional = "true")]
    pub time_stamp_token: Option<ContentInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Accuracy {
    #[asn1(optional = "true")]
    pub seconds: Option<u64>,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub millis: Option<u16>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub micros: Option<u16>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct TstInfo {
    pub version: u8,
    pub policy: ObjectIdentifier,
    pub message_imprint: MessageImprint,
    pub serial_number: Int,
    pub gen_time: GeneralizedTime,
    #[asn1(optional = "true")]
    pub accuracy: Option<Accuracy>,
    #[asn1(default = "Default::default")]
    pub ordering: bool,
    #[asn1(optional = "true")]
    pub nonce: Option<Int>,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub tsa: Option<GeneralName>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub extensions: Option<Extensions>,
}

/// ESSCertIDv2 with the default hash (SHA-256, so omitted) and no issuerSerial, as OpenSSL's
/// own TSA writes it.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct EssCertIdV2 {
    pub cert_hash: OctetString,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct SigningCertificateV2 {
    pub certs: Vec<EssCertIdV2>,
}

/// PKIFailureInfo bits (RFC 3161 §2.4.2) by the name a handler writes.
pub const FAILURES: &[(&str, u8)] = &[
    ("bad_alg", 0),
    ("bad_request", 2),
    ("bad_data_format", 5),
    ("time_not_available", 14),
    ("unaccepted_policy", 15),
    ("unaccepted_extension", 16),
    ("add_info_not_available", 17),
    ("system_failure", 25),
];

/// PKIStatus values by name.
pub const STATUSES: &[&str] = &[
    "granted",
    "granted_with_mods",
    "rejection",
    "waiting",
    "revocation_warning",
    "revocation_notification",
];

/// A BIT STRING with one named bit set.
fn named_bit(bit: u8) -> Result<BitString> {
    let mut bytes = vec![0u8; usize::from(bit / 8) + 1];
    bytes[usize::from(bit / 8)] = 0x80 >> (bit % 8);
    Ok(BitString::new(7 - (bit % 8), bytes)?)
}

/// The names of the bits set in a PKIFailureInfo.
pub fn failure_names(info: &BitString) -> Vec<&'static str> {
    let bytes = info.raw_bytes();
    FAILURES
        .iter()
        .filter(|(_, bit)| {
            bytes
                .get(usize::from(bit / 8))
                .is_some_and(|b| b & (0x80 >> (bit % 8)) != 0)
        })
        .map(|(name, _)| *name)
        .collect()
}

/// A refusal: status `rejection`, one failure bit, and free text when there is some.
pub fn rejection(failure: &str, text: Option<&str>) -> Result<Vec<u8>> {
    let (_, bit) = FAILURES
        .iter()
        .find(|(name, _)| *name == failure)
        .ok_or_else(|| anyhow!("{failure:?} is not a PKIFailureInfo name"))?;
    Ok(TimeStampResp {
        status: PkiStatusInfo {
            status: 2,
            status_string: text.map(|t| vec![t.to_owned()]),
            fail_info: Some(named_bit(*bit)?),
        },
        time_stamp_token: None,
    }
    .to_der()?)
}

/// What a granted token says.
pub struct Grant {
    pub imprint: MessageImprint,
    pub policy: ObjectIdentifier,
    /// Big-endian, positive.
    pub serial: Vec<u8>,
    /// Seconds since the epoch.
    pub time: u64,
    /// 0 writes no accuracy.
    pub accuracy_secs: u64,
    pub nonce: Option<Int>,
    /// The request's certReq: attach the signer's chain.
    pub include_certs: bool,
}

fn attribute(oid: ObjectIdentifier, value_der: &[u8]) -> Result<Attribute> {
    Ok(Attribute {
        oid,
        values: SetOfVec::try_from(vec![Any::from_der(value_der)?])?,
    })
}

/// The DER TimeStampResp granting `grant`, signed by `signer`.
pub fn granted(signer: &Signer, grant: Grant) -> Result<Vec<u8>> {
    let mut serial = grant.serial;
    if serial.first().is_some_and(|b| b & 0x80 != 0) {
        serial.insert(0, 0);
    }
    let tst = TstInfo {
        version: 1,
        policy: grant.policy,
        message_imprint: grant.imprint,
        serial_number: Int::new(&serial)?,
        gen_time: pki::generalized_time(grant.time)?,
        accuracy: (grant.accuracy_secs > 0).then_some(Accuracy {
            seconds: Some(grant.accuracy_secs),
            millis: None,
            micros: None,
        }),
        ordering: false,
        nonce: grant.nonce,
        tsa: None,
        extensions: None,
    }
    .to_der()?;
    let hash = signer.digest()?;
    let leaf = signer.leaf();
    let sha256 = pki::hash_by_name("sha256").ok_or_else(|| anyhow!("digest table"))?;
    let signing_certificate = SigningCertificateV2 {
        certs: vec![EssCertIdV2 {
            cert_hash: OctetString::new(sha256.digest(&leaf.to_der()?))?,
        }],
    };
    let mut attributes = vec![
        attribute(ID_CONTENT_TYPE, &ID_CT_TST_INFO.to_der()?)?,
        attribute(
            ID_MESSAGE_DIGEST,
            &OctetString::new(hash.digest(&tst))?.to_der()?,
        )?,
        attribute(ID_AA_SIGNING_CERTIFICATE_V2, &signing_certificate.to_der()?)?,
    ];
    // signingTime is optional and a UTCTime ends in 2049; genTime carries the time either way.
    if let Ok(time) = UtcTime::from_unix_duration(Duration::from_secs(grant.time)) {
        attributes.push(attribute(ID_SIGNING_TIME, &time.to_der()?)?);
    }
    let signed_attrs = SetOfVec::try_from(attributes)?;
    // RFC 5652 §5.4: the signature covers the attributes as a SET OF, not as the [0] they
    // travel under.
    let signature = signer.sign(&signed_attrs.to_der()?)?;
    let signer_info = SignerInfo {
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
    let certificates = if grant.include_certs {
        Some(CertificateSet::try_from(
            signer
                .chain()
                .iter()
                .cloned()
                .map(CertificateChoices::Certificate)
                .collect::<Vec<_>>(),
        )?)
    } else {
        None
    };
    let signed_data = SignedData {
        version: CmsVersion::V3,
        digest_algorithms: SetOfVec::try_from(vec![hash.identifier()])?,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: ID_CT_TST_INFO,
            econtent: Some(Any::new(Tag::OctetString, tst)?),
        },
        certificates,
        crls: None,
        signer_infos: SignerInfos::try_from(vec![signer_info])?,
    };
    Ok(TimeStampResp {
        status: PkiStatusInfo {
            status: 0,
            status_string: None,
            fail_info: None,
        },
        time_stamp_token: Some(ContentInfo {
            content_type: ID_SIGNED_DATA,
            content: Any::from_der(&signed_data.to_der()?)?,
        }),
    }
    .to_der()?)
}
