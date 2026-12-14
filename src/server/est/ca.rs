//! The CA behind the EST and SCEP servers: generated at startup or loaded from `ca_cert_path` /
//! `ca_key_path`, issuing what a verified request asks for with rcgen, and the TLS identity the
//! server presents (issued by the same CA unless `tls_cert_path` names another).
use super::csr::Csr;
use crate::utils::pki;
use anyhow::{anyhow, Context, Result};
use der::Decode;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SerialNumber,
};
use ring::rand::SecureRandom;
use x509_cert::Certificate;

pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    /// The CA certificate, then any chain above it, as served by /cacerts.
    pub chain: Vec<Certificate>,
}

/// An issued certificate.
pub struct Issued {
    pub cert: Certificate,
    pub der: Vec<u8>,
    pub serial: String,
    pub not_after: String,
}

fn window(params: &mut CertificateParams, days: i64) {
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(days);
}

fn random_serial() -> Result<SerialNumber> {
    let mut serial = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut serial)
        .ok()
        .context("no randomness")?;
    // Positive and canonical as a DER INTEGER.
    serial[0] = (serial[0] & 0x7f) | 0x40;
    Ok(SerialNumber::from_slice(&serial))
}

impl Ca {
    pub fn generate(name: &str) -> Result<Self> {
        Self::generate_with_key(name, KeyPair::generate()?, false)
    }

    /// A CA named `name` over `key`; `encipherment` adds keyEncipherment to its key usage, for
    /// a CA that receives key-transport envelopes (SCEP).
    pub fn generate_with_key(name: &str, key: KeyPair, encipherment: bool) -> Result<Self> {
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        if encipherment {
            params.key_usages.push(KeyUsagePurpose::KeyEncipherment);
        }
        window(&mut params, 3650);
        let cert = params.self_signed(&key)?;
        Ok(Self {
            chain: vec![Certificate::from_der(cert.der()).map_err(|e| anyhow!("{e}"))?],
            issuer: Issuer::new(params, key),
        })
    }

    pub fn load(cert_path: &str, key_path: &str) -> Result<Self> {
        let key_pem = std::fs::read_to_string(key_path)
            .with_context(|| format!("reading ca_key_path {key_path}"))?;
        let key = KeyPair::from_pem(&key_pem).map_err(|_| {
            anyhow!("ca_key_path must hold an unencrypted PKCS#8 key (BEGIN PRIVATE KEY)")
        })?;
        Self::load_with_key(cert_path, key)
    }

    /// The CA in `cert_path` (its certificate first, then any chain above it) with its key.
    pub fn load_with_key(cert_path: &str, key: KeyPair) -> Result<Self> {
        let chain = pki::load_certificates(cert_path, "ca_cert_path")?;
        let pem = std::fs::read_to_string(cert_path)
            .with_context(|| format!("reading ca_cert_path {cert_path}"))?;
        anyhow::ensure!(
            rcgen::PublicKeyData::der_bytes(&key)
                == chain[0]
                    .tbs_certificate
                    .subject_public_key_info
                    .subject_public_key
                    .raw_bytes(),
            "ca_key_path does not belong to ca_cert_path's first certificate"
        );
        let issuer = Issuer::from_ca_cert_pem(&pem, key)
            .map_err(|e| anyhow!("ca_cert_path's first certificate: {e}"))?;
        Ok(Self { issuer, chain })
    }

    pub fn cert(&self) -> &Certificate {
        &self.chain[0]
    }

    /// Issue what `csr` asks for, valid for `days`.
    pub fn issue(&self, csr: &Csr, days: u32) -> Result<Issued> {
        let (mut params, key) = csr.certificate_params()?;
        let serial = random_serial()?;
        params.serial_number = Some(serial.clone());
        window(&mut params, i64::from(days));
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        params.use_authority_key_identifier_extension = true;
        let not_after = pki::rfc3339(params.not_after.unix_timestamp().max(0) as u64);
        let cert = params.signed_by(&key, &self.issuer)?;
        let der = cert.der().to_vec();
        Ok(Issued {
            cert: Certificate::from_der(&der).map_err(|e| anyhow!("{e}"))?,
            serial: pki::serial_hex(serial.as_ref()),
            der,
            not_after,
        })
    }

    /// A TLS server certificate for these names, issued by this CA: (chain PEM, key PEM).
    pub fn tls_identity(&self, names: Vec<String>) -> Result<(Vec<Vec<u8>>, Vec<u8>)> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(names)?;
        params
            .distinguished_name
            .push(DnType::CommonName, "NetGet EST server");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.serial_number = Some(random_serial()?);
        params.use_authority_key_identifier_extension = true;
        window(&mut params, 825);
        let cert = params.signed_by(&key, &self.issuer)?;
        Ok((vec![cert.der().to_vec()], key.serialize_der()))
    }
}
