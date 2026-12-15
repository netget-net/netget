//! What the SCEP server decides before the handler is asked, and what it does with the
//! handler's answer, from a requester built on NetGet's own message code (`wire.rs`) under the
//! policy in `policy.rs`.
//!
//! | Request | Answer |
//! |---|---|
//! | GetCACaps, GetCACert | the capability list; the generated RSA CA as DER |
//! | PKCSReq with the password, AES-128 / AES-256 / Triple-DES, POST and GET | SUCCESS: the request's subject and names, the CA's issuer, encrypted back with the request's cipher |
//! | wrong password, a name outside `.devices.test` | FAILURE badRequest with the policy's failInfoText |
//! | RenewalReq signed with the issued certificate / with a self-signed one | SUCCESS for 30 days / FAILURE badMessageCheck, handler not asked |
//! | GetCert for a certificate the policy has / does not have | SUCCESS with it / FAILURE badCertId |
//! | single DES, an MD5 digest, a tampered signature, GetCRL | FAILURE badAlg, badAlg, badMessageCheck, badRequest |
//! | pending: the cap, a poll with another key, a poll, an expired poll | FAILURE badRequest, badMessageCheck, SUCCESS for 7 days, badCertId |
//! | `MAX_MESSAGE_BYTES` and + 1 (POST and GET), depth `MAX_DEPTH` and + 1, a 3 000-level bomb outside and inside the envelope | 400 / 413; SUCCESS / 400; 400; FAILURE badRequest |
//! | an unreachable model, a handler that answers nothing | FAILURE badRequest, never a certificate |
use super::policy::*;
use super::wire::*;
use crate::helpers::pki::*;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerInfos};
use der::asn1::{Any, ObjectIdentifier, SetOfVec};
use der::{Decode, Encode};
use netget::server::scep::message::{self, der_depth, Cipher, Identity, MessageType, PkiStatus};
use netget::server::scep::CAPABILITIES;
use serde_json::json;
use x509_cert::attr::Attribute;

/// `der` with an unsigned attribute (outside the signature) holding `depth` nested SEQUENCEs.
fn with_unsigned_nesting(der: &[u8], depth: usize) -> Vec<u8> {
    let info = ContentInfo::from_der(der).unwrap();
    let mut signed = SignedData::from_der(&info.content.to_der().unwrap()).unwrap();
    let mut infos = signed.signer_infos.0.as_slice().to_vec();
    infos[0].unsigned_attrs = Some(
        SetOfVec::try_from(vec![Attribute {
            oid: ObjectIdentifier::new_unwrap("1.2.3.4"),
            values: SetOfVec::try_from(vec![Any::from_der(&nested_sequences(depth)).unwrap()])
                .unwrap(),
        }])
        .unwrap(),
    );
    signed.signer_infos = SignerInfos::try_from(infos).unwrap();
    ContentInfo {
        content_type: info.content_type,
        content: Any::from_der(&signed.to_der().unwrap()).unwrap(),
    }
    .to_der()
    .unwrap()
}

/// `der` with its SignerInfo rewritten by `f` (the signature then no longer covers it).
fn with_signer_info(der: &[u8], f: impl FnOnce(&mut cms::signed_data::SignerInfo)) -> Vec<u8> {
    let info = ContentInfo::from_der(der).unwrap();
    let mut signed = SignedData::from_der(&info.content.to_der().unwrap()).unwrap();
    let mut infos = signed.signer_infos.0.as_slice().to_vec();
    f(&mut infos[0]);
    signed.signer_infos = SignerInfos::try_from(infos).unwrap();
    ContentInfo {
        content_type: info.content_type,
        content: Any::from_der(&signed.to_der().unwrap()).unwrap(),
    }
    .to_der()
    .unwrap()
}

fn issued_by(cert: &x509_cert::Certificate, ca: &x509_cert::Certificate) -> bool {
    netget::utils::pki::issued_by(cert, ca)
}

#[tokio::test(flavor = "multi_thread")]
async fn operations_enrollment_and_what_rust_refuses() {
    let state = state();
    let f = scep_server(&state, json!({})).await;
    let scep = Scep::new(f.addr);

    let caps = scep.get("operation=GetCACaps").await;
    assert_eq!(caps.status, 200);
    for cap in CAPABILITIES {
        assert!(caps.text().lines().any(|l| l == *cap), "{}", caps.text());
    }
    let reply = scep.get("operation=GetCACert").await;
    assert_eq!(reply.content_type, "application/x-x509-ca-cert");
    let ca = scep.ca().await;
    assert!(
        message::rsa_public_key(&ca).is_ok(),
        "a generated CA is RSA"
    );
    assert!(issued_by(&ca, &ca));

    let key = rsa();
    let device = Requester::self_signed("device-1", key.clone());
    let request = csr(&key, "device-1", &["device-1.devices.test"], Some("s3cret"));
    for cipher in [Cipher::Aes128, Cipher::Aes256, Cipher::DesEde3] {
        let rep = device
            .enroll(&scep, &ca, MessageType::PkcsReq, &request, cipher)
            .await;
        assert_eq!(rep.status, PkiStatus::Success, "{:?}", rep.fail_info_text);
        assert!(rep.signed_by_ca && rep.nonce_matches && rep.transaction_matches);
        assert_eq!(
            rep.cipher,
            Some(cipher),
            "the reply uses the request's cipher"
        );
        let cert = &rep.certificates[0];
        assert!(issued_by(cert, &ca));
        assert_eq!(cert.tbs_certificate.subject.to_string(), "CN=device-1");
        assert_eq!(days(cert), 365);
    }

    // GET with the message in the query.
    use base64::Engine;
    let (der, nonce) = device.message(MessageType::PkcsReq, &request, &ca, Cipher::Aes128);
    let encoded = base64::engine::general_purpose::STANDARD.encode(&der);
    let reply = scep
        .get(&format!(
            "operation=PKIOperation&message={}",
            urlencoding::encode(&encoded)
        ))
        .await;
    let issued = device.read(&reply, &nonce, &ca);
    assert_eq!(issued.status, PkiStatus::Success);
    let issued = issued.certificates[0].clone();

    // The handler's refusals.
    let wrong = csr(&key, "device-1", &["device-1.devices.test"], Some("guess"));
    let rep = device
        .enroll(&scep, &ca, MessageType::PkcsReq, &wrong, Cipher::Aes128)
        .await;
    assert_eq!(
        (
            rep.status,
            rep.fail_info.as_deref(),
            rep.fail_info_text.as_deref()
        ),
        (
            PkiStatus::Failure,
            Some("badRequest"),
            Some("wrong challenge password")
        )
    );
    assert!(rep.certificates.is_empty() && rep.signed_by_ca && rep.nonce_matches);
    let other = csr(&key, "laptop", &["laptop.example.test"], Some("s3cret"));
    let rep = device
        .enroll(&scep, &ca, MessageType::PkcsReq, &other, Cipher::Aes128)
        .await;
    assert_eq!(
        rep.fail_info_text.as_deref(),
        Some("names under .devices.test only")
    );

    // Renewal with the issued certificate, and with a certificate this CA never issued.
    let renewer = Requester::with(Identity::new(vec![issued.clone()], key.clone()).unwrap());
    let rep = renewer
        .enroll(
            &scep,
            &ca,
            MessageType::RenewalReq,
            &request,
            Cipher::Aes256,
        )
        .await;
    assert_eq!(rep.status, PkiStatus::Success, "{:?}", rep.fail_info_text);
    assert_eq!(days(&rep.certificates[0]), 30);
    let rep = device
        .enroll(
            &scep,
            &ca,
            MessageType::RenewalReq,
            &request,
            Cipher::Aes256,
        )
        .await;
    assert_eq!(
        (rep.status, rep.fail_info.as_deref()),
        (PkiStatus::Failure, Some("badMessageCheck"))
    );

    // GetCert: the policy answers from issued/<serial>.pem.
    let serial = netget::utils::pki::serial_hex(issued.tbs_certificate.serial_number.as_bytes());
    std::fs::write(
        f.issued().join(format!("{serial}.pem")),
        netget::utils::pki::pem("CERTIFICATE", &issued.to_der().unwrap()),
    )
    .unwrap();
    let (der, nonce) = device.get_cert(&ca, &issued.tbs_certificate.serial_number);
    let rep = device.read(&scep.post(der).await, &nonce, &ca);
    assert_eq!(rep.status, PkiStatus::Success, "{:?}", rep.fail_info_text);
    assert_eq!(rep.certificates, vec![issued.clone()]);
    let unknown = x509_cert::serial_number::SerialNumber::new(&[0x01, 0x02]).unwrap();
    let (der, nonce) = device.get_cert(&ca, &unknown);
    let rep = device.read(&scep.post(der).await, &nonce, &ca);
    assert_eq!(rep.fail_info.as_deref(), Some("badCertId"));

    // Refused before the handler: single DES, MD5, a tampered signature, GetCRL.
    let rep = device
        .enroll(&scep, &ca, MessageType::PkcsReq, &request, Cipher::Des)
        .await;
    assert_eq!(rep.fail_info.as_deref(), Some("badAlg"));
    let (der, nonce) = device.message(MessageType::PkcsReq, &request, &ca, Cipher::Aes128);
    let md5 = with_signer_info(&der, |i| {
        i.digest_alg.oid = message::oid::MD5;
    });
    let rep = device.read(&scep.post(md5).await, &nonce, &ca);
    assert_eq!(rep.fail_info.as_deref(), Some("badAlg"));
    let tampered = with_signer_info(&der, |i| {
        let mut sig = i.signature.as_bytes().to_vec();
        sig[10] ^= 1;
        i.signature = der::asn1::OctetString::new(sig).unwrap();
    });
    let rep = device.read(&scep.post(tampered).await, &nonce, &ca);
    assert_eq!(rep.fail_info.as_deref(), Some("badMessageCheck"));
    let content = cms::cert::IssuerAndSerialNumber {
        issuer: ca.tbs_certificate.subject.clone(),
        serial_number: issued.tbs_certificate.serial_number.clone(),
    }
    .to_der()
    .unwrap();
    let (der, nonce) = device.message(MessageType::GetCrl, &content, &ca, Cipher::Aes128);
    let rep = device.read(&scep.post(der).await, &nonce, &ca);
    assert_eq!(rep.fail_info.as_deref(), Some("badRequest"));

    // HTTP-level answers.
    assert_eq!(scep.get("operation=Frobnicate").await.status, 400);
    assert_eq!(scep.get("operation=GetNextCACert").await.status, 404);
    assert_eq!(scep.get("").await.status, 400);
    let reply = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("{}?operation=GetCACaps", scep.base))
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status().as_u16(), 405);
    state.remove_server(f.sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn single_des_only_when_allowed() {
    let state = state();
    let f = scep_server(&state, json!({"allow_single_des": true})).await;
    let scep = Scep::new(f.addr);
    let ca = scep.ca().await;
    let key = rsa();
    let device = Requester::self_signed("legacy-1", key.clone());
    let request = csr(&key, "legacy-1", &[], Some("s3cret"));
    let rep = device
        .enroll(&scep, &ca, MessageType::PkcsReq, &request, Cipher::Des)
        .await;
    assert_eq!(rep.status, PkiStatus::Success, "{:?}", rep.fail_info_text);
    assert_eq!(rep.cipher, Some(Cipher::Des));
    state.remove_server(f.sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_requests_are_capped_bound_to_their_key_and_expire() {
    let state = state();
    let f = scep_server(&state, json!({"max_pending": 1, "pending_ttl_secs": 2})).await;
    let scep = Scep::new(f.addr);
    let ca = scep.ca().await;
    let (k1, k2) = (rsa(), rsa());
    let one = Requester::self_signed("hold-1", k1.clone());
    let two = Requester::self_signed("hold-2", k2.clone());
    let rep = one
        .enroll(
            &scep,
            &ca,
            MessageType::PkcsReq,
            &csr(&k1, "hold-1", &[], Some("s3cret")),
            Cipher::Aes128,
        )
        .await;
    assert_eq!(rep.status, PkiStatus::Pending);
    assert!(rep.signed_by_ca && rep.nonce_matches && rep.transaction_matches);
    // The table holds one: a second request the handler would defer is refused.
    let rep = two
        .enroll(
            &scep,
            &ca,
            MessageType::PkcsReq,
            &csr(&k2, "hold-2", &[], Some("s3cret")),
            Cipher::Aes128,
        )
        .await;
    assert_eq!(
        (rep.status, rep.fail_info_text.as_deref()),
        (PkiStatus::Failure, Some("too many requests are pending"))
    );
    // A poll for hold-1's transaction signed with another key.
    let impostor = Requester {
        identity: Identity::self_signed(
            {
                let mut dn = rcgen::DistinguishedName::new();
                dn.push(rcgen::DnType::CommonName, "hold-1");
                dn
            },
            k2.clone(),
        )
        .unwrap(),
        transaction_id: one.transaction_id.clone(),
    };
    let (der, nonce) = impostor.poll(&ca, "CN=hold-1");
    let rep = impostor.read(&scep.post(der).await, &nonce, &ca);
    assert_eq!(rep.fail_info.as_deref(), Some("badMessageCheck"));
    // The real poll, within the TTL: the policy issues for 7 days, and the entry is gone.
    let (der, nonce) = one.poll(&ca, "CN=hold-1");
    let rep = one.read(&scep.post(der).await, &nonce, &ca);
    assert_eq!(rep.status, PkiStatus::Success, "{:?}", rep.fail_info_text);
    assert_eq!(days(&rep.certificates[0]), 7);
    let (der, nonce) = one.poll(&ca, "CN=hold-1");
    let rep = one.read(&scep.post(der).await, &nonce, &ca);
    assert_eq!(rep.fail_info.as_deref(), Some("badCertId"));
    // The slot is free again; this one is polled after pending_ttl_secs.
    let rep = two
        .enroll(
            &scep,
            &ca,
            MessageType::PkcsReq,
            &csr(&k2, "hold-2", &[], Some("s3cret")),
            Cipher::Aes128,
        )
        .await;
    assert_eq!(rep.status, PkiStatus::Pending);
    tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
    let (der, nonce) = two.poll(&ca, "CN=hold-2");
    let rep = two.read(&scep.post(der).await, &nonce, &ca);
    assert_eq!(rep.fail_info.as_deref(), Some("badCertId"), "expired");
    state.remove_server(f.sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn size_and_depth_bounds_from_both_sides() {
    let state = state();
    let f = scep_server(&state, json!({})).await;
    let scep = Scep::new(f.addr);
    let ca = scep.ca().await;
    let max = message::MAX_MESSAGE_BYTES;

    // An OCTET STRING of exactly the bound passes the size gate and is refused as not a
    // pkiMessage; one byte more is 413.
    let sized = |total: usize| {
        let body = total - 5;
        let mut der = vec![
            0x04,
            0x83,
            (body >> 16) as u8,
            (body >> 8) as u8,
            body as u8,
        ];
        der.resize(total, 0);
        der
    };
    let at = scep.post(sized(max)).await;
    assert_eq!(at.status, 400, "{}", at.text());
    assert!(at.text().contains("not a SCEP pkiMessage"));
    assert_eq!(scep.post(sized(max + 1)).await.status, 413);
    // GET: the base64 bound, which sits under the 65 534-byte URI limit.
    let chars = netget::server::scep::MAX_GET_MESSAGE_CHARS;
    assert!(chars % 4 == 0 && chars < max.div_ceil(3) * 4);
    let at = scep
        .get(&format!(
            "operation=PKIOperation&message={}",
            "A".repeat(chars)
        ))
        .await;
    assert_eq!(at.status, 400, "{}", at.text());
    let over = scep
        .get(&format!(
            "operation=PKIOperation&message={}",
            "A".repeat(chars + 4)
        ))
        .await;
    assert_eq!(over.status, 413);

    // Depth: a valid request whose deepest nesting is exactly MAX_DEPTH is issued; one level
    // more is refused before any decode.
    let key = rsa();
    let device = Requester::self_signed("deep-1", key.clone());
    let request = csr(&key, "deep-1", &[], Some("s3cret"));
    let (der, nonce) = device.message(MessageType::PkcsReq, &request, &ca, Cipher::Aes128);
    let at_bound = with_unsigned_nesting(&der, message::MAX_DEPTH - 8);
    assert_eq!(der_depth(&at_bound, 1_000).unwrap(), message::MAX_DEPTH);
    let rep = device.read(&scep.post(at_bound).await, &nonce, &ca);
    assert_eq!(rep.status, PkiStatus::Success, "{:?}", rep.fail_info_text);
    let past = with_unsigned_nesting(&der, message::MAX_DEPTH - 7);
    assert_eq!(der_depth(&past, 1_000).unwrap(), message::MAX_DEPTH + 1);
    assert_eq!(scep.post(past).await.status, 400);

    // A 3 000-level bomb as the whole message, and as the content of the envelope.
    let bomb = nested_sequences(3_000);
    assert_eq!(scep.post(bomb.clone()).await.status, 400);
    let (der, nonce) = device.message(MessageType::PkcsReq, &bomb, &ca, Cipher::Aes128);
    let rep = device.read(&scep.post(der).await, &nonce, &ca);
    assert_eq!(
        (rep.status, rep.fail_info.as_deref()),
        (PkiStatus::Failure, Some("badRequest"))
    );
    state.remove_server(f.sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ca_loaded_from_files_with_a_pkcs1_key() {
    use rsa::pkcs1::EncodeRsaPrivateKey;
    let dir = tempfile::tempdir().unwrap();
    let key = rsa();
    let pair = message::key_pair(&key).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Loaded SCEP CA");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::KeyEncipherment,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let cert = params.self_signed(&pair).unwrap();
    let cert_path = dir.path().join("ca.pem");
    let key_path = dir.path().join("ca.key");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(
        &key_path,
        key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let state = state();
    let f = scep_server(
        &state,
        json!({"ca_cert_path": cert_path, "ca_key_path": key_path, "validity_days": 90}),
    )
    .await;
    let scep = Scep::new(f.addr);
    let ca = scep.ca().await;
    assert_eq!(ca.to_der().unwrap(), cert.der().to_vec());
    let k = rsa();
    let device = Requester::self_signed("loaded-1", k.clone());
    let rep = device
        .enroll(
            &scep,
            &ca,
            MessageType::PkcsReq,
            &csr(&k, "loaded-1", &[], Some("s3cret")),
            Cipher::Aes256,
        )
        .await;
    assert_eq!(rep.status, PkiStatus::Success, "{:?}", rep.fail_info_text);
    assert!(issued_by(&rep.certificates[0], &ca));
    assert_eq!(days(&rep.certificates[0]), 90);
    state.remove_server(f.sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_answer_is_never_a_certificate() {
    // The model is unreachable: FAILURE with WireFailure's category, never a certificate.
    let state = state();
    let (sid, addr) = server_in(&state, "scep", "Issue every request", vec![], json!({})).await;
    let scep = Scep::new(addr);
    let ca = scep.ca().await;
    let key = rsa();
    let device = Requester::self_signed("nobody-1", key.clone());
    let request = csr(&key, "nobody-1", &[], Some("s3cret"));
    let rep = device
        .enroll(&scep, &ca, MessageType::PkcsReq, &request, Cipher::Aes128)
        .await;
    assert_eq!(
        (rep.status, rep.fail_info.as_deref()),
        (PkiStatus::Failure, Some("badRequest"))
    );
    let text = rep.fail_info_text.unwrap_or_default();
    assert!(!text.is_empty() && !text.contains("127.0.0.1"), "{text}");
    state.remove_server(sid).await;

    // A handler that answers nothing.
    let (sid, addr) = server_in(
        &state,
        "scep",
        "",
        vec![json!({"event_pattern": "scep_enroll", "handler": {"type": "static", "actions": []}})],
        json!({}),
    )
    .await;
    let scep = Scep::new(addr);
    let ca = scep.ca().await;
    let rep = device
        .enroll(&scep, &ca, MessageType::PkcsReq, &request, Cipher::Aes128)
        .await;
    assert_eq!(rep.status, PkiStatus::Failure);
    assert!(rep.certificates.is_empty());
    state.remove_server(sid).await;
}
