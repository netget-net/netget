//! SCEP clients, unchanged, against NetGet's SCEP server under the policy in `policy.rs`.
//! Fails, never skips.
//!
//! | Client | Drives | Checks |
//! |---|---|---|
//! | certnanny sscep 0.10.0 (C, OpenSSL's PKCS#7; `install_peers.py`) | getcaps, getca, enroll (PKCSReq with OpenSSL's CSR, AES-256 and Triple-DES), a request left pending and polled (CertPoll), getcert (GetCert), a wrong challenge password | the CA it wrote equals the server's, the issued certificate verified by `openssl verify`, the polled certificate's 7-day life, the fetched certificate equal to the issued one, sscep's own failInfo exit code (72, badRequest) |
//! | micromdm/scep `scepclient` 2.3.0 (Go, smallstep/pkcs7; `install_peers.py`) | PKCSReq with its own key and CSR, then RenewalReq signed with the issued certificate | refused with badAlg while it encrypts with single DES and the server refuses that; issued under `allow_single_des`, verified by `openssl verify`; the renewal's 30-day life; a wrong challenge refused |
use super::policy::*;
use crate::helpers::pki::*;
use der::Decode;
use netget::state::AccessLogOwner;
use serde_json::json;
use x509_cert::Certificate;

const OPENSSL: &str = "`brew install openssl` / `apt install openssl`";

fn binary(var: &str, what: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| {
        panic!("{var} must be set from tests/server/scep/install_peers.py ({what}); this evidence never skips")
    })
}

/// Run a peer to completion: its exit code and everything it printed.
async fn exec(mut command: tokio::process::Command, args: &[String]) -> (Option<i32>, String) {
    let program = command
        .as_std()
        .get_program()
        .to_string_lossy()
        .into_owned();
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(90),
        command
            .args(args)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap_or_else(|_| panic!("{program} timed out"))
    .unwrap_or_else(|e| panic!("cannot run {program}: {e}"));
    (
        out.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

async fn sscep(args: &[&str]) -> (Option<i32>, String) {
    let sscep = binary("NETGET_SSCEP", "certnanny sscep 0.10.0");
    exec(tokio::process::Command::new(&sscep), &s(args)).await
}

async fn scepclient(args: &[&str]) -> (Option<i32>, String) {
    let scepclient = binary("NETGET_SCEPCLIENT", "micromdm/scep scepclient 2.3.0");
    exec(tokio::process::Command::new(&scepclient), &s(args)).await
}

async fn openssl(args: &[&str]) -> (bool, String) {
    peer("openssl", OPENSSL);
    run_command(tokio::process::Command::new("openssl"), &s(args), None).await
}

fn pem_cert(path: &str) -> Certificate {
    let pem = std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    Certificate::load_pem_chain(&pem).unwrap().remove(0)
}

fn lifetime_days(cert: &Certificate) -> u64 {
    let v = &cert.tbs_certificate.validity;
    (v.not_after.to_unix_duration() - v.not_before.to_unix_duration()).as_secs() / 86_400
}

/// An OpenSSL key and PKCS#10 request with a challengePassword and a DNS name.
async fn openssl_request(f: &Fixture, stem: &str, cn: &str, dns: &str, password: &str) {
    let config = format!(
        "[req]\nprompt = no\ndistinguished_name = dn\nattributes = attrs\nreq_extensions = ext\n\
         [dn]\nCN = {cn}\n[attrs]\nchallengePassword = {password}\n\
         [ext]\nsubjectAltName = DNS:{dns}\n"
    );
    std::fs::write(f.path(&format!("{stem}.cnf")), config).unwrap();
    let (ok, out) = openssl(&[
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-config",
        &f.path(&format!("{stem}.cnf")),
        "-keyout",
        &f.path(&format!("{stem}.key")),
        "-out",
        &f.path(&format!("{stem}.csr")),
    ])
    .await;
    assert!(ok, "{out}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sscep_enrolls_polls_and_fetches() {
    let state = state();
    let f = scep_server(&state, json!({})).await;
    let url = f.url();
    let ca = f.path("ca.crt");

    let (code, out) = sscep(&["getcaps", "-u", &url, "-v"]).await;
    assert_eq!(code, Some(0), "sscep getcaps:\n{out}");
    assert!(
        out.contains("AES") && out.contains("POSTPKIOperation"),
        "{out}"
    );
    let (code, out) = sscep(&["getca", "-u", &url, "-c", &ca, "-F", "sha256"]).await;
    assert_eq!(code, Some(0), "sscep getca:\n{out}");
    let served = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(format!("{url}?operation=GetCACert"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(
        pem_cert(&ca),
        Certificate::from_der(&served).unwrap(),
        "the CA, as sscep wrote it"
    );

    // PKCSReq with OpenSSL's request, AES-256 and Triple-DES.
    openssl_request(&f, "one", "sscep-1", "sscep-1.devices.test", "s3cret").await;
    for (cipher, out_file) in [("aes256", "one-aes.pem"), ("3des", "one-3des.pem")] {
        let (code, out) = sscep(&[
            "enroll",
            "-u",
            &url,
            "-c",
            &ca,
            "-k",
            &f.path("one.key"),
            "-r",
            &f.path("one.csr"),
            "-l",
            &f.path(out_file),
            "-E",
            cipher,
            "-S",
            "sha256",
            "-v",
        ])
        .await;
        assert_eq!(code, Some(0), "sscep enroll -E {cipher}:\n{out}");
        let (ok, out) = openssl(&["verify", "-CAfile", &ca, &f.path(out_file)]).await;
        assert!(ok && out.contains(": OK"), "{out}");
        let (_, shown) = openssl(&[
            "x509",
            "-in",
            &f.path(out_file),
            "-noout",
            "-subject",
            "-ext",
            "subjectAltName",
        ])
        .await;
        assert!(
            shown.contains("sscep-1") && shown.contains("DNS:sscep-1.devices.test"),
            "{shown}"
        );
    }

    // A wrong challenge password: sscep exits with its badRequest code.
    openssl_request(&f, "bad", "sscep-2", "sscep-2.devices.test", "guess").await;
    let (code, out) = sscep(&[
        "enroll",
        "-u",
        &url,
        "-c",
        &ca,
        "-k",
        &f.path("bad.key"),
        "-r",
        &f.path("bad.csr"),
        "-l",
        &f.path("bad.pem"),
        "-E",
        "aes256",
        "-S",
        "sha256",
        "-v",
    ])
    .await;
    assert_eq!(code, Some(72), "badRequest:\n{out}");
    assert!(
        out.contains("Transaction not permitted or supported"),
        "{out}"
    );
    assert!(!std::path::Path::new(&f.path("bad.pem")).exists());

    // Left pending, then polled (GetCertInitial / CertPoll) until the policy issues it.
    openssl_request(
        &f,
        "held",
        "hold-sscep",
        "hold-sscep.devices.test",
        "s3cret",
    )
    .await;
    let (code, out) = sscep(&[
        "enroll",
        "-u",
        &url,
        "-c",
        &ca,
        "-k",
        &f.path("held.key"),
        "-r",
        &f.path("held.csr"),
        "-l",
        &f.path("held.pem"),
        "-E",
        "aes256",
        "-S",
        "sha256",
        "-t",
        "1",
        "-T",
        "20",
        "-n",
        "5",
        "-v",
    ])
    .await;
    assert_eq!(code, Some(0), "sscep enroll with polling:\n{out}");
    assert!(
        out.contains("requesting certificate (#1)"),
        "sscep polled:\n{out}"
    );
    let held = pem_cert(&f.path("held.pem"));
    assert_eq!(lifetime_days(&held), 7, "the policy's answer to the poll");
    let (ok, out) = openssl(&["verify", "-CAfile", &ca, &f.path("held.pem")]).await;
    assert!(ok, "{out}");

    // GetCert: the policy answers from issued/<serial>.pem; sscep takes the serial in decimal.
    let issued = pem_cert(&f.path("one-aes.pem"));
    let serial_hex =
        netget::utils::pki::serial_hex(issued.tbs_certificate.serial_number.as_bytes());
    std::fs::copy(
        f.path("one-aes.pem"),
        f.issued().join(format!("{serial_hex}.pem")),
    )
    .unwrap();
    let decimal = num_bigint::BigUint::parse_bytes(serial_hex.as_bytes(), 16)
        .unwrap()
        .to_string();
    let (code, out) = sscep(&[
        "getcert",
        "-u",
        &url,
        "-c",
        &ca,
        "-k",
        &f.path("one.key"),
        "-l",
        &f.path("one-aes.pem"),
        "-s",
        &decimal,
        "-w",
        &f.path("fetched.pem"),
        "-E",
        "aes256",
        "-S",
        "sha256",
        "-v",
    ])
    .await;
    assert_eq!(code, Some(0), "sscep getcert:\n{out}");
    assert_eq!(pem_cert(&f.path("fetched.pem")), issued);
    // An unknown serial: badCertId.
    let (code, out) = sscep(&[
        "getcert",
        "-u",
        &url,
        "-c",
        &ca,
        "-k",
        &f.path("one.key"),
        "-l",
        &f.path("one-aes.pem"),
        "-s",
        "4660",
        "-w",
        &f.path("none.pem"),
        "-E",
        "aes256",
        "-S",
        "sha256",
        "-v",
    ])
    .await;
    assert_eq!(code, Some(74), "badCertId:\n{out}");

    let owner = AccessLogOwner::Server(f.sid.as_u32());
    let events = logs(&state, owner, "scep_enroll", 5).await;
    let first = &events[0].request;
    assert_eq!(first["message_type"], "PKCSReq");
    assert_eq!(first["subject"], "CN=sscep-1");
    assert_eq!(first["challenge_password"], "s3cret");
    assert_eq!(first["content_cipher"], "aes256-cbc");
    assert_eq!(first["signer"]["self_signed"], true);
    assert_eq!(first["signer"]["same_key_as_request"], true);
    assert_eq!(events[1].request["content_cipher"], "des-ede3-cbc");
    assert!(
        events
            .iter()
            .any(|e| e.request["message_type"] == "CertPoll"),
        "sscep's poll reached the handler"
    );
    state.remove_server(f.sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn scepclient_enrolls_and_renews() {
    let state = state();

    // scepclient encrypts with single DES (smallstep/pkcs7's default): refused with badAlg.
    let strict = scep_server(&state, json!({})).await;
    let (code, out) = scepclient(&[
        "-server-url",
        &strict.url(),
        "-private-key",
        &strict.path("k.pem"),
        "-certificate",
        &strict.path("c.pem"),
        "-challenge",
        "s3cret",
        "-cn",
        "go-1",
        "-dnsname",
        "go-1.devices.test",
    ])
    .await;
    assert_ne!(code, Some(0), "{out}");
    assert!(
        out.contains("badAlg"),
        "the server's failInfo, as scepclient read it:\n{out}"
    );
    assert!(!std::path::Path::new(&strict.path("c.pem")).exists());
    state.remove_server(strict.sid).await;

    let f = scep_server(&state, json!({"allow_single_des": true})).await;
    let url = f.url();
    let (key, cert) = (f.path("k.pem"), f.path("c.pem"));
    let (code, out) = scepclient(&[
        "-server-url",
        &url,
        "-private-key",
        &key,
        "-certificate",
        &cert,
        "-challenge",
        "guess",
        "-cn",
        "go-1",
        "-dnsname",
        "go-1.devices.test",
    ])
    .await;
    assert_ne!(code, Some(0), "{out}");
    assert!(out.contains("badRequest"), "{out}");
    // scepclient keeps its request in csr.pem beside the key and sends it again on the next
    // run, wrong challenge and all: the retry needs a fresh one.
    std::fs::remove_file(f.path("csr.pem")).expect("scepclient wrote csr.pem beside the key");

    let (code, out) = scepclient(&[
        "-server-url",
        &url,
        "-private-key",
        &key,
        "-certificate",
        &cert,
        "-challenge",
        "s3cret",
        "-cn",
        "go-1",
        "-dnsname",
        "go-1.devices.test",
    ])
    .await;
    if code != Some(0) {
        // What the CA's handler was shown and answered, so a refusal names its reason.
        let seen = state
            .list_access_logs_for(Some(AccessLogOwner::Server(f.sid.as_u32())), None)
            .await;
        panic!("scepclient enroll ({code:?}):\n{out}\nthe handler saw: {seen:#?}");
    }
    let ca_der = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(format!("{url}?operation=GetCACert"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    std::fs::write(
        f.path("ca.pem"),
        netget::utils::pki::pem("CERTIFICATE", &ca_der),
    )
    .unwrap();
    let (ok, out) = openssl(&["verify", "-CAfile", &f.path("ca.pem"), &cert]).await;
    assert!(ok && out.contains(": OK"), "{out}");
    let first = pem_cert(&cert);
    assert_eq!(lifetime_days(&first), 365);

    // With the certificate in place scepclient sends a RenewalReq signed with it.
    let (code, out) = scepclient(&[
        "-server-url",
        &url,
        "-private-key",
        &key,
        "-certificate",
        &cert,
        "-cn",
        "go-1",
        "-dnsname",
        "go-1.devices.test",
    ])
    .await;
    assert_eq!(code, Some(0), "scepclient renew:\n{out}");
    let renewed = pem_cert(&cert);
    assert_ne!(renewed, first, "a new certificate");
    assert_eq!(lifetime_days(&renewed), 30, "the policy's renewal life");
    let (ok, out) = openssl(&["verify", "-CAfile", &f.path("ca.pem"), &cert]).await;
    assert!(ok, "{out}");

    let owner = AccessLogOwner::Server(f.sid.as_u32());
    let events = logs(&state, owner, "scep_enroll", 3).await;
    assert_eq!(events[1].request["content_cipher"], "des-cbc");
    let renewal = &events[2].request;
    assert_eq!(renewal["message_type"], "RenewalReq");
    assert_eq!(renewal["signer"]["issued_by_this_ca"], true);
    state.remove_server(f.sid).await;
}
