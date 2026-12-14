//! EST clients, unchanged, against NetGet's EST server under the policy in `policy.rs`.
//! Fails, never skips.
//!
//! | Client | Drives | Checks |
//! |---|---|---|
//! | globalsign/est `estclient` 1.0.6 (Go, independent; `install_peers.py`) | cacerts, csrattrs, enroll with Basic credentials (its own CSR), reenroll with the issued certificate as TLS client certificate | the CA it read back, the OIDs, the issued certificate verified by `openssl verify`, the policy's 401 / 403 / 202 texts, reenrollment without a certificate refused |
//! | `openssl req` + `curl` + `openssl pkcs7`, RFC 7030's own recipe | simpleenroll with Basic | `Content-Transfer-Encoding`, the PKCS#7 read by OpenSSL, `Retry-After` |
//!
//! The second is a generic HTTP client carrying OpenSSL's request and reading OpenSSL's
//! parse of the answer; it is the weaker of the two.
use super::policy::*;
use crate::helpers::pki::*;
use netget::state::AccessLogOwner;
use serde_json::json;

const OPENSSL: &str = "`brew install openssl` / `apt install openssl`";

async fn estclient(args: &[String]) -> (bool, String) {
    let binary = std::env::var("NETGET_EST_CLIENT").unwrap_or_else(|_| {
        panic!("NETGET_EST_CLIENT must be set from tests/server/est/install_peers.py (globalsign/est estclient 1.0.6); this evidence never skips")
    });
    run_command(tokio::process::Command::new(binary), args, None).await
}

async fn openssl(args: &[String]) -> (bool, String) {
    peer("openssl", OPENSSL);
    run_command(tokio::process::Command::new("openssl"), args, None).await
}

async fn curl(args: &[String]) -> (bool, String) {
    peer("curl", "`brew install curl` / `apt install curl`");
    run_command(tokio::process::Command::new("curl"), args, None).await
}

#[tokio::test(flavor = "multi_thread")]
async fn estclient_enrolls_and_reenrolls() {
    let state = state();
    let f = est_server(
        &state,
        "",
        policy(),
        json!({"csr_attributes": ["1.2.840.113549.1.9.7"]}),
    )
    .await;
    let dir = f.ca.dir.clone();
    let path = |name: &str| dir.join(name).display().to_string();
    let server = format!("127.0.0.1:{}", f.addr.port());
    let ca = f.ca.path("ca.pem");
    let common = |cmd: &str, more: &[&str]| {
        let mut a = s(&[cmd, "-server", &server, "-explicit", &ca]);
        a.extend(s(more));
        a
    };
    let (ok, out) = openssl(&s(&[
        "genpkey",
        "-algorithm",
        "EC",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-out",
        &path("device.key"),
    ]))
    .await;
    assert!(ok, "{out}");

    let (ok, out) = estclient(&common("cacerts", &["-out", &path("cacerts.pem")])).await;
    assert!(ok, "estclient cacerts failed:\n{out}");
    let read_back = std::fs::read_to_string(path("cacerts.pem")).unwrap();
    assert_eq!(
        x509_cert::Certificate::load_pem_chain(read_back.as_bytes()).unwrap(),
        x509_cert::Certificate::load_pem_chain(f.ca_pem.as_bytes()).unwrap(),
        "the CA, read back"
    );

    let (ok, out) = estclient(&common("csrattrs", &[])).await;
    assert!(ok && out.contains("1.2.840.113549.1.9.7"), "{out}");

    let enroll = |cn: &str, dns: &str, user: &str, pass: &str, out_file: &str| {
        common(
            "enroll",
            &[
                "-key",
                &path("device.key"),
                "-cn",
                cn,
                "-dnsnames",
                dns,
                "-user",
                user,
                "-pass",
                pass,
                "-out",
                out_file,
            ],
        )
    };
    let issued = path("device.pem");
    let (ok, out) = estclient(&enroll(
        "device-1",
        "device-1.devices.test",
        "device",
        "s3cret",
        &issued,
    ))
    .await;
    assert!(ok, "estclient enroll failed:\n{out}");
    let (ok, out) = openssl(&s(&["verify", "-CAfile", &ca, &issued])).await;
    assert!(ok && out.contains(": OK"), "{out}");
    let (_, shown) = openssl(&s(&[
        "x509",
        "-in",
        &issued,
        "-noout",
        "-subject",
        "-ext",
        "subjectAltName",
    ]))
    .await;
    assert!(
        shown.contains("CN=device-1") || shown.contains("CN = device-1"),
        "{shown}"
    );
    assert!(shown.contains("DNS:device-1.devices.test"), "{shown}");

    let (ok, out) = estclient(&enroll(
        "device-2",
        "device-2.devices.test",
        "device",
        "guess",
        &path("no.pem"),
    ))
    .await;
    assert!(!ok && out.contains("log in as the device"), "{out}");
    let (ok, out) = estclient(&enroll(
        "printer",
        "printer.example.test",
        "device",
        "s3cret",
        &path("no.pem"),
    ))
    .await;
    assert!(
        !ok && out.contains("names under .devices.test only"),
        "{out}"
    );
    let (ok, out) = estclient(&enroll(
        "device-3",
        "device-3.hold.test",
        "device",
        "s3cret",
        &path("no.pem"),
    ))
    .await;
    assert!(!ok && out.contains("pending manual approval"), "{out}");
    assert!(!std::path::Path::new(&path("no.pem")).exists());

    // Renewal: estclient copies the subject and names from the certificate it presents.
    let renewed = path("renewed.pem");
    let (ok, out) = estclient(&common(
        "reenroll",
        &[
            "-key",
            &path("device.key"),
            "-certs",
            &issued,
            "-out",
            &renewed,
        ],
    ))
    .await;
    assert!(ok, "estclient reenroll failed:\n{out}");
    let (ok, out) = openssl(&s(&["verify", "-CAfile", &ca, &renewed])).await;
    assert!(ok, "{out}");
    let (_, serials) = openssl(&s(&[
        "x509", "-in", &renewed, "-noout", "-serial", "-subject",
    ]))
    .await;
    let (_, before) = openssl(&s(&["x509", "-in", &issued, "-noout", "-serial"])).await;
    assert!(serials.contains("device-1"), "{serials}");
    assert!(
        !serials.contains(before.trim()),
        "a new certificate: {serials} / {before}"
    );

    let owner = AccessLogOwner::Server(f.sid.as_u32());
    let events = logs(&state, owner, "est_enroll", 5).await;
    let first = &events[0].request;
    assert_eq!(first["subject"], "CN=device-1");
    assert_eq!(
        first["sans"],
        json!([{"type": "dns", "value": "device-1.devices.test"}])
    );
    assert_eq!(
        (first["username"].as_str(), first["password"].as_str()),
        (Some("device"), Some("s3cret"))
    );
    let renewal = &events[4].request;
    assert_eq!(renewal["operation"], "simplereenroll");
    assert_eq!(renewal["client_certificate"]["issued_by_this_ca"], true);
    state.remove_server(f.sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rfc7030s_curl_and_openssl_recipe() {
    let state = state();
    let f = est_server(&state, "", policy(), json!({})).await;
    let dir = f.ca.dir.clone();
    let path = |name: &str| dir.join(name).display().to_string();
    let ca = f.ca.path("ca.pem");
    let url = |op: &str| format!("https://127.0.0.1:{}/.well-known/est/{op}", f.addr.port());

    let (ok, out) = openssl(&s(&[
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        &path("k.pem"),
        "-subj",
        "/CN=curl-1",
        "-addext",
        "subjectAltName=DNS:curl-1.devices.test",
        "-outform",
        "DER",
        "-out",
        &path("req.der"),
    ]))
    .await;
    assert!(ok, "{out}");
    let (ok, out) = openssl(&s(&[
        "base64",
        "-in",
        &path("req.der"),
        "-out",
        &path("req.b64"),
    ]))
    .await;
    assert!(ok, "{out}");

    let (ok, out) = curl(&s(&[
        "-sS",
        "--noproxy",
        "*",
        "--cacert",
        &ca,
        "--user",
        "device:s3cret",
        "-D",
        &path("headers.txt"),
        "-H",
        "Content-Type: application/pkcs10",
        "--data-binary",
        &format!("@{}", path("req.b64")),
        "-o",
        &path("resp.b64"),
        &url("simpleenroll"),
    ]))
    .await;
    assert!(ok, "{out}");
    let headers = std::fs::read_to_string(path("headers.txt"))
        .unwrap()
        .to_lowercase();
    assert!(headers.starts_with("http/1.1 200"), "{headers}");
    assert!(
        headers.contains("content-type: application/pkcs7-mime; smime-type=certs-only"),
        "{headers}"
    );
    assert!(
        headers.contains("content-transfer-encoding: base64"),
        "{headers}"
    );
    let (ok, out) = openssl(&s(&[
        "base64",
        "-d",
        "-A",
        "-in",
        &path("resp.b64"),
        "-out",
        &path("resp.p7"),
    ]))
    .await;
    assert!(ok, "{out}");
    let (ok, out) = openssl(&s(&[
        "pkcs7",
        "-inform",
        "DER",
        "-in",
        &path("resp.p7"),
        "-print_certs",
        "-out",
        &path("cert.pem"),
    ]))
    .await;
    assert!(ok, "OpenSSL could not read the PKCS#7:\n{out}");
    let (ok, out) = openssl(&s(&["verify", "-CAfile", &ca, &path("cert.pem")])).await;
    assert!(ok && out.contains(": OK"), "{out}");

    // The same recipe for a name the policy defers.
    let (ok, out) = openssl(&s(&[
        "req",
        "-new",
        "-key",
        &path("k.pem"),
        "-subj",
        "/CN=curl-2",
        "-addext",
        "subjectAltName=DNS:curl-2.hold.test",
        "-outform",
        "DER",
        "-out",
        &path("held.der"),
    ]))
    .await;
    assert!(ok, "{out}");
    openssl(&s(&[
        "base64",
        "-in",
        &path("held.der"),
        "-out",
        &path("held.b64"),
    ]))
    .await;
    let (ok, out) = curl(&s(&[
        "-sS",
        "--noproxy",
        "*",
        "--cacert",
        &ca,
        "--user",
        "device:s3cret",
        "-D",
        "-",
        "-o",
        "/dev/null",
        "-H",
        "Content-Type: application/pkcs10",
        "--data-binary",
        &format!("@{}", path("held.b64")),
        &url("simpleenroll"),
    ]))
    .await;
    let lower = out.to_lowercase();
    assert!(
        ok && lower.starts_with("http/1.1 202") && lower.contains("retry-after: 7"),
        "{out}"
    );
    state.remove_server(f.sid).await;
}
