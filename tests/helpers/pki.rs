//! Fixtures for the certificate-infrastructure suites (OCSP, TSA): servers and clients through
//! the shared forms, a throwaway CA with the certificates the peers need, peer processes and
//! access-log waits.
// Shared by the server and client test binaries; each uses a different subset.
#![allow(dead_code)]
use netget::{
    cli::management::{ClientForm, ServerForm},
    state::{app_state::AppState, AccessLogOwner, ClientId, ClientStatus, ServerId},
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SerialNumber,
};
use serde_json::Value;
use std::{net::SocketAddr, path::Path, time::Duration};
use tokio::sync::mpsc;

/// A state whose model endpoint refuses connections: only handlers can answer.
pub(crate) fn state() -> AppState {
    AppState::new_with_options(false, "http://127.0.0.1:1".into())
}

/// A state whose model is a mock (`tests/helpers/mock_ollama.rs`).
pub(crate) async fn mocked_state(mock: &super::mock_ollama::MockOllamaServer) -> AppState {
    let state = AppState::new_with_options(false, mock.base_url());
    state.set_ollama_model(Some("mock".into())).await;
    state
        .set_llm_client(netget::llm::OllamaClient::new(mock.base_url()))
        .await;
    state
}

pub(crate) async fn server_in(
    state: &AppState,
    protocol: &str,
    instruction: &str,
    handlers: Vec<Value>,
    params: Value,
) -> (ServerId, SocketAddr) {
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let id = ServerForm {
        protocol: protocol.into(),
        host: Some("127.0.0.1".into()),
        port: Some(0),
        instruction: Some(instruction.into()),
        event_handlers: Some(handlers),
        startup_params: Some(params),
        ..Default::default()
    }
    .create(state, tx)
    .await
    .unwrap();
    let addr = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
                break addr;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    (id, addr)
}

pub(crate) async fn client_in(
    state: &AppState,
    protocol: &str,
    remote: String,
    instruction: &str,
    handlers: Vec<Value>,
    params: Value,
) -> anyhow::Result<ClientId> {
    let (id, mut rx) =
        client_with_status(state, protocol, remote, instruction, handlers, params).await?;
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    Ok(id)
}

/// [`client_in`], keeping the client's status lines (what the dashboard and `netget.log` show)
/// for the test to wait on.
pub(crate) async fn client_with_status(
    state: &AppState,
    protocol: &str,
    remote: String,
    instruction: &str,
    handlers: Vec<Value>,
    params: Value,
) -> anyhow::Result<(ClientId, mpsc::UnboundedReceiver<String>)> {
    let (tx, rx) = mpsc::unbounded_channel::<String>();
    let llm = state
        .get_llm_client()
        .await
        .unwrap_or_else(|| netget::llm::OllamaClient::new("http://127.0.0.1:1"));
    let id = ClientForm {
        protocol: protocol.into(),
        remote_addr: Some(remote),
        instruction: Some(instruction.into()),
        event_handlers: Some(handlers),
        startup_params: Some(params),
        ..Default::default()
    }
    .create(state, llm, tx)
    .await?;
    tokio::time::timeout(Duration::from_secs(15), async {
        while !state.has_client_handle(id).await {
            if let Some(ClientStatus::Error(e)) = state.get_client(id).await.map(|c| c.status) {
                anyhow::bail!(e);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Ok(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("{protocol} client did not connect"))??;
    Ok((id, rx))
}

/// Wait for a status line containing `needle`.
pub(crate) async fn status_line(rx: &mut mpsc::UnboundedReceiver<String>, needle: &str) -> String {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match rx.recv().await {
                Some(line) if line.contains(needle) => break line,
                Some(_) => {}
                None => panic!("the status channel closed before {needle:?}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no status line containing {needle:?} within 30s"))
}

/// The first `count` access-log entries of one event type, oldest first.
pub(crate) async fn logs(
    state: &AppState,
    owner: AccessLogOwner,
    kind: &str,
    count: usize,
) -> Vec<netget::state::app_state::AccessLogEntry> {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let mut rows = state
                .list_access_logs_for(Some(owner), None)
                .await
                .into_iter()
                .filter(|e| e.event_type == kind)
                .collect::<Vec<_>>();
            if rows.len() >= count {
                rows.sort_by_key(|e| e.id);
                break rows;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {count} {kind} access-log entries"))
}

/// The path of a peer binary, or a failure naming how to install it: this evidence never skips.
pub(crate) fn peer(binary: &str, install: &str) -> String {
    super::real_server::find_binary(binary)
        .unwrap_or_else(|| {
            panic!("{binary} is required for this test and was not found on PATH. Install it: {install}. A real-peer test that skips would leave the rating resting on nothing.")
        })
        .display()
        .to_string()
}

/// Run a peer to completion; (success, stdout + stderr).
pub(crate) async fn run(program: &str, args: &[String], stdin: Option<Vec<u8>>) -> (bool, String) {
    run_command(tokio::process::Command::new(program), args, stdin).await
}

/// [`run`] for a command the test file itself names, so the peer is visible where the
/// evidence scans look for it (`scripts/beta_evidence_table.py`).
pub(crate) async fn run_command(
    mut command: tokio::process::Command,
    args: &[String],
    stdin: Option<Vec<u8>>,
) -> (bool, String) {
    use tokio::io::AsyncWriteExt;
    let program = format!("{:?}", command.as_std().get_program());
    let mut child = command
        .args(args)
        .stdin(if stdin.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run {program}: {e}"));
    if let Some(bytes) = stdin {
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(&bytes).await.unwrap();
        drop(pipe);
    }
    let out = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .unwrap_or_else(|_| panic!("{program} timed out"))
        .unwrap();
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

pub(crate) fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

/// What a certificate from [`Ca::signer`] is for.
pub(crate) enum Purpose {
    /// The OCSPSigning extended key usage (RFC 6960 §4.2.2.2).
    OcspSigning,
    /// The timeStamping extended key usage, critical (RFC 3161 §2.3).
    TimeStamping,
    /// No extended key usage at all.
    None,
}

/// A throwaway CA in a directory: `ca.pem`, and what [`Ca::leaf`] and [`Ca::signer`] add.
pub(crate) struct Ca {
    issuer: CertifiedIssuer<'static, KeyPair>,
    pub dir: std::path::PathBuf,
}

fn window(params: &mut CertificateParams) {
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::days(30);
}

impl Ca {
    pub fn new(dir: &Path, name: &str) -> Self {
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.distinguished_name.push(DnType::CommonName, name);
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        window(&mut ca);
        let issuer = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
        std::fs::write(dir.join("ca.pem"), issuer.pem()).unwrap();
        Self {
            issuer,
            dir: dir.to_owned(),
        }
    }

    pub fn path(&self, file: &str) -> String {
        self.dir.join(file).display().to_string()
    }

    /// The CA's own key as `ca.key` (PKCS#8), for a peer that signs as the CA.
    pub fn write_key(&self) -> String {
        std::fs::write(self.dir.join("ca.key"), self.issuer.key().serialize_pem()).unwrap();
        self.path("ca.key")
    }

    /// An end-entity certificate with this serial number, as `<name>.pem`.
    pub fn leaf(&self, name: &str, serial: &[u8]) -> String {
        let mut leaf = CertificateParams::new(vec![format!("{name}.example.test")]).unwrap();
        leaf.distinguished_name.push(DnType::CommonName, name);
        leaf.serial_number = Some(SerialNumber::from_slice(serial));
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        window(&mut leaf);
        let cert = leaf
            .signed_by(&KeyPair::generate().unwrap(), &self.issuer)
            .unwrap();
        std::fs::write(self.dir.join(format!("{name}.pem")), cert.pem()).unwrap();
        self.path(&format!("{name}.pem"))
    }

    /// A TLS certificate the CA issued, CN `name`, for localhost, 127.0.0.1 and ::1, with the
    /// serverAuth or clientAuth extended key usage: `<name>.pem` and `<name>.key` (PKCS#8).
    pub fn tls_pair(&self, name: &str, server: bool) -> (String, String) {
        let mut params =
            CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into(), "::1".into()])
                .unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![if server {
            ExtendedKeyUsagePurpose::ServerAuth
        } else {
            ExtendedKeyUsagePurpose::ClientAuth
        }];
        window(&mut params);
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        std::fs::write(self.dir.join(format!("{name}.pem")), cert.pem()).unwrap();
        std::fs::write(self.dir.join(format!("{name}.key")), key.serialize_pem()).unwrap();
        (
            self.path(&format!("{name}.pem")),
            self.path(&format!("{name}.key")),
        )
    }

    /// A certificate the CA issued for signing on its behalf, as `<name>.pem` (certificate,
    /// then the CA) and `<name>.key`.
    pub fn signer(&self, name: &str, purpose: Purpose) -> (String, String) {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        match purpose {
            Purpose::OcspSigning => {
                params.extended_key_usages = vec![ExtendedKeyUsagePurpose::OcspSigning]
            }
            Purpose::TimeStamping => params.custom_extensions.push(
                netget::utils::pki::critical_extended_key_usage(
                    netget::utils::pki::oid::KP_TIME_STAMPING,
                )
                .unwrap(),
            ),
            Purpose::None => {}
        }
        window(&mut params);
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        std::fs::write(
            self.dir.join(format!("{name}.pem")),
            format!("{}{}", cert.pem(), self.issuer.pem()),
        )
        .unwrap();
        std::fs::write(self.dir.join(format!("{name}.key")), key.serialize_pem()).unwrap();
        (
            self.path(&format!("{name}.pem")),
            self.path(&format!("{name}.key")),
        )
    }
}
