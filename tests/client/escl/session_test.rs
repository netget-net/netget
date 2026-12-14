//! The eSCL client against a hand-written scanner fixture, which records every request and
//! asserts what was sent: the ScanSettings, 503 retries, the Location kept to the scanner's own
//! origin, the page limit, a cancel, a refused job, injected actions and a target that is not a
//! scanner. Then the pair with NetGet's own eSCL server, which shows only that the two agree.
use netget::cli::management::{ClientForm, ServerForm};
use netget::server::escl::{pdf, xml};
use netget::state::client_handles::ClientSendOutcome;
use netget::state::{app_state::AppState, AccessLogOwner, ClientId, ClientStatus};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// One request the fixture received.
#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub body: String,
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

pub fn respond(
    status: u16,
    headers: &[(&'static str, &str)],
    body: impl Into<Vec<u8>>,
) -> Response {
    Response {
        status,
        headers: headers.iter().map(|(k, v)| (*k, v.to_string())).collect(),
        body: body.into(),
    }
}

type Responder = Arc<dyn Fn(&str, &str, usize) -> Response + Send + Sync>;

/// A scanner fixture on 127.0.0.1: one request per connection, answered by `responder` from
/// the method, the path and how many times that method and path were asked before.
pub async fn fixture(responder: Responder) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let head_end = loop {
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(i + 4);
                }
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            };
            let Some(head_end) = head_end else { continue };
            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
            let mut lines = head.lines();
            let mut first = lines.next().unwrap_or_default().split(' ');
            let method = first.next().unwrap_or_default().to_string();
            let path = first.next().unwrap_or_default().to_string();
            let length: usize = lines
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse().ok())
                .unwrap_or(0);
            while buf.len() < head_end + length {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let body = String::from_utf8_lossy(&buf[head_end..]).to_string();
            let nth = {
                let mut seen = log.lock().unwrap();
                let nth = seen
                    .iter()
                    .filter(|s| s.method == method && s.path == path)
                    .count();
                seen.push(Seen {
                    method: method.clone(),
                    path: path.clone(),
                    body,
                });
                nth
            };
            let r = responder(&method, &path, nth);
            let mut out = format!(
                "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                r.status,
                r.body.len()
            );
            for (k, v) in &r.headers {
                out.push_str(&format!("{k}: {v}\r\n"));
            }
            out.push_str("\r\n");
            let mut bytes = out.into_bytes();
            bytes.extend_from_slice(&r.body);
            let _ = stream.write_all(&bytes).await;
            let _ = stream.shutdown().await;
        }
    });
    (addr, seen)
}

/// A scanner unlike NetGet's: platen only, JPEG and PDF, 200 and 100 dpi, given in that order.
pub fn capabilities() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<scan:ScannerCapabilities xmlns:scan="{}" xmlns:pwg="{}"><pwg:Version>2.6</pwg:Version><pwg:MakeAndModel>Fixture Scanner 1</pwg:MakeAndModel><scan:Platen><scan:PlatenInputCaps><scan:MinWidth>1</scan:MinWidth><scan:MaxWidth>2480</scan:MaxWidth><scan:MinHeight>1</scan:MinHeight><scan:MaxHeight>3508</scan:MaxHeight><scan:SettingProfiles><scan:SettingProfile><scan:ColorModes><scan:ColorMode>RGB24</scan:ColorMode><scan:ColorMode>Grayscale8</scan:ColorMode></scan:ColorModes><scan:DocumentFormats><pwg:DocumentFormat>image/jpeg</pwg:DocumentFormat><pwg:DocumentFormat>application/pdf</pwg:DocumentFormat></scan:DocumentFormats><scan:SupportedResolutions><scan:DiscreteResolutions><scan:DiscreteResolution><scan:XResolution>200</scan:XResolution><scan:YResolution>200</scan:YResolution></scan:DiscreteResolution><scan:DiscreteResolution><scan:XResolution>100</scan:XResolution><scan:YResolution>100</scan:YResolution></scan:DiscreteResolution></scan:DiscreteResolutions></scan:SupportedResolutions></scan:SettingProfile></scan:SettingProfiles></scan:PlatenInputCaps></scan:Platen></scan:ScannerCapabilities>"#,
        xml::SCAN_NS,
        xml::PWG_NS
    )
}

pub async fn try_client(
    remote: String,
    handlers: Vec<Value>,
) -> Result<(AppState, ClientId), String> {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let id = ClientForm {
        protocol: "escl".into(),
        remote_addr: Some(remote),
        instruction: Some(String::new()),
        event_handlers: Some(handlers),
        ..Default::default()
    }
    .create(
        &state,
        netget::llm::OllamaClient::new("http://127.0.0.1:1"),
        tx,
    )
    .await
    .map_err(|e| format!("{e:#}"))?;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if state.has_client_handle(id).await {
                break Ok(());
            }
            if let Some(ClientStatus::Error(e)) = state.get_client(id).await.map(|c| c.status) {
                break Err(e);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| "the client never connected".to_string())??;
    Ok((state, id))
}

/// The events of one type the client raised, as their data, in arrival order, once there are
/// at least `count`.
pub async fn wait_events(state: &AppState, id: ClientId, kind: &str, count: usize) -> Vec<Value> {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let rows: Vec<Value> = state
                .list_access_logs_for(Some(AccessLogOwner::Client(id.as_u32())), None)
                .await
                .into_iter()
                .rev()
                .filter(|e| e.event_type == kind)
                .map(|e| e.request)
                .collect();
            if rows.len() >= count {
                break rows;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {count} {kind} events"))
}

fn handler(pattern: &str, actions: Value) -> Value {
    json!({"event_pattern": pattern, "handler": {"type": "static", "actions": actions}})
}

fn paths(seen: &Arc<Mutex<Vec<Seen>>>) -> Vec<String> {
    seen.lock()
        .unwrap()
        .iter()
        .map(|s| format!("{} {}", s.method, s.path))
        .collect()
}

#[tokio::test]
async fn a_scan_against_a_fixture_scanner() {
    let page_pdf = pdf::render("Hello scan", 612, 792);
    let pdf_for_fixture = page_pdf.clone();
    let (addr, seen) = fixture(Arc::new(move |method: &str, path: &str, nth: usize| match (method, path) {
        ("GET", "/eSCL/ScannerCapabilities") => respond(200, &[("Content-Type", "text/xml")], capabilities()),
        // A Location naming another host: the client must stay on the scanner it reached.
        ("POST", "/eSCL/ScanJobs") => respond(201, &[("Location", "http://scanner.invalid:9/eSCL/ScanJobs/job-1")], ""),
        ("GET", "/eSCL/ScanJobs/job-1/NextDocument") => match nth {
            0 => respond(503, &[("Retry-After", "0")], ""),
            1 => respond(200, &[("Content-Type", "application/pdf")], pdf_for_fixture.clone()),
            2 => respond(200, &[("Content-Type", "image/jpeg")], vec![0xff, 0xd8, 0xff, 0xd9]),
            _ => respond(404, &[], ""),
        },
        ("GET", "/eSCL/ScannerStatus") => respond(200, &[("Content-Type", "text/xml")], format!(
            "<scan:ScannerStatus xmlns:scan=\"{}\" xmlns:pwg=\"{}\"><pwg:State>Idle</pwg:State><scan:Jobs><scan:JobInfo><pwg:JobUri>/eSCL/ScanJobs/job-1</pwg:JobUri><pwg:JobUuid>job-1</pwg:JobUuid><pwg:ImagesCompleted>2</pwg:ImagesCompleted><pwg:JobState>Completed</pwg:JobState></scan:JobInfo></scan:Jobs></scan:ScannerStatus>",
            xml::SCAN_NS, xml::PWG_NS
        )),
        _ => respond(404, &[], ""),
    }))
    .await;
    let (state, id) = try_client(
        addr,
        vec![
            handler(
                "escl_connected",
                json!([{"type":"escl_scan","color_mode":"Grayscale8","x_resolution":300,"document_format":"application/pdf","region":{"x_offset":0,"y_offset":0,"width":1275,"height":1650}}]),
            ),
            handler("escl_job_finished", json!([{"type":"escl_get_status"}])),
            handler("*", json!([])),
        ],
    )
    .await
    .unwrap();
    let status = wait_events(&state, id, "escl_status", 1).await;
    assert_eq!(
        status[0],
        json!({"state":"Idle","jobs":[{"job_id":"job-1","state":"Completed","images_completed":2}]})
    );
    let connected = wait_events(&state, id, "escl_connected", 1).await;
    assert_eq!(connected[0]["make_and_model"], "Fixture Scanner 1");
    assert_eq!(connected[0]["input_sources"], json!(["Platen"]));
    assert_eq!(connected[0]["resolutions"], json!([100, 200]));
    assert_eq!(
        connected[0]["document_formats"],
        json!(["image/jpeg", "application/pdf"])
    );
    assert_eq!(connected[0]["max_width"], 2480);
    let pages = wait_events(&state, id, "escl_page", 2).await;
    assert_eq!(
        pages[0],
        json!({
            "job_id": "job-1", "page": 1, "content_type": "application/pdf",
            "size": page_pdf.len(), "sha256": hex::encode(Sha256::digest(&page_pdf)),
            "text": "Hello scan"
        })
    );
    assert_eq!(
        pages[1],
        json!({
            "job_id": "job-1", "page": 2, "content_type": "image/jpeg", "size": 4,
            "sha256": hex::encode(Sha256::digest([0xff, 0xd8, 0xff, 0xd9]))
        }),
        "an image page has no text and its bytes are not in the event"
    );
    let finished = wait_events(&state, id, "escl_job_finished", 1).await;
    assert_eq!(
        finished[0],
        json!({"job_id":"job-1","outcome":"completed","pages":2,"status":404})
    );
    assert_eq!(
        paths(&seen),
        [
            "GET /eSCL/ScannerCapabilities",
            "POST /eSCL/ScanJobs",
            "GET /eSCL/ScanJobs/job-1/NextDocument",
            "GET /eSCL/ScanJobs/job-1/NextDocument",
            "GET /eSCL/ScanJobs/job-1/NextDocument",
            "GET /eSCL/ScanJobs/job-1/NextDocument",
            "GET /eSCL/ScannerStatus",
        ],
        "a 503 asked again; every request on the fixture, none on the Location's host"
    );
    let body = seen.lock().unwrap()[1].body.clone();
    let settings = xml::parse(body.as_bytes(), 1 << 16).unwrap();
    assert_eq!(settings.name, "ScanSettings");
    assert_eq!(settings.text_at(&["ColorMode"]).unwrap(), "Grayscale8");
    assert_eq!(settings.text_at(&["XResolution"]).unwrap(), "300");
    assert_eq!(
        settings.text_at(&["DocumentFormatExt"]).unwrap(),
        "application/pdf"
    );
    assert_eq!(
        settings
            .text_at(&["ScanRegions", "ScanRegion", "Width"])
            .unwrap(),
        "1275"
    );
    assert_eq!(settings.text_at(&["InputSource"]).unwrap(), "Platen");
    state.remove_client(id).await;
}

#[tokio::test]
async fn page_limit_cancel_refusal_and_injected_actions() {
    let (addr, seen) = fixture(Arc::new(|method: &str, path: &str, nth: usize| {
        match (method, path) {
            ("GET", "/eSCL/ScannerCapabilities") => respond(200, &[], capabilities()),
            ("POST", "/eSCL/ScanJobs") if nth == 0 => {
                respond(201, &[("Location", "/eSCL/ScanJobs/j2")], "")
            }
            ("POST", "/eSCL/ScanJobs") => respond(503, &[("Retry-After", "30")], ""),
            ("GET", "/eSCL/ScanJobs/j2/NextDocument") => respond(
                200,
                &[("Content-Type", "application/pdf")],
                pdf::render("page", 612, 792),
            ),
            ("DELETE", "/eSCL/ScanJobs/j2") => respond(200, &[], ""),
            _ => respond(404, &[], ""),
        }
    }))
    .await;
    let (state, id) = try_client(
        addr,
        vec![
            handler(
                "escl_connected",
                json!([{"type":"escl_scan","max_pages":1}]),
            ),
            handler("*", json!([])),
        ],
    )
    .await
    .unwrap();
    let finished = wait_events(&state, id, "escl_job_finished", 1).await;
    assert_eq!(
        finished[0],
        json!({"job_id":"j2","outcome":"page_limit","pages":1,"status":200})
    );
    let send = |action: Value| {
        let state = state.clone();
        async move {
            state
                .send_to_client(id, action, Duration::from_secs(10))
                .await
                .unwrap()
        }
    };
    assert!(matches!(
        send(json!({"type":"escl_cancel","job_id":"j2"})).await,
        ClientSendOutcome::Executed { .. }
    ));
    let finished = wait_events(&state, id, "escl_job_finished", 2).await;
    assert_eq!(
        finished[1],
        json!({"job_id":"j2","outcome":"canceled","pages":0,"status":200})
    );
    send(json!({"type":"escl_scan"})).await;
    let finished = wait_events(&state, id, "escl_job_finished", 3).await;
    assert_eq!(
        finished[2],
        json!({"outcome":"rejected","pages":0,"status":503})
    );
    for bad in [
        json!({"type":"escl_cancel","job_id":"../x"}),
        json!({"type":"escl_scan","x_resolution":4801}),
        json!({"type":"escl_scan","max_pages":0}),
        json!({"type":"escl_scan","color_mode":"Sepia"}),
        json!({"type":"escl_print"}),
    ] {
        assert!(
            matches!(send(bad.clone()).await, ClientSendOutcome::Rejected { .. }),
            "{bad}"
        );
    }
    assert!(matches!(
        send(json!({"type":"disconnect"})).await,
        ClientSendOutcome::Disconnected
    ));
    assert_eq!(
        paths(&seen),
        [
            "GET /eSCL/ScannerCapabilities",
            "POST /eSCL/ScanJobs",
            "GET /eSCL/ScanJobs/j2/NextDocument",
            "DELETE /eSCL/ScanJobs/j2",
            "POST /eSCL/ScanJobs",
        ],
        "one page, then nothing more fetched; refused actions sent nothing"
    );
    state.remove_client(id).await;
}

#[tokio::test]
async fn a_target_that_is_not_a_scanner_is_refused() {
    for answer in [404u16, 200] {
        let (addr, seen) = fixture(Arc::new(move |_: &str, _: &str, _: usize| {
            respond(
                answer,
                &[("Content-Type", "text/html")],
                "<html><body>router</body></html>",
            )
        }))
        .await;
        let result = try_client(addr, vec![handler("*", json!([]))]).await;
        assert!(
            result.is_err(),
            "HTTP {answer} with a web page is no scanner"
        );
        assert_eq!(paths(&seen), ["GET /eSCL/ScannerCapabilities"]);
    }
}

/// NetGet's client against NetGet's own scanner: both ends share the XML module, so this
/// shows the pair works together and nothing more.
#[tokio::test]
async fn netget_pair_scans_one_page() {
    let server = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let sid = ServerForm {
        protocol: "escl".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some(String::new()),
        event_handlers: Some(vec![
            handler("escl_scan_job", json!([{"type":"escl_accept_job"}])),
            json!({"event_pattern":"escl_next_document","handler":{"type":"script","language":"python","code":
                "import json,sys\ne=json.load(sys.stdin)['event']\na={'type':'escl_document','text':'pair page'} if e['page']==1 else {'type':'escl_no_more_pages'}\nprint(json.dumps({'actions':[a]}))"}}),
        ]),
        ..Default::default()
    }
    .create(&server, tx)
    .await
    .unwrap();
    let port = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(a) = server.get_server(sid).await.and_then(|s| s.local_addr) {
                break a.port();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let (state, id) = try_client(
        format!("127.0.0.1:{port}"),
        vec![
            handler(
                "escl_connected",
                json!([{"type":"escl_scan","color_mode":"RGB24"}]),
            ),
            handler("*", json!([])),
        ],
    )
    .await
    .unwrap();
    let connected = wait_events(&state, id, "escl_connected", 1).await;
    assert_eq!(connected[0]["make_and_model"], "NetGet eSCL Scanner");
    let pages = wait_events(&state, id, "escl_page", 1).await;
    assert_eq!(pages[0]["text"], "pair page");
    let finished = wait_events(&state, id, "escl_job_finished", 1).await;
    assert_eq!(finished[0]["outcome"], "completed");
    assert_eq!(finished[0]["pages"], 1);
    state.remove_client(id).await;
    server.remove_server(sid).await;
}
