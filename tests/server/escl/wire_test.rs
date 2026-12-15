//! The eSCL scanner over hand-written HTTP: capabilities and status from Rust, a whole job
//! (settings, the handler's accept, a rendered PDF page, the end of the job), refusals before
//! and by the handler, both sides of the body, depth, element and page bounds, pages handed
//! over as files, and fail-closed answers when no handler answers.
use netget::cli::management::ServerForm;
use netget::llm::actions::protocol_trait::Server;
use netget::server::escl::{self, actions::EsclProtocol, pdf, xml};
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::sync::mpsc;

pub async fn start(handlers: Vec<Value>, params: Value) -> (AppState, ServerId, SocketAddr) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    state
        .set_llm_client(netget::llm::OllamaClient::new("http://127.0.0.1:1"))
        .await;
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let id = ServerForm {
        protocol: "escl".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        // Not empty: an event no handler matches goes to the (unreachable) model.
        instruction: Some("Be a flatbed scanner".into()),
        startup_params: Some(params),
        event_handlers: Some(handlers),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .expect("start the eSCL scanner");
    let addr = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
                break addr;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the scanner never bound a port");
    (state, id, SocketAddr::from(([127, 0, 0, 1], addr.port())))
}

pub fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// The events of one type the server raised, as their data, in arrival order.
pub async fn events(state: &AppState, id: ServerId, kind: &str) -> Vec<Value> {
    state
        .list_access_logs_for(Some(AccessLogOwner::Server(id.as_u32())), None)
        .await
        .into_iter()
        .rev()
        .filter(|entry| entry.event_type == kind)
        .map(|entry| entry.request)
        .collect()
}

fn accept_all() -> Value {
    json!({"event_pattern":"escl_scan_job","handler":{"type":"static","actions":[{"type":"escl_accept_job"}]}})
}

/// Page 1 is a text page, then there are no more.
fn one_page(text: &str) -> Value {
    json!({"event_pattern":"escl_next_document","handler":{"type":"script","language":"python","code":format!(
        "import json,sys\ne=json.load(sys.stdin)['event']\na={{'type':'escl_document','text':{text:?}}} if e['page']==1 else {{'type':'escl_no_more_pages'}}\nprint(json.dumps({{'actions':[a]}}))"
    )}})
}

pub fn settings(color: &str, format: &str, resolution: u64, extra: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<scan:ScanSettings xmlns:scan="{}" xmlns:pwg="{}"><pwg:Version>2.63</pwg:Version><scan:Intent>Document</scan:Intent><pwg:ScanRegions><pwg:ScanRegion><pwg:ContentRegionUnits>escl:ThreeHundredthsOfInches</pwg:ContentRegionUnits><pwg:XOffset>0</pwg:XOffset><pwg:YOffset>0</pwg:YOffset><pwg:Width>1275</pwg:Width><pwg:Height>1650</pwg:Height></pwg:ScanRegion></pwg:ScanRegions><pwg:InputSource>Platen</pwg:InputSource><scan:ColorMode>{color}</scan:ColorMode><scan:DocumentFormatExt>{format}</scan:DocumentFormatExt><scan:XResolution>{resolution}</scan:XResolution><scan:YResolution>{resolution}</scan:YResolution>{extra}</scan:ScanSettings>"#,
        xml::SCAN_NS,
        xml::PWG_NS
    )
}

async fn post(addr: SocketAddr, body: String) -> reqwest::Response {
    http()
        .post(format!("http://{addr}/eSCL/ScanJobs"))
        .header("Content-Type", "text/xml")
        .body(body)
        .send()
        .await
        .unwrap()
}

async fn get(addr: SocketAddr, path: &str) -> reqwest::Response {
    http()
        .get(format!("http://{addr}{path}"))
        .send()
        .await
        .unwrap()
}

/// The job path a 201's Location names.
fn job_path(response: &reqwest::Response) -> String {
    let location = response.headers()["location"].to_str().unwrap().to_string();
    let path = location
        .split_once("://")
        .map(|(_, rest)| rest[rest.find('/').unwrap()..].to_string())
        .unwrap_or(location);
    assert!(path.starts_with("/eSCL/ScanJobs/"), "{path}");
    path
}

async fn status(addr: SocketAddr) -> xml::Element {
    let r = get(addr, "/eSCL/ScannerStatus").await;
    assert_eq!(r.status(), 200);
    xml::parse(&r.bytes().await.unwrap(), 1 << 20).unwrap()
}

/// Every xref entry of a PDF points at its own `N 0 obj`, and startxref at the table.
fn assert_pdf(pdf: &[u8]) {
    let text = String::from_utf8_lossy(pdf);
    assert!(pdf.starts_with(b"%PDF-1.4\n"), "{text}");
    assert!(text.ends_with("%%EOF\n"), "{text}");
    let startxref: usize = text
        .rsplit("startxref\n")
        .next()
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert!(pdf[startxref..].starts_with(b"xref\n0 6\n"));
    let table = std::str::from_utf8(&pdf[startxref..]).unwrap();
    for (n, line) in table.lines().skip(3).take(5).enumerate() {
        assert_eq!(line.len(), 19, "a 20-byte entry with its newline: {line:?}");
        let offset: usize = line[..10].parse().unwrap();
        assert!(
            pdf[offset..].starts_with(format!("{} 0 obj\n", n + 1).as_bytes()),
            "object {} is where the table says",
            n + 1
        );
    }
}

#[tokio::test]
async fn capabilities_and_status_come_from_rust() {
    let (state, id, addr) = start(
        vec![],
        json!({"make_and_model": "Contoso ScanJet <4200>", "adf": true}),
    )
    .await;
    let r = get(addr, "/eSCL/ScannerCapabilities").await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "text/xml");
    let caps = xml::parse(&r.bytes().await.unwrap(), 1 << 20).unwrap();
    assert_eq!(caps.name, "ScannerCapabilities");
    assert_eq!(caps.text_at(&["Version"]).unwrap(), "2.63");
    assert_eq!(
        caps.text_at(&["MakeAndModel"]).unwrap(),
        "Contoso ScanJet <4200>",
        "escaped on the wire and read back"
    );
    let platen = caps.find_all(&["Platen", "PlatenInputCaps"]);
    assert_eq!(platen.len(), 1);
    assert_eq!(platen[0].text_at(&["MaxWidth"]).unwrap(), "2550");
    let profile = platen[0].find_all(&["SettingProfiles", "SettingProfile"]);
    let modes: Vec<String> = profile[0]
        .find_all(&["ColorModes", "ColorMode"])
        .iter()
        .map(|m| m.text.clone())
        .collect();
    assert_eq!(modes, ["BlackAndWhite1", "Grayscale8", "RGB24"]);
    let formats: Vec<String> = profile[0]
        .find_all(&["DocumentFormats", "DocumentFormatExt"])
        .iter()
        .map(|m| m.text.clone())
        .collect();
    assert!(formats.contains(&"application/pdf".to_string()));
    assert_eq!(
        profile[0]
            .find_all(&[
                "SupportedResolutions",
                "DiscreteResolutions",
                "DiscreteResolution"
            ])
            .len(),
        4
    );
    assert_eq!(
        caps.find_all(&["Adf", "AdfSimplexInputCaps"]).len(),
        1,
        "adf: true adds a feeder"
    );
    let s = status(addr).await;
    assert_eq!(s.text_at(&["State"]).unwrap(), "Idle");
    assert_eq!(s.text_at(&["AdfState"]).unwrap(), "ScannerAdfLoaded");
    assert!(s.find_all(&["Jobs", "JobInfo"]).is_empty());
    // Wrong method, unknown resources.
    let r = http()
        .post(format!("http://{addr}/eSCL/ScannerCapabilities"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 405);
    assert_eq!(r.headers()["allow"], "GET");
    assert_eq!(get(addr, "/eSCL/Nothing").await.status(), 404);
    assert_eq!(get(addr, "/ScannerCapabilities").await.status(), 404);
    assert_eq!(get(addr, "/eSCL/ScanJobs").await.status(), 405);
    // None of that consulted a handler.
    assert!(state
        .list_access_logs_for(Some(AccessLogOwner::Server(id.as_u32())), None)
        .await
        .is_empty());
}

#[tokio::test]
async fn a_job_runs_from_settings_to_its_last_page() {
    let (state, id, addr) = start(
        vec![
            accept_all(),
            one_page("INVOICE (1042)\nTotal \\ 128 EUR\ncafé"),
        ],
        json!({}),
    )
    .await;
    let r = post(addr, settings("Grayscale8", "application/pdf", 150, "")).await;
    assert_eq!(r.status(), 201);
    let location = r.headers()["location"].to_str().unwrap().to_string();
    assert!(
        location.starts_with(&format!("http://{addr}/eSCL/ScanJobs/")),
        "an absolute Location on the host the client asked: {location}"
    );
    let job = job_path(&r);
    let job_id = job.rsplit('/').next().unwrap().to_string();
    let asked = events(&state, id, "escl_scan_job").await;
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0]["job_id"], job_id);
    assert_eq!(asked[0]["color_mode"], "Grayscale8");
    assert_eq!(asked[0]["x_resolution"], 150);
    assert_eq!(asked[0]["input_source"], "Platen");
    assert_eq!(asked[0]["document_format"], "application/pdf");
    assert_eq!(
        asked[0]["region"],
        json!({"x_offset":0,"y_offset":0,"width":1275,"height":1650})
    );
    let s = status(addr).await;
    assert_eq!(s.text_at(&["State"]).unwrap(), "Processing");
    let jobs = s.find_all(&["Jobs", "JobInfo"]);
    assert_eq!(jobs[0].text_at(&["JobUuid"]).unwrap(), job_id);
    assert_eq!(jobs[0].text_at(&["JobState"]).unwrap(), "Processing");

    let r = get(addr, &format!("{job}/NextDocument")).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "application/pdf");
    let page = r.bytes().await.unwrap();
    assert_pdf(&page);
    let text = String::from_utf8_lossy(&page);
    assert!(
        text.contains("/MediaBox [0 0 306 396]"),
        "the page is the region's size in points: {text}"
    );
    assert_eq!(
        pdf::extract_text(&page, 4096),
        "INVOICE (1042)\nTotal \\ 128 EUR\ncaf?",
        "parentheses and backslash escaped, non-ASCII drawn as ?"
    );
    let asked = events(&state, id, "escl_next_document").await;
    assert_eq!(asked[0]["page"], 1);
    assert_eq!(asked[0]["job_id"], job_id);

    assert_eq!(
        get(addr, &format!("{job}/NextDocument")).await.status(),
        404
    );
    // The job is over: no further page is asked of the handler.
    assert_eq!(
        get(addr, &format!("{job}/NextDocument")).await.status(),
        404
    );
    assert_eq!(events(&state, id, "escl_next_document").await.len(), 2);
    let s = status(addr).await;
    assert_eq!(s.text_at(&["State"]).unwrap(), "Idle");
    let jobs = s.find_all(&["Jobs", "JobInfo"]);
    assert_eq!(jobs[0].text_at(&["JobState"]).unwrap(), "Completed");
    assert_eq!(jobs[0].text_at(&["ImagesCompleted"]).unwrap(), "1");

    let info = get(addr, &format!("{job}/ScanImageInfo")).await;
    assert_eq!(info.status(), 200);
    let info = xml::parse(&info.bytes().await.unwrap(), 1 << 20).unwrap();
    assert_eq!(info.text_at(&["ActualWidth"]).unwrap(), "637");

    let delete = http()
        .delete(format!("http://{addr}{job}"))
        .send()
        .await
        .unwrap();
    assert_eq!(delete.status(), 200);
    let unknown = http()
        .delete(format!("http://{addr}/eSCL/ScanJobs/no-such-job"))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status(), 404);
    assert_eq!(
        get(addr, "/eSCL/ScanJobs/no-such-job/NextDocument")
            .await
            .status(),
        404
    );
}

#[tokio::test]
async fn a_canceled_job_gives_no_more_pages() {
    let (state, id, addr) = start(vec![accept_all(), one_page("never")], json!({})).await;
    let r = post(addr, settings("RGB24", "application/pdf", 300, "")).await;
    let job = job_path(&r);
    let delete = http()
        .delete(format!("http://{addr}{job}"))
        .send()
        .await
        .unwrap();
    assert_eq!(delete.status(), 200);
    assert_eq!(
        get(addr, &format!("{job}/NextDocument")).await.status(),
        404
    );
    assert!(events(&state, id, "escl_next_document").await.is_empty());
    let s = status(addr).await;
    assert_eq!(
        s.find_all(&["Jobs", "JobInfo"])[0]
            .text_at(&["JobState"])
            .unwrap(),
        "Canceled"
    );
}

#[tokio::test]
async fn the_handler_refuses_jobs_in_escl_terms() {
    let policy = json!({"event_pattern":"escl_scan_job","handler":{"type":"script","language":"python","code":
        "import json,sys\ne=json.load(sys.stdin)['event']\nr={'BlackAndWhite1':'conflict','RGB24':'busy','Grayscale8':'invalid'}[e['color_mode']]\nprint(json.dumps({'actions':[{'type':'escl_reject_job','reason':r}]}))"}});
    let (_state, _id, addr) = start(vec![policy], json!({})).await;
    let r = post(addr, settings("BlackAndWhite1", "application/pdf", 300, "")).await;
    assert_eq!(r.status(), 409);
    let r = post(addr, settings("RGB24", "application/pdf", 300, "")).await;
    assert_eq!(r.status(), 503);
    assert!(r.headers().contains_key("retry-after"));
    let r = post(addr, settings("Grayscale8", "application/pdf", 300, "")).await;
    assert_eq!(r.status(), 400);
    assert!(status(addr).await.find_all(&["Jobs", "JobInfo"]).is_empty());
}

#[tokio::test]
async fn settings_outside_the_capabilities_are_refused_before_the_handler() {
    let (state, id, addr) = start(vec![accept_all()], json!({})).await;
    for body in [
        settings("Sepia", "application/pdf", 300, ""),
        settings("RGB24", "image/tiff", 300, ""),
        settings("RGB24", "application/pdf", 123, ""),
        settings("RGB24", "application/pdf", 300, "")
            .replace("<pwg:Width>1275</pwg:Width>", "<pwg:Width>2551</pwg:Width>"),
        settings("RGB24", "application/pdf", 300, "")
            .replace("<pwg:InputSource>Platen", "<pwg:InputSource>Feeder"),
        format!("<scan:ScannerStatus xmlns:scan=\"{}\"/>", xml::SCAN_NS),
        "<!DOCTYPE x [<!ENTITY a \"b\">]><ScanSettings/>".to_string(),
        "<ScanSettings><unclosed></ScanSettings>".to_string(),
    ] {
        let r = post(addr, body.clone()).await;
        assert_eq!(r.status(), 400, "{body}");
    }
    assert!(events(&state, id, "escl_scan_job").await.is_empty());
}

#[tokio::test]
async fn the_body_bound_holds_on_both_sides() {
    let (_state, _id, addr) = start(vec![accept_all()], json!({})).await;
    let base = settings("RGB24", "application/pdf", 300, "");
    let pad = escl::MAX_BODY_BYTES - base.len();
    let at_bound = base.replace(
        "</scan:ScanSettings>",
        &format!("{}</scan:ScanSettings>", " ".repeat(pad)),
    );
    assert_eq!(at_bound.len(), escl::MAX_BODY_BYTES);
    assert_eq!(post(addr, at_bound).await.status(), 201);
    let over = base.replace(
        "</scan:ScanSettings>",
        &format!("{}</scan:ScanSettings>", " ".repeat(pad + 1)),
    );
    assert_eq!(post(addr, over).await.status(), 413);
}

#[tokio::test]
async fn the_depth_and_element_bounds_hold_on_both_sides() {
    let (_state, _id, addr) = start(vec![accept_all()], json!({})).await;
    // ScanSettings is depth 1, so n nested <x> inside it reach depth n + 1.
    let nested = |levels: usize| format!("{}{}", "<x>".repeat(levels), "</x>".repeat(levels));
    let deepest = xml::MAX_DEPTH - 1;
    assert_eq!(
        post(
            addr,
            settings("RGB24", "application/pdf", 300, &nested(deepest))
        )
        .await
        .status(),
        201
    );
    assert_eq!(
        post(
            addr,
            settings("RGB24", "application/pdf", 300, &nested(deepest + 1))
        )
        .await
        .status(),
        400
    );
    // Count the elements the settings already hold, then fill up to the bound exactly.
    let base = settings("RGB24", "application/pdf", 300, "");
    let present = xml::parse(base.as_bytes(), escl::MAX_BODY_BYTES).unwrap();
    fn count(e: &xml::Element) -> usize {
        1 + e.children.iter().map(count).sum::<usize>()
    }
    let room = xml::MAX_ELEMENTS - count(&present);
    assert_eq!(
        post(
            addr,
            settings("RGB24", "application/pdf", 300, &"<y/>".repeat(room))
        )
        .await
        .status(),
        201
    );
    assert_eq!(
        post(
            addr,
            settings("RGB24", "application/pdf", 300, &"<y/>".repeat(room + 1))
        )
        .await
        .status(),
        400
    );
}

#[tokio::test]
async fn a_job_yields_at_most_max_pages() {
    let (state, id, addr) = start(
        vec![
            accept_all(),
            json!({"event_pattern":"escl_next_document","handler":{"type":"static","actions":[{"type":"escl_document","text":"another page"}]}}),
        ],
        json!({}),
    )
    .await;
    let job = job_path(&post(addr, settings("RGB24", "application/pdf", 300, "")).await);
    for page in 1..=escl::MAX_PAGES {
        let r = get(addr, &format!("{job}/NextDocument")).await;
        assert_eq!(r.status(), 200, "page {page} is within the bound");
    }
    assert_eq!(
        get(addr, &format!("{job}/NextDocument")).await.status(),
        404,
        "the page after the bound ends the job"
    );
    assert_eq!(
        events(&state, id, "escl_next_document").await.len() as u64,
        escl::MAX_PAGES,
        "the handler is not asked for a page past the bound"
    );
    let s = status(addr).await;
    let info = &s.find_all(&["Jobs", "JobInfo"])[0];
    assert_eq!(info.text_at(&["JobState"]).unwrap(), "Completed");
    assert_eq!(
        info.text_at(&["ImagesCompleted"]).unwrap(),
        escl::MAX_PAGES.to_string()
    );
}

#[tokio::test]
async fn pages_handed_over_as_files_and_a_text_page_in_an_image_job() {
    let policy = json!({"event_pattern":"escl_next_document","handler":{"type":"script","language":"python","code":
        "import json,sys\ne=json.load(sys.stdin)['event']\nf=e['document_format']\na={'type':'escl_document','data':'89504e470d0a1a0a','encoding':'hex','content_type':'image/png'} if f=='image/png' else {'type':'escl_document','text':'a photo'}\nprint(json.dumps({'actions':[a]}))"}});
    let (_state, _id, addr) = start(vec![accept_all(), policy], json!({})).await;
    let job = job_path(&post(addr, settings("RGB24", "image/png", 300, "")).await);
    let r = get(addr, &format!("{job}/NextDocument")).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "image/png");
    assert_eq!(
        r.bytes().await.unwrap().as_ref(),
        &[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]
    );
    // Text cannot become a JPEG: the page is refused and the job aborted, nothing fabricated.
    let job = job_path(&post(addr, settings("RGB24", "image/jpeg", 300, "")).await);
    let r = get(addr, &format!("{job}/NextDocument")).await;
    assert_eq!(r.status(), 500);
    assert_eq!(
        get(addr, &format!("{job}/NextDocument")).await.status(),
        404
    );
    let s = status(addr).await;
    let states: Vec<String> = s
        .find_all(&["Jobs", "JobInfo"])
        .iter()
        .map(|j| j.text_at(&["JobState"]).unwrap())
        .collect();
    assert!(states.contains(&"Aborted".to_string()), "{states:?}");
}

#[tokio::test]
async fn no_answer_fails_closed_without_a_job_or_a_page() {
    // No handler for the job: the unreachable model is asked and fails.
    let (_state, _id, addr) = start(vec![], json!({})).await;
    let r = post(addr, settings("RGB24", "application/pdf", 300, "")).await;
    assert_eq!(r.status(), 500);
    let body = r.text().await.unwrap();
    assert_eq!(
        body, "request could not be processed",
        "a category, not the error"
    );
    assert!(status(addr).await.find_all(&["Jobs", "JobInfo"]).is_empty());

    // A job the handler accepts, whose page nothing answers: 500 and the job is aborted.
    let (_state, _id, addr) = start(vec![accept_all()], json!({})).await;
    let job = job_path(&post(addr, settings("RGB24", "application/pdf", 300, "")).await);
    assert_eq!(
        get(addr, &format!("{job}/NextDocument")).await.status(),
        500
    );
    assert_eq!(
        get(addr, &format!("{job}/NextDocument")).await.status(),
        404
    );
}

#[tokio::test]
async fn startup_parameters_are_checked() {
    for params in [
        json!({"uuid": "not-a-uuid"}),
        json!({"job_timeout_secs": 5}),
        json!({"job_timeout_secs": escl::MAX_JOB_TIMEOUT_SECS + 1}),
        json!({"make_and_model": "two\nlines"}),
    ] {
        let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
        let (tx, _rx) = mpsc::unbounded_channel::<String>();
        let id = ServerForm {
            protocol: "escl".into(),
            port: Some(0),
            host: Some("127.0.0.1".into()),
            instruction: Some(String::new()),
            startup_params: Some(params.clone()),
            ..Default::default()
        }
        .create(&state, tx)
        .await;
        let bound = match id {
            Err(_) => false,
            Ok(id) => tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    match state.get_server(id).await {
                        Some(s) if s.local_addr.is_some() => break true,
                        Some(s) if format!("{:?}", s.status).contains("Error") => break false,
                        _ => tokio::time::sleep(Duration::from_millis(10)).await,
                    }
                }
            })
            .await
            .unwrap(),
        };
        assert!(!bound, "{params} must be refused");
    }
}

#[test]
fn action_bounds_hold_on_both_sides() {
    let p = EsclProtocol::new();
    let text = |n: usize| json!({"type":"escl_document","text":"a".repeat(n)});
    assert!(p.execute_action(text(escl::MAX_TEXT_BYTES)).is_ok());
    assert!(p.execute_action(text(escl::MAX_TEXT_BYTES + 1)).is_err());
    let data = |n: usize| json!({"type":"escl_document","data":"a".repeat(n),"encoding":"utf8","content_type":"application/pdf"});
    assert!(p.execute_action(data(escl::MAX_DOCUMENT_BYTES)).is_ok());
    assert!(p
        .execute_action(data(escl::MAX_DOCUMENT_BYTES + 1))
        .is_err());
    for bad in [
        json!({"type":"escl_document"}),
        json!({"type":"escl_document","text":"x","data":"00","encoding":"hex"}),
        json!({"type":"escl_document","data":"00"}),
        json!({"type":"escl_document","data":"0g","encoding":"hex"}),
        json!({"type":"escl_document","data":"00","encoding":"base64"}),
        json!({"type":"escl_document","data":"00","encoding":"hex","content_type":"text/html"}),
        json!({"type":"escl_reject_job","reason":"tired"}),
        json!({"type":"escl_print"}),
    ] {
        assert!(p.execute_action(bad.clone()).is_err(), "{bad}");
    }
}

#[test]
fn the_pdf_renderer_bounds_its_lines() {
    let many: String = (0..pdf::MAX_LINES + 5)
        .map(|i| format!("line {i}\n"))
        .collect();
    let page = pdf::render(&many, 612, 792);
    assert_pdf(&page);
    let text = pdf::extract_text(&page, 1 << 20);
    assert_eq!(text.lines().count(), pdf::MAX_LINES);
    let long = "x".repeat(pdf::LINE_CHARS + 1);
    assert_eq!(pdf::lines(&long).len(), 2);
}
