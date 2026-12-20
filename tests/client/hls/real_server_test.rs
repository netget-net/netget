//! NetGet's HLS client against streams two independent implementations wrote:
//!
//! - **ffmpeg**'s HLS muxer: a VOD stream with a master playlist naming two variants (H.264 +
//!   AAC at two sizes). NetGet reads the master playlist, plays the highest variant to its
//!   end, and the run is checked against what ffmpeg wrote, and against which files the
//!   server says were fetched.
//! - **GStreamer**'s `hlssink2`: a live stream whose playlist keeps three segments and slides
//!   while NetGet plays it (H.264 + MP3), so the reload path has to keep up without a gap.
//!
//! Python's `http.server` serves the ordinary VOD and live fixtures. Unprivileged nginx serves
//! an additional ffmpeg single-file VOD and records each Range header and response. Required
//! tools fail at startup when absent. One loopback mock model call selects VOD playback.
use crate::helpers::mock_builder::MockLlmBuilder;
use crate::helpers::mock_ollama::MockOllamaServer;
use crate::helpers::real_server::{InstallHint, RealServer};
use crate::helpers::E2EResult;
use netget::cli::management::ClientForm;
use netget::client::hls::{describe, parse_playlist, MAX_SEGMENT_BYTES};
use netget::state::app_state::{answered_by, AppState};
use netget::state::client_handles::ClientSendOutcome;
use netget::state::{AccessLogOwner, ClientId};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;
use tokio::sync::mpsc;

/// Read the playlist on connect; play a master playlist's highest variant.
const VOD_CHAIN: &str = r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
a=[]
if t=='hls_ready': a=[{'type':'hls_get_playlist'}]
elif t=='hls_playlist' and e.get('kind')=='master': a=[{'type':'hls_play','variant':'highest','max_segments':10}]
print(json.dumps({'actions':a}))"#;

/// Play five segments of the live stream on connect.
const LIVE_CHAIN: &str = r#"import json,sys
i=json.load(sys.stdin)
a=[{'type':'hls_play','max_segments':5}] if i['event_type_id']=='hls_ready' else []
print(json.dumps({'actions':a}))"#;

fn require(binary: &str, version_flag: &str, install: &str) {
    let ok = std::process::Command::new(binary)
        .arg(version_flag)
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "{binary} is required: {install}");
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Python's http.server over `dir`; its request log goes to `log`.
async fn serve(dir: &Path, log: &Path) -> (tokio::process::Child, u16) {
    let port = free_port();
    let log = std::fs::File::create(log).unwrap();
    let child = tokio::process::Command::new("python3")
        .args(["-m", "http.server", "--bind", "127.0.0.1"])
        .arg(port.to_string())
        .arg("--directory")
        .arg(dir)
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .kill_on_drop(true)
        .spawn()
        .expect("python3");
    tokio::time::timeout(Duration::from_secs(20), async {
        while tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("http.server never listened");
    (child, port)
}

async fn client(state: &AppState, url: String, chain: &str) -> ClientId {
    let (tx, _) = mpsc::unbounded_channel();
    ClientForm {
        protocol: "hls".into(),
        remote_addr: Some(url),
        instruction: Some("Play the stream".into()),
        event_handlers: Some(vec![
            json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":chain}}),
        ]),
        ..Default::default()
    }
    .create(state, netget::llm::OllamaClient::new("http://127.0.0.1:1"), tx)
    .await
    .expect("connect")
}

async fn wait_event(state: &AppState, id: ClientId, kind: &str, secs: u64) -> Value {
    tokio::time::timeout(Duration::from_secs(secs), async {
        loop {
            let hit = state
                .list_access_logs_for(Some(AccessLogOwner::Client(id.as_u32())), None)
                .await
                .iter()
                .map(|e| serde_json::to_value(e).unwrap())
                .find(|e| e["event_type"] == kind)
                .map(|e| e["request"].clone());
            if let Some(e) = hit {
                return e;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {kind} event"))
}

fn names(v: &Value) -> Vec<&str> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect()
}

#[test]
fn playlist_byte_range_uses_the_end_of_the_previous_range_on_the_same_resource() {
    let playlist = parse_playlist(
        "#EXTM3U\n#EXTINF:1,\n#EXT-X-BYTERANGE:40@100\nshared.ts\n\
         #EXTINF:1,\n#EXT-X-BYTERANGE:15\nshared.ts\n#EXTINF:1,\nwhole.ts\n",
    )
    .expect("explicit and implicit ranges");
    let reported = describe(&playlist);
    assert_eq!(
        reported["segments"][0]["byte_range"],
        json!({"offset": 100, "length": 40})
    );
    assert_eq!(
        reported["segments"][1]["byte_range"],
        json!({"offset": 140, "length": 15})
    );
    assert!(reported["segments"][2].get("byte_range").is_none());

    for broken in [
        "#EXTINF:1,\n#EXT-X-BYTERANGE:15\nshared.ts\n",
        "#EXTINF:1,\nshared.ts\n#EXTINF:1,\n#EXT-X-BYTERANGE:15\nshared.ts\n",
        "#EXTINF:1,\n#EXT-X-BYTERANGE:40@100\nshared.ts\n#EXTINF:1,\n#EXT-X-BYTERANGE:15\nother.ts\n",
    ] {
        assert!(parse_playlist(&format!("#EXTM3U\n{broken}")).is_err(), "{broken}");
    }
}

#[test]
fn playlist_byte_range_bounds_are_checked_before_fetching() {
    let segment = |range: &str| format!("#EXTM3U\n#EXTINF:1,\n#EXT-X-BYTERANGE:{range}\na.ts\n");
    let max = MAX_SEGMENT_BYTES as u64;
    let start = u64::MAX - max;
    let at_limit = parse_playlist(&segment(&format!("{max}@{start}"))).expect("exact limit");
    assert_eq!(
        describe(&at_limit)["segments"][0]["byte_range"],
        json!({"offset": start, "length": max})
    );
    for invalid in [
        "0@0".to_string(),
        format!("{}@0", max + 1),
        format!("{max}@{}", start + 1),
        "1@-1".to_string(),
    ] {
        assert!(parse_playlist(&segment(&invalid)).is_err(), "{invalid}");
    }
    for invalid in [
        "#EXT-X-BYTERANGE:1@0\n#EXT-X-BYTERANGE:1@2\n#EXTINF:1,\na.ts\n",
        "#EXTINF:1,\n#EXT-X-BYTERANGE:1@0\n#EXT-X-ENDLIST\n",
        "#EXT-X-BYTERANGE:1@0\n#EXT-X-STREAM-INF:BANDWIDTH=64\nvariant.m3u8\n",
        "#EXT-X-BYTERANGE:1@0\na.ts\n#EXTINF:1,\nb.ts\n",
    ] {
        assert!(
            parse_playlist(&format!("#EXTM3U\n{invalid}")).is_err(),
            "{invalid}"
        );
    }
}

#[tokio::test]
async fn content_range_accepts_case_and_zero_padding_and_checks_coordinates() -> E2EResult<()> {
    use axum::http::{header::CONTENT_RANGE, StatusCode};
    use axum::{routing::get, Router};

    let playlist = "#EXTM3U\n#EXTINF:1,\n#EXT-X-BYTERANGE:3@2\nvalid.ts\n\
                    #EXTINF:1,\n#EXT-X-BYTERANGE:3@2\nmismatch.ts\n#EXT-X-ENDLIST\n";
    let app = Router::new()
        .route("/index.m3u8", get(move || async move { playlist }))
        .route(
            "/valid.ts",
            get(|| async {
                (
                    StatusCode::PARTIAL_CONTENT,
                    [(CONTENT_RANGE, "ByTeS 002-004/010")],
                    "abc",
                )
            }),
        )
        .route(
            "/mismatch.ts",
            get(|| async {
                (
                    StatusCode::PARTIAL_CONTENT,
                    [(CONTENT_RANGE, "ByTeS 003-005/010")],
                    "def",
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let remote = listener.local_addr()?;
    let _peer = netget::utils::task_guard::AbortOnDrop(tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("HTTP range fixture");
    }));
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, _rx) = mpsc::unbounded_channel();
    let id = ClientForm {
        protocol: "hls".into(),
        remote_addr: Some(format!("http://{remote}/index.m3u8")),
        instruction: Some(String::new()),
        event_handlers: Some(vec![
            json!({"event_pattern": "hls_ready", "handler": {"type": "static", "actions": [{"type": "hls_play"}]}}),
            json!({"event_pattern": "*", "handler": {"type": "static", "actions": []}}),
        ]),
        ..Default::default()
    }
    .create(&state, netget::llm::OllamaClient::new("http://127.0.0.1:1"), tx)
    .await?;

    let played = wait_event(&state, id, "hls_played", 15).await;
    state.remove_client(id).await;
    assert_eq!(played["segments"], 1, "{played}");
    assert_eq!(played["bytes"], 3, "{played}");
    let failures = played["failed"].as_array().expect("segment failures");
    assert_eq!(failures.len(), 1, "{played}");
    assert_eq!(failures[0]["uri"], "mismatch.ts", "{played}");
    assert!(failures[0]["error"]
        .as_str()
        .is_some_and(|error| error.contains("does not match the requested byte range")));
    Ok(())
}

async fn range_server(media: &Path, max_ranges: u8) -> E2EResult<RealServer> {
    let conf = r#"worker_processes 1;
daemon off;
pid "{dir}/nginx.pid";
error_log stderr notice;
events { worker_connections 64; }
http {
    log_format netget '$request_uri|$http_range|$status|$body_bytes_sent|$sent_http_content_range';
    access_log "{dir}/access.log" netget;
    client_body_temp_path "{dir}/tmp_body";
    proxy_temp_path "{dir}/tmp_proxy";
    fastcgi_temp_path "{dir}/tmp_fastcgi";
    uwsgi_temp_path "{dir}/tmp_uwsgi";
    scgi_temp_path "{dir}/tmp_scgi";
    server {
        listen 127.0.0.1:{port};
        root "{dir}";
        max_ranges {ranges};
        absolute_redirect off;
        location = /index.m3u8 { return 302 /media/index.m3u8; }
        location = /play.m3u8 { return 302 /master/index.m3u8; }
        location = /master/variant.m3u8 { return 302 /media/index.m3u8; }
    }
}
"#
    .replace("{ranges}", &max_ranges.to_string());
    let server = RealServer::builder(
        "nginx",
        InstallHint {
            brew: "nginx",
            apt: "nginx",
        },
    )
    .config_file("nginx.conf", &conf)
    .args(["-p", "{dir}", "-c", "{dir}/nginx.conf"])
    .ready_when_log_matches("start worker processes")
    .start()
    .await?;
    let master_dir = server.dir().join("master");
    std::fs::create_dir(&master_dir)?;
    std::fs::write(
        master_dir.join("index.m3u8"),
        "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=100000\nvariant.m3u8\n",
    )?;
    let media_dir = server.dir().join("media");
    std::fs::create_dir(&media_dir)?;
    for file in ["index.m3u8", "single.ts"] {
        std::fs::copy(media.join(file), media_dir.join(file))?;
    }
    Ok(server)
}

async fn range_requests(server: &RealServer, count: usize) -> Vec<String> {
    let log = server.dir().join("access.log");
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let rows: Vec<_> = std::fs::read_to_string(&log)
                .unwrap_or_default()
                .lines()
                .filter(|line| line.starts_with("/media/single.ts|"))
                .map(str::to_owned)
                .collect();
            if rows.len() >= count {
                return rows;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("nginx did not report {count} requests: {}", server.log()))
}

#[tokio::test]
async fn netget_plays_ffmpeg_byte_ranges_against_nginx() -> E2EResult<()> {
    require(
        "ffmpeg",
        "-version",
        "apt install ffmpeg / brew install ffmpeg",
    );
    let media = tempfile::tempdir()?;
    let output = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::process::Command::new("ffmpeg")
            .current_dir(media.path())
            .args([
                "-nostdin",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "color=c=blue:size=64x64:rate=4",
            ])
            .args([
                "-t",
                "4",
                "-c:v",
                "libx264",
                "-threads",
                "1",
                "-g",
                "4",
                "-keyint_min",
                "4",
                "-sc_threshold",
                "0",
            ])
            .args([
                "-f",
                "hls",
                "-hls_time",
                "1",
                "-hls_playlist_type",
                "vod",
                "-hls_flags",
                "single_file",
                "-hls_segment_filename",
                "single.ts",
                "index.m3u8",
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    assert!(
        output.status.success(),
        "ffmpeg: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Derive expected offsets from ffmpeg's output independently of NetGet's parser.
    let playlist = std::fs::read_to_string(media.path().join("index.m3u8"))?;
    let ranges: Vec<(u64, u64)> = playlist
        .lines()
        .filter_map(|line| line.strip_prefix("#EXT-X-BYTERANGE:"))
        .map(|range| {
            let (length, offset) = range.split_once('@').expect("ffmpeg range with offset");
            (offset.parse().unwrap(), length.parse().unwrap())
        })
        .collect();
    assert_eq!(ranges.len(), 4, "{playlist}");
    let file_size = std::fs::metadata(media.path().join("single.ts"))?.len();
    let bytes: u64 = ranges.iter().map(|(_, length)| length).sum();
    assert_eq!(
        bytes, file_size,
        "the playlist accounts for the complete file"
    );
    assert!(ranges.iter().all(|(_, length)| *length < file_size));

    for max_ranges in [1, 0] {
        let server = range_server(media.path(), max_ranges).await?;
        let mut handlers = vec![
            json!({"event_pattern": "hls_ready", "handler": {"type": "static", "actions": [{"type": "hls_get_playlist"}]}}),
            json!({"event_pattern": "hls_played", "handler": {"type": "static", "actions": []}}),
        ];
        let mock = if max_ranges == 1 {
            Some(
                MockOllamaServer::start(
                    MockLlmBuilder::new()
                        .on_event("hls_playlist")
                        .and_event_data_contains("kind", "media")
                        .respond_with_actions_from_event(|event| {
                            let count = event["segment_count"]
                                .as_u64()
                                .expect("the model sees the playlist's segment count");
                            json!([{
                                "type": "hls_play",
                                "uri": format!("/play.m3u8?segments={count}"),
                                "max_segments": count
                            }])
                        })
                        .expect_calls(1)
                        .and()
                        .build(),
                )
                .await?,
            )
        } else {
            handlers.extend([
                json!({"event_pattern": "hls_playlist", "handler": {"type": "static", "actions": [{"type": "hls_play", "uri": "/play.m3u8"}]}}),
                json!({"event_pattern": "*", "handler": {"type": "static", "actions": []}}),
            ]);
            None
        };
        let llm_url = mock
            .as_ref()
            .map_or_else(|| "http://127.0.0.1:1".into(), MockOllamaServer::base_url);
        let state = AppState::new_with_options(false, llm_url.clone());
        if mock.is_some() {
            state.set_ollama_model(Some("fixture-model".into())).await;
        }
        let (tx, _rx) = mpsc::unbounded_channel();
        let id = ClientForm {
            protocol: "hls".into(),
            remote_addr: Some(format!("http://{}/index.m3u8", server.addr())),
            instruction: Some("Play as many byte ranges as the media playlist reports.".into()),
            event_handlers: Some(handlers),
            ..Default::default()
        }
        .create(&state, netget::llm::OllamaClient::new(&llm_url), tx)
        .await?;

        let playlist = wait_event(&state, id, "hls_playlist", 30).await;
        assert_eq!(playlist["status"], 200, "{playlist}");
        for (segment, (offset, length)) in
            playlist["segments"].as_array().unwrap().iter().zip(&ranges)
        {
            assert_eq!(
                segment["byte_range"],
                json!({"offset": offset, "length": length})
            );
        }
        let played = wait_event(&state, id, "hls_played", 30).await;
        state.remove_client(id).await;
        assert_eq!(
            played["media_playlist"],
            format!("http://{}/media/index.m3u8", server.addr()),
            "{played}"
        );
        let observed = range_requests(&server, ranges.len()).await;
        assert_eq!(observed.len(), ranges.len(), "{observed:#?}");

        if let Some(mock) = mock {
            let owner = AccessLogOwner::Client(id.as_u32());
            let log = state.list_access_logs_for(Some(owner), None).await;
            let decision = log
                .iter()
                .find(|entry| entry.event_type == "hls_playlist")
                .expect("playlist decision was logged");
            let play_uri = format!("/play.m3u8?segments={}", ranges.len());
            assert_eq!(decision.answered_by.as_deref(), Some(answered_by::MODEL));
            assert_eq!(
                decision.response,
                vec![json!({
                    "type": "hls_play", "uri": play_uri, "max_segments": ranges.len()
                })]
            );
            let nginx_log = std::fs::read_to_string(server.dir().join("access.log"))?;
            assert!(
                nginx_log
                    .lines()
                    .any(|row| row.starts_with(&format!("{play_uri}|-|302|"))),
                "nginx never saw the playlist selected by the model: {nginx_log}"
            );
            mock.wait_for_expectations(30).await;
            mock.verify_calls().await?;
            assert_eq!(
                mock.call_count().await,
                1,
                "only the playlist goes to the model"
            );

            assert_eq!(played["segments"], ranges.len(), "{played}");
            assert_eq!(played["bytes"], bytes, "{played}");
            assert_eq!(played["containers"], json!(["mpegts"]), "{played}");
            assert_eq!(played["codecs"], json!(["h264"]), "{played}");
            assert_eq!(played["failed"], json!([]), "{played}");
            for (row, &(offset, length)) in observed.iter().zip(&ranges) {
                let end = offset + length - 1;
                assert_eq!(row, &format!("/media/single.ts|bytes={offset}-{end}|206|{length}|bytes {offset}-{end}/{file_size}"));
            }
        } else {
            assert_eq!(played["segments"], 0, "{played}");
            assert_eq!(played["bytes"], 0, "{played}");
            let failures = played["failed"].as_array().expect("segment failures");
            assert_eq!(failures.len(), ranges.len(), "{played}");
            for ((row, &(offset, length)), failure) in observed.iter().zip(&ranges).zip(failures) {
                let end = offset + length - 1;
                assert!(
                    row.starts_with(&format!("/media/single.ts|bytes={offset}-{end}|200|")),
                    "{row}"
                );
                assert!(
                    failure["error"].as_str().is_some_and(
                        |error| error.contains("HTTP 200") && error.contains("expected 206")
                    ),
                    "{failure}"
                );
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn netget_plays_an_ffmpeg_vod_stream_with_variants() {
    require(
        "ffmpeg",
        "-version",
        "apt install ffmpeg / brew install ffmpeg",
    );
    let dir = tempfile::tempdir().unwrap();
    let media = dir.path().join("media");
    std::fs::create_dir(&media).unwrap();
    let out = tokio::process::Command::new("ffmpeg")
        .current_dir(&media)
        .args(["-nostdin", "-loglevel", "error"])
        .args(["-f", "lavfi", "-i", "testsrc=size=320x240:rate=25"])
        .args(["-f", "lavfi", "-i", "sine=frequency=1000:sample_rate=44100"])
        .args([
            "-t", "4", "-map", "0:v", "-map", "1:a", "-map", "0:v", "-map", "1:a",
        ])
        .args([
            "-c:v",
            "libx264",
            "-c:a",
            "aac",
            "-g",
            "25",
            "-keyint_min",
            "25",
        ])
        .args([
            "-b:v:0", "400k", "-s:v:0", "320x240", "-b:v:1", "150k", "-s:v:1", "160x120",
        ])
        .args(["-f", "hls", "-hls_time", "1", "-hls_playlist_type", "vod"])
        .args([
            "-master_pl_name",
            "master.m3u8",
            "-var_stream_map",
            "v:0,a:0 v:1,a:1",
        ])
        .args(["-hls_segment_filename", "v%v/seg%03d.ts", "v%v/index.m3u8"])
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = dir.path().join("http.log");
    let (_server, port) = serve(&media, &log).await;

    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let id = client(
        &state,
        format!("http://127.0.0.1:{port}/master.m3u8"),
        VOD_CHAIN,
    )
    .await;

    let master = wait_event(&state, id, "hls_playlist", 30).await;
    assert_eq!(master["status"], 200, "{master}");
    assert_eq!(master["kind"], "master", "{master}");
    let variants = master["variants"].as_array().unwrap();
    assert_eq!(variants.len(), 2, "{master}");
    assert_eq!(variants[0]["uri"], "v0/index.m3u8", "{master}");
    assert_eq!(variants[0]["resolution"], "320x240", "{master}");
    assert_eq!(variants[1]["resolution"], "160x120", "{master}");
    assert!(
        variants[0]["bandwidth"].as_u64() > variants[1]["bandwidth"].as_u64(),
        "{master}"
    );
    assert!(
        variants[0]["codecs"].as_str().unwrap().contains("avc1."),
        "{master}"
    );

    let played = wait_event(&state, id, "hls_played", 60).await;
    assert!(played.get("error").is_none(), "{played}");
    assert_eq!(
        played["variant"]["index"], 0,
        "the highest variant: {played}"
    );
    assert!(
        played["media_playlist"]
            .as_str()
            .unwrap()
            .ends_with("/v0/index.m3u8"),
        "{played}"
    );
    assert_eq!(played["segments"], 4, "{played}");
    assert_eq!(played["first_sequence"], 0, "{played}");
    assert_eq!(played["last_sequence"], 3, "{played}");
    assert_eq!(played["endlist"], true, "{played}");
    assert_eq!(played["gaps"], 0, "{played}");
    assert_eq!(
        played["reloads"], 0,
        "a VOD playlist is read once: {played}"
    );
    assert_eq!(played["failed"], json!([]), "{played}");
    assert_eq!(played["containers"], json!(["mpegts"]), "{played}");
    assert_eq!(names(&played["codecs"]), ["aac", "h264"], "{played}");
    assert_eq!(played["continuity_errors"], 0, "{played}");
    assert_eq!(played["playlist_duration"], 4.0, "{played}");
    let ms = played["duration_ms"].as_u64().unwrap();
    assert!(
        (3500..=4100).contains(&ms),
        "four one-second segments: {played}"
    );
    let bytes: u64 = std::fs::read_dir(media.join("v0"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "ts"))
        .map(|p| std::fs::metadata(p).unwrap().len())
        .sum();
    assert_eq!(played["bytes"], bytes, "every byte ffmpeg wrote: {played}");

    // What the server saw: the master playlist, the chosen variant's playlist and all four of
    // its segments, and nothing of the other variant.
    let served = std::fs::read_to_string(&log).unwrap();
    for path in [
        "/master.m3u8",
        "/v0/index.m3u8",
        "/v0/seg000.ts",
        "/v0/seg003.ts",
    ] {
        assert!(
            served.contains(&format!("GET {path} ")),
            "{path} never fetched:\n{served}"
        );
    }
    assert!(
        !served.contains("/v1/"),
        "the lower variant was fetched:\n{served}"
    );

    // One segment on request, resolved against the media playlist just played.
    let outcome = state
        .send_to_client(
            id,
            json!({"type": "hls_get_segment", "uri": "seg001.ts"}),
            Duration::from_secs(20),
        )
        .await
        .unwrap();
    let ClientSendOutcome::Executed { detail } = outcome else {
        panic!("{outcome:?}")
    };
    let segment: Value = serde_json::from_str(&detail).unwrap();
    assert!(
        segment["url"].as_str().unwrap().ends_with("/v0/seg001.ts"),
        "{segment}"
    );
    let size = std::fs::metadata(media.join("v0/seg001.ts")).unwrap().len();
    assert_eq!(segment["bytes"], size, "{segment}");
    assert_eq!(segment["ts_packets"], size / 188, "{segment}");
    assert_eq!(segment["sync_errors"], 0, "{segment}");
    let codecs: Vec<&str> = segment["streams"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["codec"].as_str().unwrap())
        .collect();
    assert_eq!(
        codecs,
        ["h264", "aac"],
        "ffmpeg's PIDs 0x100 and 0x101: {segment}"
    );

    // A URI on another origin is refused before anything is sent.
    let outcome = state
        .send_to_client(
            id,
            json!({"type": "hls_get_segment", "uri": "http://127.0.0.2:9/x.ts"}),
            Duration::from_secs(20),
        )
        .await
        .unwrap();
    let ClientSendOutcome::Executed { detail } = outcome else {
        panic!("{outcome:?}")
    };
    assert!(detail.contains("bound to"), "{detail}");
}

#[tokio::test]
async fn netget_follows_a_live_gstreamer_playlist_as_it_slides() {
    require(
        "gst-launch-1.0",
        "--version",
        "apt install gstreamer1.0-tools gstreamer1.0-plugins-good gstreamer1.0-plugins-bad gstreamer1.0-plugins-ugly",
    );
    let dir = tempfile::tempdir().unwrap();
    let media = dir.path().join("media");
    std::fs::create_dir(&media).unwrap();
    let gst_log = std::fs::File::create(dir.path().join("gst.log")).unwrap();
    // Live sources, one-second segments, a three-segment sliding playlist.
    let pipeline = format!(
        "videotestsrc is-live=true ! video/x-raw,width=320,height=240,framerate=25/1 \
         ! x264enc key-int-max=25 tune=zerolatency speed-preset=ultrafast ! h264parse ! hls.video \
         audiotestsrc is-live=true freq=1000 ! audio/x-raw,rate=44100 ! lamemp3enc ! mpegaudioparse ! hls.audio \
         hlssink2 name=hls target-duration=1 playlist-length=3 max-files=12 \
         location={dir}/seg%05d.ts playlist-location={dir}/index.m3u8",
        dir = media.display()
    );
    let _gst = tokio::process::Command::new("gst-launch-1.0")
        .arg("-q")
        .args(pipeline.split_whitespace())
        .stdout(gst_log.try_clone().unwrap())
        .stderr(gst_log)
        .kill_on_drop(true)
        .spawn()
        .expect("gst-launch-1.0");
    let playlist = media.join("index.m3u8");
    tokio::time::timeout(Duration::from_secs(30), async {
        while std::fs::read_to_string(&playlist)
            .unwrap_or_default()
            .matches("#EXTINF")
            .count()
            < 2
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "GStreamer never wrote a playlist:\n{}",
            std::fs::read_to_string(dir.path().join("gst.log")).unwrap_or_default()
        )
    });
    let log = dir.path().join("http.log");
    let (_server, port) = serve(&media, &log).await;

    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let id = client(
        &state,
        format!("http://127.0.0.1:{port}/index.m3u8"),
        LIVE_CHAIN,
    )
    .await;

    let played = wait_event(&state, id, "hls_played", 60).await;
    assert!(played.get("error").is_none(), "{played}");
    assert!(
        played.get("variant").is_none(),
        "a media playlist: {played}"
    );
    assert_eq!(played["segments"], 5, "{played}");
    assert_eq!(played["endlist"], false, "a live playlist: {played}");
    assert!(
        played["reloads"].as_u64().unwrap() >= 1,
        "five segments from a three-segment window need a reload: {played}"
    );
    let first = played["first_sequence"].as_u64().unwrap();
    assert_eq!(played["last_sequence"], first + 4, "{played}");
    assert_eq!(
        played["gaps"], 0,
        "no segment slid past unfetched: {played}"
    );
    assert_eq!(played["failed"], json!([]), "{played}");
    assert_eq!(played["containers"], json!(["mpegts"]), "{played}");
    assert_eq!(names(&played["codecs"]), ["h264", "mp3"], "{played}");
    assert_eq!(played["continuity_errors"], 0, "{played}");
    let ms = played["duration_ms"].as_u64().unwrap();
    assert!(
        (4000..=5600).contains(&ms),
        "five one-second segments: {played}"
    );

    // The server saw five consecutive segments requested.
    let served = std::fs::read_to_string(&log).unwrap();
    for seq in first..first + 5 {
        let path = format!("GET /seg{seq:05}.ts ");
        assert!(served.contains(&path), "{path} never fetched:\n{served}");
    }
}
