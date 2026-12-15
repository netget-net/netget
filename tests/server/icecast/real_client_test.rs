//! Real Icecast clients against NetGet's Icecast server, failing rather than skipping when
//! absent:
//!
//! | client | library | verbs |
//! |---|---|---|
//! | `ffmpeg` (source) | libavformat's `icecast://` protocol | PUT with `Expect: 100-continue`, Basic auth, `ice-*` headers, a live MP3 stream |
//! | `ffprobe` / `ffmpeg` (listener) | libavformat's HTTP protocol with `-icy 1` | GET with `Icy-MetaData: 1`, `icy-*` headers, ICY blocks stripped and parsed, the relayed MP3 decoded |
//! | `ezstream` (source) | libshout 2.4 | SOURCE: an unauthenticated probe answered 401, then Basic auth, a live Ogg stream |
//!
//! ffmpeg plays both roles of the first session, so the listener is not independent of that
//! source; ezstream is the independent source, and ffmpeg decoding what libshout sent is the
//! cross-check. `brew install ffmpeg ezstream` / `apt-get install ffmpeg ezstream`.
use super::wire_test::{basic, events, get, handlers, start};
use serde_json::{json, Value};
use std::{net::SocketAddr, process::Stdio, time::Duration};

async fn run(program: &str, args: &[String]) -> (bool, String, String) {
    let mut command = match program {
        "ffprobe" => tokio::process::Command::new("ffprobe"),
        _ => tokio::process::Command::new("ffmpeg"),
    };
    let out = tokio::time::timeout(
        Duration::from_secs(60),
        command.args(args).kill_on_drop(true).output(),
    )
    .await
    .unwrap_or_else(|_| panic!("{program} did not finish"))
    .unwrap_or_else(|e| {
        panic!("{program} is required (brew install ffmpeg / apt-get install ffmpeg): {e}")
    });
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

async fn wait_live(addr: SocketAddr, mount: &str) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let (_, body) = get(addr, "/status-json.xsl", "").await;
            let stats: Value = serde_json::from_slice(&body).unwrap();
            if stats["icestats"]["source"]["listenurl"]
                .as_str()
                .is_some_and(|u| u.ends_with(mount))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{mount} never went live"));
}

async fn probe(addr: SocketAddr, mount: &str) -> Value {
    let (ok, stdout, stderr) = run(
        "ffprobe",
        &[
            "-v".into(),
            "error".into(),
            "-icy".into(),
            "1".into(),
            "-show_entries".into(),
            "format_tags:stream=codec_name,sample_rate".into(),
            "-of".into(),
            "json".into(),
            format!("http://{addr}{mount}"),
        ],
    )
    .await;
    assert!(ok, "ffprobe failed: {stderr}");
    serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"))
}

/// Probe until ffprobe reports `title`. The first ICY block follows `METAINT` (16000) audio
/// bytes, two seconds into a 64 kbit/s stream, and ffprobe stops reading once it knows the
/// codec, so a probe of a mount that has just gone live can end before any block arrives.
async fn probe_titled(addr: SocketAddr, mount: &str, title: &str) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let probed = probe(addr, mount).await;
        if probed["format"]["tags"]["StreamTitle"] == title
            || tokio::time::Instant::now() > deadline
        {
            return probed;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn decode(addr: SocketAddr, mount: &str) {
    let (ok, _, stderr) = run(
        "ffmpeg",
        &[
            "-hide_banner".into(),
            "-v".into(),
            "error".into(),
            "-icy".into(),
            "1".into(),
            "-i".into(),
            format!("http://{addr}{mount}"),
            "-t".into(),
            "1".into(),
            "-f".into(),
            "null".into(),
            "-".into(),
        ],
    )
    .await;
    assert!(ok, "ffmpeg could not decode the relay: {stderr}");
    assert!(stderr.trim().is_empty(), "decode errors: {stderr}");
}

#[tokio::test]
async fn ffmpeg_streams_and_listens() {
    let (state, id, addr) = start(handlers(), json!({"source_password": "hackme"})).await;
    let mut source = tokio::process::Command::new("ffmpeg")
        .args([
            "-hide_banner",
            "-v",
            "error",
            "-re",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:duration=30",
        ])
        .args([
            "-c:a",
            "libmp3lame",
            "-b:a",
            "64k",
            "-content_type",
            "audio/mpeg",
        ])
        .args([
            "-ice_name",
            "NetGet Test",
            "-ice_genre",
            "Jazz",
            "-f",
            "mp3",
        ])
        .arg(format!("icecast://source:hackme@{addr}/live.mp3"))
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("ffmpeg is required (brew install ffmpeg / apt-get install ffmpeg)");
    wait_live(addr, "/live.mp3").await;
    let probed = probe_titled(addr, "/live.mp3", "Studio").await;
    println!("ffprobe read: {probed}");
    assert_eq!(probed["streams"][0]["codec_name"], "mp3");
    assert_eq!(probed["streams"][0]["sample_rate"], "44100");
    let tags = &probed["format"]["tags"];
    assert_eq!(tags["icy-name"], "NetGet Test");
    assert_eq!(tags["icy-genre"], "Jazz");
    assert_eq!(tags["StreamTitle"], "Studio");
    // A new title, then a listener that decodes the relay through the ICY blocks.
    let (head, _) = get(
        addr,
        "/admin/metadata?mode=updinfo&mount=/live.mp3&song=Second+Song",
        &basic("source", "hackme"),
    )
    .await;
    assert_eq!(head[0], "HTTP/1.0 200 OK");
    let probed = probe_titled(addr, "/live.mp3", "Second Song").await;
    assert_eq!(probed["format"]["tags"]["StreamTitle"], "Second Song");
    decode(addr, "/live.mp3").await;
    let _ = source.kill().await;
    let sources = events(&state, id, "icecast_source").await;
    assert_eq!(sources.len(), 1, "{sources:?}");
    assert_eq!(sources[0]["method"], "PUT");
    assert_eq!(sources[0]["ice"]["name"], "NetGet Test");
    assert!(sources[0]["user_agent"]
        .as_str()
        .unwrap()
        .starts_with("Lavf"));
    let listeners = events(&state, id, "icecast_listener").await;
    assert!(listeners.len() >= 3, "{listeners:?}");
    assert!(listeners
        .iter()
        .all(|l| l["live"] == true && l["icy_metadata"] == true));
}

#[tokio::test]
async fn ezstream_streams_through_libshout() {
    let (state, id, addr) = start(handlers(), json!({"source_password": "hackme"})).await;
    let dir = tempfile::tempdir().unwrap();
    let ogg = dir.path().join("tone.ogg");
    let (ok, _, stderr) = run(
        "ffmpeg",
        &[
            "-hide_banner".into(),
            "-v".into(),
            "error".into(),
            "-f".into(),
            "lavfi".into(),
            "-i".into(),
            "sine=frequency=660:duration=8".into(),
            "-c:a".into(),
            "libopus".into(),
            ogg.display().to_string(),
        ],
    )
    .await;
    assert!(ok, "{stderr}");
    let playlist = dir.path().join("playlist.txt");
    std::fs::write(&playlist, format!("{}\n", ogg.display())).unwrap();
    let config = dir.path().join("ezstream.xml");
    std::fs::write(
        &config,
        format!(
            "<ezstream><servers><server><protocol>HTTP</protocol><hostname>127.0.0.1</hostname><port>{}</port><password>hackme</password><tls>None</tls></server></servers><streams><stream><mountpoint>/ez.ogg</mountpoint><format>Ogg</format><stream_name>Ez Radio</stream_name></stream></streams><intakes><intake><type>playlist</type><filename>{}</filename><stream_once>Yes</stream_once></intake></intakes></ezstream>",
            addr.port(),
            playlist.display()
        ),
    )
    .unwrap();
    // ezstream refuses a configuration others can read, since it holds the password.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let source = tokio::process::Command::new("ezstream")
        .arg("-c")
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("ezstream is required (brew install ezstream / apt-get install ezstream)");
    wait_live(addr, "/ez.ogg").await;
    let probed = probe(addr, "/ez.ogg").await;
    println!("ffprobe read: {probed}");
    assert_eq!(probed["streams"][0]["codec_name"], "opus");
    assert_eq!(probed["format"]["tags"]["icy-name"], "Ez Radio");
    let out = tokio::time::timeout(Duration::from_secs(30), source.wait_with_output())
        .await
        .expect("ezstream did not finish its playlist")
        .unwrap();
    assert!(
        out.status.success(),
        "ezstream failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sources = events(&state, id, "icecast_source").await;
    assert_eq!(
        sources.len(),
        1,
        "the unauthenticated probe never reached the handler: {sources:?}"
    );
    assert_eq!(sources[0]["method"], "SOURCE");
    assert_eq!(sources[0]["content_type"], "application/ogg");
    assert!(sources[0]["user_agent"]
        .as_str()
        .unwrap()
        .starts_with("libshout"));
}
