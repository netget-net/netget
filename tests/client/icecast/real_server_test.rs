//! NetGet's Icecast client against the real Icecast 2.4 (`icecast`, Xiph.org's C server),
//! failing rather than skipping when it is absent. Icecast runs from a configuration in a
//! temporary directory. The handler chains the client's verbs, each chosen from the event
//! before it: stream an MP3 (made by ffmpeg) as a source, set its title, read the status page,
//! listen. What the client did is then checked from Icecast's side: its status page
//! (read here over a plain socket) names the mount, the stream name and the title the handler
//! set, and ffprobe decodes the stream Icecast relays.
//!
//! `brew install icecast ffmpeg` / `apt-get install icecast2 ffmpeg` (Debian names the binary
//! `icecast2`; set NETGET_ICECAST to it).
use super::session_test::{client, event, log};
use serde_json::{json, Value};
use std::{process::Stdio, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn icecast_binary() -> std::path::PathBuf {
    std::env::var_os("NETGET_ICECAST")
        .map(Into::into)
        .or_else(|| crate::helpers::real_server::find_binary("icecast"))
        .unwrap_or_else(|| {
            panic!("Icecast is required: brew install icecast / apt-get install icecast2 (then NETGET_ICECAST=$(command -v icecast2))")
        })
}

/// Icecast's XSL pages (`status-json.xsl`) and admin pages: `share/icecast` (Homebrew) or
/// `share/icecast2` (Debian) beside the binary's `bin`.
fn share_dir(binary: &std::path::Path) -> std::path::PathBuf {
    let prefix = std::fs::canonicalize(binary)
        .ok()
        .and_then(|b| b.parent()?.parent().map(|p| p.to_path_buf()))
        .expect("icecast's install prefix");
    ["icecast", "icecast2"]
        .iter()
        .map(|name| prefix.join("share").join(name))
        .find(|dir| dir.join("web/status-json.xsl").is_file())
        .unwrap_or_else(|| {
            panic!(
                "no share/icecast*/web/status-json.xsl under {}",
                prefix.display()
            )
        })
}

async fn status(port: u16) -> Value {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    stream
        .write_all(b"GET /status-json.xsl HTTP/1.0\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or_default();
    serde_json::from_str(body).unwrap_or(Value::Null)
}

#[tokio::test]
async fn netget_streams_to_and_listens_on_icecast() {
    let binary = icecast_binary();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let share = share_dir(&binary);
    std::fs::create_dir_all(path.join("log")).unwrap();
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    std::fs::write(
        path.join("icecast.xml"),
        format!(
            "<icecast><limits><clients>20</clients><sources>4</sources><source-timeout>10</source-timeout><burst-size>0</burst-size></limits>\
<authentication><source-password>hackme</source-password><admin-user>admin</admin-user><admin-password>adminpw</admin-password></authentication>\
<hostname>127.0.0.1</hostname><listen-socket><port>{port}</port><bind-address>127.0.0.1</bind-address></listen-socket>\
<paths><logdir>{0}/log</logdir><pidfile>{0}/icecast.pid</pidfile><webroot>{1}/web</webroot><adminroot>{1}/admin</adminroot></paths>\
<logging><errorlog>error.log</errorlog><accesslog>access.log</accesslog><loglevel>3</loglevel></logging></icecast>",
            path.display(),
            share.display()
        ),
    )
    .unwrap();
    let mut server = tokio::process::Command::new(&binary)
        .arg("-c")
        .arg(path.join("icecast.xml"))
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(path.join("stderr.log")).unwrap())
        .kill_on_drop(true)
        .spawn()
        .expect("launch icecast");
    tokio::time::timeout(Duration::from_secs(20), async {
        while tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err()
        {
            assert!(
                server.try_wait().unwrap().is_none(),
                "icecast exited: {}",
                std::fs::read_to_string(path.join("stderr.log")).unwrap_or_default()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("icecast never listened");
    // Three seconds of MP3 from ffmpeg: the data the handler streams.
    let mp3 = path.join("tone.mp3");
    let made = tokio::process::Command::new("ffmpeg")
        .args([
            "-hide_banner",
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:duration=3",
        ])
        .args(["-c:a", "libmp3lame", "-b:a", "32k"])
        .arg(&mp3)
        .status()
        .await
        .expect("ffmpeg is required: brew install ffmpeg / apt-get install ffmpeg");
    assert!(made.success());
    let data = hex::encode(std::fs::read(&mp3).unwrap());
    let script = format!(
        r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
if t=='icecast_connected': a=[{{'type':'icecast_source','mount':'/netget.mp3','data':'{data}','encoding':'hex','name':'NetGet FM','genre':'Test','loop_secs':25,'bytes_per_sec':4000}}]
elif t=='icecast_source_started' and e['status']==200: a=[{{'type':'icecast_update_metadata','mount':'/netget.mp3','song':'NetGet - First Light'}}]
elif t=='icecast_admin_answered': a=[{{'type':'icecast_status'}}]
elif t=='icecast_status_read': a=[{{'type':'icecast_listen','mount':'/netget.mp3','max_bytes':30000,'max_secs':15}}]
else: a=[]
print(json.dumps({{'actions':a}}))"#
    );
    let (state, id) = client(
        format!("127.0.0.1:{port}"),
        vec![json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":script}})],
        Some(json!({"source_password": "hackme"})),
    )
    .await;
    let started = event(&state, id, "icecast_source_started").await;
    assert_eq!(started["status"], 200, "{started}");
    let admin = event(&state, id, "icecast_admin_answered").await;
    assert_eq!(admin["status"], 200, "{admin}");
    // Icecast's own account of the mount the client is feeding. Icecast updates its stats
    // asynchronously, so the title appears shortly after the update is acknowledged.
    let stats = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let stats = status(port).await;
            if stats["icestats"]["source"]["title"] == "NetGet - First Light" {
                return stats;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("Icecast never showed the title the handler set");
    println!("icecast status: {stats}");
    let source = &stats["icestats"]["source"];
    assert!(source["listenurl"]
        .as_str()
        .unwrap()
        .ends_with("/netget.mp3"));
    assert_eq!(source["server_name"], "NetGet FM");
    assert_eq!(source["genre"], "Test");
    assert_eq!(source["title"], "NetGet - First Light");
    // A third-party decoder reads what Icecast relays from the client.
    let probed = tokio::process::Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-show_entries",
            "stream=codec_name,sample_rate",
            "-of",
            "json",
        ])
        .arg(format!("http://127.0.0.1:{port}/netget.mp3"))
        .output()
        .await
        .expect("ffprobe is required: brew install ffmpeg / apt-get install ffmpeg");
    let probed: Value = serde_json::from_slice(&probed.stdout).unwrap_or(Value::Null);
    assert_eq!(probed["streams"][0]["codec_name"], "mp3", "{probed}");
    // The client's own listen, chained after its status read.
    let heard = event(&state, id, "icecast_listened").await;
    assert_eq!(heard["status"], 200, "{heard}");
    assert_eq!(heard["titles"], json!(["NetGet - First Light"]), "{heard}");
    assert!(heard["audio_bytes"].as_u64().unwrap() > 16000, "{heard}");
    // The client's status read is Icecast's own page. It is chained straight after the
    // metadata update, and Icecast fills a mount's stats in asynchronously, so under load the
    // read can predate the mount's entry: the mount is asserted from Icecast's side above, and
    // here only that whatever source the page lists is the client's.
    let read = event(&state, id, "icecast_status_read").await;
    assert_eq!(read["status"], 200, "{read}");
    assert!(
        read["icestats"]["server_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("Icecast 2.")),
        "{read}"
    );
    if let Some(url) = read["icestats"]["source"].get("listenurl") {
        assert!(
            url.as_str().is_some_and(|u| u.ends_with("/netget.mp3")),
            "{read}"
        );
    }
    let text = serde_json::to_string(&log(&state, id).await).unwrap();
    assert!(!text.contains("hackme"));
    let _ = server.kill().await;
}
