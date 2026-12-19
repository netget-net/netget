//! FFmpeg's HLS demuxer follows a multivariant playlist and decodes the media segment.

use crate::server::helpers::E2EResult;
use netget::cli::management::ServerForm;
use netget::state::app_state::AppState;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{process::Command, sync::mpsc, time::timeout};

async fn tool_output(command: &mut Command) -> E2EResult<Vec<u8>> {
    let program = command
        .as_std()
        .get_program()
        .to_string_lossy()
        .into_owned();
    command.kill_on_drop(true);
    let output = timeout(Duration::from_secs(20), command.output())
        .await
        .map_err(|_| format!("{program} exceeded its 20-second deadline"))?
        .map_err(|err| format!("could not run {program} ({err}); install the ffmpeg package"))?;
    assert!(
        output.status.success(),
        "{program} exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output.stdout)
}

#[tokio::test]
async fn ffprobe_decodes_a_segment_from_an_hls_multivariant_playlist() -> E2EResult<()> {
    let segment = tool_output(Command::new("ffmpeg").args([
        "-v",
        "error",
        "-nostdin",
        "-f",
        "lavfi",
        "-i",
        "color=size=32x24:rate=4",
        "-frames:v",
        "4",
        "-c:v",
        "mpeg2video",
        "-f",
        "mpegts",
        "pipe:1",
    ]))
    .await?;

    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (status_tx, _status_rx) = mpsc::unbounded_channel();
    let server = ServerForm {
        protocol: "hls".into(),
        host: Some("127.0.0.1".into()),
        port: Some(0),
        instruction: Some(String::new()),
        event_handlers: Some(vec![
            json!({
                "event_pattern": "hls_playlist_request",
                "match": {"path": "/master.m3u8"},
                "handler": {"type": "static", "actions": [{
                    "type": "hls_playlist_response",
                    "playlist": "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=128000\nmedia/stream.m3u8\n"
                }]}
            }),
            json!({
                "event_pattern": "hls_playlist_request",
                "match": {"path": "/media/stream.m3u8"},
                "handler": {"type": "static", "actions": [{
                    "type": "hls_playlist_response",
                    "target_duration": 1,
                    "segments": [{"uri": "clip.ts", "duration": 1.0}],
                    "ended": true
                }]}
            }),
            json!({
                "event_pattern": "hls_segment_request",
                "match": {"path": "/media/clip.ts"},
                "handler": {"type": "static", "actions": [{
                    "type": "hls_segment_response",
                    "encoding": "hex",
                    "data": hex::encode(segment)
                }]}
            }),
        ]),
        ..Default::default()
    }
    .create(&state, status_tx)
    .await?;
    let address = state
        .get_server(server)
        .await
        .and_then(|instance| instance.local_addr)
        .expect("HLS server has a bound address after startup");
    let url = format!("http://{address}/master.m3u8");

    let output = tool_output(
        Command::new("ffprobe")
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1")
            .args([
                "-v",
                "error",
                "-protocol_whitelist",
                "http,tcp",
                "-count_frames",
                "-select_streams",
                "v:0",
                "-show_entries",
                "format=format_name:stream=codec_name,width,height,nb_read_frames",
                "-of",
                "json",
                &url,
            ]),
    )
    .await;
    state.remove_server(server).await;

    let probe: Value = serde_json::from_slice(&output?)?;
    assert_eq!(probe["format"]["format_name"], "hls", "{probe}");
    let stream = &probe["streams"][0];
    assert_eq!(stream["codec_name"], "mpeg2video", "{probe}");
    assert_eq!(stream["width"], 32, "{probe}");
    assert_eq!(stream["height"], 24, "{probe}");
    assert_eq!(stream["nb_read_frames"], "4", "{probe}");
    Ok(())
}
