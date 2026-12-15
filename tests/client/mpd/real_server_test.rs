//! NetGet's MPD client against the real Music Player Daemon (`mpd`, C++, upstream 0.25),
//! failing rather than skipping when it is absent. mpd runs inside an owned temporary
//! directory with a null audio output. The handler chains four commands, each chosen from the
//! response before it; what they did is then read back from mpd's side with `mpc` and from
//! mpd's own playlist directory, so the evidence is the server's state, not the client's
//! report.
//!
//! `brew install mpd mpc` / `apt-get install mpd mpc`.
use super::session_test::{client, responses};
use serde_json::json;
use std::time::Duration;

fn mpd_binary() -> std::path::PathBuf {
    crate::helpers::real_server::find_binary("mpd").unwrap_or_else(|| {
        panic!("the Music Player Daemon is required: brew install mpd / apt-get install mpd")
    })
}

#[tokio::test]
async fn netget_drives_the_music_player_daemon() {
    let binary = mpd_binary();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    for sub in ["music", "playlists"] {
        std::fs::create_dir_all(path.join(sub)).unwrap();
    }
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    std::fs::write(
        path.join("mpd.conf"),
        format!(
            "music_directory \"{0}/music\"\nplaylist_directory \"{0}/playlists\"\ndb_file \"{0}/db\"\nstate_file \"{0}/state\"\nlog_file \"{0}/mpd.log\"\nbind_to_address \"127.0.0.1\"\nport \"{port}\"\nzeroconf_enabled \"no\"\npassword \"s3cret@read,add,control,admin\"\ndefault_permissions \"read\"\naudio_output {{\n type \"null\"\n name \"null\"\n}}\n",
            path.display()
        ),
    )
    .unwrap();
    let mut server = tokio::process::Command::new(&binary)
        .args(["--no-daemon", "--stderr"])
        .arg(path.join("mpd.conf"))
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(path.join("stderr.log")).unwrap())
        .kill_on_drop(true)
        .spawn()
        .expect("launch mpd");
    tokio::time::timeout(Duration::from_secs(20), async {
        while tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err()
        {
            assert!(
                server.try_wait().unwrap().is_none(),
                "mpd exited: {}",
                std::fs::read_to_string(path.join("stderr.log")).unwrap_or_default()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("mpd never listened");
    let handler = json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
if t=='mpd_connected': a=[{'type':'mpd_command','command':'status'}]
elif e['command']=='status' and 'error' not in e:
    rnd=[f['value'] for f in e['fields'] if f['key']=='random'][0]
    a=[{'type':'mpd_command','command':'random','argv':['0' if rnd=='1' else '1']}]
elif e['command']=='random': a=[{'type':'mpd_command','command':'crossfade','argv':[7]}]
elif e['command']=='crossfade': a=[{'type':'mpd_command','command':'save','argv':['netget list']}]
elif e['command']=='save': a=[{'type':'mpd_command','command':'play','argv':[99]}]
else: a=[{'type':'disconnect'}]
print(json.dumps({'actions':a}))"#}});
    let (state, id) = client(
        format!("127.0.0.1:{port}"),
        vec![handler],
        Some(json!({"password": "s3cret"})),
    )
    .await;
    let seen = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let seen = responses(&state, id).await;
            if seen.len() >= 5 {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the chain of five commands did not finish");
    println!("mpd answered: {seen:?}");
    assert!(seen[0]["fields"]
        .as_array()
        .unwrap()
        .contains(&json!({"key":"random","value":"0"})));
    // mpd's own refusal of a song position that does not exist, parsed from its ACK.
    assert_eq!(seen[4]["command"], "play");
    assert_eq!(seen[4]["error"]["code_name"], "arg");
    // What the model's commands did, read back from mpd with an independent client.
    let mpc = |args: &[&str]| {
        let mut command = std::process::Command::new("mpc");
        command
            .args(["--host", "s3cret@127.0.0.1", "--port", &port.to_string()])
            .args(args);
        let out = command.output().unwrap_or_else(|e| {
            panic!("mpc is required: brew install mpc / apt-get install mpc: {e}")
        });
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    let status = mpc(&["status"]);
    assert!(status.contains("random: on"), "{status}");
    assert_eq!(mpc(&["crossfade"]).trim(), "crossfade: 7");
    assert!(mpc(&["lsplaylists"]).contains("netget list"));
    assert!(path.join("playlists/netget list.m3u").exists());
    let _ = server.kill().await;
}
