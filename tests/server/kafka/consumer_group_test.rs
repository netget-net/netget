//! Consumer groups against three independent clients: **kcat** (librdkafka, C), Apache Kafka's
//! own **Java client** (kafka-clients 3.9.1) and **franz-go** (Go, written from the protocol
//! spec). None of them shares code with the `kafka-protocol` crate this broker frames with.
//!
//! Each client runs as a group member twice, in the same group, as two separate processes:
//!
//! ```text
//!   run 1  FindCoordinator -> JoinGroup (MEMBER_ID_REQUIRED, then again) -> SyncGroup
//!          -> OffsetFetch (nothing committed) -> ListOffsets (earliest) -> Fetch offset 0
//!          -> OffsetCommit 1 -> [Java, franz-go: OffsetFetch reads it back] -> LeaveGroup
//!   run 2  ... -> OffsetFetch (1) -> Fetch offset 1
//! ```
//!
//! The broker stores nothing, so the handler below plays the offset store: a commit it is told
//! about goes in a JSON file, and an offset fetch answers from it. What the tests assert is the
//! clients' own reports, on top of what the broker decoded:
//!
//! - **The commit was accepted and is the one that was sent.** The Java client's `commitSync`
//!   returned and its `committed()` read the offset (and the metadata string) back; franz-go
//!   printed the per-partition error code of the OffsetCommit response and read the offset
//!   back with its own OffsetFetch. librdkafka commits on close; the broker's
//!   `kafka_offset_commit_request` event carries the offset, the group, the member and the
//!   generation it was made in.
//! - **The commit is what the group resumes from.** The second process consumes offset 1, not
//!   offset 0: it asked the coordinator where the group was, was told the offset the first
//!   process committed, and fetched from there. A broker that acknowledged commits and lost
//!   them would make the second run print offset 0.
//!
//! **Heartbeat** has its own two tests, for kcat and the Java client: a member that has gone
//! quiet apart from Heartbeats still holds its group 9 s later with a 6 s session timeout, and
//! loses it once its process is killed. The handler pauses 0.3 s before answering a fetch with nothing,
//! because the broker does not hold an empty fetch for `max_wait_ms` and a member at the end
//! of the topic would otherwise ask again at once.
//!
//! Every peer is required: `kcat` on `PATH` and `NETGET_KAFKA_PEERS` for the Java client and
//! franz-go (`tests/server/kafka/install_peers.py`). Nothing skips.

use std::process::Stdio;
use std::time::Duration;

use netget::server::kafka::kafka_protocol::messages::join_group_request::JoinGroupRequestProtocol;
use netget::server::kafka::kafka_protocol::messages::{
    ApiKey, JoinGroupRequest, JoinGroupResponse,
};
use netget::server::kafka::kafka_protocol::protocol::StrBytes;
use netget::state::app_state::AppState;
use netget::state::ServerId;
use serde_json::{json, Value};

use super::support::{asked, broker_with_status, script, Conn, StatusLines};

const TOPIC: &str = "orders";
/// Records 0..RECORDS exist; the log end offset is RECORDS.
const RECORDS: i64 = 5;

/// One handler for every event, with the committed offsets kept in `state_file`.
fn handler(state_file: &std::path::Path) -> Value {
    let code = format!(
        r#"import json,sys,os,time
S={state:?}
R={records}
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
def load():
  try:
    with open(S) as f: return json.load(f)
  except Exception: return {{}}
def key(g,t,p): return '%s|%s|%d' % (g,t,p)
a=[]
if t=='kafka_metadata_request':
  a=[{{'type':'metadata_response','topics':[{{'name':n,'partitions':[{{'partition':0}}]}} for n in (e['requested_topics'] or ['{topic}'])]}}]
elif t=='kafka_join_group_request':
  a=[{{'type':'join_group_response'}}]
elif t=='kafka_offset_commit_request':
  st=load(); st[key(e['group_id'],e['topic'],e['partition'])]={{'offset':e['offset'],'metadata':e.get('metadata') or ''}}
  with open(S+'.tmp','w') as f: json.dump(st,f)
  os.replace(S+'.tmp',S)
  a=[{{'type':'offset_commit_response','topic':e['topic'],'partition':e['partition'],'error_code':0}}]
elif t=='kafka_offset_fetch_request':
  st=load(); offs=[]
  for p in e['partitions']:
    k=key(e['group_id'],p['topic'],p['partition'])
    if k in st: offs.append({{'topic':p['topic'],'partition':p['partition'],'offset':st[k]['offset'],'metadata':st[k]['metadata']}})
  a=[{{'type':'offset_fetch_response','offsets':offs}}]
elif t=='kafka_list_offsets_request':
  a=[{{'type':'list_offsets_response','topic':e['topic'],'partition':e['partition'],'offset':0 if e['position']=='earliest' else R}}]
elif t=='kafka_fetch_request':
  o=e['fetch_offset']
  recs=[{{'offset':o,'key':'k%d' % o,'value':'record at offset %d' % o}}] if 0<=o<R else []
  if not recs: time.sleep(0.3)
  a=[{{'type':'fetch_response','topic':e['topic'],'partition':e['partition'],'records':recs}}]
print(json.dumps({{'actions':a}}))"#,
        state = state_file.display().to_string(),
        records = RECORDS,
        topic = TOPIC,
    );
    script(&code)
}

async fn group_broker() -> (AppState, ServerId, u16, tempfile::TempDir, StatusLines) {
    let dir = tempfile::tempdir().expect("temp dir for the offset store");
    let (state, id, port, status) =
        broker_with_status(vec![handler(&dir.path().join("offsets.json"))], json!({})).await;
    (state, id, port, dir, status)
}

fn peers() -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var("NETGET_KAFKA_PEERS").expect(
        "NETGET_KAFKA_PEERS is required: run python3 tests/server/kafka/install_peers.py <dir> \
         and export what it prints. Skipping would leave Kafka's consumer-group rating resting \
         on nothing.",
    ))
}

async fn run(mut command: tokio::process::Command, what: &str) -> String {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(120), command.output())
        .await
        .unwrap_or_else(|_| panic!("{what} did not finish within 120s"))
        .unwrap_or_else(|e| {
            panic!(
                "{what} could not run ({e}). The consumer-group evidence needs it; install it \
                 rather than skipping"
            )
        });
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    println!("[{what}] status={} stdout:\n{stdout}", out.status);
    if !stderr.trim().is_empty() {
        println!("[{what}] stderr:\n{stderr}");
    }
    assert!(
        out.status.success(),
        "{what} failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    stdout
}

/// The commits the broker decoded for `group`, oldest first.
async fn commits(state: &AppState, id: ServerId, group: &str) -> Vec<Value> {
    asked(state, id, "kafka_offset_commit_request")
        .await
        .into_iter()
        .filter(|c| c["group_id"] == group)
        .collect()
}

/// What every client's pair of runs must have left in the broker's events.
async fn assert_group_session(
    state: &AppState,
    id: ServerId,
    status: &StatusLines,
    group: &str,
    what: &str,
) {
    let joins: Vec<Value> = asked(state, id, "kafka_join_group_request")
        .await
        .into_iter()
        .filter(|j| j["group_id"] == group)
        .collect();
    assert!(
        joins.len() >= 2,
        "{what}: expected a JoinGroup from each run, got {joins:?}"
    );
    for j in &joins {
        assert_eq!(j["protocol_type"], "consumer", "{what}: {j}");
        assert_eq!(j["subscribed_topics"], json!([TOPIC]), "{what}: {j}");
    }
    assert_ne!(
        joins[0]["member_id"],
        joins[joins.len() - 1]["member_id"],
        "{what}: two processes joined as the same member"
    );

    let commits = commits(state, id, group).await;
    let first = commits
        .first()
        .unwrap_or_else(|| panic!("{what}: the broker decoded no OffsetCommit for {group}"));
    assert_eq!(first["topic"], TOPIC, "{what}: {first}");
    assert_eq!(first["partition"], 0, "{what}: {first}");
    assert_eq!(
        first["offset"], 1,
        "{what}: the first run consumed offset 0 and must commit 1: {first}"
    );
    assert!(
        first["generation_id"].as_i64().unwrap_or(-1) >= 1,
        "{what}: a group member's commit carries its generation: {first}"
    );
    assert!(
        joins.iter().any(|j| j["member_id"] == first["member_id"]),
        "{what}: the commit came from a member that never joined: {first}"
    );

    let fetches: Vec<Value> = asked(state, id, "kafka_offset_fetch_request")
        .await
        .into_iter()
        .filter(|f| f["group_id"] == group)
        .collect();
    assert!(
        fetches
            .iter()
            .any(|f| f["partitions"] == json!([{"topic": TOPIC, "partition": 0}])),
        "{what}: no OffsetFetch named {TOPIC}/0: {fetches:?}"
    );

    // With nothing committed, the first run resolves its start with ListOffsets.
    let list_offsets = asked(state, id, "kafka_list_offsets_request").await;
    assert!(
        list_offsets
            .iter()
            .any(|l| l["topic"] == TOPIC && l["partition"] == 0),
        "{what}: no ListOffsets for {TOPIC}/0: {list_offsets:?}"
    );

    // SyncGroup and LeaveGroup are answered by Rust and raise no event; the broker's status
    // lines say each run sent them. Two accepted syncs and two leaves, one per process.
    let lines = status.lock().unwrap().clone();
    let synced = lines
        .iter()
        .filter(|l| l.contains(&format!("Kafka SyncGroup '{group}'")) && l.ends_with("error 0"))
        .count();
    assert!(
        synced >= 2,
        "{what}: expected an accepted SyncGroup from each run: {lines:?}"
    );
    let left = lines
        .iter()
        .filter(|l| l.contains(&format!("Kafka LeaveGroup '{group}'")))
        .count();
    assert!(
        left >= 2,
        "{what}: expected a LeaveGroup from each run: {lines:?}"
    );
}

#[tokio::test]
async fn kcat_commits_on_close_and_the_next_member_resumes_from_it() {
    let (state, id, port, _dir, status) = group_broker().await;
    let group = "kcat-group";
    let kcat = |what: &'static str| {
        let mut c = tokio::process::Command::new("kcat");
        c.args([
            "-b",
            &format!("127.0.0.1:{port}"),
            "-G",
            group,
            "-c",
            "1",
            "-f",
            "CONSUMED offset=%o key=%k value=%s\n",
            "-X",
            "auto.offset.reset=earliest",
            "-X",
            "session.timeout.ms=10000",
            TOPIC,
        ]);
        (c, what)
    };
    let (cmd, what) = kcat("kcat run 1");
    let first = run(cmd, what).await;
    assert!(
        first.contains("CONSUMED offset=0 key=k0 value=record at offset 0"),
        "kcat's first group member must start at the earliest offset: {first}"
    );
    let (cmd, what) = kcat("kcat run 2");
    let second = run(cmd, what).await;
    assert!(
        second.contains("CONSUMED offset=1 key=k1 value=record at offset 1"),
        "kcat's second member must resume from the offset the first committed on close; \
         offset 0 again means the commit was lost: {second}"
    );
    assert_group_session(&state, id, &status, group, "kcat").await;
    state.remove_server(id).await;
}

#[tokio::test]
async fn apache_kafkas_java_client_commits_reads_back_and_resumes() {
    let (state, id, port, _dir, status) = group_broker().await;
    let group = "java-group";
    let dir = peers();
    let classpath = format!(
        "{}:{}",
        dir.join("kafka-clients-3.9.1.jar").display(),
        dir.join("slf4j-api-1.7.36.jar").display()
    );
    let java = |what: &'static str| {
        let mut c = tokio::process::Command::new("java");
        c.args([
            "-cp",
            &classpath,
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/server/kafka/peer/JavaPeer.java"
            ),
            &format!("127.0.0.1:{port}"),
            TOPIC,
            "group",
            group,
        ]);
        (c, what)
    };
    let (cmd, what) = java("Java run 1");
    let first = run(cmd, what).await;
    assert!(
        first.contains("CONSUMED offset=0 key=k0 value=record at offset 0"),
        "{first}"
    );
    assert!(first.contains("COMMITTED offset=1"), "{first}");
    assert!(
        first.contains("FETCHED_COMMITTED offset=1 metadata=java-commit"),
        "the Java client's committed() must read back the offset and metadata it committed: \
         {first}"
    );
    let (cmd, what) = java("Java run 2");
    let second = run(cmd, what).await;
    assert!(
        second.contains("CONSUMED offset=1 key=k1 value=record at offset 1"),
        "the second Java member must resume from the committed offset: {second}"
    );
    assert!(second.contains("FETCHED_COMMITTED offset=2"), "{second}");
    assert_group_session(&state, id, &status, group, "Java").await;
    let commits = commits(&state, id, group).await;
    assert_eq!(commits[0]["metadata"], "java-commit", "{commits:?}");
    state.remove_server(id).await;
}

#[tokio::test]
async fn franz_go_commits_reads_back_and_resumes() {
    let (state, id, port, _dir, status) = group_broker().await;
    let group = "franz-group";
    let franz = |what: &'static str| {
        let mut c = tokio::process::Command::new(peers().join("franz-peer"));
        c.args([&format!("127.0.0.1:{port}"), TOPIC, "group", group]);
        (c, what)
    };
    let (cmd, what) = franz("franz-go run 1");
    let first = run(cmd, what).await;
    assert!(
        first.contains("CONSUMED offset=0 key=k0 value=record at offset 0"),
        "{first}"
    );
    assert!(
        first.contains(&format!(
            "COMMIT_RESPONSE topic={TOPIC} partition=0 error_code=0"
        )),
        "franz-go must report the OffsetCommit accepted: {first}"
    );
    assert!(
        first.contains("FETCHED_COMMITTED offset=1 error_code=0"),
        "franz-go's OffsetFetch must read back the offset it committed: {first}"
    );
    let (cmd, what) = franz("franz-go run 2");
    let second = run(cmd, what).await;
    assert!(
        second.contains("CONSUMED offset=1 key=k1 value=record at offset 1"),
        "the second franz-go member must resume from the committed offset: {second}"
    );
    assert_group_session(&state, id, &status, group, "franz-go").await;
    state.remove_server(id).await;
}

/// The session timeout the lingering members ask for: the broker's minimum.
const LINGER_SESSION_MS: u64 = 6_000;

/// JoinGroup v3 from a newcomer with no member id: 81 while the group has a live member, 0
/// once it has none (the handler admits everyone).
async fn newcomer_join_code(port: u16, group: &str) -> i16 {
    let request = JoinGroupRequest::default()
        .with_group_id(StrBytes::from_string(group.to_string()).into())
        .with_session_timeout_ms(LINGER_SESSION_MS as i32)
        .with_rebalance_timeout_ms(30_000)
        .with_member_id(StrBytes::from_static_str(""))
        .with_protocol_type(StrBytes::from_static_str("consumer"))
        .with_protocols(vec![
            JoinGroupRequestProtocol::default().with_name(StrBytes::from_static_str("range"))
        ]);
    let response: JoinGroupResponse = Conn::open(port)
        .await
        .call(ApiKey::JoinGroup, 3, &request)
        .await;
    response.error_code
}

/// Heartbeat is answered by Rust and raises no event, so what shows a client sends it is what
/// it is for. `member` joins with a 6 s session timeout and a 1 s heartbeat interval. Once it
/// has gone 2 s without an OffsetCommit or a SyncGroup (the other two things that refresh a
/// session), it must still hold its group 9 s later — a member the broker has not heard from
/// for 6 s is dropped (`group_bounds_test.rs`) — with no commit or SyncGroup in between, both
/// asserted. Then the process is killed, so no LeaveGroup is sent, and the group must be free
/// again once its session has run out.
async fn heartbeats_keep_the_member(
    mut member: tokio::process::Command,
    group: &str,
    what: &str,
    state: &AppState,
    id: ServerId,
    port: u16,
    status: &StatusLines,
) {
    member
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = member.spawn().unwrap_or_else(|e| {
        panic!(
            "{what} could not run ({e}). The Heartbeat evidence needs it; install it rather \
             than skipping"
        )
    });
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let joined = asked(state, id, "kafka_join_group_request")
                .await
                .iter()
                .any(|j| j["group_id"] == group);
            if joined {
                break;
            }
            assert!(
                child.try_wait().unwrap().is_none(),
                "{what} exited before joining {group}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what} did not join {group} within 60s"));

    // A commit refreshes the session too, as in Kafka's own coordinator, and kcat was seen
    // committing with enable.auto.commit=false alone. So wait until the member has been quiet
    // apart from Heartbeats for 2 s, and measure the session from there.
    let syncs = || {
        status
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains(&format!("Kafka SyncGroup '{group}'")))
            .count()
    };
    let mut quiet = (commits(state, id, group).await.len(), syncs());
    let mut since = tokio::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(60), async {
        while since.elapsed() < Duration::from_secs(2) {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let now = (commits(state, id, group).await.len(), syncs());
            if now != quiet {
                quiet = now;
                since = tokio::time::Instant::now();
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what} kept committing or rejoining for 60s"));
    println!(
        "[{what}] quiet after {} commit(s) and {} SyncGroup(s)",
        quiet.0, quiet.1
    );

    tokio::time::sleep(Duration::from_millis(LINGER_SESSION_MS + 3_000)).await;
    assert!(
        child.try_wait().unwrap().is_none(),
        "{what} exited while it was meant to stay in the group"
    );
    assert_eq!(
        newcomer_join_code(port, group).await,
        81,
        "{what}: 9s after its last commit or SyncGroup, with a 6s session timeout, the member \
         must still hold its group, which only its Heartbeats can have done"
    );
    assert_eq!(
        (commits(state, id, group).await.len(), syncs()),
        quiet,
        "{what} committed or synced again inside the window that was meant to hold only \
         Heartbeats"
    );

    child.kill().await.expect("kill the lingering member");
    tokio::time::sleep(Duration::from_millis(LINGER_SESSION_MS + 1_500)).await;
    assert_eq!(
        newcomer_join_code(port, group).await,
        0,
        "{what}: once the process is gone its Heartbeats stop, and the group must be free \
         after the session timeout"
    );
}

#[tokio::test]
async fn kcats_heartbeats_keep_its_member_past_the_session_timeout() {
    let (state, id, port, _dir, status) = group_broker().await;
    let group = "kcat-linger";
    let mut kcat = tokio::process::Command::new("kcat");
    kcat.args([
        "-b",
        &format!("127.0.0.1:{port}"),
        "-G",
        group,
        "-X",
        "auto.offset.reset=earliest",
        "-X",
        "session.timeout.ms=6000",
        "-X",
        "heartbeat.interval.ms=1000",
        "-X",
        "enable.auto.commit=false",
        "-X",
        "enable.auto.offset.store=false",
        TOPIC,
    ]);
    heartbeats_keep_the_member(kcat, group, "kcat", &state, id, port, &status).await;
    state.remove_server(id).await;
}

#[tokio::test]
async fn the_java_clients_heartbeats_keep_its_member_past_the_session_timeout() {
    let (state, id, port, _dir, status) = group_broker().await;
    let group = "java-linger";
    let dir = peers();
    let mut java = tokio::process::Command::new("java");
    java.args([
        "-cp",
        &format!(
            "{}:{}",
            dir.join("kafka-clients-3.9.1.jar").display(),
            dir.join("slf4j-api-1.7.36.jar").display()
        ),
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/server/kafka/peer/JavaPeer.java"
        ),
        &format!("127.0.0.1:{port}"),
        TOPIC,
        "linger",
        group,
    ]);
    heartbeats_keep_the_member(java, group, "the Java client", &state, id, port, &status).await;
    state.remove_server(id).await;
}
