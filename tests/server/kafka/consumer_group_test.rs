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
//! Every peer is required: `kcat` on `PATH` and `NETGET_KAFKA_PEERS` for the Java client and
//! franz-go (`tests/server/kafka/install_peers.py`). Nothing skips.

use std::process::Stdio;
use std::time::Duration;

use netget::state::app_state::AppState;
use netget::state::ServerId;
use serde_json::{json, Value};

use super::support::{asked, broker, script};

const TOPIC: &str = "orders";
/// Records 0..RECORDS exist; the log end offset is RECORDS.
const RECORDS: i64 = 5;

/// One handler for every event, with the committed offsets kept in `state_file`.
fn handler(state_file: &std::path::Path) -> Value {
    let code = format!(
        r#"import json,sys,os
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
  a=[{{'type':'fetch_response','topic':e['topic'],'partition':e['partition'],'records':recs}}]
print(json.dumps({{'actions':a}}))"#,
        state = state_file.display().to_string(),
        records = RECORDS,
        topic = TOPIC,
    );
    script(&code)
}

async fn group_broker() -> (AppState, ServerId, u16, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("temp dir for the offset store");
    let (state, id, port) =
        broker(vec![handler(&dir.path().join("offsets.json"))], json!({})).await;
    (state, id, port, dir)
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
async fn assert_group_session(state: &AppState, id: ServerId, group: &str, what: &str) {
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
}

#[tokio::test]
async fn kcat_commits_on_close_and_the_next_member_resumes_from_it() {
    let (state, id, port, _dir) = group_broker().await;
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
    assert_group_session(&state, id, group, "kcat").await;
    state.remove_server(id).await;
}

#[tokio::test]
async fn apache_kafkas_java_client_commits_reads_back_and_resumes() {
    let (state, id, port, _dir) = group_broker().await;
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
    assert_group_session(&state, id, group, "Java").await;
    let commits = commits(&state, id, group).await;
    assert_eq!(commits[0]["metadata"], "java-commit", "{commits:?}");
    state.remove_server(id).await;
}

#[tokio::test]
async fn franz_go_commits_reads_back_and_resumes() {
    let (state, id, port, _dir) = group_broker().await;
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
    assert_group_session(&state, id, group, "franz-go").await;
    state.remove_server(id).await;
}
