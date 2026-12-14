//! A Metadata request describes at most `MAX_METADATA_TOPICS` (1 024) topics to the handler.
//!
//! A topic costs three bytes of a flexible Metadata request, so one request under the 1 MiB cap
//! on requests other than Produce names hundreds of thousands of them. Every name used to reach the event, and every name
//! the handler did not describe was looked up in the answer built so far, which is quadratic
//! in the topics asked for. Both sides of the bound here:
//! 1 024 topics are all described and answered from the handler; of 1 025 the handler is asked
//! about 1 024 and the last is answered UNKNOWN_SERVER_ERROR (-1) unasked. And 100 000 topics
//! in one request (~0.8 MB, inside the 1 MiB cap) are answered, all of them, within seconds.

use std::time::{Duration, Instant};

use netget::server::kafka::kafka_protocol::messages::metadata_request::MetadataRequestTopic;
use netget::server::kafka::kafka_protocol::messages::{ApiKey, MetadataRequest, MetadataResponse};
use netget::server::kafka::kafka_protocol::protocol::StrBytes;
use serde_json::json;

use super::support::{asked, broker, script, Conn};

/// The broker's `MAX_METADATA_TOPICS`, written out so that widening the bound fails this test.
const MAX_METADATA_TOPICS: usize = 1024;

/// Describes every topic it is asked about, one partition each.
const HANDLER: &str = r#"import json,sys
i=json.load(sys.stdin); e=i['event']
ts=[{'name':n,'partitions':[{'partition':0}]} for n in e['requested_topics']]
print(json.dumps({'actions':[{'type':'metadata_response','topics':ts}]}))"#;

fn request(count: usize, prefix: &str) -> MetadataRequest {
    MetadataRequest::default()
        .with_topics(Some(
            (0..count)
                .map(|i| {
                    MetadataRequestTopic::default()
                        .with_name(Some(StrBytes::from_string(format!("{prefix}{i}")).into()))
                })
                .collect(),
        ))
        .with_allow_auto_topic_creation(false)
}

fn codes(response: &MetadataResponse) -> Vec<(String, i16)> {
    response
        .topics
        .iter()
        .map(|t| {
            (
                t.name.as_ref().map(|n| n.to_string()).unwrap_or_default(),
                t.error_code,
            )
        })
        .collect()
}

#[tokio::test]
async fn a_metadata_request_describes_1024_topics_and_answers_the_rest_unasked() {
    let (state, id, port) = broker(vec![script(HANDLER)], json!({})).await;
    let mut conn = Conn::open(port).await;

    let response: MetadataResponse = conn
        .call(ApiKey::Metadata, 9, &request(MAX_METADATA_TOPICS, "a"))
        .await;
    let answered = codes(&response);
    assert_eq!(answered.len(), MAX_METADATA_TOPICS);
    assert!(
        answered.iter().all(|(_, code)| *code == 0),
        "every one of 1024 topics is answered from the handler"
    );

    let response: MetadataResponse = conn
        .call(ApiKey::Metadata, 9, &request(MAX_METADATA_TOPICS + 1, "b"))
        .await;
    let answered = codes(&response);
    assert_eq!(answered.len(), MAX_METADATA_TOPICS + 1);
    let last = format!("b{MAX_METADATA_TOPICS}");
    for (name, code) in &answered {
        let want = if *name == last { -1 } else { 0 };
        assert_eq!(*code, want, "topic {name}");
    }

    let events = asked(&state, id, "kafka_metadata_request").await;
    assert_eq!(events.len(), 2);
    for e in &events {
        assert_eq!(
            e["requested_topics"].as_array().unwrap().len(),
            MAX_METADATA_TOPICS,
            "the handler is told about at most 1024 topics"
        );
    }
    assert!(!events[1]["requested_topics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n == last.as_str()));
    state.remove_server(id).await;
}

#[tokio::test]
async fn a_hundred_thousand_topics_in_one_request_are_answered_in_seconds() {
    const COUNT: usize = 100_000;
    let (state, id, port) = broker(vec![script(HANDLER)], json!({})).await;
    let mut conn = Conn::open(port).await;
    let started = Instant::now();
    let response: MetadataResponse = conn.call(ApiKey::Metadata, 9, &request(COUNT, "t")).await;
    let took = started.elapsed();
    let answered = codes(&response);
    assert_eq!(answered.len(), COUNT, "every topic asked about is answered");
    assert_eq!(
        answered.iter().filter(|(_, c)| *c == 0).count(),
        MAX_METADATA_TOPICS
    );
    assert_eq!(
        answered.iter().filter(|(_, c)| *c == -1).count(),
        COUNT - MAX_METADATA_TOPICS
    );
    assert!(
        took < Duration::from_secs(15),
        "100000 topics took {took:?}: the answer must be built in linear time"
    );
    state.remove_server(id).await;
}
