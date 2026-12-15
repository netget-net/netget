//! Forwarding a `redis_command` to a real Redis server for an `upstream` rule
//! (`crate::llm::upstream`), and translating its reply into this server's reply actions.
//!
//! Each command is sent on a fresh connection to the real server, which speaks RESP2 there (no
//! `HELLO` is sent), and exactly one reply is read with the Redis client's bounded reader
//! (`crate::client::redis::resp::read_reply`: depth, length and byte budget checked before
//! anything is allocated). A fresh connection per command keeps the recording a function of
//! the command alone — what a static rule can replay — so the commands whose meaning is the
//! connection's state (`SELECT`, `AUTH`, `MULTI`/`EXEC`, `WATCH`, `CLIENT TRACKING`, `MONITOR`,
//! replication) are refused rather than forwarded to a connection that would forget them.
//!
//! The translation is exact or refused:
//!
//! | real reply | action |
//! |---|---|
//! | `+OK` | `redis_simple_string {value}` |
//! | `-ERR …` | `redis_error {message}` |
//! | `:3` | `redis_integer {value}` |
//! | `$5 hello` | `redis_bulk_string {value}` |
//! | `$-1`, `*-1` | `redis_null` |
//! | `*` of bulk strings, integers and nils | `redis_array {values}` |
//!
//! A bulk string that is not UTF-8, an array holding an array or an error, and anything else
//! is an error: the command fails closed with `-ERR`, and nothing is recorded.

use serde_json::{json, Value};

use crate::llm::upstream::UpstreamTarget;

/// Commands whose effect is the connection's state; forwarded on a throwaway connection they
/// would be answered and then forgotten.
pub const CONNECTION_STATE_COMMANDS: &[&str] = &[
    "AUTH",
    "HELLO",
    "SELECT",
    "MULTI",
    "EXEC",
    "DISCARD",
    "WATCH",
    "UNWATCH",
    "RESET",
    "QUIT",
    "MONITOR",
    "SYNC",
    "PSYNC",
    "REPLCONF",
    "READONLY",
    "READWRITE",
    "ASKING",
    "SUBSCRIBE",
    "PSUBSCRIBE",
    "SSUBSCRIBE",
    "UNSUBSCRIBE",
    "PUNSUBSCRIBE",
    "SUNSUBSCRIBE",
];

/// The command's arguments as bytes, from the event's `args` and `hex_args`.
pub fn command_args(event: &Value) -> anyhow::Result<Vec<Vec<u8>>> {
    let args = event
        .get("args")
        .and_then(Value::as_array)
        .filter(|args| !args.is_empty())
        .ok_or_else(|| anyhow::anyhow!("the command has no arguments to forward"))?;
    let hex: Vec<u64> = event
        .get("hex_args")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default();
    args.iter()
        .enumerate()
        .map(|(index, arg)| {
            let text = arg
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("argument {index} is not a string"))?;
            if hex.contains(&(index as u64)) {
                hex::decode(text).map_err(|_| anyhow::anyhow!("argument {index} is not hex"))
            } else {
                Ok(text.as_bytes().to_vec())
            }
        })
        .collect()
}

/// Forward one `redis_command` event and translate the reply.
pub async fn forward(upstream: &UpstreamTarget, event: &Value) -> anyhow::Result<Vec<Value>> {
    use tokio::io::AsyncWriteExt;

    let args = command_args(event)?;
    let name = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
    if CONNECTION_STATE_COMMANDS.contains(&name.as_str()) {
        anyhow::bail!(
            "{name} changes the connection's state, and each command is forwarded on a fresh \
             connection, so it is not recorded"
        );
    }
    let stream = tokio::net::TcpStream::connect(upstream.host_port()).await?;
    let (read_half, mut write_half) = tokio::io::split(stream);
    write_half
        .write_all(&crate::client::redis::resp::encode_command(&args))
        .await?;
    write_half.flush().await?;
    let mut reader = tokio::io::BufReader::new(read_half);
    let reply = crate::client::redis::resp::read_reply(&mut reader)
        .await?
        .ok_or_else(|| anyhow::anyhow!("the real server closed the connection without a reply"))?;
    let _ = write_half.shutdown().await;
    reply_action(reply.reply_type, &reply.value).map(|action| vec![action])
}

/// The reply action for one RESP2 reply as `read_reply` gives it.
pub fn reply_action(reply_type: &str, value: &Value) -> anyhow::Result<Value> {
    Ok(match (reply_type, value) {
        (_, Value::Null) => json!({"type": "redis_null"}),
        ("simple_string", Value::String(text)) => {
            json!({"type": "redis_simple_string", "value": text})
        }
        ("error", Value::Object(map)) => json!({
            "type": "redis_error",
            "message": map.get("error").and_then(Value::as_str).unwrap_or(""),
        }),
        ("integer", Value::Number(n)) => json!({"type": "redis_integer", "value": n}),
        ("bulk_string", Value::String(text)) => {
            exact_text(text)?;
            json!({"type": "redis_bulk_string", "value": text})
        }
        ("array", Value::Array(items)) => {
            for item in items {
                match item {
                    Value::Null | Value::Number(_) => {}
                    Value::String(text) => exact_text(text)?,
                    _ => anyhow::bail!(
                        "the reply is an array holding an array or an error, which redis_array \
                         cannot send"
                    ),
                }
            }
            json!({"type": "redis_array", "values": items})
        }
        (other, _) => anyhow::bail!("a '{other}' reply has no action that sends it exactly"),
    })
}

/// A string the reader decoded with replacement characters was not UTF-8 on the wire.
fn exact_text(text: &str) -> anyhow::Result<()> {
    if text.contains('\u{FFFD}') {
        anyhow::bail!("the reply holds a value that is not UTF-8, which the actions cannot carry");
    }
    Ok(())
}
