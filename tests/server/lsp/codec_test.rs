//! The pieces under the LSP server that need no socket: the `Content-Length` reader's bounds
//! and deadlines, JSON-RPC classification, and the document cache's positions and limits.
use netget::server::lsp::documents::{
    column_of, utf16_len, word_at, Documents, Refusal, MAX_CACHE_BYTES,
};
use netget::server::lsp::wire::{self, Malformed, Message};
use netget::utils::content_length::{
    encode, FrameError, FrameReader, MAX_HEADER_BYTES, MESSAGE_TIMEOUT,
};
use serde_json::json;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn frames_split_pipelined_and_bounded() {
    let (mut tx, rx) = tokio::io::duplex(1 << 20);
    let mut reader = FrameReader::new(rx, 64);
    // Two messages in one write, the second with another header before its length.
    let mut bytes = encode(b"{\"a\":1}");
    bytes.extend(b"Content-Type: x\r\ncontent-length: 2\r\n\r\n{}");
    tx.write_all(&bytes).await.unwrap();
    assert_eq!(reader.next(None).await.unwrap().unwrap(), b"{\"a\":1}");
    assert_eq!(reader.next(None).await.unwrap().unwrap(), b"{}");
    // A message arriving a byte at a time.
    let message = encode(b"0123456789");
    let writer = tokio::spawn(async move {
        for byte in message {
            tx.write_all(&[byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
        tx
    });
    assert_eq!(reader.next(None).await.unwrap().unwrap(), b"0123456789");
    let mut tx = writer.await.unwrap();
    // Exactly the bound is a message; one more is refused from the header alone, before
    // any of its body exists.
    tx.write_all(&encode(&[b'x'; 64])).await.unwrap();
    assert_eq!(reader.next(None).await.unwrap().unwrap().len(), 64);
    tx.write_all(b"Content-Length: 65\r\n\r\n").await.unwrap();
    assert!(matches!(
        reader.next(None).await,
        Err(FrameError::BodyTooLarge {
            declared: 65,
            max: 64
        })
    ));
}

#[tokio::test]
async fn frame_errors() {
    async fn error_for(bytes: &[u8], close: bool) -> FrameError {
        let (mut tx, rx) = tokio::io::duplex(1 << 16);
        let mut reader = FrameReader::new(rx, 1024);
        tx.write_all(bytes).await.unwrap();
        if close {
            drop(tx);
            return reader.next(None).await.unwrap_err();
        }
        let result = reader.next(Some(Duration::from_millis(50))).await;
        drop(tx);
        result.unwrap_err()
    }
    // A clean end between messages is not an error.
    let (tx, rx) = tokio::io::duplex(64);
    drop(tx);
    assert!(FrameReader::new(rx, 64).next(None).await.unwrap().is_none());

    assert!(matches!(
        error_for(b"Content-Length: 5\r\n\r\n12", true).await,
        FrameError::Truncated
    ));
    assert!(matches!(
        error_for(b"Content-Le", true).await,
        FrameError::Truncated
    ));
    assert!(matches!(error_for(b"", false).await, FrameError::Idle));
    assert!(matches!(
        error_for(&vec![b'a'; MAX_HEADER_BYTES], false).await,
        FrameError::HeaderTooLarge
    ));
    // One byte short of the bound is still only an unfinished header.
    assert!(matches!(
        error_for(&vec![b'a'; MAX_HEADER_BYTES - 1], true).await,
        FrameError::Truncated
    ));
    for header in [
        "\r\n\r\n",
        "Content-Type: x\r\n\r\n",
        "Content-Length 5\r\n\r\n",
        "Content-Length: five\r\n\r\n",
        "Content-Length: -5\r\n\r\n",
        "Content-Length: +5\r\n\r\n",
        "Content-Length: 5\r\nContent-Length: 5\r\n\r\n",
        "Content-Length: 18446744073709551616\r\n\r\n",
        "Content-Length: \r\n\r\n",
    ] {
        assert!(
            matches!(
                error_for(header.as_bytes(), false).await,
                FrameError::BadHeader(_)
            ),
            "{header:?}"
        );
    }
    // The largest number that parses is refused as too large, not wrapped.
    assert!(matches!(
        error_for(b"Content-Length: 9999999999999999999\r\n\r\n", false).await,
        FrameError::BodyTooLarge { .. }
    ));
}

/// The gap between trickled bytes. The test runs on a paused clock, so it costs no real time.
const TRICKLE_GAP: Duration = Duration::from_secs(10);

#[tokio::test(start_paused = true)]
async fn a_message_must_finish_within_its_deadline_however_it_trickles() {
    let (mut tx, rx) = tokio::io::duplex(1 << 16);
    let mut reader = FrameReader::new(rx, 1024);
    // A byte every ten seconds would reset any per-read idle timer; the message deadline
    // runs from its first byte.
    let trickle = tokio::spawn(async move {
        for byte in b"Content-Length: 100\r\n\r\n" {
            tx.write_all(&[*byte]).await.unwrap();
            tokio::time::sleep(TRICKLE_GAP).await;
        }
        tx
    });
    let started = tokio::time::Instant::now();
    let result = reader.next(Some(Duration::from_secs(3600))).await;
    assert!(matches!(result, Err(FrameError::Slow)), "{result:?}");
    let took = started.elapsed();
    assert!(
        took >= MESSAGE_TIMEOUT && took < MESSAGE_TIMEOUT + Duration::from_secs(11),
        "{took:?}"
    );
    trickle.abort();
}

#[test]
fn json_rpc_classification() {
    let parse = |v: serde_json::Value| wire::parse(v.to_string().as_bytes());
    assert_eq!(
        parse(json!({"jsonrpc":"2.0","id":1,"method":"m","params":{"a":1}})),
        Ok(Message::Request {
            id: json!(1),
            method: "m".into(),
            params: json!({"a":1})
        })
    );
    assert_eq!(
        parse(json!({"jsonrpc":"2.0","id":"abc","method":"m"})),
        Ok(Message::Request {
            id: json!("abc"),
            method: "m".into(),
            params: json!(null)
        })
    );
    assert_eq!(
        parse(json!({"jsonrpc":"2.0","method":"m","params":[1]})),
        Ok(Message::Notification {
            method: "m".into(),
            params: json!([1])
        })
    );
    assert_eq!(
        parse(json!({"jsonrpc":"2.0","id":3,"result":null})),
        Ok(Message::Response {
            id: json!(3),
            result: Ok(json!(null))
        })
    );
    assert_eq!(
        parse(json!({"jsonrpc":"2.0","id":3,"error":{"code":-32601,"message":"no"}})),
        Ok(Message::Response {
            id: json!(3),
            result: Err(wire::RpcError {
                code: -32601,
                message: "no".into()
            })
        })
    );
    // Not JSON at all, and JSON nested past the parser's own depth bound.
    assert_eq!(wire::parse(b"{nope"), Err(Malformed::Parse));
    let deep = format!("{}1{}", "[".repeat(100_000), "]".repeat(100_000));
    assert_eq!(wire::parse(deep.as_bytes()), Err(Malformed::Parse));
    // JSON that is no message keeps its id where it has one.
    for (value, id) in [
        (json!([{"jsonrpc":"2.0","id":1,"method":"m"}]), json!(null)),
        (json!({"id":4,"method":"m"}), json!(4)),
        (json!({"jsonrpc":"1.0","id":4,"method":"m"}), json!(4)),
        (json!({"jsonrpc":"2.0","id":5,"method":7}), json!(5)),
        (json!({"jsonrpc":"2.0","id":5,"method":""}), json!(5)),
        (
            json!({"jsonrpc":"2.0","id":5,"method":"x".repeat(129)}),
            json!(5),
        ),
        (json!({"jsonrpc":"2.0","id":null,"method":"m"}), json!(null)),
        (
            json!({"jsonrpc":"2.0","id":{"a":1},"method":"m"}),
            json!(null),
        ),
        (json!({"jsonrpc":"2.0","id":6}), json!(6)),
        (
            json!({"jsonrpc":"2.0","id":6,"result":1,"error":{"code":1,"message":"x"}}),
            json!(6),
        ),
    ] {
        assert_eq!(parse(value.clone()), Err(Malformed::Invalid(id)), "{value}");
    }
}

#[test]
fn positions_are_utf16_and_clamped() {
    let mut documents = Documents::new(1024, 4);
    // é is one unit, 😀 two; the three line endings all end a line.
    documents
        .open("u", "python", 1, "aé😀b = 1\r\nsecond\rthird\nlast")
        .unwrap();
    let document = documents.get("u").unwrap();
    assert_eq!(document.line_count(), 4);
    assert_eq!(
        (
            document.line(0),
            document.line(1),
            document.line(2),
            document.line(3),
            document.line(4)
        ),
        (
            Some("aé😀b = 1"),
            Some("second"),
            Some("third"),
            Some("last"),
            None
        )
    );
    // Columns 2 and 3 are the two halves of the emoji: both are its start.
    let line = document.line(0).unwrap();
    let emoji = line.find('😀').unwrap();
    assert_eq!(
        (
            document.offset(0, 0),
            document.offset(0, 1),
            document.offset(0, 2),
            document.offset(0, 3),
            document.offset(0, 4)
        ),
        (0, 1, emoji, emoji, emoji + 4)
    );
    // Past the end of a line is the end of that line (before its line ending); past the
    // last line is the end of the text.
    assert_eq!(document.offset(0, 999), line.len());
    assert_eq!(document.offset(99, 0), document.text.len());
    assert_eq!(document.end_position(), (3, 4));
    assert_eq!(utf16_len("aé😀b"), 5);
    // Column 2 is just after `aé`, 4 just before `b`, 5 just after it, 6 after the space.
    assert_eq!(
        (
            word_at(line, 2),
            word_at(line, 4),
            word_at(line, 5),
            word_at(line, 6)
        ),
        ("aé", "b", "b", "")
    );
    assert_eq!(
        (word_at("a.b", 1), word_at("", 3), word_at("snake_case9", 4)),
        ("a", "", "snake_case9")
    );
    assert_eq!(
        (
            column_of("😀 name name", "name", 0),
            column_of("😀 name name", "name", 4)
        ),
        (Some(3), Some(8))
    );
    assert_eq!(
        (column_of("abc", "", 0), column_of("abc", "z", 0)),
        (None, None)
    );

    // An empty document has one empty line; a trailing newline adds one.
    documents.open("e", "", 1, "").unwrap();
    assert_eq!(
        (
            documents.get("e").unwrap().line_count(),
            documents.get("e").unwrap().end_position()
        ),
        (1, (0, 0))
    );
    documents.open("n", "", 1, "x\n").unwrap();
    assert_eq!(
        (
            documents.get("n").unwrap().line_count(),
            documents.get("n").unwrap().end_position()
        ),
        (2, (1, 0))
    );
}

#[test]
fn changes_apply_in_order_and_the_cache_is_bounded() {
    let range = |l: u32, c: u32, el: u32, ec: u32| json!({"start":{"line":l,"character":c},"end":{"line":el,"character":ec}});
    let mut documents = Documents::new(32, 2);
    documents.open("a", "x", 1, "one 😀 two\nthree").unwrap();
    // Each change sees the text the one before it left.
    documents
        .change(
            "a",
            2,
            &[
                json!({"range": range(0, 7, 0, 10), "text": "2"}),
                json!({"range": range(0, 0, 0, 3), "text": "1"}),
                json!({"range": range(1, 5, 9, 9), "text": "!"}),
                json!({"range": range(0, 4, 1, 0), "text": " "}),
            ],
        )
        .unwrap();
    let document = documents.get("a").unwrap();
    assert_eq!(
        (document.text.as_str(), document.version),
        ("1 😀 three!", 2)
    );
    assert_eq!(documents.bytes(), "1 😀 three!".len());
    documents
        .change("a", 3, &[json!({"text": "whole"})])
        .unwrap();
    assert_eq!(documents.get("a").unwrap().text, "whole");

    // A change that cannot be applied drops the document rather than leaving it stale.
    for bad in [
        json!({"range": range(0, 3, 0, 1), "text": "backwards"}),
        json!({"range": {"start": {"line": 0}}, "text": "x"}),
        json!({"range": range(0, 0, 0, 0)}),
        json!({"range": range(0, 0, 0, 0), "text": "x".repeat(28)}),
        json!({"text": "x".repeat(33)}),
    ] {
        documents.open("a", "x", 1, "whole").unwrap();
        assert!(
            documents
                .change("a", 2, std::slice::from_ref(&bad))
                .is_err(),
            "{bad}"
        );
        assert!(documents.get("a").is_none(), "{bad}");
        assert_eq!(documents.bytes(), 0, "{bad}");
    }
    assert_eq!(
        documents.change("a", 2, &[json!({"text": "x"})]),
        Err(Refusal::NotOpen)
    );

    // Size, count and URI bounds; reopening replaces and closing frees.
    assert_eq!(
        documents.open("a", "x", 1, &"x".repeat(33)),
        Err(Refusal::DocumentTooLarge)
    );
    documents.open("a", "x", 1, &"x".repeat(32)).unwrap();
    documents.open("b", "x", 1, "b").unwrap();
    assert_eq!(
        documents.open("c", "x", 1, "c"),
        Err(Refusal::TooManyDocuments)
    );
    documents.open("b", "x", 2, "bb").unwrap();
    assert_eq!((documents.len(), documents.bytes()), (2, 34));
    documents.close("a");
    documents.open("c", "x", 1, "c").unwrap();
    assert_eq!((documents.len(), documents.bytes()), (2, 3));
    assert_eq!(
        documents.open(&"u".repeat(2049), "x", 1, ""),
        Err(Refusal::UriTooLong)
    );

    // The connection-wide bound, with documents that each fit.
    let mut documents = Documents::new(MAX_CACHE_BYTES, 8);
    let half = "x".repeat(MAX_CACHE_BYTES / 2);
    documents.open("a", "x", 1, &half).unwrap();
    documents.open("b", "x", 1, &half).unwrap();
    assert_eq!(documents.open("c", "x", 1, "c"), Err(Refusal::CacheFull));
    assert_eq!(
        documents.change("b", 2, &[json!({"range": range(0, 0, 0, 0), "text": "y"})]),
        Err(Refusal::CacheFull)
    );
    assert!(documents.get("b").is_none() && documents.bytes() == MAX_CACHE_BYTES / 2);
}
