//! NetGet's ISO 8583 host against pyiso8583, an independent codec: its `default_ascii`
//! specification encodes the requests (a purchase, an authorisation with a secondary bitmap,
//! an echo test) and decodes NetGet's responses, over both length headers.
//!
//! pyiso8583 is a codec, not an ISO 8583 implementation with its own channel, so this is
//! interoperability evidence for the element table and framing, not the real-client evidence
//! a Beta rating needs (jPOS would be). It fails, never skips, without the peer:
//! `python3 tests/server/iso8583/install_peers.py ROOT` prints `NETGET_ISO8583_PYTHON`.
use super::wire_test::{events, issuer_script, start};
use serde_json::Value;
use std::path::PathBuf;
use std::time::Duration;

pub fn python() -> String {
    std::env::var("NETGET_ISO8583_PYTHON").expect(
        "NETGET_ISO8583_PYTHON must name the Python from tests/server/iso8583/install_peers.py \
         (pyiso8583 4.0.1); this evidence never skips",
    )
}

pub fn peer_script() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/server/iso8583/peer.py")
}

#[tokio::test]
async fn pyiso8583_requests_are_answered_on_both_headers() {
    for header in ["2-byte-binary", "4-byte-ascii"] {
        let (state, id, addr) = start(
            vec![issuer_script()],
            serde_json::json!({"length_header": header}),
        )
        .await;
        let out = tokio::time::timeout(
            Duration::from_secs(60),
            tokio::process::Command::new(python())
                .arg(peer_script())
                .args(["client", "127.0.0.1", &addr.port().to_string(), header])
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("the pyiso8583 client finished")
        .expect("run the pyiso8583 client");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "pyiso8583 client failed on {header}:\n{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let replies: Vec<Value> = stdout
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(replies.len(), 3, "{stdout}");
        assert_eq!(replies[0]["t"], "0210");
        assert_eq!(replies[0]["39"], "00");
        assert_eq!(replies[0]["11"], "000301");
        assert_eq!(replies[0]["2"], "4111111111111111");
        assert_eq!(replies[0]["38"], "A1B2C3");
        assert_eq!(replies[1]["t"], "0110");
        assert_eq!(replies[1]["39"], "51", "50.00 is over the issuer's limit");
        assert_eq!(replies[1]["11"], "000302");
        assert_eq!(replies[2]["t"], "0810");
        assert_eq!(replies[2]["39"], "00");
        assert_eq!(replies[2]["70"], "301");
        // What NetGet decoded from pyiso8583's bytes, as the handler saw it.
        let seen = events(&state, id, "iso8583_request").await;
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(seen[0]["fields"]["41"], "TERM0001");
        assert_eq!(seen[1]["fields"]["100"], "12345");
    }
}
