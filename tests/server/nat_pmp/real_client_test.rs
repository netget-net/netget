//! libnatpmp's `natpmpc` as the NAT-PMP client of NetGet's gateway, failing rather than
//! skipping when absent. natpmpc only talks to port 5351, so the gateway is started there and
//! every natpmpc session lives in this one test. natpmpc (miniupnp's C library) shares nothing
//! with NetGet: it asks for the external address, asks for a TCP mapping, deletes it - and,
//! as the control, is refused a mapping and reports the refusal.
//!
//! `brew install libnatpmp` / `apt-get install natpmpc`.
use crate::helpers::in_process::try_start_server_on;
use serde_json::json;
use std::time::Duration;

async fn natpmpc(args: &[&str]) -> (bool, String) {
    let binary = crate::helpers::real_server::find_binary("natpmpc").unwrap_or_else(|| {
        panic!(
            "natpmpc is required for this test (brew install libnatpmp / apt-get install \
             natpmpc): it is the independent NAT-PMP client, and the test fails rather than \
             skipping without it"
        )
    });
    let out = tokio::time::timeout(
        Duration::from_secs(60),
        tokio::process::Command::new(binary)
            .args(["-g", "127.0.0.1"])
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("natpmpc finished")
    .expect("natpmpc ran");
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    println!("natpmpc {args:?}:\n{text}");
    (out.status.success(), text)
}

#[tokio::test]
async fn natpmpc_gets_the_address_maps_and_deletes() {
    let server = try_start_server_on(
        "nat-pmp",
        5351,
        vec![json!({"event_pattern":"nat_pmp_mapping_request","handler":{"type":"script","language":"python",
            "code":"import json,sys\ne=json.load(sys.stdin)['event']\nok=e['internal_port']==8080\nprint(json.dumps({'actions':[{'type':'grant_mapping','external_port':9000} if ok else {'type':'refuse_mapping'}]}))"}})],
        // natpmpc rejects an address in a reserved range (documentation ranges included).
        json!({"external_address": "100.128.0.9"}),
    )
    .await
    .expect("a NAT-PMP gateway on 127.0.0.1:5351 (is something else holding the port?)");

    let (ok, out) = natpmpc(&[]).await;
    assert!(ok, "natpmpc failed to read the address:\n{out}");
    assert!(out.contains("100.128.0.9"), "the external address:\n{out}");

    let (ok, out) = natpmpc(&["-a", "9000", "8080", "tcp", "3600"]).await;
    assert!(ok, "natpmpc failed to map:\n{out}");
    assert!(
        out.contains("public port 9000") && out.contains("local port 8080"),
        "the mapping natpmpc reports:\n{out}"
    );
    let asked = server.events("nat_pmp_mapping_request").await;
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0]["transport"], "tcp");
    assert_eq!(asked[0]["suggested_external_port"], 9000);

    let (ok, out) = natpmpc(&["-a", "9000", "8080", "tcp", "0"]).await;
    assert!(ok, "natpmpc failed to delete:\n{out}");

    // The control: a mapping the handler refuses is reported as a failure by natpmpc.
    let (ok, out) = natpmpc(&["-a", "9001", "8081", "udp", "60"]).await;
    assert!(
        !ok || out.to_lowercase().contains("not authorized") || out.contains("resultcode=2"),
        "natpmpc did not notice the refusal:\n{out}"
    );
    assert!(
        !out.contains("public port 9001"),
        "a refused mapping was reported:\n{out}"
    );
    server.log_line("decision=model_reject").await;
}
