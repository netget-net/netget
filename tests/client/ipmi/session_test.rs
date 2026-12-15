//! The IPMI client against NetGet's BMC, for what pyghmi does not offer: every cipher suite
//! the client speaks, a raw command and its completion code, and a session the BMC refuses.
use crate::helpers::in_process::{start_server, try_start_client};
use serde_json::{json, Value};

fn bmc(password: &str) -> Vec<Value> {
    vec![
        json!({"event_pattern":"ipmi_session_request","handler":{"type":"static","actions":[{"type":"ipmi_accept_session","password":password}]}}),
        json!({"event_pattern":"ipmi_command","handler":{"type":"script","language":"python","code":
            "import json,sys\ne=json.load(sys.stdin)['event']\nprint(json.dumps({'actions':[{'type':'ipmi_device_id','firmware_major':3,'firmware_minor':1}] if e['command_name']=='get_device_id' else [{'type':'ipmi_response','completion_code':193}]}))"}}),
    ]
}

#[tokio::test]
async fn every_cipher_suite_and_a_raw_command() {
    let server = start_server("ipmi", bmc("pw-123456"), json!({})).await;
    for suite in [2, 3, 16, 17] {
        let client = try_start_client(
            "ipmi",
            &server.addr.to_string(),
            vec![
                json!({"event_pattern":"ipmi_connected","handler":{"type":"static","actions":[
                    {"type":"ipmi_get_device_id"},
                    {"type":"ipmi_raw","netfn":10,"command":64}]}}),
                json!({"event_pattern":"ipmi_response","handler":{"type":"static","actions":[]}}),
            ],
            json!({"username":"admin","password":"pw-123456","cipher_suite":suite}),
        )
        .await
        .unwrap_or_else(|e| panic!("suite {suite}: {e}"));
        let responses = client.wait_events("ipmi_response", 2).await;
        assert_eq!(responses[0]["firmware"], "3.01", "suite {suite}");
        assert_eq!(responses[1]["completion_code"], 193, "suite {suite}");
        assert_eq!(responses[1]["ok"], false);
        assert_eq!(
            client.events("ipmi_connected").await[0]["cipher_suite"],
            suite
        );
        // The password is a secret: in no event the client raised, in no server log line.
        let everything = client
            .state
            .list_access_logs_for(None, None)
            .await
            .into_iter()
            .map(|e| format!("{:?} {:?}", e.request, e.event_type))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !everything.contains("pw-123456"),
            "the password leaked into an event"
        );
        assert!(!server
            .logs
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("pw-123456")));
    }
}

#[tokio::test]
async fn a_wrong_password_and_a_refused_user_fail_the_connect() {
    let server = start_server("ipmi", bmc("right-one"), json!({})).await;
    let wrong = try_start_client(
        "ipmi",
        &server.addr.to_string(),
        vec![],
        json!({"username":"admin","password":"wrong-one"}),
    )
    .await;
    assert!(wrong.is_err(), "a wrong password opened a session");
    let server = start_server(
        "ipmi",
        vec![json!({"event_pattern":"ipmi_session_request","handler":{"type":"static","actions":[{"type":"ipmi_reject_session"}]}})],
        json!({}),
    )
    .await;
    let refused = try_start_client(
        "ipmi",
        &server.addr.to_string(),
        vec![],
        json!({"username":"admin","password":"anything"}),
    )
    .await;
    assert!(refused.is_err(), "a refused user opened a session");
}
