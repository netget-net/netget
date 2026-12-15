//! OpenLDAP's write tools — `ldapadd`, `ldapmodify`, `ldapdelete` — and the three requests this
//! server refuses — `ldapcompare`, `ldapmodrdn`, `ldapwhoami` — against NetGet's LDAP server.
//!
//! `real_client_test.rs` drives `ldapsearch`, which only binds, searches and unbinds; `ldap3`
//! (`e2e_test.rs`) was the only client that had ever sent an add, a modify or a delete. These
//! are OpenLDAP's `libldap`/`liblber` in C, the project that wrote the RFC, so every verb the
//! server implements now has two independent clients.
//!
//! The model's answers depend on what the server decoded: each mock rule answers success only
//! when the event carries exactly the DN, attributes and changes the LDIF holds, and
//! `unwillingToPerform` otherwise — so a tool's exit status 0 is an assertion about the
//! request decoder as much as about the reply. The refusals are read off the tools' own exit
//! statuses and messages: compare and modify-DN are `unwillingToPerform (53)` under their own
//! response tags, and WhoAmI (an extended operation this server does not recognise) is
//! `protocolError (2)`. Before the tags were fixed, compare and modify-DN were answered with an
//! ExtendedResponse on the operation's messageID.
//!
//! Every session crosses a recording relay and Wireshark's LDAP dissector reads all of it.
//! Fails rather than skips when the tools are absent.
//!
//! LLM calls: 1 startup + 6 binds + 2 adds + 1 modify + 1 delete + up to 6 unbinds.

use crate::helpers::{self, E2EResult, NetGetConfig};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

const ADMIN: &str = "cn=admin,dc=example,dc=com";
const ALICE: &str = "cn=alice,ou=people,dc=example,dc=com";
const BOB: &str = "cn=bob,ou=people,dc=example,dc=com";
const LONG_DESCRIPTION: &str = "Senior directory engineer, responsible for the replication \
     topology, the schema review board and the quarterly access recertification run";

/// An OpenLDAP client tool: PATH first, then where the distributions keep them.
fn require_tool(name: &str) -> String {
    for dir in [
        "",
        "/opt/homebrew/opt/openldap/bin/",
        "/usr/local/opt/openldap/bin/",
        "/usr/bin/",
    ] {
        let candidate = format!("{dir}{name}");
        let ok = std::process::Command::new(&candidate)
            .arg("-VV")
            .stdin(Stdio::null())
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            return candidate;
        }
    }
    panic!(
        "`{name}` was not found. This test drives OpenLDAP's client tools as the LDAP server's \
         second independent client for add, modify and delete, and skipping it would leave those \
         verbs resting on ldap3 alone. Install with `brew install openldap` (macOS) or \
         `apt-get install -y ldap-utils` (Debian/Ubuntu)."
    );
}

async fn run(tool: &str, args: &[&str]) -> (i32, String) {
    let out = tokio::time::timeout(
        Duration::from_secs(60),
        Command::new(tool).args(args).stdin(Stdio::null()).output(),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool} did not finish within 60s"))
    .unwrap_or_else(|e| panic!("could not run {tool}: {e}"));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    println!("--- {tool} {args:?} -> {:?}\n{text}", out.status.code());
    (out.status.code().unwrap_or(-1), text)
}

fn message_id(event: &serde_json::Value) -> u64 {
    event
        .get("message_id")
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
}

fn strings(value: Option<&serde_json::Value>) -> Vec<String> {
    value
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// The add the LDIF describes, as the server must have decoded it.
fn add_matches(event: &serde_json::Value) -> bool {
    let attrs = &event["attributes"];
    match event["dn"].as_str() {
        Some(ALICE) => {
            strings(attrs.get("objectClass")) == ["person", "inetOrgPerson", "top"]
                && strings(attrs.get("cn")) == ["alice"]
                && strings(attrs.get("mail")) == ["alice@example.com"]
                && strings(attrs.get("description")) == [LONG_DESCRIPTION]
        }
        Some(BOB) => {
            strings(attrs.get("objectClass")) == ["person", "top"]
                && strings(attrs.get("cn")) == ["bob"]
        }
        _ => false,
    }
}

/// The modify the LDIF describes: replace mail with two values, add a phone, drop description.
fn modify_matches(event: &serde_json::Value) -> bool {
    let Some(changes) = event["changes"].as_array() else {
        return false;
    };
    let change = |i: usize| -> (String, String, Vec<String>) {
        (
            changes[i]["operation"].as_str().unwrap_or("").to_string(),
            changes[i]["attribute"].as_str().unwrap_or("").to_string(),
            strings(changes[i].get("values")),
        )
    };
    event["dn"].as_str() == Some(ALICE)
        && changes.len() == 3
        && change(0)
            == (
                "replace".into(),
                "mail".into(),
                vec!["alice@example.com".into(), "a.hopper@example.com".into()],
            )
        && change(1)
            == (
                "add".into(),
                "telephoneNumber".into(),
                vec!["+1 555 0100".into()],
            )
        && change(2) == ("delete".into(), "description".into(), vec![])
}

#[tokio::test]
async fn openldap_tools_add_modify_delete_and_read_the_refusals() -> E2EResult<()> {
    let ldapadd = require_tool("ldapadd");
    let ldapmodify = require_tool("ldapmodify");
    let ldapdelete = require_tool("ldapdelete");
    let ldapcompare = require_tool("ldapcompare");
    let ldapmodrdn = require_tool("ldapmodrdn");
    let ldapwhoami = require_tool("ldapwhoami");

    let config = NetGetConfig::new_no_scripts(
        "Start an LDAP directory server on port 0. Accept the admin bind and acknowledge writes.",
    )
    .with_mock(|mock| {
        mock.on_instruction_containing("LDAP")
            .respond_with_actions(serde_json::json!([{
                "type": "open_server",
                "port": 0,
                "base_stack": "LDAP",
                "instruction": "Accept the admin bind and acknowledge writes"
            }]))
            .expect_calls(1)
            .and()
            .on_event("ldap_bind")
            .respond_with_actions_from_event(|event| {
                serde_json::json!([{
                    "type": "ldap_bind_response",
                    "message_id": message_id(&event),
                    "success": true
                }])
            })
            .expect_calls(6)
            .and()
            .on_event("ldap_add")
            .respond_with_actions_from_event(|event| {
                let ok = add_matches(&event);
                serde_json::json!([{
                    "type": "ldap_add_response",
                    "message_id": message_id(&event),
                    "result_code": if ok { 0 } else { 53 },
                    "message": if ok { "added" } else { "not the entry the LDIF holds" }
                }])
            })
            .expect_calls(2)
            .and()
            .on_event("ldap_modify")
            .respond_with_actions_from_event(|event| {
                let ok = modify_matches(&event);
                serde_json::json!([{
                    "type": "ldap_modify_response",
                    "message_id": message_id(&event),
                    "result_code": if ok { 0 } else { 53 },
                    "message": if ok { "modified" } else { "not the changes the LDIF holds" }
                }])
            })
            .expect_calls(1)
            .and()
            .on_event("ldap_delete")
            .respond_with_actions_from_event(|event| {
                let ok = event["dn"].as_str() == Some(BOB);
                serde_json::json!([{
                    "type": "ldap_delete_response",
                    "message_id": message_id(&event),
                    "result_code": if ok { 0 } else { 53 }
                }])
            })
            .expect_calls(1)
            .and()
            .on_event("ldap_unbind")
            .respond_with_actions(serde_json::json!([]))
            .expect_at_most(6)
            .and()
    });

    let server = helpers::start_netget_server(config).await?;
    helpers::wait_for_server_listening(&server, Duration::from_secs(30)).await?;
    let (relay, streams) = crate::helpers::recording_relay::tcp_relay(
        format!("127.0.0.1:{}", server.port).parse().unwrap(),
    )
    .await;
    let url = format!("ldap://127.0.0.1:{}", relay.port());
    let auth = ["-x", "-H", url.as_str(), "-D", ADMIN, "-w", "secret"];

    let dir = std::env::temp_dir().join(format!("netget-ldap-write-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let add_ldif = dir.join("add.ldif");
    std::fs::write(
        &add_ldif,
        format!(
            "dn: {ALICE}\nobjectClass: person\nobjectClass: inetOrgPerson\nobjectClass: top\n\
             cn: alice\nmail: alice@example.com\ndescription: {LONG_DESCRIPTION}\n\n\
             dn: {BOB}\nobjectClass: person\nobjectClass: top\ncn: bob\n"
        ),
    )?;
    let modify_ldif = dir.join("modify.ldif");
    std::fs::write(
        &modify_ldif,
        format!(
            "dn: {ALICE}\nchangetype: modify\nreplace: mail\nmail: alice@example.com\n\
             mail: a.hopper@example.com\n-\nadd: telephoneNumber\ntelephoneNumber: +1 555 0100\n\
             -\ndelete: description\n-\n"
        ),
    )?;

    // ---- the writes: exit 0 only if the server decoded what the LDIF holds ----
    let add_path = add_ldif.to_string_lossy().to_string();
    let (code, out) = run(&ldapadd, &[&auth[..], &["-f", add_path.as_str()]].concat()).await;
    assert_eq!(code, 0, "ldapadd failed:\n{out}");
    assert!(
        out.contains(&format!("adding new entry \"{ALICE}\"")),
        "{out}"
    );
    assert!(
        out.contains(&format!("adding new entry \"{BOB}\"")),
        "{out}"
    );

    let modify_path = modify_ldif.to_string_lossy().to_string();
    let (code, out) = run(
        &ldapmodify,
        &[&auth[..], &["-f", modify_path.as_str()]].concat(),
    )
    .await;
    assert_eq!(code, 0, "ldapmodify failed:\n{out}");
    assert!(
        out.contains(&format!("modifying entry \"{ALICE}\"")),
        "{out}"
    );

    let (code, out) = run(&ldapdelete, &[&auth[..], &[BOB]].concat()).await;
    assert_eq!(code, 0, "ldapdelete failed:\n{out}");

    // ---- the refusals, each under its own response type ----
    let (code, out) = run(&ldapcompare, &[&auth[..], &[ALICE, "cn:alice"]].concat()).await;
    assert_eq!(code, 53, "ldapcompare must read unwillingToPerform:\n{out}");
    assert!(out.contains("unwilling to perform (53)"), "{out}");

    let (code, out) = run(&ldapmodrdn, &[&auth[..], &[ALICE, "cn=alicia"]].concat()).await;
    assert_eq!(code, 53, "ldapmodrdn must read unwillingToPerform:\n{out}");
    assert!(out.contains("unwilling to perform (53)"), "{out}");

    let (code, out) = run(&ldapwhoami, &auth).await;
    // ldapwhoami exits 1 on any failure rather than with the resultCode; the code it read is
    // in what it prints, from ldap_parse_result.
    assert_eq!(code, 1, "ldapwhoami must fail:\n{out}");
    assert!(
        out.contains("ldap_parse_result: Protocol error (2)"),
        "ldapwhoami must read protocolError:\n{out}"
    );

    let _ = std::fs::remove_dir_all(&dir);

    // ---- Wireshark's LDAP dissector over every session ----
    let sessions = crate::helpers::recording_relay::recorded(&streams);
    assert_eq!(sessions.len(), 6, "six tool runs, six connections");
    for chunks in &sessions {
        crate::helpers::recording_relay::replay(
            crate::helpers::pcap_oracle::PcapOracle::tcp("ldap"),
            chunks,
        )
        .assert_clean();
    }

    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}
