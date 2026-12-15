//! A BMC script for the IPMI server tests and the two third-party consoles that drive it.
use serde_json::{json, Value};
use std::time::Duration;

pub const USER: &str = "admin";
pub const PASSWORD: &str = "s3cret-pass";

/// A BMC: `admin` / `s3cret-pass` at administrator, everyone else refused; power state kept
/// in the server's memory; Get Device ID and Get Chassis Status answered from named fields;
/// Chassis Control acknowledged; anything else answered "invalid command" (0xC1).
pub fn bmc() -> Vec<Value> {
    let session = format!(
        "import json,sys\ne=json.load(sys.stdin)['event']\n\
         a=[{{'type':'ipmi_accept_session','password':'{PASSWORD}','max_privilege':'administrator'}}] if e['username']=='{USER}' else [{{'type':'ipmi_reject_session','reason':'unauthorized_name'}}]\n\
         print(json.dumps({{'actions':a}}))"
    );
    // A raw string: a `\` line continuation would strip the indentation Python needs.
    let command = r#"import json,sys
i=json.load(sys.stdin); e=i['event']
on='power: on' in i['server']['memory']
n=e['command_name']; a=[]
if n=='get_device_id': a.append({'type':'ipmi_device_id','device_id':32,'firmware_major':2,'firmware_minor':7,'manufacturer_id':343,'product_id':1234})
elif n=='get_chassis_status': a.append({'type':'ipmi_chassis_status','power_on':on,'power_restore_policy':'previous'})
elif n=='chassis_control':
    a.append({'type':'set_memory','value':'power: '+('on' if e['operation']=='power_up' else 'off')}); a.append({'type':'ipmi_response','completion_code':0})
else: a.append({'type':'ipmi_response','completion_code':193})
print(json.dumps({'actions':a}))"#;
    vec![
        json!({"event_pattern":"ipmi_session_request","handler":{"type":"script","language":"python","code":session}}),
        json!({"event_pattern":"ipmi_command","handler":{"type":"script","language":"python","code":command}}),
    ]
}

/// Run a console binary to completion; whether it succeeded and what it printed.
pub async fn run_tool(binary: &str, install: &str, args: &[String]) -> (bool, String) {
    let path = crate::helpers::real_server::find_binary(binary).unwrap_or_else(|| {
        panic!(
            "{binary} is required for this test ({install}): it is an independent IPMI \
             console, and the test fails rather than skipping without it"
        )
    });
    let out = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::process::Command::new(path)
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap_or_else(|_| panic!("{binary} did not finish"))
    .unwrap_or_else(|e| panic!("{binary} did not run: {e}"));
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    println!("{binary} {args:?}:\n{text}");
    (out.status.success(), text)
}

/// `ipmitool -I lanplus` against the server with cipher suite `suite`.
pub async fn ipmitool(
    port: u16,
    user: &str,
    password: &str,
    suite: u8,
    command: &[&str],
) -> (bool, String) {
    let mut args: Vec<String> = [
        "-I",
        "lanplus",
        "-H",
        "127.0.0.1",
        "-p",
        &port.to_string(),
        "-U",
        user,
        "-P",
        password,
        "-C",
        &suite.to_string(),
        "-N",
        "1",
        "-R",
        "2",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.extend(command.iter().map(|s| s.to_string()));
    run_tool(
        "ipmitool",
        "brew install ipmitool / apt-get install ipmitool",
        &args,
    )
    .await
}
