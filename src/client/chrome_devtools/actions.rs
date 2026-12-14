use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, ParameterDefinition,
};
use crate::protocol::{ConnectContext, EventType};
use crate::server::chrome_devtools::actions::{action, parameter};
use crate::state::app_state::AppState;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct ChromeDevtoolsClientProtocol;
impl ChromeDevtoolsClientProtocol {
    pub fn new() -> Self {
        Self
    }
}

fn navigate_action() -> ActionDefinition {
    action(
        "cdp_navigate",
        "Load a URL in the page and wait until it has loaded; cdp_navigated reports the outcome and the page's title.",
        vec![parameter("url", "string", "The URL to load, such as https://example.com/", true)],
        json!({"type":"cdp_navigate","url":"https://example.com/"}),
    )
}

fn evaluate_action() -> ActionDefinition {
    action(
        "cdp_evaluate",
        "Run JavaScript in the page; its value (promises awaited) arrives as cdp_evaluated.",
        vec![parameter(
            "expression",
            "string",
            "The script, such as document.querySelector('h1').textContent",
            true,
        )],
        json!({"type":"cdp_evaluate","expression":"document.title"}),
    )
}

fn call_action() -> ActionDefinition {
    action(
        "cdp_call",
        "Call any DevTools method on the page (or on the browser); the result arrives as cdp_call_result.",
        vec![
            parameter("method", "string", "The method, Domain.method, such as Page.captureScreenshot or DOM.getDocument", true),
            parameter("params", "object", "Its parameters. Default {}", false),
            parameter("browser", "boolean", "True to send it to the browser instead of the page (Browser.*, Target.*). Default false", false),
        ],
        json!({"type":"cdp_call","method":"Page.getNavigationHistory","params":{}}),
    )
}

fn disconnect_action() -> ActionDefinition {
    action(
        "disconnect",
        "Close the DevTools connection; the browser keeps running",
        vec![],
        json!({"type":"disconnect"}),
    )
}

fn actions() -> Vec<ActionDefinition> {
    vec![
        navigate_action(),
        evaluate_action(),
        call_action(),
        disconnect_action(),
    ]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "cdp_connected",
        "Attached to a page of the browser. Load a URL or run a script.",
        navigate_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("product", "string", "The browser and its version", true),
        parameter(
            "protocol_version",
            "string",
            "The DevTools protocol version",
            true,
        ),
        parameter("user_agent", "string", "The browser's User-Agent", true),
        parameter("target_id", "string", "Id of the page attached to", true),
        parameter("url", "string", "URL the page shows", true),
    ])
    .with_actions(actions())
});

pub static NAVIGATED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "cdp_navigated",
        "A navigation finished, or failed.",
        evaluate_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("url", "string", "The URL that was loaded", true),
        parameter("ok", "boolean", "True when the page loaded", true),
        parameter(
            "error",
            "string",
            "The browser's network error when it did not, such as net::ERR_CONNECTION_REFUSED",
            false,
        ),
        parameter("title", "string", "The page's title once loaded", false),
    ])
    .with_actions(actions())
});

pub static EVALUATED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "cdp_evaluated",
        "A script ran in the page.",
        disconnect_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("expression", "string", "The script that ran", true),
        parameter(
            "value",
            "any",
            "What it evaluated to, as JSON (absent when undefined or when it threw)",
            false,
        ),
        parameter(
            "exception",
            "string",
            "The error it threw, when it threw",
            false,
        ),
    ])
    .with_actions(actions())
});

pub static CALL_RESULT_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "cdp_call_result",
        "A DevTools method answered.",
        disconnect_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("method", "string", "The method that was called", true),
        parameter("result", "object", "Its result, when it succeeded", false),
        parameter(
            "error",
            "string",
            "The browser's error message, when it failed",
            false,
        ),
    ])
    .with_actions(actions())
});

pub fn url(v: &Value) -> Result<String> {
    let url = v["url"].as_str().context("url must be a string")?;
    ensure!(
        !url.is_empty() && url.len() <= 8192,
        "url must be 1 to 8192 bytes"
    );
    Ok(url.to_string())
}

pub fn expression(v: &Value) -> Result<String> {
    let expression = v["expression"]
        .as_str()
        .context("expression must be a string")?;
    ensure!(
        !expression.is_empty() && expression.len() <= 256 * 1024,
        "expression must be 1 to 262144 bytes"
    );
    Ok(expression.to_string())
}

pub fn call(v: &Value) -> Result<(String, Value, bool)> {
    let method = crate::server::chrome_devtools::actions::event_name(v)?;
    let params = match &v["params"] {
        Value::Null => json!({}),
        p if p.is_object() => p.clone(),
        _ => bail!("params must be an object"),
    };
    ensure!(
        crate::utils::json_budget::within_budget(&params, 256 * 1024, 20_000, 64),
        "params is too large or too deeply nested"
    );
    Ok((method, params, v["browser"] == json!(true)))
}

impl Protocol for ChromeDevtoolsClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "Chrome DevTools"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>HTTP>WebSocket>CDP"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "chrome devtools",
            "devtools protocol",
            "chrome devtools protocol",
            "remote debugging port",
            "drive chrome",
        ]
    }
    fn description(&self) -> &'static str {
        "Chrome DevTools Protocol client: attaches to a browser's remote debugging port, loads pages and runs scripts in them"
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        actions()
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![
            CONNECTED_EVENT.clone(),
            NAVIGATED_EVENT.clone(),
            EVALUATED_EVENT.clone(),
            CALL_RESULT_EVENT.clone(),
        ]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![ParameterDefinition {
            name: "load_timeout_secs".into(),
            type_hint: "number".into(),
            description:
                "Seconds to wait for a page to finish loading after cdp_navigate (1..=600)".into(),
            required: false,
            example: json!(60),
            default: Some(json!(super::LOAD_TIMEOUT.as_secs())),
        }]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .well_known_port(9222)
            .implementation("Hand-written HTTP for /json/version, tokio-tungstenite for the WebSocket; attaches to the first page (or creates one) in flatten mode, enables Page and Runtime, and runs one method at a time")
            .llm_control("Which pages to load, which scripts to run and which other methods to call, and what to do with each result")
            .e2e_testing("tests/client/chrome_devtools: a real headless Google Chrome loading a page from a local server and evaluating in it, and NetGet's own server")
            .notes("Connects to the address it was given whatever host /json/version names, so a browser cannot redirect it. Events other than the load it waits for are not reported. Messages are capped at 8 MiB; methods have a 30 s deadline and loads load_timeout_secs.")
            .max_inbound_bytes(super::MAX_MESSAGE_BYTES)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            // Results of the model's later actions (and injected ones) queue while it answers
            // an earlier one; with batching on the dispatcher answers everything waiting.
            .batching(BatchingMode::On)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Connect to Chrome's DevTools at 127.0.0.1:9222, open https://example.com and tell me the page heading"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"chrome-devtools","remote_addr":"127.0.0.1:9222","instruction":"Open https://example.com and read its heading"});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"cdp_connected","handler":{"type":"static","actions":[{"type":"cdp_navigate","url":"https://example.com/"}]}},
            {"event_pattern":"cdp_navigated","handler":{"type":"static","actions":[{"type":"cdp_evaluate","expression":"document.querySelector('h1').textContent"}]}},
            {"event_pattern":"cdp_evaluated","handler":{"type":"static","actions":[{"type":"disconnect"}]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][0]["handler"] = json!({"type":"script","language":"python","code":"import json\nprint(json.dumps({'actions':[{'type':'cdp_navigate','url':'https://example.com/'}]}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Client for ChromeDevtoolsClientProtocol {
    fn connect(
        &self,
        ctx: ConnectContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::connect(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ClientActionResult> {
        let name = v["type"].as_str().unwrap_or_default().to_string();
        match name.as_str() {
            "cdp_navigate" => {
                url(&v)?;
            }
            "cdp_evaluate" => {
                expression(&v)?;
            }
            "cdp_call" => {
                call(&v)?;
            }
            "disconnect" => return Ok(ClientActionResult::Disconnect),
            _ => bail!("Unknown Chrome DevTools client action"),
        }
        Ok(ClientActionResult::Custom { name, data: v })
    }
}
