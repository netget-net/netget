use crate::llm::actions::{
    protocol_trait::{ActionResult, Protocol, Server},
    ActionDefinition, Parameter, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{EventType, SpawnContext};
use crate::state::app_state::AppState;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct ChromeDevtoolsProtocol;
impl ChromeDevtoolsProtocol {
    pub fn new() -> Self {
        Self
    }
}

pub fn parameter(name: &str, kind: &str, description: &str, required: bool) -> Parameter {
    Parameter {
        name: name.into(),
        type_hint: kind.into(),
        description: description.into(),
        required,
    }
}

pub fn action(
    name: &str,
    description: &str,
    parameters: Vec<Parameter>,
    example: Value,
) -> ActionDefinition {
    let log_template = match name {
        "cdp_navigation" => LogTemplate::new().with_info("-> CDP page loaded status={status}"),
        "cdp_navigation_failed" => LogTemplate::new().with_info("-> CDP navigation failed {error}"),
        "cdp_evaluate_result" => LogTemplate::new().with_info("-> CDP evaluated"),
        "cdp_exception" => LogTemplate::new().with_info("-> CDP threw {preview(message,80)}"),
        "cdp_error" => LogTemplate::new().with_info("-> CDP error {preview(message,80)}"),
        _ => LogTemplate::new().with_debug(format!("-> CDP {name}")),
    };
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(log_template),
    }
}

fn navigation_action() -> ActionDefinition {
    action(
        "cdp_navigation",
        "The page loads. Say what the server answered and what the page is called; the browser then reports the load.",
        vec![
            parameter("status", "number", "HTTP status of the document, 100-599. Default 200", false),
            parameter("title", "string", "The document's title. Default: none", false),
            parameter("mime_type", "string", "MIME type of the document. Default text/html", false),
            parameter("resources", "array", "Further requests the page makes, each an object with url (required), status (default 200), mime_type and type (Script, Stylesheet, Image, XHR, Fetch...); reported as network events", false),
        ],
        json!({"type":"cdp_navigation","status":200,"title":"Example Domain"}),
    )
}

fn navigation_failed_action() -> ActionDefinition {
    action(
        "cdp_navigation_failed",
        "The page does not load, with the network error Chrome would report.",
        vec![parameter(
            "error",
            "string",
            "A Chrome network error such as net::ERR_NAME_NOT_RESOLVED or net::ERR_CONNECTION_REFUSED",
            true,
        )],
        json!({"type":"cdp_navigation_failed","error":"net::ERR_NAME_NOT_RESOLVED"}),
    )
}

fn evaluate_result_action() -> ActionDefinition {
    action(
        "cdp_evaluate_result",
        "The value the script evaluates to.",
        vec![
            parameter(
                "value",
                "any",
                "The result: a string, number, boolean, null, array or object",
                false,
            ),
            parameter(
                "undefined",
                "boolean",
                "True when the script evaluates to undefined (value is then ignored)",
                false,
            ),
        ],
        json!({"type":"cdp_evaluate_result","value":"Example Domain"}),
    )
}

fn exception_action() -> ActionDefinition {
    action(
        "cdp_exception",
        "The script throws instead of returning a value.",
        vec![parameter(
            "message",
            "string",
            "The error message, such as ReferenceError: foo is not defined",
            true,
        )],
        json!({"type":"cdp_exception","message":"ReferenceError: foo is not defined"}),
    )
}

fn document_action() -> ActionDefinition {
    action(
        "cdp_document",
        "Describe the page's document: its title and the text of its body.",
        vec![
            parameter("title", "string", "The document's title", true),
            parameter("text", "string", "The visible text of the body", true),
        ],
        json!({"type":"cdp_document","title":"Example Domain","text":"This domain is for use in examples."}),
    )
}

fn result_action() -> ActionDefinition {
    action(
        "cdp_result",
        "Answer a DevTools method with its result object, shaped as the protocol defines for that method.",
        vec![parameter(
            "result",
            "object",
            "The result object, such as {\"cookies\": []} for Network.getCookies; {} when the method returns nothing",
            true,
        )],
        json!({"type":"cdp_result","result":{}}),
    )
}

fn error_action() -> ActionDefinition {
    action(
        "cdp_error",
        "Fail a DevTools method, as Chrome does for a method it does not have or parameters it rejects.",
        vec![parameter(
            "message",
            "string",
            "The error message, one line, such as 'Network.getCookies' wasn't found",
            true,
        )],
        json!({"type":"cdp_error","message":"Not supported"}),
    )
}

fn emit_action() -> ActionDefinition {
    action(
        "cdp_emit",
        "Raise a DevTools event on the session that sent the method, after the answer; may accompany any answer.",
        vec![
            parameter("method", "string", "The event name, Domain.event, such as Network.requestWillBeSent", true),
            parameter("params", "object", "The event's parameters", false),
        ],
        json!({"type":"cdp_emit","method":"Log.entryAdded","params":{"entry":{"source":"other","level":"info","text":"hello","timestamp":0}}}),
    )
}

fn target_parameters() -> Vec<Parameter> {
    vec![
        parameter("target_id", "string", "Id of the page target", true),
        parameter("url", "string", "URL the page is showing", true),
    ]
}

pub static NAVIGATE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "cdp_navigate",
        "A client asks a page to load a URL (Page.navigate, Page.reload, or a new page). Decide whether it loads and what it is.",
        navigation_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("target_id", "string", "Id of the page target", true),
        parameter("url", "string", "The URL to load", true),
        parameter("previous_url", "string", "The URL the page showed before", true),
    ])
    .with_actions(vec![navigation_action(), navigation_failed_action(), emit_action()])
});

pub static EVALUATE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "cdp_evaluate",
        "A client runs JavaScript in the page (Runtime.evaluate or Runtime.callFunctionOn). Answer with what it evaluates to.",
        evaluate_result_action().example.clone(),
    )
    .with_parameters({
        let mut parameters = target_parameters();
        parameters.extend([
            parameter("expression", "string", "The script, or for a function call the function's source", true),
            parameter("arguments", "array", "For a function call, the arguments' values (null for an argument passed by object reference)", false),
            parameter("world", "string", "The JavaScript world: main, or the name of an isolated world a client created", true),
            parameter("title", "string", "The page's title as last decided", true),
        ]);
        parameters
    })
    .with_actions(vec![evaluate_result_action(), exception_action(), emit_action()])
});

pub static DOCUMENT_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "cdp_get_document",
        "A client asks for the page's DOM (DOM.getDocument). Describe the document.",
        document_action().example.clone(),
    )
    .with_parameters({
        let mut parameters = target_parameters();
        parameters.push(parameter(
            "title",
            "string",
            "The page's title as last decided",
            true,
        ));
        parameters
    })
    .with_actions(vec![document_action(), error_action()])
});

pub static METHOD_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "cdp_method",
        "A client called a DevTools method this browser does not answer by itself. Answer with its result, or fail it.",
        error_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("method", "string", "The method, Domain.method", true),
        parameter("params", "object", "The parameters the client sent with the method, as JSON", true),
        parameter("target_id", "string", "The page target the method was sent to; empty for the browser itself", true),
        parameter("url", "string", "URL of that page; empty for the browser itself", true),
    ])
    .with_actions(vec![result_action(), error_action(), emit_action()])
});

/// A one-line message from a handler, bounded.
pub fn message(v: &Value, name: &str) -> Result<String> {
    let text = v[name]
        .as_str()
        .with_context(|| format!("{name} must be a string"))?;
    ensure!(
        !text.is_empty() && text.len() <= 1024 && !crate::utils::sanitize::has_controls(text),
        "{name} must be one line of 1 to 1024 bytes"
    );
    Ok(text.to_string())
}

/// An event name `Domain.event`.
pub fn event_name(v: &Value) -> Result<String> {
    let method = v["method"].as_str().context("method must be a string")?;
    let (domain, event) = method.split_once('.').context("method is Domain.event")?;
    ensure!(
        !domain.is_empty()
            && !event.is_empty()
            && method.len() <= 128
            && method
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.'),
        "method is Domain.event in letters and digits"
    );
    Ok(method.to_string())
}

impl Protocol for ChromeDevtoolsProtocol {
    fn protocol_name(&self) -> &'static str {
        "Chrome DevTools"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>HTTP>WebSocket>CDP"
    }
    fn description(&self) -> &'static str {
        "Chrome DevTools Protocol endpoint (a fake browser's remote debugging port): puppeteer, Playwright and other CDP clients connect, navigate and evaluate, and the handler decides what pages are and what scripts return"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "chrome devtools",
            "devtools protocol",
            "chrome devtools protocol",
            "remote debugging port",
            "headless chrome",
            "puppeteer",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![
            navigation_action(),
            navigation_failed_action(),
            evaluate_result_action(),
            exception_action(),
            document_action(),
            result_action(),
            error_action(),
            emit_action(),
        ]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![
            NAVIGATE_EVENT.clone(),
            EVALUATE_EVENT.clone(),
            DOCUMENT_EVENT.clone(),
            METHOD_EVENT.clone(),
        ]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "product".into(),
                type_hint: "string".into(),
                description: "Browser name and version reported by /json/version and Browser.getVersion".into(),
                required: false,
                example: json!("HeadlessChrome/131.0.6778.85"),
                default: Some(json!(super::DEFAULT_PRODUCT)),
            },
            ParameterDefinition {
                name: "user_agent".into(),
                type_hint: "string".into(),
                description: "User-Agent string the browser reports".into(),
                required: false,
                example: json!("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36"),
                default: Some(json!(super::DEFAULT_USER_AGENT)),
            },
            ParameterDefinition {
                name: "idle_timeout_secs".into(),
                type_hint: "number".into(),
                description: "Seconds a client may stay silent before its connection is closed (1..=86400)".into(),
                required: false,
                example: json!(600),
                default: Some(json!(super::IDLE_TIMEOUT.as_secs())),
            },
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .well_known_port(9222)
            .implementation("Hand-written HTTP for the discovery endpoints (/json/version, /json/list, /json/new, /json/close, /json/activate) and tokio-tungstenite for the WebSocket; the Target domain with flatten-mode sessions, frame trees, execution contexts and the event sequence of a navigation are Rust's")
            .llm_control("Whether a page loads and what it is called, what scripts evaluate to, the document, network requests a page makes, and the answer to any method the browser does not handle itself")
            .e2e_testing("tests/server/chrome_devtools: raw HTTP and WebSocket, bounds and fail-closed paths; puppeteer-core, chrome-remote-interface and pychrome as clients")
            .notes("9222 is Chrome's documented default for --remote-debugging-port. One browser context; pages are about:blank until navigated; no real DOM, CSS, layout, input or screenshots (those methods go to the handler as cdp_method). Only flatten-mode sessions (what puppeteer and Playwright use). Enable, disable and setter methods are acknowledged without the handler. A handler failure answers the method with a JSON error. WebSocket messages are capped at 1 MiB and JSON nesting at serde's 128 levels; 16 pages per browser, 32 sessions per connection.")
            .request_only("The browser answers what clients send; events follow the methods that cause them")
            .max_inbound_bytes(super::MAX_MESSAGE_BYTES)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            // Every method owes its own answer under its own id.
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Chrome DevTools endpoint on port 9222 that pretends every page is a login form"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"chrome-devtools","port":9222,"instruction":"Be a headless Chrome. Every page loads with status 200 and is titled after its host name."});
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([{"event_pattern":"*","handler":{"type":"script","language":"python","code":"import json,sys\ni=json.load(sys.stdin)\nt=i['event_type_id']\ne=i['event']\nif t=='cdp_navigate': a={'type':'cdp_navigation','status':200,'title':e['url'].split('/')[2] if '//' in e['url'] else e['url']}\nelif t=='cdp_evaluate': a={'type':'cdp_evaluate_result','value':e['title'] if 'title' in e['expression'] else None}\nelif t=='cdp_get_document': a={'type':'cdp_document','title':e['title'],'text':''}\nelse: a={'type':'cdp_error','message':'Not supported'}\nprint(json.dumps({'actions':[a]}))"}}]);
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"cdp_navigate","handler":{"type":"static","actions":[{"type":"cdp_navigation","status":200,"title":"Sign in"}]}},
            {"event_pattern":"cdp_method","handler":{"type":"static","actions":[{"type":"cdp_error","message":"Not supported"}]}}
        ]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Server for ChromeDevtoolsProtocol {
    fn spawn(
        &self,
        ctx: SpawnContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::spawn(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ActionResult> {
        let name = v["type"].as_str().unwrap_or_default().to_string();
        match name.as_str() {
            "cdp_navigation" => {
                if !v["status"].is_null() {
                    ensure!(
                        v["status"]
                            .as_u64()
                            .is_some_and(|s| (100..=599).contains(&s)),
                        "status must be a number from 100 to 599"
                    );
                }
                for field in ["title", "mime_type"] {
                    if !v[field].is_null() {
                        let text = v[field]
                            .as_str()
                            .with_context(|| format!("{field} must be a string"))?;
                        ensure!(text.len() <= 1024, "{field} exceeds 1024 bytes");
                    }
                }
                if !v["resources"].is_null() {
                    let resources = v["resources"]
                        .as_array()
                        .context("resources must be an array")?;
                    ensure!(
                        resources.len() <= super::MAX_RESOURCES,
                        "at most {} resources",
                        super::MAX_RESOURCES
                    );
                    for resource in resources {
                        let url = resource["url"]
                            .as_str()
                            .context("each resource needs a url")?;
                        ensure!(
                            !url.is_empty() && url.len() <= 2048,
                            "a resource url is 1 to 2048 bytes"
                        );
                        if !resource["status"].is_null() {
                            ensure!(
                                resource["status"]
                                    .as_u64()
                                    .is_some_and(|s| (100..=599).contains(&s)),
                                "a resource status is a number from 100 to 599"
                            );
                        }
                    }
                }
            }
            "cdp_navigation_failed" => {
                let error = message(&v, "error")?;
                ensure!(
                    error.starts_with("net::ERR_"),
                    "error is a Chrome network error, net::ERR_..."
                );
            }
            "cdp_evaluate_result" => {
                if !v["undefined"].is_null() {
                    ensure!(v["undefined"].is_boolean(), "undefined must be a boolean");
                }
                ensure!(
                    crate::utils::json_budget::within_budget(
                        &v["value"],
                        super::MAX_MESSAGE_BYTES / 2,
                        100_000,
                        64
                    ),
                    "value is too large or too deeply nested"
                );
            }
            "cdp_exception" | "cdp_error" => {
                message(&v, "message")?;
            }
            "cdp_document" => {
                for field in ["title", "text"] {
                    let text = v[field]
                        .as_str()
                        .with_context(|| format!("{field} must be a string"))?;
                    ensure!(
                        text.len() <= super::MAX_MESSAGE_BYTES / 4,
                        "{field} is too long"
                    );
                }
            }
            "cdp_result" => {
                ensure!(v["result"].is_object(), "result must be an object");
                ensure!(
                    crate::utils::json_budget::within_budget(
                        &v["result"],
                        super::MAX_MESSAGE_BYTES / 2,
                        100_000,
                        64
                    ),
                    "result is too large or too deeply nested"
                );
            }
            "cdp_emit" => {
                event_name(&v)?;
                if !v["params"].is_null() {
                    ensure!(v["params"].is_object(), "params must be an object");
                    ensure!(
                        crate::utils::json_budget::within_budget(
                            &v["params"],
                            super::MAX_MESSAGE_BYTES / 4,
                            50_000,
                            64
                        ),
                        "params is too large or too deeply nested"
                    );
                }
            }
            _ => bail!("Unknown Chrome DevTools server action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}
