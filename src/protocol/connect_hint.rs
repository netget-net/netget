//! The command line that reaches a running server with a real client.
//!
//! A server that has just started is only useful once something talks to it, and the
//! operator's next step is to point a client at it: `redis-cli -h 127.0.0.1 -p 6380`,
//! `curl http://127.0.0.1:8080/`, `ssh -p 2222 user@127.0.0.1`. Each protocol declares its
//! command in `metadata()` ([`ConnectHint`]), never here — this module only substitutes the
//! address the server actually bound and validates templates. The dashboard card, MCP
//! `start_server` / `server_status`, a non-interactive run and `--ready-file` all render
//! through [`for_server`], so they cannot disagree.
//!
//! Placeholders: `{host}` (the host a client dials), `{port}`, and `{addr}` (`host:port`, an
//! IPv6 host in brackets, for URLs and `host:port` arguments). A server bound to the
//! unspecified address (`0.0.0.0`, `::`) is dialled on the loopback address of the same
//! family, which is what a client on this machine uses.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::protocol::metadata::ConnectHint;

/// Every placeholder a template may use.
pub const PLACEHOLDERS: &[&str] = &["{host}", "{port}", "{addr}"];

/// The address a client on this host dials to reach a server bound to `bound`.
pub fn dial_address(bound: SocketAddr) -> SocketAddr {
    let ip = match bound.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, bound.port())
}

/// `template` with the placeholders replaced by the address a client dials.
pub fn render(template: &str, bound: SocketAddr) -> String {
    let dial = dial_address(bound);
    template
        .replace("{addr}", &dial.to_string())
        .replace("{host}", &dial.ip().to_string())
        .replace("{port}", &dial.port().to_string())
}

/// Why `template` cannot be a hint, if it cannot: a `{word}` that is not a placeholder (a
/// typo would be printed literally), or no port at all — every hint is for a server that
/// listens somewhere, and a command that does not say where reaches the default port.
pub fn validate(template: &str) -> Result<(), String> {
    if template.trim().is_empty() {
        return Err("the command is empty".to_string());
    }
    if template.contains('\n') {
        return Err("the command spans lines".to_string());
    }
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let word: String = after
            .chars()
            .take_while(|c| c.is_ascii_lowercase() || *c == '_')
            .collect();
        if !word.is_empty() && after[word.len()..].starts_with('}') {
            let token = format!("{{{word}}}");
            if !PLACEHOLDERS.contains(&token.as_str()) {
                return Err(format!(
                    "`{token}` is not a placeholder (use {})",
                    PLACEHOLDERS.join(", ")
                ));
            }
        }
        rest = after;
    }
    if !template.contains("{port}") && !template.contains("{addr}") {
        return Err("the command never says the port ({port} or {addr})".to_string());
    }
    Ok(())
}

/// A boolean startup parameter as given, for a `Server::connect_hint` override (`None` when
/// absent or not a boolean — the protocol's own default then applies).
pub fn param_bool(params: Option<&serde_json::Value>, key: &str) -> Option<bool> {
    params?.get(key)?.as_bool()
}

/// A string startup parameter as given, for a `Server::connect_hint` override.
pub fn param_str<'a>(params: Option<&'a serde_json::Value>, key: &str) -> Option<&'a str> {
    params?.get(key)?.as_str()
}

/// The command that reaches one running server, or `None` when its protocol declares none,
/// it is not compiled into this build, or it has no listening address.
pub fn for_server(
    protocol_name: &str,
    startup_params: Option<&serde_json::Value>,
    local_addr: Option<SocketAddr>,
) -> Option<String> {
    let addr = local_addr?;
    let protocol = crate::protocol::server_registry::registry()
        .resolve(protocol_name)
        .ok()?;
    match protocol.connect_hint(startup_params) {
        ConnectHint::Command(template) => Some(render(template, addr)),
        ConnectHint::NoStandardClient(_) | ConnectHint::Undeclared => None,
    }
}
