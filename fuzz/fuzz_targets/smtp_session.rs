//! `netget::server::smtp` — what an SMTP server does with a client's bytes, pre-authentication.
//!
//! The input is everything a client sends. It is cut into lines as the server cuts them (at
//! `\n`, line ending kept), and each command line goes through every function that reads one:
//! `ehlo_reply` (answered by NetGet, not the model), `declared_size` (`MAIL FROM … SIZE=`),
//! `smtp_command_event_data` (address and domain split out), `smtp_batch_role` and
//! `smtp_preferred_actions`. A line that is exactly `DATA` switches to message text, read as
//! `read_message` reads it — `ends_message` for `<CRLF>.<CRLF>` only, `unstuff_line` — and the
//! message is handed to `smtp_message_event_data`, the header/body split the model is shown.
//!
//! SMTP has no nesting, so the corpus's depth bomb (thousands of nested angle brackets and
//! folded header continuations) is there to hold the line and header walks, not a recursion.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netget::server::smtp::{
    declared_size, ehlo_reply, ends_message, greeting_hostname, smtp_batch_role,
    smtp_command_event_data, smtp_message_event_data, smtp_preferred_actions, unstuff_line,
    MAX_EVENT_BODY_BYTES, MAX_EVENT_HEADERS,
};

fuzz_target!(|data: &[u8]| {
    let mut in_data = false;
    let mut message: Vec<u8> = Vec::new();
    let mut prev_ended_crlf = true;
    for line in data.split_inclusive(|&b| b == b'\n') {
        if in_data {
            if ends_message(line, prev_ended_crlf) {
                check_message(&message);
                message.clear();
                in_data = false;
                prev_ended_crlf = true;
                continue;
            }
            prev_ended_crlf = line.ends_with(b"\r\n");
            let text = unstuff_line(line);
            assert!(text.len() + 1 >= line.len());
            message.extend_from_slice(text);
            continue;
        }
        let command = String::from_utf8_lossy(line);
        let command = command.trim_end_matches(['\r', '\n']);
        if let Some(reply) = ehlo_reply(command, "mx.example.invalid") {
            assert!(reply.ends_with(b"\r\n"), "an EHLO reply without CRLF");
            assert!(reply.starts_with(b"250") || reply.starts_with(b"501"));
        }
        let _ = declared_size(command);
        let event = smtp_command_event_data(command, false);
        assert_eq!(event["command"], command);
        let _ = smtp_batch_role(command);
        let _ = smtp_preferred_actions(command, false);
        let _ = greeting_hostname(line);
        if command.eq_ignore_ascii_case("DATA") {
            in_data = true;
        }
    }
    // A client that hung up mid-message: what had arrived is still a message to the parser.
    check_message(&message);
    check_message(data);
});

fn check_message(message: &[u8]) {
    let event = smtp_message_event_data(message);
    assert_eq!(event["message_bytes"], message.len());
    let body = event["body"].as_str().expect("body is text");
    assert!(
        body.len() <= MAX_EVENT_BODY_BYTES,
        "body of {} bytes",
        body.len()
    );
    let headers = event["headers"].as_object().expect("headers is an object");
    assert!(headers.len() <= MAX_EVENT_HEADERS);
}
