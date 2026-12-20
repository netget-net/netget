# FastCGI client — Beta, FastCGI 1.0 Responder sessions

Connects to an application (php-fpm, flup, NetGet's responder) and sends Responder requests
with KEEP_CONN over one connection, reconnecting once when the application has closed it.
`fastcgi_request` builds the params a web server would — GATEWAY_INTERFACE, REQUEST_METHOD,
REQUEST_URI, SCRIPT_NAME, SCRIPT_FILENAME (`document_root` + path), DOCUMENT_ROOT, QUERY_STRING,
CONTENT_TYPE/LENGTH, SERVER_*, REMOTE_ADDR, HTTP_* from headers — with `params` overriding,
then PARAMS and STDIN streams. Output is read until END_REQUEST (STDOUT ≤1 MiB + headers,
STDERR ≤64 KiB) and raised as `fastcgi_response` with the parsed CGI status, headers and body,
stderr, app and protocol status. After `request_timeout_secs` (30) it sends ABORT_REQUEST and
waits 5 s more; the event says `aborted`. `fastcgi_get_values` sends GET_VALUES. Shares
`src/server/fastcgi/record.rs`.

The flup peer test confirms that a model chooses a follow-up POST from a GET response and
the application receives its header and body. It also exercises response framing, an
empty GET_VALUES result and timeout abort. The independent peer evidence covers Responder
sessions on an open connection.

Every operation requested by the connect handler or injected by an operator starts at depth
zero. The actions returned for its response use the next depth. After four follow-up levels,
the dispatcher still shows the response to its handler. A disconnect remains eligible for
the action queue, subject to its capacity.
Further requests are refused with `decision=followup_depth`. Operator injections each start a
fresh chain.

The event and internal-action queues each hold 16 entries. The dispatcher offers actions to its
queue without waiting. When it fills, it keeps the actions already queued and logs
`decision=followup_queue_full` for the rest of that answer. This lets the dispatcher drain peer
responses while the session drains actions. The operator's command channel is separate.
