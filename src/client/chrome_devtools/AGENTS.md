# Chrome DevTools Protocol client

Drives a browser's remote debugging port. `connect` reads `/json/version` over a plain
HTTP/1.1 request (64 KiB at most), takes only the *path* of `webSocketDebuggerUrl` and
connects to the address it was given - a browser cannot point it elsewhere - then
`Target.getTargets`, the first page (or `Target.createTarget` when there is none),
`Target.attachToTarget` in flatten mode, `Page.enable`, `Runtime.enable` and a read of
`location.href`. The connected event carries the product, protocol version, User-Agent,
target id and URL.

## Actions and events

| Action | Methods | Event |
|---|---|---|
| `cdp_navigate {url}` | `Page.navigate`, then waits for this session's `Page.loadEventFired` (`load_timeout_secs`, default 30) and reads `document.title` | `cdp_navigated {url, ok, title}` or `{url, ok: false, error}` |
| `cdp_evaluate {expression}` | `Runtime.evaluate` by value, promises awaited | `cdp_evaluated {expression, value}` or `{expression, exception}` |
| `cdp_call {method, params, browser}` | any method, on the page's session or (with `browser`) the browser | `cdp_call_result {method, result}` or `{method, error}` |
| `disconnect` | closes the WebSocket; the browser keeps running | - |

One method at a time. Events nobody waits for are read and dropped, so the browser never
blocks on an unread socket. A same-document navigation (no `loaderId`) does not wait for a
load. An error from the browser is a result, not a disconnection.

## Bounds

8 MiB per message, 30 s per method, `load_timeout_secs` (1..=600) per load, 256 KiB per
script and per call's parameters (64 levels deep).

## Maturity

Experimental. `tests/client/chrome_devtools/real_server_test.rs` drives a real headless
Google Chrome: the handlers' actions make Chrome fetch a page from a local server, and the
assertions are the request that server received and what Chrome's DOM evaluated to.
