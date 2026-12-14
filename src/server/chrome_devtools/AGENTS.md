# Chrome DevTools Protocol server (a fake browser's debugging port)

What `--remote-debugging-port` exposes: the HTTP discovery endpoints and the WebSocket that
puppeteer, Playwright, chrome-remote-interface and other CDP clients drive. The directory is
`chrome_devtools` because `cdp` is the Cisco Discovery Protocol; the base stack name is
`chrome-devtools`. `mod.rs` is HTTP and the upgrade, `session.rs` the browser and its
sessions, `actions.rs` the handler vocabulary.

## What Rust owns

- **HTTP**, hand-written (one request per connection, head capped at 16 KiB):
  `GET /json/version` (with `webSocketDebuggerUrl` built from the request's Host, as Chrome
  builds it), `GET /json` and `/json/list`, `PUT /json/new?<url>` (GET refused with Chrome's
  405 text), `GET /json/close/<id>`, `GET /json/activate/<id>`, and `GET /json/protocol` - a
  descriptor listing exactly the commands and events implemented here, which
  chrome-remote-interface builds its API from. A trailing slash is accepted.
- **WebSocket**: the 101 is written here and tokio-tungstenite frames the rest
  (`from_raw_socket`, masked client frames required, 1 MiB per message and frame). Text frames
  only; a binary frame closes the connection.
- **Messages**: `id` must be an integer, `params` an object; malformed JSON (including nesting
  past serde_json's 128-level limit) is answered `-32700` without an id. Replies echo the id
  and the `sessionId`.
- **Targets and sessions**: one browser context, up to `MAX_TARGETS` (16) pages, each starting
  at about:blank. `Target.setDiscoverTargets`, `setAutoAttach` (browser level attaches every
  page; page level has no children), `attachToTarget`, `detachFromTarget`, `createTarget`,
  `closeTarget`, `getTargets`, `getTargetInfo`, `getBrowserContexts`. Only flatten mode;
  `MAX_SESSIONS` (32) per connection. A page endpoint (`/devtools/page/<id>`) is a session
  without a `sessionId`.
- **Frames and contexts**: `Page.getFrameTree`; `Runtime.enable` announces the main world and
  every isolated world (`Page.createIsolatedWorld`, or a `worldName` given to
  `Page.addScriptToEvaluateOnNewDocument`); every navigation clears them and announces new ids,
  which is what puppeteer's `page.title()` waits for. An evaluation in a context id that no
  longer exists is refused as Chrome refuses it.
- **A navigation's events**, on the session that navigated and only for the domains it enabled:
  `Page.frameStartedLoading`, the document's `Network.requestWillBeSent` /
  `responseReceived` / `loadingFinished` (request id = loader id, so puppeteer's `goto` gets
  its response), `Runtime.executionContextsCleared`, `Page.frameNavigated`, new contexts, the
  handler's resources as network events, `domContentEventFired`, `loadEventFired`, the
  lifecycle events when enabled, `frameStoppedLoading`, then `Target.targetInfoChanged`. A
  failed load answers `errorText` and raises `Network.loadingFailed` and no load events.
- **Acknowledged without the handler**: every `*.enable`, `*.disable` and `*.set…` method, and
  a short list of no-op housekeeping methods (`Runtime.runIfWaitingForDebugger`,
  `releaseObject`, `addBinding`, `Page.bringToFront`, …). `Browser.getVersion` comes from the
  `product` and `user_agent` startup parameters.

## What the handler decides

| Event | Raised by | Answers |
|---|---|---|
| `cdp_navigate` | `Page.navigate`, `Page.reload`, `Target.createTarget` / `/json/new` with a URL | `cdp_navigation {status, title, mime_type, resources}` (`status` required, and each resource's too: an omitted one is refused, never read as 200), `cdp_navigation_failed {error}` |
| `cdp_evaluate` | `Runtime.evaluate`, `Runtime.callFunctionOn` | `cdp_evaluate_result {value, undefined}`, `cdp_exception {message}` |
| `cdp_get_document` | `DOM.getDocument` | `cdp_document {title, text}` (built into a node tree), `cdp_error` |
| `cdp_method` | any other method | `cdp_result {result}`, `cdp_error {message}` |

`cdp_emit {method, params}` may accompany any answer; its events follow the reply. The script
shown in `cdp_evaluate` has the `//# sourceURL=` lines clients append removed; a function call
shows the function's source and its arguments' values. A value is returned by value when the
client asked for that, otherwise primitives inline and objects as an `objectId` (nothing is
kept behind it: `Runtime.getProperties` on it goes to the handler).

## Failure modes and bounds

A method no handler answers, or answers with something that cannot be sent, gets
`{"code": -32000, "message": "request could not be processed"}` (`WireFailure`); a navigation
nobody decides does not happen and raises no events; `/json/new` answers 500. A reply larger
than 1 MiB is replaced by an error. Idle deadline `idle_timeout_secs` (default 600), 30 s write
deadline, the shared connection cap.

## Not implemented

A real DOM, CSS, layout, input, screenshots, workers and iframes (no child frames), several
browser contexts, non-flatten sessions, `Target.sendMessageToTarget`, events pushed to other
connections (a page closed on one connection is noticed by another when it next uses it). The
`set…` rule acknowledges a few setters that return values in Chrome (`Network.setCookie`
answers `{}`, not `{"success": true}`).

## Maturity

Experimental. puppeteer-core 25.18.1, chrome-remote-interface 0.34.0 and pychrome 0.2.4 each
complete a session in `tests/server/chrome_devtools/real_client_test.rs`. Rated below Beta
because the surface is a small fraction of the protocol and two of the three clients are thin
wrappers that send only what they are told; Playwright's `connect_over_cdp` was not exercised.
