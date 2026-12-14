# Chrome DevTools server tests

- `wire_test.rs` speaks HTTP and WebSocket by hand (`Cdp`). The browser is a script handler
  (`BROWSER_SCRIPT`): pages titled after their last path segment, `/missing` answering 404,
  `fail.test` not resolving, a few scripts with answers, `boom` throwing, one cookie.
  Covered: every discovery endpoint (with `/json/new` loading through the handler and
  refusing GET, a failed load not creating a page, the protocol descriptor, a trailing slash,
  unknown ids refused at the upgrade); a puppeteer-shaped session on the browser endpoint -
  discovery, auto-attach, the enable calls, frame tree, contexts, an isolated world, a
  navigation's events in order on the right session, contexts recreated, evaluation by value
  and by reference in each world, a stale context, a throw, the document, a method for the
  handler and one it refuses, a failed load, a second page closed and its session gone; a page
  endpoint without sessions (no Network events when Network was not enabled); malformed JSON,
  a depth bomb, missing ids, bad sessions and params, both caps, a message of exactly 1 MiB
  and one byte more, a binary frame, an oversized HTTP head, the idle deadline; and the JSON
  error for each method no handler answers or answers unusably.
- `e2e_test.rs` runs the binary with a mocked model: `open_server`, a navigation, an
  evaluation and a method with an emitted event. 4 model calls.
- `real_client_test.rs` runs puppeteer-core, chrome-remote-interface and pychrome, each
  through a recording relay so the test can print every method the client sent (read from its
  masked frames). puppeteer connects by browser URL, uses the existing page, goes to pages
  that load, answer 404 and fail, evaluates, throws, opens and closes a second page;
  chrome-remote-interface uses its defaults (the protocol from `/json/protocol`, the page's
  own WebSocket); pychrome drives a page endpoint. All fail when absent:
  `python3 tests/server/chrome_devtools/install_peers.py <root>` prints
  `NETGET_CDP_NODE_PEERS` and `NETGET_CDP_PYTHON`; Node must be on PATH.
