# Chrome DevTools client tests

- `real_server_test.rs` starts a real headless Google Chrome (`NETGET_CHROME`, or the usual
  install paths) on an OS-assigned port read from `DevToolsActivePort`, with a profile of its
  own and background networking off, and a one-page HTTP server on 127.0.0.1. Static
  handlers navigate to that page, evaluate an element the page's script filled in, a promise
  and a throw, and call `Page.getNavigationHistory`. The assertions come from Chrome's side:
  the request the local server received and the values Chrome computed. Fails without Chrome.
- `session_test.rs` runs the client against NetGet's own endpoint: a load and a refused one,
  a value and a throw, a method on the page, on the browser, and one for the server's handler
  with its parameters; refusals before the wire; and connects that fail (nothing listening,
  an HTTP server that is not a browser, a bad startup parameter).
- `e2e_test.rs` runs the binary with a mocked model against NetGet's endpoint answered by
  static rules: `open_client`, then a navigation, a script built from the title the browser
  reported, and a disconnect, each asserted from the endpoint's own records. 4 model calls.
