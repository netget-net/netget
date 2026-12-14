"""pychrome as a DevTools client: the browser's HTTP endpoints, then a page's own WebSocket.

    pychrome_peer.py <port>     prints one JSON object of what pychrome returned
"""
import json
import sys
import threading

import pychrome

port = sys.argv[1]
browser = pychrome.Browser(url=f"http://127.0.0.1:{port}")
out = {"version": browser.version()["Browser"]}
tab = browser.list_tab()[0]
loaded = threading.Event()
tab.set_listener("Page.loadEventFired", lambda **_: loaded.set())
tab.start()
tab.call_method("Page.enable", _timeout=20)
out["navigate"] = tab.call_method("Page.navigate", url="https://example.test/pychrome", _timeout=20)
out["loaded"] = loaded.wait(20)
out["title"] = tab.call_method("Runtime.evaluate", expression="document.title", returnByValue=True, _timeout=20)["result"]["value"]
out["cookies"] = tab.call_method("Network.getCookies", _timeout=20)["cookies"]
tab.stop()
print(json.dumps(out))
