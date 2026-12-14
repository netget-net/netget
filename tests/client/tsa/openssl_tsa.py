"""An HTTP front for OpenSSL's time-stamping authority, for NetGet's TSA client tests.

Every time-stamp decision and every byte of every response is `openssl ts -reply`'s: this
script only carries a POST body to it and its output back (RFC 3161 section 3.4), and prints
OpenSSL's own reading of each request (`openssl ts -query -text`) so a test can see what the
authority received. OpenSSL ships no HTTP listener for its TSA, which is why this exists.

Usage: python3 openssl_tsa.py PORT DIR
DIR holds tsa.cnf (its paths relative to DIR), tsa.pem, tsa.key, chain.pem and tsaserial.
"""
import http.server, os, subprocess, sys, tempfile, threading

port, root = int(sys.argv[1]), sys.argv[2]
lock = threading.Lock()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 64 * 1024:
            self.send_error(413)
            return
        body = self.rfile.read(length)
        with lock, tempfile.TemporaryDirectory() as tmp:
            query, reply = os.path.join(tmp, "q.tsq"), os.path.join(tmp, "r.tsr")
            with open(query, "wb") as f:
                f.write(body)
            text = subprocess.run(["openssl", "ts", "-query", "-in", query, "-text"],
                                  cwd=root, capture_output=True, text=True, timeout=30)
            print("=== request (%s)" % self.headers.get("Content-Type"), flush=True)
            print(text.stdout if text.returncode == 0 else "unreadable: " + text.stderr, flush=True)
            made = subprocess.run(["openssl", "ts", "-reply", "-config", "tsa.cnf", "-queryfile", query,
                                   "-signer", "tsa.pem", "-inkey", "tsa.key", "-chain", "chain.pem", "-out", reply],
                                  cwd=root, capture_output=True, text=True, timeout=30)
            print("=== reply exit %d: %s" % (made.returncode, (made.stdout + made.stderr).strip()), flush=True)
            data = open(reply, "rb").read() if os.path.exists(reply) else b""
        if not data:
            self.send_error(500)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/timestamp-reply")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
print("openssl_tsa listening on 127.0.0.1:%d" % port, flush=True)
server.serve_forever()
