"""pyiso8583 (an independent ISO 8583 codec) on either end of a NetGet ISO 8583 connection.

Usage: peer.py client HOST PORT HEADER     encode requests, send, decode NetGet's answers
       peer.py server HEADER               listen on 127.0.0.1:0 (port printed first), answer

HEADER is 2-byte-binary or 4-byte-ascii. Every message is encoded and decoded by pyiso8583's
`default_ascii` specification; only the length header and the socket are written here.
Results are printed as JSON, one object per line.
"""
import json
import socket
import sys

import iso8583
from iso8583.specs import default_ascii as SPEC


def frame(body, header):
    if header == "2-byte-binary":
        return len(body).to_bytes(2, "big") + bytes(body)
    return b"%04d" % len(body) + bytes(body)


def read_exact(sock, n):
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            return None
        out += chunk
    return out


def read_message(sock, header):
    head = read_exact(sock, 2 if header == "2-byte-binary" else 4)
    if head is None:
        return None
    n = int.from_bytes(head, "big") if header == "2-byte-binary" else int(head.decode())
    body = read_exact(sock, n)
    doc, _ = iso8583.decode(bytearray(body), SPEC)
    return doc


def public(doc):
    return {k: v for k, v in doc.items() if k not in ("p", "1")}


mode = sys.argv[1]
if mode == "client":
    host, port, header = sys.argv[2], int(sys.argv[3]), sys.argv[4]
    requests = [
        {"t": "0200", "2": "4111111111111111", "3": "000000", "4": "000000000500",
         "7": "1214103000", "11": "000301", "41": "TERM0001", "49": "978"},
        # Field 100 makes pyiso8583 write a secondary bitmap.
        {"t": "0100", "3": "000000", "4": "000000005000", "11": "000302", "100": "12345"},
        {"t": "0800", "7": "1214103000", "11": "000303", "70": "301"},
    ]
    with socket.create_connection((host, port), timeout=30) as sock:
        for request in requests:
            body, _ = iso8583.encode(request, SPEC)
            sock.sendall(frame(body, header))
            print(json.dumps(public(read_message(sock, header))), flush=True)
elif mode == "server":
    header = sys.argv[2]
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    print(json.dumps({"port": listener.getsockname()[1]}), flush=True)
    listener.settimeout(60)
    conn, _ = listener.accept()
    conn.settimeout(60)
    with conn:
        while True:
            request = read_message(conn, header)
            if request is None:
                break
            print(json.dumps({"received": public(request)}), flush=True)
            mti = request["t"]
            answer = {"t": mti[:2] + str(int(mti[2]) + 1) + mti[3], "39": "00" if mti != "0200" else "51"}
            for field in ("3", "4", "11", "41", "70"):
                if field in request:
                    answer[field] = request[field]
            body, _ = iso8583.encode(answer, SPEC)
            conn.sendall(frame(body, header))
else:
    sys.exit("unknown mode " + mode)
