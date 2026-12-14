"""MySQL Connector/Python (pure-Python protocol implementation) against NetGet's MySQL server.

Driven by connector_python_test.rs, which passes the port and parses the one JSON line this
prints. Every command a session can carry is sent at least once: a password login (the
caching_sha2 fast-auth path), COM_QUERY answered with rows and with an error, a prepared
statement executed twice with bound parameters and then closed, COM_INIT_DB, COM_PING, COM_QUIT.
"""
import json
import sys

import mysql.connector


def text(row):
    return [x.decode() if isinstance(x, (bytes, bytearray)) else x for x in row]


port = int(sys.argv[1])
out = {}
conn = mysql.connector.connect(
    host="127.0.0.1",
    port=port,
    user="root",
    password="netget-does-not-check-this",
    database="netget",
    use_pure=True,
    ssl_disabled=True,
    connection_timeout=20,
)
out["pure"] = not hasattr(conn, "_cmysql")

cur = conn.cursor()
cur.execute("SELECT id, email FROM users")
out["columns"] = list(cur.column_names)
out["rows"] = [text(r) for r in cur.fetchall()]
try:
    cur.execute("SELECT * FROM missing_table")
    cur.fetchall()
    out["error"] = None
except mysql.connector.Error as e:
    out["error"] = [e.errno, e.sqlstate, e.msg]
cur.close()

prepared = conn.cursor(prepared=True)
prepared.execute("SELECT email FROM users WHERE id = ? AND name = ?", (2, "bob"))
out["prepared_first"] = [text(r) for r in prepared.fetchall()]
prepared.execute("SELECT email FROM users WHERE id = ? AND name = ?", (1, "alice"))
out["prepared_second"] = [text(r) for r in prepared.fetchall()]
prepared.close()

conn.cmd_init_db("other_db")
conn.ping()
out["ping"] = True
conn.close()
print(json.dumps(out))
