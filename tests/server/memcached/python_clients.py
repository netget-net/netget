# Two independent pure-Python memcached clients against NetGet's memcached server:
# pymemcache (Pinterest) and python-memcached (the original Python client). Neither shares a line
# with the other, with libmemcached, or with the server's framer. Between them they send every
# verb the server implements: get, gets, set, add, replace, append, prepend, cas, delete, incr,
# decr, touch, stats, version, flush_all and quit.
#
# The model behind the server answers deterministically from the event (see the mock in
# python_clients_test.rs): every store succeeds only if the data block is b"data-<key>", so a
# True here is also an assertion that the server counted the data block correctly.
#
# Usage: python3 python_clients.py <port> pymemcache|python-memcached. Prints "ok <step>" per
# verified step and exits non-zero on the first wrong answer, naming it.
import sys

port = int(sys.argv[1])
which = sys.argv[2]


def check(step, cond, detail):
    if not cond:
        print(f"FAIL {which} {step}: {detail}", flush=True)
        sys.exit(1)
    print(f"ok {which} {step}", flush=True)


def text(v):
    return v.decode() if isinstance(v, bytes) else v


def data(key):
    return f"data-{key}".encode()


if which == "pymemcache":
    from pymemcache.client.base import Client

    c = Client(("127.0.0.1", port), connect_timeout=30, timeout=60, default_noreply=False)
    motd = c.get("motd")
    check("get", text(motd) == "value-of-motd", repr(motd))
    check("get miss", c.get("missing") is None, "a miss must be None")
    many = c.get_many(["a", "b", "missing"])
    check("get many", {k: text(v) for k, v in many.items()} == {"a": "value-of-a", "b": "value-of-b"},
          repr(many))
    value, cas = c.gets("token")
    check("gets", text(value) == "value-of-token" and int(cas) == 4242, repr((value, cas)))
    check("set", c.set("k1", data("k1")) is True, "set was not STORED")
    check("add", c.add("k2", data("k2")) is True, "add was not STORED")
    check("add existing", c.add("exists", data("exists")) is False, "add of an existing key")
    check("replace", c.replace("k3", data("k3")) is True, "replace was not STORED")
    check("append", c.append("k4", data("k4")) is True, "append was not STORED")
    check("prepend", c.prepend("k5", data("k5")) is True, "prepend was not STORED")
    check("cas", c.cas("token", data("token"), 4242) is True, "cas with the right unique")
    check("cas conflict", c.cas("token", data("token"), 1) is False, "cas with a stale unique")
    check("delete", c.delete("k1") is True, "delete was not DELETED")
    check("delete miss", c.delete("missing") is False, "delete of a missing key")
    check("incr", c.incr("counter", 5) == 15, "incr 5 from 10")
    check("decr", c.decr("counter", 3) == 7, "decr 3 from 10")
    check("incr miss", c.incr("missing", 1) is None, "incr of a missing key")
    check("touch", c.touch("k2", 60) is True, "touch was not TOUCHED")
    stats = {text(k): text(v) for k, v in c.stats().items()}
    check("stats", str(stats.get("pid")) == "4242" and stats.get("version") == "1.6.45",
          repr(stats))
    version = c.version()
    check("version", text(version) == "1.6.45", repr(version))
    check("flush_all", c.flush_all() is True, "flush_all was not OK")
    c.quit()
    print("ok pymemcache quit", flush=True)
elif which == "python-memcached":
    import memcache

    c = memcache.Client([f"127.0.0.1:{port}"], socket_timeout=60, cache_cas=True)
    motd = c.get("motd")
    check("get", text(motd) == "value-of-motd", repr(motd))
    check("get miss", c.get("missing") is None, "a miss must be None")
    many = c.get_multi(["a", "b", "missing"])
    check("get multi", {k: text(v) for k, v in many.items()} == {"a": "value-of-a", "b": "value-of-b"},
          repr(many))
    check("gets", text(c.gets("token")) == "value-of-token", repr(c.cas_ids))
    unique = c.cas_ids.get("token", c.cas_ids.get(b"token"))
    check("gets unique", unique is not None and int(unique) == 4242, repr(c.cas_ids))
    check("cas", bool(c.cas("token", data("token"))), "cas with the unique gets returned")
    check("set", bool(c.set("k1", data("k1"))), "set was not STORED")
    check("add", bool(c.add("k2", data("k2"))), "add was not STORED")
    check("add existing", not c.add("exists", data("exists")), "add of an existing key")
    check("replace", bool(c.replace("k3", data("k3"))), "replace was not STORED")
    check("append", bool(c.append("k4", data("k4"))), "append was not STORED")
    check("prepend", bool(c.prepend("k5", data("k5"))), "prepend was not STORED")
    check("delete", bool(c.delete("k1")), "delete was not DELETED")
    check("incr", c.incr("counter", 5) == 15, "incr 5 from 10")
    check("decr", c.decr("counter", 3) == 7, "decr 3 from 10")
    check("touch", bool(c.touch("k2", 60)), "touch was not TOUCHED")
    stats = c.get_stats()
    flat = {text(k): text(v).strip() for _, s in stats for k, v in s.items()}
    check("stats", flat.get("pid") == "4242" and flat.get("version") == "1.6.45", repr(stats))
    # python-memcached's flush_all returns nothing; the Rust side asserts the server saw it.
    c.flush_all()
    print("ok python-memcached flush_all", flush=True)
    check("get after flush_all", text(c.get("motd")) == "value-of-motd", "the session outlived flush_all")
    c.disconnect_all()
else:
    sys.exit(f"unknown client {which}")

print("ALL OK", flush=True)
