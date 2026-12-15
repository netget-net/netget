# pymongo — MongoDB's official Python driver, with its own C BSON codec — against NetGet's
# MongoDB server. Run by pymongo_client_test.rs as `python3 -I pymongo_client.py <port>`.
#
# pymongo 4.18 opens every connection with an OP_MSG `hello` (PYTHON-5713; the legacy OP_QUERY
# handshake is mongosh's, in real_client_test.rs). Then: ping, find, insert_one, insert_many (a
# kind-1 document sequence), update_one, delete_one, a command the model refuses, an unacknowledged (w=0)
# insert, and a find on the same pooled connection straight after it — which only works if the
# server wrote nothing back for the w=0 write, because pymongo checks every reply's responseTo.
#
# Prints "ok <step>" per verified step, "ALL OK" at the end, and exits non-zero on the first
# answer it does not accept.
import sys

from pymongo import MongoClient
from pymongo.errors import OperationFailure
from pymongo.write_concern import WriteConcern

port = int(sys.argv[1])


def check(step, cond, detail):
    if not cond:
        print(f"FAIL {step}: {detail}", flush=True)
        sys.exit(1)
    print(f"ok {step}", flush=True)


client = MongoClient(
    f"mongodb://127.0.0.1:{port}/?directConnection=true",
    maxPoolSize=1,
    serverSelectionTimeoutMS=30000,
    socketTimeoutMS=60000,
    connectTimeoutMS=30000,
)
db = client["testdb"]

check("ping", client.admin.command("ping").get("ok") == 1, "ping was not ok: 1")

users = [(d["name"], d["age"]) for d in db.users.find({"age": {"$gt": 20}})]
check("find", users == [("Alice", 30), ("Bob", 25)], repr(users))

r = db.users.insert_one({"name": "Carol", "age": 41})
check("insert_one", r.acknowledged, "insert_one was not acknowledged")

r = db.users.insert_many([{"name": n, "age": a} for n, a in [("Dan", 1), ("Eve", 2), ("Fay", 3)]])
check("insert_many", r.acknowledged and len(r.inserted_ids) == 3, repr(r.inserted_ids))

r = db.users.update_one({"name": "Carol"}, {"$set": {"age": 42}})
check("update_one", (r.matched_count, r.modified_count) == (1, 1), repr(r.raw_result))

r = db.users.delete_one({"name": "Bob"})
check("delete_one", r.deleted_count == 1, repr(r.raw_result))

try:
    db.secrets.find_one({})
    check("refusal", False, "a find the model refused returned normally")
except OperationFailure as e:
    check("refusal", e.code == 13 and "not authorized" in str(e), f"code={e.code} {e}")

logs = db.get_collection("logs", write_concern=WriteConcern(w=0))
r = logs.insert_one({"event": "fire-and-forget"})
check("w=0 insert", not r.acknowledged, "a w=0 insert must be unacknowledged")

users = [(d["name"], d["age"]) for d in db.users.find({"age": {"$gt": 20}})]
check("find after w=0", users == [("Alice", 30), ("Bob", 25)], repr(users))

client.close()
print("ALL OK", flush=True)
