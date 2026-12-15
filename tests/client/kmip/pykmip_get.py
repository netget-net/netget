"""PyKMIP's client reading one object back from a KMIP server: what it decoded, as JSON.

Usage: python pykmip_get.py PORT CERTDIR UID
  CERTDIR holds ca.pem, client.pem and client.key (the same identity that created the object).
Prints {"key", "algorithm", "length"}, or {"status", "reason", "message"} on a KMIP failure.
"""
import json
import sys

from kmip.core import enums
from kmip.pie.client import ProxyKmipClient
from kmip.pie.exceptions import KmipOperationFailure

port, certs, uid = int(sys.argv[1]), sys.argv[2], sys.argv[3]
client = ProxyKmipClient(
    hostname="127.0.0.1",
    port=port,
    cert=certs + "/client.pem",
    key=certs + "/client.key",
    ca=certs + "/ca.pem",
    config_file="/dev/null",
    kmip_version=enums.KMIPVersion.KMIP_1_2,
)
with client:
    try:
        key = client.get(uid)
        out = {
            "key": key.value.hex(),
            "algorithm": key.cryptographic_algorithm.name,
            "length": key.cryptographic_length,
        }
    except KmipOperationFailure as e:
        out = {"status": e.status.name, "reason": e.reason.name, "message": e.message}
print(json.dumps(out), flush=True)
