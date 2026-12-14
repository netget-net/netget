"""PyKMIP's client against a KMIP server: what each operation returned, as one JSON object.

Usage: python pykmip_client.py PORT DIR VERSION MODE [USERNAME PASSWORD]
  DIR holds ca.pem, client.pem and client.key; VERSION is 1.2, 1.4 or 2.0.
  MODE full: Create, Get, Locate, Destroy, a refused Get and a refused Create through
             ProxyKmipClient, then Discover Versions and Query through its KMIPProxy.
  MODE create: one Create (named "authenticated"), for the credential checks.
A KMIP failure is reported as {"status", "reason", "message"}; anything else is a crash.
"""
import json
import sys

from kmip.core import enums
from kmip.core.factories import attributes as attribute_factory
from kmip.pie.client import ProxyKmipClient
from kmip.pie.exceptions import KmipOperationFailure

port, directory, version, mode = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
options = dict(
    hostname="127.0.0.1",
    port=port,
    cert=directory + "/client.pem",
    key=directory + "/client.key",
    ca=directory + "/ca.pem",
    config_file="/dev/null",
    kmip_version=getattr(enums.KMIPVersion, "KMIP_" + version.replace(".", "_")),
)
if len(sys.argv) > 6:
    options.update(username=sys.argv[5], password=sys.argv[6])


def failure(call):
    try:
        call()
    except KmipOperationFailure as e:
        return {"status": e.status.name, "reason": e.reason.name, "message": e.message}
    return None


out = {}
with ProxyKmipClient(**options) as client:
    if mode == "create":
        out["create"] = failure(
            lambda: out.update(uid=client.create(enums.CryptographicAlgorithm.AES, 128, name="authenticated"))
        )
    else:
        uid = client.create(enums.CryptographicAlgorithm.AES, 256, name="alpha")
        out["uid"] = uid
        key = client.get(uid)
        out["key"] = key.value.hex()
        out["key_algorithm"] = key.cryptographic_algorithm.name
        out["key_length"] = key.cryptographic_length
        name = attribute_factory.AttributeFactory().create_attribute(enums.AttributeType.NAME, "alpha")
        out["located"] = client.locate(attributes=[name])
        out["located_all"] = client.locate(maximum_items=2)
        client.destroy(uid)
        out["destroyed"] = True
        out["missing"] = failure(lambda: client.get("nope"))
        out["denied"] = failure(lambda: client.create(enums.CryptographicAlgorithm.AES, 256, name="deny-me"))
        versions = client.proxy.discover_versions()
        out["versions"] = ["%d.%d" % (v.major, v.minor) for v in versions.protocol_versions]
        query = client.proxy.query(query_functions=[
            enums.QueryFunction.QUERY_OPERATIONS,
            enums.QueryFunction.QUERY_OBJECTS,
            enums.QueryFunction.QUERY_SERVER_INFORMATION,
        ])
        out["query_status"] = query.result_status.value.name
        out["operations"] = sorted(o.name for o in (query.operations or []))
        out["object_types"] = sorted(o.name for o in (query.object_types or []))
        vendor = query.vendor_identification
        out["vendor"] = getattr(vendor, "value", vendor)
print(json.dumps(out), flush=True)
