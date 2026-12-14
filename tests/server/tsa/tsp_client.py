"""Request a time-stamp over some text from an RFC 3161 authority and verify the token with
sigstore's rfc3161-client (its own TSP and CMS parsing, pyca/cryptography's path validation),
then print what the response says as JSON.

Verification covers the token's signature, the signer's chain to ROOT, its critical
timeStamping usage, the message digest and, from the request, the nonce.

Usage: python tsp_client.py URL ROOT.pem TEXT [sha512] [no-nonce] [no-certs TSA.pem]
Needs the interpreter `tests/server/tsa/install_peers.py` prepares.
"""
import json, sys, urllib.request

from cryptography import x509
from rfc3161_client import (
    HashAlgorithm,
    TimestampRequestBuilder,
    VerificationError,
    VerifierBuilder,
    decode_timestamp_response,
)

url, root_path, text = sys.argv[1:4]
options = sys.argv[4:]
data = text.encode()
builder = (
    TimestampRequestBuilder()
    .data(data)
    .nonce(nonce="no-nonce" not in options)
    .cert_request(cert_request="no-certs" not in options)
)
if "sha512" in options:
    builder = builder.hash_algorithm(HashAlgorithm.SHA512)
request = builder.build()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
post = urllib.request.Request(
    url, data=request.as_bytes(), headers={"Content-Type": "application/timestamp-query"}
)
with opener.open(post, timeout=20) as reply:
    content_type = reply.headers["Content-Type"]
    body = reply.read()
try:
    response = decode_timestamp_response(body)
except ValueError as e:
    # rfc3161-client refuses to decode a response that carries no token.
    print(json.dumps({"content_type": content_type, "decoded": False, "error": str(e)}))
    sys.exit(0)
out = {"content_type": content_type, "decoded": True, "status": int(response.status)}
tst = response.tst_info
with open(root_path, "rb") as f:
    root = x509.load_pem_x509_certificate(f.read())
verifier = VerifierBuilder.from_request(request).add_root_certificate(root)
if "no-certs" in options:
    with open(options[options.index("no-certs") + 1], "rb") as f:
        verifier = verifier.tsa_certificate(x509.load_pem_x509_certificate(f.read()))
try:
    out["verified"] = bool(verifier.build().verify_message(response, data))
except VerificationError as e:
    out["verified"] = False
    out["error"] = str(e)
out.update(
    time=tst.gen_time.isoformat(),
    serial=format(tst.serial_number, "x"),
    policy=tst.policy.dotted_string,
    nonce_echoed=tst.nonce == request.nonce,
    accuracy_seconds=tst.accuracy.seconds if tst.accuracy else None,
    certificates=len(response.signed_data.certificates),
)
print(json.dumps(out))
