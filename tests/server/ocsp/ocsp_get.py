"""Ask an OCSP responder about one certificate over HTTP GET (RFC 6960 A.1) with a SHA-256
CertID and a nonce, using pyca/cryptography, and print what the signed answer says as JSON.

The response's signature is verified here, against a responder certificate that must itself
have been issued by the CA and carry the OCSPSigning extended key usage.

Usage: python3 ocsp_get.py URL ISSUER.pem CERT.pem   (needs: pip install cryptography>=42)
"""
import base64, json, sys, urllib.parse, urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID

url, issuer_path, cert_path = sys.argv[1:4]
with open(issuer_path, "rb") as f:
    issuer = x509.load_pem_x509_certificate(f.read())
with open(cert_path, "rb") as f:
    cert = x509.load_pem_x509_certificate(f.read())
nonce = b"0123456789abcdef0123456789abcdef"
request = (
    ocsp.OCSPRequestBuilder()
    .add_certificate(cert, issuer, hashes.SHA256())
    .add_extension(x509.OCSPNonce(nonce), False)
    .build()
)
der = request.public_bytes(serialization.Encoding.DER)
path = urllib.parse.quote(base64.b64encode(der).decode(), safe="")
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(url.rstrip("/") + "/" + path, timeout=20) as reply:
    content_type = reply.headers["Content-Type"]
    body = reply.read()
response = ocsp.load_der_ocsp_response(body)
out = {"content_type": content_type, "response_status": response.response_status.name}
if response.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL:
    signer = response.certificates[0]
    signer.verify_directly_issued_by(issuer)
    usage = signer.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.OCSP_SIGNING in usage, "responder lacks OCSPSigning"
    signer.public_key().verify(
        response.signature,
        response.tbs_response_bytes,
        ec.ECDSA(response.signature_hash_algorithm),
    )
    echoed = response.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce
    out.update(
        signature="verified",
        status=response.certificate_status.name,
        serial=format(response.serial_number, "x"),
        hash_algorithm=response.hash_algorithm.name,
        nonce_echoed=echoed == nonce,
        this_update=response.this_update_utc.isoformat(),
        next_update=response.next_update_utc.isoformat() if response.next_update_utc else None,
        revocation_time=response.revocation_time_utc.isoformat() if response.revocation_time_utc else None,
        revocation_reason=response.revocation_reason.name if response.revocation_reason else None,
    )
print(json.dumps(out))
