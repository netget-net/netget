"""PyKMIP's KmipServer for NetGet's KMIP client tests, with its log on stderr.

Usage: python pykmip_server.py PORT CERTDIR WORKDIR
  CERTDIR holds ca.pem, server.pem and server.key; WORKDIR gets the configuration, the
  operation-policy directory and PyKMIP's own SQLite database. TLS 1.2 authentication suite
  (PyKMIP's strictest), client certificates required: the client's identity is its certificate's
  common name, and every object belongs to that identity.
Prints "pykmip listening on PORT" once the socket is bound.
"""
import logging
import os
import sys

from kmip.services.server import KmipServer


def main():
    port, certs, work = sys.argv[1], sys.argv[2], sys.argv[3]
    os.makedirs(os.path.join(work, "policies"), exist_ok=True)
    config = os.path.join(work, "server.conf")
    with open(config, "w") as f:
        f.write(
            "[server]\n"
            "hostname=127.0.0.1\n"
            f"port={port}\n"
            f"certificate_path={certs}/server.pem\n"
            f"key_path={certs}/server.key\n"
            f"ca_path={certs}/ca.pem\n"
            "auth_suite=TLS1.2\n"
            f"policy_path={work}/policies\n"
            "enable_tls_client_auth=True\n"
            "logging_level=DEBUG\n"
            f"database_path={work}/pykmip.db\n"
        )
    server = KmipServer(config_path=config, log_path=os.path.join(work, "server.log"))
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(name)s - %(levelname)s - %(message)s"))
    logging.getLogger("kmip").addHandler(handler)
    with server:
        print("pykmip listening on " + port, file=sys.stderr, flush=True)
        server.serve()


# PyKMIP starts a multiprocessing manager, and macOS spawns it by re-importing this file.
if __name__ == "__main__":
    main()
