"""The EST peers NetGet is tested against, in an owned ROOT: globalsign/est's estclient (for
the EST server) and estserver (for the EST client) v1.0.6 (MIT, Go), built with `go install` at
that exact version, every module checked against the Go checksum database.

Usage: python3 install_peers.py /absolute/owned/root   (needs Go >= 1.21 and a C compiler:
estclient links a PKCS#11 library through cgo)
Prints the NETGET_EST_CLIENT variable `tests/server/est/real_client_test.rs` needs and the
NETGET_EST_SERVER variable `tests/client/est/real_server_test.rs` needs.
"""
import os, pathlib, subprocess, sys

root = pathlib.Path(sys.argv[1]).resolve()
root.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, GOPATH=str(root / "gopath"), GOBIN=str(root / "bin"), GOFLAGS="-mod=mod")
for unchecked in ("GOPRIVATE", "GONOSUMDB", "GONOSUMCHECK", "GOSUMDB"):
    env.pop(unchecked, None)
# estclient's version is a subcommand, estserver's a flag.
for tool, var, version in (("estclient", "NETGET_EST_CLIENT", "version"),
                           ("estserver", "NETGET_EST_SERVER", "-version")):
    subprocess.run(["go", "install", f"github.com/globalsign/est/cmd/{tool}@v1.0.6"],
                   env=env, check=True, timeout=1800)
    binary = root / "bin" / tool
    subprocess.run([str(binary), version], check=True, timeout=30, capture_output=True)
    print(f"export {var}={binary}")
