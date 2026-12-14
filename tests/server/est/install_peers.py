"""The EST client NetGet's EST server is tested against, in an owned ROOT: globalsign/est's
estclient v1.0.6 (MIT, Go), built with `go install` at that exact version, every module
checked against the Go checksum database.

Usage: python3 install_peers.py /absolute/owned/root   (needs Go >= 1.21 and a C compiler:
estclient links a PKCS#11 library through cgo)
Prints the NETGET_EST_CLIENT variable `tests/server/est/real_client_test.rs` needs.
"""
import os, pathlib, subprocess, sys

root = pathlib.Path(sys.argv[1]).resolve()
root.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, GOPATH=str(root / "gopath"), GOBIN=str(root / "bin"), GOFLAGS="-mod=mod")
for unchecked in ("GOPRIVATE", "GONOSUMDB", "GONOSUMCHECK", "GOSUMDB"):
    env.pop(unchecked, None)
subprocess.run(["go", "install", "github.com/globalsign/est/cmd/estclient@v1.0.6"],
               env=env, check=True, timeout=1800)
binary = root / "bin" / "estclient"
subprocess.run([str(binary), "version"], check=True, timeout=30, capture_output=True)
print("export NETGET_EST_CLIENT=" + str(binary))
