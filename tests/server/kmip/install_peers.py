"""The KMIP peers NetGet's KMIP server and client are tested against, in an owned ROOT: PyKMIP
0.10.0 (Apache-2.0, Python; the OpenStack project's KMIP client and server) in a virtualenv,
with the versions it was verified with pinned.

Usage: python3 install_peers.py /absolute/owned/root   (needs Python 3.8 to 3.11: PyKMIP calls
ssl.wrap_socket, which Python 3.12 removed; set NETGET_KMIP_BASE_PYTHON to pick the interpreter)
Prints the NETGET_PYKMIP_PYTHON variable `tests/server/kmip` and `tests/client/kmip` need.
"""
import os, pathlib, subprocess, sys

PINS = ["pykmip==0.10.0", "cryptography==51.0.1", "requests==2.34.2", "six==1.17.0",
        "sqlalchemy==2.1.10", "enum-compat==0.0.3", "cffi==2.1.1", "pycparser==3.12",
        "certifi==2026.11.20", "charset-normalizer==3.5.3", "idna==3.22", "urllib3==2.8.0",
        "typing_extensions==4.16.0"]

root = pathlib.Path(sys.argv[1]).resolve()
root.mkdir(parents=True, exist_ok=True)
base = os.environ.get("NETGET_KMIP_BASE_PYTHON", sys.executable)
venv = root / "pykmip-venv"
subprocess.run([base, "-m", "venv", str(venv)], check=True, timeout=600)
python = venv / "bin" / "python"
subprocess.run([str(python), "-m", "pip", "install", "--disable-pip-version-check", *PINS],
               check=True, timeout=1800)
subprocess.run([str(python), "-c", "import ssl; ssl.wrap_socket; import kmip.services.server, kmip.pie.client"],
               check=True, timeout=60)
print("export NETGET_PYKMIP_PYTHON=" + str(python))
