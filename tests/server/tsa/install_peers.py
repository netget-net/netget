"""The Python peer of NetGet's TSA server tests, in an owned ROOT: sigstore's rfc3161-client
1.0.9 (Apache-2.0), pinned, in a virtual environment of its own. Its dependencies
(pyca/cryptography) come from PyPI.

Usage: python3 install_peers.py /absolute/owned/root   (Python >= 3.9)
Prints the NETGET_TSA_PYTHON variable `tests/server/tsa/real_client_test.rs` needs.
The other peer, OpenSSL's `openssl ts`, is `brew install openssl` / `apt install openssl`.
"""
import pathlib, subprocess, sys, venv

root = pathlib.Path(sys.argv[1]).resolve()
root.mkdir(parents=True, exist_ok=True)
venv_dir = root / "venv"
python = venv_dir / "bin" / "python"
if not python.exists():
    venv.EnvBuilder(with_pip=True).create(venv_dir)
subprocess.run([str(python), "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
                "rfc3161-client==1.0.9"], check=True, timeout=900)
subprocess.run([str(python), "-c",
                "import importlib.metadata as m; assert m.version('rfc3161-client') == '1.0.9'"],
               check=True, timeout=60)
print("export NETGET_TSA_PYTHON=" + str(python))
