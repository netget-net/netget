"""pymumble, pinned and unchanged, in an owned venv: pymumble 1.6.1 (GPL-3.0, azlux and
contributors) with the dependencies it declares, protobuf 3.12.2 (Google's pure-Python runtime),
opuslib 3.0.1 and six 1.16.0.

pymumble and opuslib are published only as sdists; they are pure Python and are installed from
the hash-verified archives with the venv's own setuptools, offline (no build isolation, no
index). opuslib loads the system libopus at import: install `libopus0` (Debian/Ubuntu) or
`opus` (Homebrew) first.

pymumble 1.6.1 calls `ssl.wrap_socket`, which Python 3.12 removed, and Python 3.12's venv no
longer ships setuptools: run this with Python 3.8 to 3.11.

Usage: python3.11 install_peers.py /absolute/owned/root
"""
import hashlib, pathlib, ssl, subprocess, sys, urllib.request, venv

root = pathlib.Path(sys.argv[1]).resolve()
root.mkdir(parents=True, exist_ok=True)
assert (3, 8) <= sys.version_info < (3, 12), "Python 3.8 to 3.11 required (pymumble uses ssl.wrap_socket)"
ARTIFACTS = [
    (
        "six-1.16.0-py2.py3-none-any.whl",
        "https://files.pythonhosted.org/packages/py2.py3/s/six/",
        "8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254",
    ),
    (
        "protobuf-3.12.2-py2.py3-none-any.whl",
        "https://files.pythonhosted.org/packages/py2.py3/p/protobuf/",
        "a96f8fc625e9ff568838e556f6f6ae8eca8b4837cdfb3f90efcb7c00e342a2eb",
    ),
    (
        "opuslib-3.0.1.tar.gz",
        "https://files.pythonhosted.org/packages/source/o/opuslib/",
        "2cb045e5b03e7fc50dfefe431e3404dddddbd8f5961c10c51e32dfb69a044c97",
    ),
    (
        "pymumble-1.6.1.tar.gz",
        "https://files.pythonhosted.org/packages/source/p/pymumble/",
        "c17300413dbf2d754a8b1edf0bb599320bc50bc31b799fc8c91ce1d4ca6774fa",
    ),
]
ctx = ssl.create_default_context(cafile="/etc/ssl/cert.pem" if sys.platform == "darwin" else None)
for name, base, digest in ARTIFACTS:
    path = root / name
    if not path.exists():
        request = urllib.request.Request(base + name, headers={"User-Agent": "netget-mumble-peer"})
        with urllib.request.urlopen(request, context=ctx, timeout=60) as r:
            path.write_bytes(r.read(8 << 20))
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest, "pinned SHA-256 mismatch: " + name
env = root / "venv"
if not (env / "bin" / "python").exists():
    venv.EnvBuilder(with_pip=True).create(env)
python = str(env / "bin" / "python")
subprocess.run([python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-deps",
                "--no-index", "--no-build-isolation"] + [str(root / name) for name, _, _ in ARTIFACTS],
               check=True, timeout=600)
subprocess.run([python, "-c", "import importlib.metadata as m, pymumble_py3; "
                "assert m.version('pymumble') == '1.6.1'; assert m.version('protobuf') == '3.12.2'"],
               check=True, timeout=60)
print("export NETGET_MUMBLE_PYTHON=" + python)
