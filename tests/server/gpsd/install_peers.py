"""Two independent gpsd client libraries, pinned and unchanged, in an owned venv:
gpsdclient 1.3.2 (MIT, Thomas Feldmann) and gpsd-py3 0.3.0 (MIT, Martijn Braam).

Both are pure Python and share no code. gpsd-py3 is published only as an sdist holding one
module, so its `gpsd/__init__.py` is copied out of the hash-verified archive unchanged rather
than built (a build would fetch setuptools from the network).

Usage: python3 install_peers.py /absolute/owned/root   (Python >= 3.9)
"""
import hashlib, pathlib, shutil, ssl, subprocess, sys, tarfile, urllib.request, venv

root = pathlib.Path(sys.argv[1]).resolve()
root.mkdir(parents=True, exist_ok=True)
assert sys.version_info >= (3, 9), "Python >= 3.9 required"
ARTIFACTS = [
    (
        "gpsdclient-1.3.2-py3-none-any.whl",
        "https://files.pythonhosted.org/packages/76/e9/f8a624fbbe177da2274e8d37d08fabde8269e8fead25b22deda94c3caf88/",
        "35a7f781ae69a04f2d80278a6ae94564e524efaf061646c0a9bbb6ba4ffbcac8",
    ),
    (
        "gpsd-py3-0.3.0.tar.gz",
        "https://files.pythonhosted.org/packages/62/1e/8ffc5bbbbea1a4501e59280b6f8127d4a54c20888dfa9ffdd7d08a06991a/",
        "2908d3bd78dfb6720ecfe22f97e139b5a4a198f38df3a77215cf644a33513192",
    ),
]
ctx = ssl.create_default_context(cafile="/etc/ssl/cert.pem" if sys.platform == "darwin" else None)
for name, base, digest in ARTIFACTS:
    path = root / name
    if not path.exists():
        request = urllib.request.Request(base + name, headers={"User-Agent": "netget-gpsd-peer"})
        with urllib.request.urlopen(request, context=ctx, timeout=60) as r:
            path.write_bytes(r.read(1 << 20))
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest, "pinned SHA-256 mismatch: " + name
env = root / "venv"
if not (env / "bin" / "python").exists():
    venv.EnvBuilder(with_pip=True).create(env)
python = str(env / "bin" / "python")
subprocess.run([python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-deps",
                str(root / ARTIFACTS[0][0])], check=True, timeout=300)
site = subprocess.run([python, "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
                      check=True, capture_output=True, text=True, timeout=30).stdout.strip()
target = pathlib.Path(site) / "gpsd"
if target.exists():
    shutil.rmtree(target)
target.mkdir()
with tarfile.open(root / ARTIFACTS[1][0]) as archive:
    member = archive.getmember("gpsd-py3-0.3.0/gpsd/__init__.py")
    assert member.isfile()
    (target / "__init__.py").write_bytes(archive.extractfile(member).read())
subprocess.run([python, "-c", "import importlib.metadata as m, gpsdclient, gpsd; "
                "assert m.version('gpsdclient') == '1.3.2'; assert hasattr(gpsd, 'get_current')"],
               check=True, timeout=30)
print("export NETGET_GPSD_PYTHON=" + python)
