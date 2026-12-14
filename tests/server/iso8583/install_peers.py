"""Pinned, unchanged pyiso8583 4.0.1 (MIT) in an owned venv: an independent ISO 8583 codec.

Usage: python3 install_peers.py /absolute/owned/root   (Python >= 3.9)
"""
import hashlib, pathlib, ssl, subprocess, sys, urllib.request, venv

root = pathlib.Path(sys.argv[1]).resolve()
root.mkdir(parents=True, exist_ok=True)
assert sys.version_info >= (3, 9), "Python >= 3.9 required"
name = "pyiso8583-4.0.1-py3-none-any.whl"
url = "https://files.pythonhosted.org/packages/54/dc/e1b0dbf4a57da8a375ea5974878735ed13e0cb38978fa699b61a0f5185d2/" + name
digest = "a30ba63d2ccb61f0d9464add6ed2442b72687b8193743cfdfeace8ebaf6f6ce7"
wheel = root / name
if not wheel.exists():
    ctx = ssl.create_default_context(cafile="/etc/ssl/cert.pem" if sys.platform == "darwin" else None)
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "netget-iso8583-peer"}), context=ctx, timeout=60) as r:
        wheel.write_bytes(r.read(1 << 20))
assert hashlib.sha256(wheel.read_bytes()).hexdigest() == digest, "pinned SHA-256 mismatch"
env = root / "venv"
if not (env / "bin" / "python").exists():
    venv.EnvBuilder(with_pip=True).create(env)
python = str(env / "bin" / "python")
subprocess.run([python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-deps", str(wheel)], check=True, timeout=300)
subprocess.run([python, "-c", "import importlib.metadata as m, iso8583; assert m.version('pyiso8583') == '4.0.1'"], check=True, timeout=30)
print("export NETGET_ISO8583_PYTHON=" + python)
