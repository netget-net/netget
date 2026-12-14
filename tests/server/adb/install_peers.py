"""The Python peer of the ADB server tests in an owned root: adb-shell 0.4.4 and its pinned
dependencies in a virtual environment.

Usage: python3 install_peers.py /absolute/owned/root
Prints the NETGET_ADB_PYTHON export the tests read. The other peer is Android's own adb
(platform-tools): `brew install android-platform-tools`, or `apt-get install adb`.
"""
import pathlib, subprocess, sys, venv

root = pathlib.Path(sys.argv[1]).resolve()
root.mkdir(parents=True, exist_ok=True)
here = pathlib.Path(__file__).resolve().parent
env = root / "venv"
if not (env / "bin" / "python").exists():
    venv.EnvBuilder(with_pip=True).create(env)
python = str(env / "bin" / "python")
subprocess.run([python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "-r", str(here / "requirements.txt")], check=True, timeout=900)
subprocess.run([python, "-c", "import importlib.metadata as m; assert m.version('adb-shell') == '0.4.4'"], check=True, timeout=30)
print("export NETGET_ADB_PYTHON=" + python)
