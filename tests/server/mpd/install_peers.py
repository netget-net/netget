"""The pinned MPD peers in an owned ROOT: python-mpd2 3.1.1 (LGPL-3.0, pure Python, its own
line parser) in a virtualenv. mpc (libmpdclient, C) and the Music Player Daemon itself come
from the system package manager: `brew install mpc mpd` or `apt-get install mpc mpd`.

Usage: python3 install_peers.py /absolute/owned/root
Prints the NETGET_MPD_PYTHON export the tests read.
"""
import pathlib
import subprocess
import sys
import venv

root = pathlib.Path(sys.argv[1]).resolve()
root.mkdir(parents=True, exist_ok=True)
assert sys.version_info >= (3, 9), "Python >= 3.9 required"
env = root / "mpd-venv"
if not (env / "bin" / "python").exists():
    venv.EnvBuilder(with_pip=True).create(env)
python = str(env / "bin" / "python")
subprocess.run(
    [python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "python-mpd2==3.1.1"],
    check=True,
    timeout=600,
)
subprocess.run(
    [python, "-c", "import importlib.metadata as m; assert m.version('python-mpd2') == '3.1.1'"],
    check=True,
    timeout=30,
)
print("export NETGET_MPD_PYTHON=" + python)
