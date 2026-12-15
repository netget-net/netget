"""The pinned Cast sender in an owned ROOT: pychromecast 14.1.1 (MIT; its own socket client
over Python's ssl module and Google's protobuf runtime for CastMessage) in a virtualenv.

Usage: python3 install_peers.py /absolute/owned/root
Prints the NETGET_CHROMECAST_PYTHON export the tests read.
"""
import pathlib
import subprocess
import sys
import venv

root = pathlib.Path(sys.argv[1]).resolve()
root.mkdir(parents=True, exist_ok=True)
assert sys.version_info >= (3, 11), "Python >= 3.11 required by pychromecast 14"
env = root / "chromecast-venv"
if not (env / "bin" / "python").exists():
    venv.EnvBuilder(with_pip=True).create(env)
python = str(env / "bin" / "python")
subprocess.run(
    [python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "PyChromecast==14.1.1"],
    check=True,
    timeout=600,
)
subprocess.run(
    [python, "-c", "import importlib.metadata as m; assert m.version('PyChromecast') == '14.1.1'"],
    check=True,
    timeout=30,
)
print("export NETGET_CHROMECAST_PYTHON=" + python)
