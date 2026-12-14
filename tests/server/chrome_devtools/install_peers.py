"""The DevTools clients of the Chrome DevTools server tests, in an owned root: puppeteer-core
25.18.1 and chrome-remote-interface 0.34.0 from peer/package-lock.json (npm ci, no install
scripts, so puppeteer downloads no browser), and pychrome 0.2.4 in a virtual environment.

Usage: python3 install_peers.py /absolute/owned/root     (needs node and npm on PATH)
Prints the NETGET_CDP_NODE_PEERS and NETGET_CDP_PYTHON exports the tests read.
"""
import pathlib, shutil, subprocess, sys, venv

root = pathlib.Path(sys.argv[1]).resolve()
root.mkdir(parents=True, exist_ok=True)
here = pathlib.Path(__file__).resolve().parent
node = root / "node"
node.mkdir(exist_ok=True)
for name in ("package.json", "package-lock.json"):
    shutil.copy(here / "peer" / name, node / name)
subprocess.run(["npm", "ci", "--no-audit", "--no-fund", "--ignore-scripts"], cwd=node, check=True, timeout=900)
env = root / "venv"
if not (env / "bin" / "python").exists():
    venv.EnvBuilder(with_pip=True).create(env)
python = str(env / "bin" / "python")
subprocess.run([python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "-r", str(here / "requirements.txt")], check=True, timeout=900)
print("export NETGET_CDP_NODE_PEERS=" + str(node))
print("export NETGET_CDP_PYTHON=" + python)
