"""Pinned, unchanged DAP peers in an owned ROOT, for both roles:
- Neovim 0.12.6 (Apache-2.0), the release tarball for this platform, SHA-256 pinned, with
  nvim-dap 0.10.0 (GPL-3.0, commit 6a5bba0d, its archive SHA-256 pinned): a debug client in
  Lua that drives NetGet's debug adapter the way an editor does;
- @vscode/debugadapter-testsupport 1.68.0 (MIT, Microsoft's DebugClient, the client VS Code's
  own debug adapters are tested with), installed with `npm ci` from js/package-lock.json,
  whose integrity hashes pin every package: the second client;
- debugpy 1.8.22 (MIT, Microsoft's Python debug adapter), its wheel SHA-256 pinned: the debug
  adapter NetGet's client drives (`debugpy --listen`).
Needs Node >= 18 and Python >= 3.10.

Usage: python3 install_peers.py /absolute/owned/root
Prints the NETGET_DAP_NVIM, NETGET_DAP_NVIM_DAP, NETGET_DAP_NODE_MODULES and
NETGET_DAP_DEBUGPY exports the tests read.
"""
import hashlib, pathlib, platform, shutil, ssl, subprocess, sys, tarfile, urllib.request, venv

root = pathlib.Path(sys.argv[1]).resolve()
root.mkdir(parents=True, exist_ok=True)
assert sys.version_info >= (3, 10), "Python >= 3.10 required"
here = pathlib.Path(__file__).resolve().parent
ctx = ssl.create_default_context(cafile="/etc/ssl/cert.pem" if sys.platform == "darwin" else None)


def fetch(url, dest, digest, limit):
    if not dest.exists():
        req = urllib.request.Request(url, headers={"User-Agent": "netget-dap-peer"})
        with urllib.request.urlopen(req, context=ctx, timeout=300) as r:
            dest.write_bytes(r.read(limit))
    assert hashlib.sha256(dest.read_bytes()).hexdigest() == digest, "pinned SHA-256 mismatch: " + dest.name


NVIM = {
    ("Darwin", "arm64"): ("nvim-macos-arm64", "1dbd148222b051ba6c307c4d17a318ed083df018a4f6a5a0ce46955ffc9ab87b"),
    ("Darwin", "x86_64"): ("nvim-macos-x86_64", "481424f1dbc85f637d57e47d27d042aa9c883e5a4fe9ee64fc4ee9573b221998"),
    ("Linux", "x86_64"): ("nvim-linux-x86_64", "474430d53e6264f6d6dd18db42d6dc9df3a1b56ca9e88a325bbf860e1a811d87"),
    ("Linux", "aarch64"): ("nvim-linux-arm64", "8f1f64a0bdb97247034038c3823c6cbad5bdf9ecd5751b85494b71c3ee04c815"),
}
key = (platform.system(), platform.machine())
assert key in NVIM, f"no pinned Neovim release for {key}"
name, digest = NVIM[key]
archive = root / (name + ".tar.gz")
fetch("https://github.com/neovim/neovim/releases/download/v0.12.6/" + name + ".tar.gz", archive, digest, 40_000_000)
nvim = root / name / "bin" / "nvim"
if not nvim.exists():
    with tarfile.open(archive) as tar:
        tar.extractall(root, filter="tar")
out = subprocess.run([str(nvim), "--version"], check=True, timeout=60, capture_output=True, text=True).stdout
assert out.startswith("NVIM v0.12.6"), out

COMMIT = "6a5bba0ddea5d419a783e170c20988046376090d"
plugin_archive = root / "nvim-dap.tar.gz"
fetch(
    "https://github.com/mfussenegger/nvim-dap/archive/" + COMMIT + ".tar.gz",
    plugin_archive,
    "9a05a399cf8decfcdb81567067af2da5af56d1643aea3c6ab4a87325a367f150",
    2_000_000,
)
plugin = root / ("nvim-dap-" + COMMIT)
if not (plugin / "lua" / "dap.lua").exists():
    with tarfile.open(plugin_archive) as tar:
        tar.extractall(root, filter="tar")
assert (plugin / "lua" / "dap.lua").exists(), "nvim-dap did not unpack where expected"

js = root / "js"
js.mkdir(exist_ok=True)
for f in ("package.json", "package-lock.json"):
    shutil.copy(here / "js" / f, js / f)
subprocess.run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=js, check=True, timeout=900, stdout=subprocess.DEVNULL)

wheel = root / "debugpy-1.8.22-py2.py3-none-any.whl"
fetch(
    "https://files.pythonhosted.org/packages/56/3d/c7dc9f35bc9e22cdb53679f844bee40fd5cff871862f60595869a433400d/" + wheel.name,
    wheel,
    "a9e9d3550e15ca479c59333e90845029190531f0cacfedab3b815a57bd913947",
    8_000_000,
)
env = root / "venv"
if not (env / "bin" / "python").exists():
    venv.EnvBuilder(with_pip=True).create(env)
python = str(env / "bin" / "python")
subprocess.run([python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-deps", str(wheel)], check=True, timeout=900)
subprocess.run([python, "-c", "import debugpy; assert debugpy.__version__ == '1.8.22', debugpy.__version__"], check=True, timeout=60)
print("export NETGET_DAP_NVIM=" + str(nvim))
print("export NETGET_DAP_NVIM_DAP=" + str(plugin))
print("export NETGET_DAP_NODE_MODULES=" + str(js / "node_modules"))
print("export NETGET_DAP_DEBUGPY=" + str(env / "bin" / "debugpy"))
