"""Pinned, unchanged LSP peers in an owned ROOT, for both roles:
- Neovim 0.12.6 (Apache-2.0), the release tarball for this platform, SHA-256 pinned: its
  built-in LSP client (vim.lsp, Lua on libuv) drives NetGet's server;
- vscode-languageserver-protocol 3.18.6 over vscode-jsonrpc 10.0.1 (MIT, Microsoft's Node
  implementation that VS Code's language client is built on), installed with `npm ci` from
  js/package-lock.json, whose integrity hashes pin every package: the second client;
- python-lsp-server 1.15.0 (MIT) with Jedi and pyflakes, its wheel SHA-256 pinned and every
  dependency pinned by pylsp-constraints.txt: the language server NetGet's client drives
  (`pylsp --tcp`).
Needs Node >= 18 and Python >= 3.10.

Usage: python3 install_peers.py /absolute/owned/root
Prints the NETGET_LSP_NVIM, NETGET_LSP_NODE_MODULES and NETGET_LSP_PYLSP exports the tests read.
"""
import hashlib, pathlib, platform, shutil, ssl, subprocess, sys, tarfile, urllib.request, venv

root = pathlib.Path(sys.argv[1]).resolve()
root.mkdir(parents=True, exist_ok=True)
assert sys.version_info >= (3, 10), "Python >= 3.10 required"
here = pathlib.Path(__file__).resolve().parent
ctx = ssl.create_default_context(cafile="/etc/ssl/cert.pem" if sys.platform == "darwin" else None)


def fetch(url, dest, digest, limit):
    if not dest.exists():
        req = urllib.request.Request(url, headers={"User-Agent": "netget-lsp-peer"})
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

js = root / "js"
js.mkdir(exist_ok=True)
for f in ("package.json", "package-lock.json"):
    shutil.copy(here / "js" / f, js / f)
subprocess.run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=js, check=True, timeout=900, stdout=subprocess.DEVNULL)

wheel = root / "python_lsp_server-1.15.0-py3-none-any.whl"
fetch(
    "https://files.pythonhosted.org/packages/c2/4a/b4abc04dcc65c985fa66d6486393ad3051ff485ccabd9727aea43a242f88/" + wheel.name,
    wheel,
    "d6ac11b467021310498f2dffb2edf09629bbcfe0d3073156db2337334a60463f",
    400_000,
)
env = root / "venv"
if not (env / "bin" / "python").exists():
    venv.EnvBuilder(with_pip=True).create(env)
python = str(env / "bin" / "python")
subprocess.run(
    [python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", str(wheel), "pyflakes", "-c", str(here / "pylsp-constraints.txt")],
    check=True,
    timeout=900,
)
subprocess.run(
    [python, "-c", "import importlib.metadata as m; assert m.version('python-lsp-server') == '1.15.0' and m.version('jedi') == '0.20.1'"],
    check=True,
    timeout=30,
)
print("export NETGET_LSP_NVIM=" + str(nvim))
print("export NETGET_LSP_NODE_MODULES=" + str(js / "node_modules"))
print("export NETGET_LSP_PYLSP=" + str(env / "bin" / "pylsp"))
