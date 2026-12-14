"""The SCEP peers NetGet's SCEP server and client are tested against, in an owned ROOT:

- sscep 0.10.0 (certnanny, BSD, C): the release tarball, checked against its SHA-256, built
  with CMake against the OpenSSL that `pkg-config openssl` or OPENSSL_ROOT_DIR names;
- micromdm/scep v2.3.0 (MIT, Go): `scepclient` and `scepserver`, built with `go install` at
  that exact version, every module checked against the Go checksum database.

Usage: python3 install_peers.py /absolute/owned/root   (needs Go >= 1.21, CMake, a C
compiler and OpenSSL >= 1.1 headers)
Prints the NETGET_SSCEP, NETGET_SCEPCLIENT and NETGET_SCEPSERVER variables
`tests/server/scep` and `tests/client/scep` need.
"""
import hashlib, os, pathlib, shutil, subprocess, sys, tarfile, urllib.request

SSCEP_URL = "https://github.com/certnanny/sscep/archive/refs/tags/v0.10.0.tar.gz"
SSCEP_SHA256 = "489cc8e093986776eb3f15082bf766778f707176f3cd604bf0ef1008da06b8e5"
MICROMDM = "github.com/micromdm/scep/v2/cmd/{}@v2.3.0"

root = pathlib.Path(sys.argv[1]).resolve()
root.mkdir(parents=True, exist_ok=True)
bin_dir = root / "bin"
bin_dir.mkdir(exist_ok=True)

# micromdm/scep: scepclient and scepserver.
env = dict(os.environ, GOPATH=str(root / "gopath"), GOBIN=str(bin_dir), GOFLAGS="-mod=mod")
for unchecked in ("GOPRIVATE", "GONOSUMDB", "GONOSUMCHECK", "GOSUMDB"):
    env.pop(unchecked, None)
for tool in ("scepclient", "scepserver"):
    subprocess.run(["go", "install", MICROMDM.format(tool)], env=env, check=True, timeout=1800)

# sscep: the release tarball, verified, built out of tree.
archive = root / "sscep-0.10.0.tar.gz"
if not archive.exists():
    with urllib.request.urlopen(SSCEP_URL, timeout=300) as r, open(archive, "wb") as f:
        shutil.copyfileobj(r, f)
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
if digest != SSCEP_SHA256:
    archive.unlink()
    sys.exit(f"sscep tarball digest {digest} is not the pinned {SSCEP_SHA256}")
source = root / "sscep-src"
shutil.rmtree(source, ignore_errors=True)
source.mkdir()
with tarfile.open(archive) as t:
    t.extractall(source, filter="data")
tree = source / "sscep-0.10.0"
build = root / "sscep-build"
shutil.rmtree(build, ignore_errors=True)
cmake = ["cmake", "-S", str(tree), "-B", str(build), "-DCMAKE_BUILD_TYPE=Release",
         "-DCMAKE_POLICY_VERSION_MINIMUM=3.5"]
openssl_root = os.environ.get("OPENSSL_ROOT_DIR")
if not openssl_root and shutil.which("brew"):
    found = subprocess.run(["brew", "--prefix", "openssl@3"], capture_output=True, text=True)
    if found.returncode == 0:
        openssl_root = found.stdout.strip()
if openssl_root:
    cmake.append("-DOPENSSL_ROOT_DIR=" + openssl_root)
subprocess.run(cmake, check=True, timeout=600)
subprocess.run(["cmake", "--build", str(build), "-j", "4"], check=True, timeout=1200)
shutil.copy2(build / "sscep", bin_dir / "sscep")

for tool in ("sscep", "scepclient", "scepserver"):
    assert (bin_dir / tool).exists(), tool
print("export NETGET_SSCEP=" + str(bin_dir / "sscep"))
print("export NETGET_SCEPCLIENT=" + str(bin_dir / "scepclient"))
print("export NETGET_SCEPSERVER=" + str(bin_dir / "scepserver"))
