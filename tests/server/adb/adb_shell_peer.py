"""The adb-shell library (https://github.com/JeffLIrion/adb_shell) as an ADB host: a pure
Python implementation of the device transport, independent of both Android's adb and NetGet.

    adb_shell_peer.py keygen <key path>           writes <key path> and <key path>.pub
    adb_shell_peer.py session <port> <dir> [key]  runs a session, prints one JSON object

The session prints what the library itself returned for each call; the Rust test asserts it.
"""
import json
import os
import sys

from adb_shell.adb_device import AdbDeviceTcp
from adb_shell.auth.keygen import keygen
from adb_shell.auth.sign_pythonrsa import PythonRSASigner
from adb_shell import exceptions


def session(port, directory, key_path):
    signers = [PythonRSASigner.FromRSAKeyPath(key_path)] if key_path else None
    device = AdbDeviceTcp("127.0.0.1", port, default_transport_timeout_s=30.0)
    out = {}
    try:
        device.connect(rsa_keys=signers, auth_timeout_s=10.0)
    except Exception as error:  # the test asserts on the refusal
        print(json.dumps({"connected": False, "error": type(error).__name__}))
        return
    out["connected"] = device.available
    out["echo"] = device.shell("echo hi")
    out["fail"] = device.shell("fail")
    out["exec"] = device.exec_out("uname -a")
    out["big"] = len(device.shell("big"))
    out["list"] = sorted(
        [entry.filename.decode(), entry.mode, entry.size, entry.mtime]
        for entry in device.list("/sdcard")
    )
    out["stat"] = list(device.stat("/sdcard/hello.txt"))
    out["stat_missing"] = list(device.stat("/sdcard/none"))
    pulled = os.path.join(directory, "pulled.txt")
    device.pull("/sdcard/hello.txt", pulled)
    out["pulled"] = open(pulled, "rb").read().decode()
    blob = os.path.join(directory, "blob.bin")
    device.pull("/sdcard/blob.bin", blob)
    out["blob"] = open(blob, "rb").read().hex()
    large = os.path.join(directory, "large.txt")
    device.pull("/sdcard/large.txt", large)
    out["large"] = os.path.getsize(large)
    local = os.path.join(directory, "local.txt")
    with open(local, "wb") as handle:
        handle.write(b"pushed by adb-shell\n" * 500)
    device.push(local, "/sdcard/from-python.txt", st_mode=0o100600, mtime=1700000042)
    try:
        device.push(local, "/system/from-python.txt")
        out["denied"] = None
    except exceptions.PushFailedError as error:
        out["denied"] = str(error)
    try:
        device.pull("/sdcard/none", os.path.join(directory, "none"))
        out["missing"] = None
    except Exception as error:
        out["missing"] = type(error).__name__ + ": " + str(error)
    device.close()
    print(json.dumps(out))


if sys.argv[1] == "keygen":
    keygen(sys.argv[2])
else:
    session(int(sys.argv[2]), sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else None)
