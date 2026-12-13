"""Copy captured login requests out of the decision-only measurement (commit 619ae7790)."""
import os
import subprocess
import sys

COMMIT = "619ae7790"
BASE = "eval-results/2026-11-18-decision-only"
out = sys.argv[1]
os.makedirs(out, exist_ok=True)
for proto in sys.argv[2:]:
    for name in ["after-refuse", "before-refuse", "after-accept", "before-accept"]:
        for ext in ["req.json"]:
            data = subprocess.run(["git", "show", f"{COMMIT}:{BASE}/{proto}/{name}.{ext}"],
                                  capture_output=True, check=True).stdout
            open(os.path.join(out, f"{proto}-{name}.{ext}"), "wb").write(data)
for script in ["decision_scorers.py", "replay.py"]:
    r = subprocess.run(["git", "show", f"{COMMIT}:{BASE}/scripts/{script}"], capture_output=True)
    if r.returncode == 0:
        open(os.path.join(out, script), "wb").write(r.stdout)
print(sorted(os.listdir(out)))
