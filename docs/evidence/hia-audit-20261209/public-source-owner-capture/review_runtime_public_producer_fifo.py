"""Reproduce the exact a8 public source producer's stat/open FIFO window."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path("/workspace/scratch/698defb35769/hepta-runtime")
REF = "a8ebc6347bd58747e3c46fe83c5da9da58ce3ec8"
SOURCE = "hia/scripts/hia_native_public_source.py"
EVIDENCE = Path(__file__).resolve().parent
raw = subprocess.run(
    ["git", "-C", str(ROOT), "--no-replace-objects", "show", REF + ":" + SOURCE],
    env=dict(os.environ, GIT_NO_LAZY_FETCH="1"), capture_output=True, check=True
).stdout
identity = {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}
child = r'''
import json, os
from pathlib import Path
import sys, types
from unittest.mock import patch
module = types.ModuleType("exact_public_source_producer")
exec(compile(sys.stdin.buffer.read(), "a8:" + sys.argv[3], "exec", dont_inherit=True), module.__dict__)
root = Path(sys.argv[1])
target = root / "input.py"
original = Path.read_bytes
def race(self):
    if self == target:
        target.unlink()
        os.mkfifo(target)
        print("FIFO_REPLACED_AFTER_REGULAR_STAT_BEFORE_OPEN", flush=True)
    return original(self)
if sys.argv[2] == "regular":
    data, mode = module.checked(root, "input.py")
    assert data == b"original source\\n" and mode == 0o644
    print("REGULAR_CONTROL_PASS", flush=True)
else:
    with patch.object(Path, "read_bytes", race):
        module.checked(root, "input.py")
    raise AssertionError("unexpected FIFO acceptance")
'''
records = []
for case in ("regular", "fifo_after_stat"):
    with tempfile.TemporaryDirectory(prefix="hia-public-producer-race-") as tmp:
        target = Path(tmp) / "input.py"
        target.write_bytes(b"original source\\n")
        target.chmod(0o644)
        started = time.monotonic()
        try:
            result = subprocess.run(
                [sys.executable, "-I", "-B", "-c", child, tmp, case, SOURCE],
                input=raw, capture_output=True, timeout=3
            )
            record = {"case": case, "seconds": time.monotonic()-started,
                      "returncode": result.returncode, "timed_out": False,
                      "stdout": result.stdout.decode(), "stderr": result.stderr.decode()}
        except subprocess.TimeoutExpired as exc:
            record = {"case": case, "seconds": time.monotonic()-started,
                      "returncode": None, "timed_out": True,
                      "stdout": (exc.stdout or b"").decode(), "stderr": (exc.stderr or b"").decode()}
        records.append(record)
report = {"schema": "hia.audit.public-source-producer-fifo-negative.v1",
          "commit": REF, "path": SOURCE, "source": identity,
          "python": sys.version, "records": records,
          "scope": "Exact original checked() in a temporary fixture with controlled replacement at Path.read_bytes; repository source unmodified",
          "reproduced": records[0]["returncode"] == 0 and records[1]["timed_out"] and "FIFO_REPLACED" in records[1]["stdout"],
          "native_qualification_claimed": False}
output = EVIDENCE / "runtime-public-producer-fifo-before.json"
with output.open("x") as stream:
    json.dump(report, stream, indent=2)
    stream.write("\n")
print(json.dumps(report, indent=2))
if not report["reproduced"]:
    raise SystemExit(1)
