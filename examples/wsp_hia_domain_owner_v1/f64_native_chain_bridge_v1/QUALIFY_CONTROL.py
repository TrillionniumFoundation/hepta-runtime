# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Twelve pure stdlib control tests. Does not call worker.main, H, CDLL or any model."""
import hashlib
import json
import os
from pathlib import Path
import resource
import sys
import tempfile
import time
resource.setrlimit(resource.RLIMIT_CPU, (10, 11))
resource.setrlimit(resource.RLIMIT_AS, (268435456, 268435456))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import worker
import materialize

ROWS = []
def check(name, fn):
    fn()
    ROWS.append({"name": name, "status": "PASS"})

def reject(fn):
    try:
        fn()
    except (ValueError, OSError):
        return
    raise AssertionError("required rejection absent")

def equality(a, b):
    if a != b:
        raise AssertionError((a, b))

def spec(root, ordinal="1", kind="patch"):
    gate = kind == "gate"
    return {"schema": "wsp-f64-single-native-call.v1", "ordinal": ordinal, "kind": kind,
            "claim_directory": str(root / ("claim_%02d" % int(ordinal))),
            "python_image_sha256": "1" * 64, "worker_sha256": "2" * 64,
            "image_path": "/qualified.so",
            "image_pin": {"bytes": 167232 if gate else 27632, "sha256": worker.GATE_SHA if gate else worker.PATCH_SHA},
            "input0_hex": "00" * (1024 if gate else 1568),
            "input1_hex": "00" * (2048 if gate else 24), "output_bytes": "1024" if gate else "1568",
            "context_path": str(root / ("call_%02d.context.json" % int(ordinal))) if gate else None}

def main():
    started = time.monotonic()
    out = Path(sys.argv[1])
    out.mkdir(mode=0o700, exist_ok=False)
    source_before = {name: worker.sha((HERE / name).read_bytes()) for name in
                     ("worker.py", "materialize.py", "stage_remote.py", "QUALIFY_CONTROL.py")}
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        root = Path(tmp)
        s = spec(root)
        path = root / "call_01.json"
        check("closed_patch_spec", lambda: equality(worker.validate(s, path)[3:], (1568, "wsp18_patch_f0")))
        g = spec(root, "2", "gate")
        check("closed_gate_spec", lambda: equality(worker.validate(g, root / "call_02.json")[3:], (1024, "wspdomv1_f9")))
        check("duplicate_JSON", lambda: reject(lambda: worker.parse(b'{"a":1,"a":2}')))
        bad = dict(s, extra=True)
        check("unknown_spec_field", lambda: reject(lambda: worker.validate(bad, path)))
        bad2 = dict(s, output_bytes="4294968864")
        check("fullwidth_extent_not_truncated", lambda: reject(lambda: worker.validate(bad2, path)))
        check("uppercase_hex_refused", lambda: reject(lambda: worker.full_hex("AA", 1)))
        bad3 = dict(s, claim_directory=str(root / "../foreign/claim_01"))
        check("different_claim_parent", lambda: reject(lambda: worker.validate(bad3, path)))
        check("wrong_image_pin", lambda: reject(lambda: worker.validate(dict(s, image_pin={"bytes": 27632, "sha256": "0"*64}), path)))
        original = root / "A"; original.write_bytes(b"original")
        check("whole_file_pin", lambda: equality(worker.read(original, 16, {"bytes": 8, "sha256": worker.sha(b"original")}), b"original"))
        os.link(original, root / "B")
        check("writable_evidence_hardlink_refused", lambda: reject(lambda: worker.read(original, 16)))
        check("only_pinned_runtime_executable_link_exception", lambda: equality(
            worker.read(original, 16, {"bytes": 8, "sha256": worker.sha(b"original")}, executable=True), b"original"))
        request = {"args": ["-I", "-B", "-u", "/worker.py"], "cpu_quota_percent": 100, "cwd": "/task",
                   "env": {"OMP_NUM_THREADS": "1"}, "executable": "/python", "host": "rog",
                   "memory_max_bytes": 268435456, "nice": None, "stdin": None, "timeout_seconds": 12,
                   "idempotency_key": "stable-original"}
        changed_key = dict(request, idempotency_key="not-part-of-content-digest")
        check("Runtime_digest_separate_key_semantics", lambda: equality(
            materialize.request_digest(request), materialize.request_digest(changed_key)))
    source_after = {name: worker.sha((HERE / name).read_bytes()) for name in source_before}
    equality(source_before, source_after)
    equality(len(ROWS), 12)
    result = {"schema": "wsp-f64-pure-control-qualification.v1", "status": "PASS",
              "checks": ROWS, "total": len(ROWS), "wall_seconds": time.monotonic() - started,
              "source_before": source_before, "source_after": source_after,
              "native_calls": 0, "model_calls": 0, "DP_calls": 0, "H_calls": 0, "Rust_tests": "NOT_RUN"}
    raw = json.dumps(result, sort_keys=True, indent=2).encode() + b"\n"
    (out / "RESULTS.json").write_bytes(raw)
    print(json.dumps({"status": "PASS", "checks": 12, "result_bytes": len(raw),
                      "result_sha256": hashlib.sha256(raw).hexdigest(), "native_calls": 0}, sort_keys=True))

if __name__ == "__main__":
    main()

