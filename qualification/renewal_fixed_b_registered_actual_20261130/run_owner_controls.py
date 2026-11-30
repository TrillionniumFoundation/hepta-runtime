# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Only three new manufactured owner API controls; never the original driver."""
import ast
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time
import urllib.request

PROCESS_URL = ("https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/"
    "b245928863e5b544a120c6d2a1a46ef03900c241/"
    "qualification/wsp_renewal_owned_cpu_20261129/owned_process.py")
PROCESS_SHA = "8757bcae47d800b077085b07a9d053e4231071c062ca97b44ef2c2e3c1206d9a"


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def main():
    if len(sys.argv) != 2:
        raise ValueError("one create-only public control output")
    root = Path(__file__).resolve().parent
    output = Path(sys.argv[1])
    output.mkdir()
    origin = time.monotonic()
    record = dict(schema="hepta.fixed-b.registered-thin-owner-controls.v1",
        source_commit=None, source_pins={}, original_supervisor_sha256=PROCESS_SHA,
        complete=False, returncode=None, error=None, original_model_calls=0,
        actual_mcp_processes=0, native_math_calls=0, controls_expected=3,
        timeout_cleanup_qualified=False, real_short_supervisor_children_expected=2,
        scope="Two actual original supervisor/entry/archive chains carrying manufactured science claims, plus one no-traversal control; no checkpoint or native planner.")
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    stdout = stderr = None
    try:
        source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
        if source != os.environ["EXPECTED_SOURCE"]:
            raise ValueError("exact checked-out control source")
        record["source_commit"] = source
        for path in sorted(root.glob("*.py")):
            raw = path.read_bytes()
            ast.parse(raw, filename=str(path))
            record["source_pins"][path.name] = pin(raw)
        with urllib.request.urlopen(PROCESS_URL, timeout=30) as response:
            raw = response.read(11897)
        if len(raw) != 11896 or hashlib.sha256(raw).hexdigest() != PROCESS_SHA:
            raise ValueError("exact original qualified process source")
        vendor = root / "vendor"
        vendor.mkdir()
        with (vendor / "owned_process.py").open("xb") as stream:
            stream.write(raw)
        env = dict(os.environ, WSP_OWNER_CONTROL_OUTPUT=str(output))
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        started = time.monotonic()
        child = subprocess.run([sys.executable, "-B", "-m", "unittest", "-v", "test_owned_trial.py"],
            cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90)
        stdout, stderr = child.stdout, child.stderr
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        record.update(returncode=child.returncode, complete=child.returncode == 0,
            complete_waited_child_cpu_seconds=after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
            controls_wall_seconds=time.monotonic() - started,
            test_process_reaped=True)
    except subprocess.TimeoutExpired as exc:
        stdout, stderr = exc.stdout, exc.stderr
        record.update(error=dict(type=type(exc).__name__, message_sha256=pin(str(exc).encode())["sha256"]),
            complete_waited_child_cpu_seconds=None, test_process_reaped=None,
            cleanup_certain=False, no_more_controls_or_science=True)
    except BaseException as exc:
        record.update(error=dict(type=type(exc).__name__, message_sha256=pin(str(exc).encode())["sha256"]),
            complete_waited_child_cpu_seconds=None, no_more_controls_or_science=True)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    record["observed_waited_children_cpu_prefix"] = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
    record["harness_wall_seconds"] = time.monotonic() - origin
    record["returned_output_prefix"] = {}
    for name, raw in (("stdout.log", stdout), ("stderr.log", stderr)):
        if raw is None:
            record["returned_output_prefix"][name] = dict(observed=False)
        else:
            if isinstance(raw, str):
                raw = raw.encode()
            (output / name).write_bytes(raw)
            record["returned_output_prefix"][name] = dict(observed=True, **pin(raw))
            print(raw.decode("utf-8", errors="replace"), end="")
    raw = (json.dumps(record, sort_keys=True, allow_nan=False) + "\n").encode()
    (output / "TESTS.json").write_bytes(raw)
    print("FIXED_B_REGISTERED_THIN_OWNER_TESTS " + json.dumps(record, sort_keys=True))
    return 0 if record["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
