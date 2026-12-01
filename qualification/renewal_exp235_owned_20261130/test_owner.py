# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exactly two fresh normal/timeout API controls; zero numerical operations."""
import hashlib
import io
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

SOURCES = ("owner.py", "entry.py", "artifacts.py", "run_study.py", "public_worker.py",
    "vendor/owned_process.py", "vendor/numeric.py", "vendor/retained_inputs.py",
    "vendor/numeric_compare.py", "vendor/native_once.py", "vendor/state_compare.py")
LIMITS = dict(whole_cpu_seconds=20, whole_wall_seconds=60, child_cpu_soft=20,
    child_cpu_hard=25, science_wall_seconds=45, cleanup_wall_seconds=5,
    child_body_wall_seconds=35, archive_bytes=17 << 20)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def save(path, value):
    body = json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    Path(path).write_bytes(body)
    return pin(body)


def control(parent, kind):
    source = parent / kind / "source"; source.mkdir(parents=True)
    origin = Path(__file__).resolve().parent
    files = {}
    for name in SOURCES:
        target = source / name; target.parent.mkdir(exist_ok=True)
        shutil.copyfile(origin / name, target)
        files[name] = pin(target.read_bytes())
    study = dict(schema="hepta.exp235.study.v1", status="PUBLIC_CONTROL_ONLY",
        scope="PUBLIC_OWNER_ONLY_NO_NUMERICS", source_files=files, program="public_worker.py",
        control=kind, public_run_wall_seconds=1 if kind == "timeout_descendant" else 5)
    study_pin = save(source / "STUDY_PROTOCOL.json", study)
    protocol = dict(schema="hepta.exp235.owner.v1", status="PUBLIC_CONTROL_ONLY",
        scope=study["scope"], source_files=files, study_protocol=study_pin, limits=LIMITS)
    owner_pin = save(source / "OWNER_PROTOCOL.json", protocol)
    output = parent / kind / "owned"
    request = dict(schema="hepta.exp235.owned-request.v1", source_root=str(source),
        owned_root=str(output), original_root=None, fma_archive=None,
        native=None, profile=None, numeric_reader=None)
    req = parent / kind / "REQUEST.json"; request_pin = save(req, request)
    command = [sys.executable, "-B", str(source / "owner.py"), str(req),
               request_pin["sha256"], owner_pin["sha256"]]
    start = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    env = dict(os.environ, OPENBLAS_NUM_THREADS="1", OMP_NUM_THREADS="1",
               MKL_NUM_THREADS="1", NUMEXPR_NUM_THREADS="1", PYTHONDONTWRITEBYTECODE="1")
    env.pop("PYTHONPATH", None)
    try:
        done = subprocess.run(command, env=env, capture_output=True, timeout=15, check=False)
        (parent / kind / "owner.stdout").write_bytes(done.stdout)
        (parent / kind / "owner.stderr").write_bytes(done.stderr)
    except subprocess.TimeoutExpired as exc:
        (parent / kind / "watchdog.stdout.prefix").write_bytes(exc.output or b"")
        (parent / kind / "watchdog.stderr.prefix").write_bytes(exc.stderr or b"")
        save(parent / kind / "WATCHDOG_UNKNOWN.json", dict(cleanup_certain=False,
            stdout_observed=exc.output is not None, stderr_observed=exc.stderr is not None,
            next_control_forbidden=True))
        raise
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    final = json.loads((output / "OWNER_FINAL.json").read_bytes())
    process = final["original_process_result"]
    assert process["child_reaped"] and process["cleanup_certain"] and process["process_group_terminated"]
    assert process["scientific_cost_complete"] and process["scientific_cpu_seconds"] > 0
    summary = json.loads((output / "SUMMARY.json").read_bytes())
    archive_raw = (output / "RESULTS.zip").read_bytes()
    assert pin(archive_raw) == summary["archive"] == final["archive"]
    with zipfile.ZipFile(io.BytesIO(archive_raw)) as archive:
        assert archive.namelist() == ["ARTIFACT_MEMBERS.json", *summary["members"]]
        for name, expected in summary["members"].items():
            body = archive.read(name)
            assert pin(body) == expected and body == (output / name).read_bytes()
        prefix = json.loads(archive.read("attempt/PREFIX.json"))
    assert prefix["numerical_calls"] == 0 and prefix["pgid"] == prefix["descendant_pgid"]
    assert final["new_original2157_parity_qualified"] is False
    if kind == "normal_whole_cost":
        assert done.returncode == 0 and final["public_owner_qualified"]
        result = json.loads((output / "attempt/RESULT.json").read_bytes())
        assert result["new_native_empty_child_gate_and_lifecycle_exercised"] is True
        assert result["child_waited_cpu"] >= 0.02
        assert process["scientific_cpu_seconds"] + 0.002 >= result["science_cpu_lower"]
        assert final["whole_cost"]["cpu_seconds"] >= process["scientific_cpu_seconds"]
    else:
        assert done.returncode == 1 and not final["complete_diagnostic_qualified"]
        assert process["terminal"] == "TIMED_OUT" and process["child_signal"] == 9
        assert len(process["orphan_receipts"]) == 1
        assert process["orphan_receipts"][0]["pid"] == prefix["descendant"]
        assert process["orphan_receipts"][0]["child_signal"] == 9
        assert "attempt/RESULT.json" not in summary["members"]
    return dict(name=kind, passed=True, external_exit=done.returncode,
        external_waited_cpu_seconds=after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
        external_wall_seconds=time.monotonic() - start, original_process_result=process,
        archive=summary["archive"], numerical_calls=0)


def main():
    parent = Path(sys.argv[1]).resolve()
    parent.mkdir(mode=0o700, exist_ok=False)
    results = []
    for name in ("normal_whole_cost", "timeout_descendant"):
        result = control(parent, name)
        results.append(result)
        print("OWNER_CONTROL " + json.dumps(result, sort_keys=True), flush=True)
        save(parent / (name + ".json"), result)
    save(parent / "RESULT.json", dict(complete=True, controls=results, numerical_calls=0,
        original2157_executed=False, public_owner_scope_only=True))


if __name__ == "__main__":
    main()
