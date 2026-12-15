#!/usr/bin/env python3
"""Original offline REA projection and its existing controls, not raw reauthentication."""
import difflib
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import stat
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode = True
SPEC = json.loads(Path(sys.argv[1]).read_bytes())
S = Path(sys.argv[2]).resolve(strict=True)
E = Path(sys.argv[3]).resolve()
E.mkdir(parents=True, exist_ok=False)
TMP = E / "tmp"
TMP.mkdir()
START = time.monotonic_ns()
R = {
    "schema": "runtime.original-lease-observation.rea-normalization.v1",
    "input": SPEC, "source_root": str(S),
    "python": {"executable": sys.executable, "version": sys.version, "machine": platform.machine()},
    "commands": [], "worker_or_native_fixture_executed": False,
    "rust_compilation_executed": False,
    "raw_reference_authentication": "NOT_REVERIFIED",
    "scope": "Original repository-pinned immutable-snapshot projection and existing REA unit/mapping controls only.",
}

def need(ok, message):
    if not ok:
        raise RuntimeError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()

def write(name, raw):
    path = E / name
    with path.open("xb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())
    return {"path": str(path), "bytes": len(raw), "sha256": sha(raw), "git": git_blob(raw)}

def git(*args):
    result = subprocess.run(["git", *args], cwd=S, capture_output=True, timeout=30, check=False)
    need(result.returncode == 0, "read-only Git metadata command failed: " + repr(args))
    return result.stdout

def capture(require_index):
    records = []
    raw_index = git("ls-files", "--stage", "-z")
    for record in raw_index.split(b"\0"):
        if not record:
            continue
        prefix, raw_path = record.split(b"\t", 1)
        raw_mode, raw_git, stage = prefix.split()
        relative = os.fsdecode(raw_path)
        need(stage == b"0" and raw_mode in (b"100644", b"100755"), "unsupported source entry")
        path = S / relative
        before = path.lstat()
        expected_mode = 0o755 if raw_mode == b"100755" else 0o644
        need(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == expected_mode
             and before.st_nlink == 1, "source physical mode/type drift: " + relative)
        raw = path.read_bytes()
        after = path.lstat()
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        need(all(getattr(before, field) == getattr(after, field) for field in fields),
             "source changed during read: " + relative)
        actual_git = git_blob(raw)
        if require_index:
            need(actual_git == raw_git.decode(), "physical source differs from frozen Git: " + relative)
        records.append({
            "path": relative, "mode": raw_mode.decode(), "git": actual_git, "bytes": len(raw),
            "sha256": sha(raw), "device": before.st_dev, "inode": before.st_ino,
            "mtime_ns": before.st_mtime_ns, "ctime_ns": before.st_ctime_ns,
            "nlink": before.st_nlink,
        })
    need(len({x["path"] for x in records}) == len(records), "duplicate source path")
    need(len(records) == SPEC["source_files"], "full source count drift")
    need(not git("ls-files", "--others", "--exclude-standard", "-z"), "unexpected untracked source")
    return records, raw_index

def run(label, argv, seconds):
    start = time.monotonic_ns()
    env = dict(os.environ)
    env["TMPDIR"] = str(TMP)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    row = {"label": label, "argv": argv, "cwd": str(S), "timeout_seconds": seconds}
    try:
        result = subprocess.run(argv, cwd=S, env=env, capture_output=True, timeout=seconds, check=False)
        stdout, stderr = result.stdout, result.stderr
        row.update(returncode=result.returncode, timed_out=False)
    except subprocess.TimeoutExpired as exc:
        stdout, stderr = exc.stdout or b"", exc.stderr or b""
        row.update(returncode=None, timed_out=True)
    row["elapsed_ns"] = time.monotonic_ns() - start
    row["stdout"] = write(label + ".stdout", stdout)
    row["stderr"] = write(label + ".stderr", stderr)
    R["commands"].append(row)
    need(row["returncode"] == 0 and not row["timed_out"], label + " failed")
    return stdout, stderr

try:
    need(not E.is_relative_to(S), "evidence must be outside fixed source")
    need(git("rev-parse", "HEAD").decode().strip() == SPEC["source_commit"], "wrong source commit")
    need(git("rev-parse", "HEAD^{tree}").decode().strip() == SPEC["source_tree"], "wrong source tree")
    need(not git("status", "--porcelain", "--untracked-files=all"), "dirty initial source")
    need(not (S / SPEC["forbidden_optional_index"]).exists(), "unexpected qualification index")
    before, index_before = capture(True)
    need(sum(x["bytes"] for x in before) == SPEC["source_bytes"], "full source byte count drift")
    R["before"] = write("before-source.json.gz", gzip.compress(json_bytes(before), mtime=0))
    for name in ("generator", "inputs", "mapping", "environment", "original_ledger", "tests"):
        item = SPEC[name]
        raw = (S / item["path"]).read_bytes()
        need(git_blob(raw) == item["git"], "normal source/input pin differs: " + name)
        if "sha256" in item:
            need(sha(raw) == item["sha256"], "normal source SHA differs: " + name)
    generator = S / SPEC["generator"]["path"]
    module_spec = importlib.util.spec_from_file_location("original_owner_rea_projection", generator)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    inputs = module.read_json(S / module.INPUTS_PATH)
    old_bytes = (S / module.LEDGER_PATH).read_bytes()
    old = module.read_json(S / module.LEDGER_PATH)
    snapshots = module.snapshot_rows(old["tools"])
    need(module.digest_json(snapshots) == inputs["catalog_snapshot_sha256"], "immutable catalog snapshot pin drift")
    projected = module.assemble_ledger(
        S, module.published_pin(S, inputs), inputs,
        module.read_json(S / module.MAP_PATH), module.read_json(S / module.ENVIRONMENT_PATH), snapshots)
    need({k: v for k, v in old.items() if k != "runtime"} ==
         {k: v for k, v in projected.items() if k != "runtime"},
         "projection changed outside runtime inventory")
    need(projected["summary"]["qualified_tools"] == 0 and projected["summary"]["open_tools"] == 229,
         "qualification scope changed")
    old_rows = {x["path"]: x for x in old["runtime"]["source_files"]}
    new_rows = {x["path"]: x for x in projected["runtime"]["source_files"]}
    need(set(old_rows) == set(new_rows) and len(new_rows) == 373, "mapped path set changed")
    changed_runtime = sorted(path for path in old_rows if old_rows[path] != new_rows[path])
    need(changed_runtime == SPEC["expected_runtime_changed_paths"], "unexpected mapped source changes")
    need({k: v for k, v in old["runtime"].items() if k not in ("source_files", "source_manifest_sha256")} ==
         {k: v for k, v in projected["runtime"].items() if k not in ("source_files", "source_manifest_sha256")},
         "runtime discovery or interface changed")
    ledger_path = S / module.LEDGER_PATH
    original_mode = stat.S_IMODE(ledger_path.stat().st_mode)
    module.write_json(ledger_path, projected)
    # The original atomic writer creates a private temporary file (0600).
    # Restore only this normal generated file to its original Git checkout mode.
    produced_mode = stat.S_IMODE(ledger_path.stat().st_mode)
    ledger_path.chmod(original_mode)
    R["generated_mode_restoration"] = {
        "path": module.LEDGER_PATH, "producer_mode": oct(produced_mode),
        "restored_original_mode": oct(original_mode),
    }
    new_bytes = ledger_path.read_bytes()
    R["generated_ledger"] = write("REA_6_8_0_LEDGER.json", new_bytes)
    R["ledger_diff"] = write("REA-LEDGER.diff", "".join(difflib.unified_diff(
        old_bytes.decode().splitlines(keepends=True), new_bytes.decode().splitlines(keepends=True),
        fromfile="a/" + module.LEDGER_PATH, tofile="b/" + module.LEDGER_PATH)).encode())
    R["projection"] = {
        "method": "original assemble_ledger + write_json with repository-pinned immutable snapshots",
        "prior_normalization_driver_git": SPEC["prior_normalization_driver_git"],
        "raw_reference_authentication": "NOT_REVERIFIED",
        "changed_mapped_sources": changed_runtime, "qualified_tools": 0, "open_tools": 229,
        "catalog_snapshot_sha256": module.digest_json(snapshots),
    }
    run("mapping-check", [sys.executable, "-B", "scripts/rea_compatibility_ledger.py", "check-mapping"],
        SPEC["budgets"]["mapping_seconds"])
    _, stderr = run("rea-tests", [sys.executable, "-B", SPEC["tests"]["path"], "-v"],
                    SPEC["budgets"]["unit_seconds"])
    need(b"Ran 29 tests in " in stderr and stderr.rstrip().endswith(b"OK") and b"skipped=" not in stderr,
         "original 29-test result absent")
    after, index_after = capture(False)
    need(index_after == index_before, "index changed")
    changed = [a["path"] for a, b in zip(before, after, strict=True) if a != b]
    need(changed == [module.LEDGER_PATH], "source changed outside normal ledger")
    need(git("diff", "--name-only", "-z").split(b"\0") == [module.LEDGER_PATH.encode(), b""],
         "Git source delta differs from normal ledger")
    need(git("rev-parse", "HEAD").decode().strip() == SPEC["source_commit"], "source HEAD changed")
    R["after"] = write("after-source.json.gz", gzip.compress(json_bytes(after), mtime=0))
    R["changed_source_paths"] = changed
    R["status"] = "PASS"
    R["returncode"] = 0
except BaseException as exc:
    R["status"] = "FAIL"
    R["returncode"] = 1
    R["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
finally:
    if "before" in R and "after" not in R:
        try:
            retained_after, retained_index = capture(False)
            R["after"] = write("after-source.json.gz", gzip.compress(json_bytes(retained_after), mtime=0))
            R["after_failure_index_equal"] = retained_index == index_before
        except BaseException as after_error:
            R["after_capture_error"] = {"type": type(after_error).__name__, "message": str(after_error)}
    R["elapsed_ns"] = time.monotonic_ns() - START
    result_pin = write("RESULT.json", json_bytes(R))
    print(json.dumps({"status": R["status"], "result": result_pin,
                      "generated_ledger": R.get("generated_ledger"),
                      "commands": [{"label": x["label"], "returncode": x["returncode"],
                                    "timed_out": x["timed_out"]} for x in R["commands"]]}, sort_keys=True))
sys.exit(R["returncode"])
