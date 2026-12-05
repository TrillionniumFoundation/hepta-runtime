"""Run only the four affected original workflow source-control groups."""
from pathlib import Path
import ast
import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
import time
import traceback
import zipfile

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "source"
OUTPUT = ROOT / "actual"
FIELDS = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
          "st_size", "st_mtime_ns", "st_ctime_ns")
GROUPS = (
    ("current21", ".github/scripts/test_hia_current_native_ci.py", 21),
    ("collector12", ".github/scripts/test_hia_native_collector_workflow.py", 12),
    ("materializer8", ".github/scripts/test_hia_native_regular_materializer.py", 8),
    ("source_pair5", ".github/scripts/test_hia_native_prepare_source_pair_workflow.py", 5),
)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def save(name, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    path = OUTPUT / name
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    assert path.read_bytes() == raw
    return pin(raw)


def snapshot(names):
    result = {}
    for name in names:
        path = SOURCE / name
        before = path.lstat()
        assert stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o644
        assert before.st_nlink == 1 and path.resolve(strict=True) == path
        raw = path.read_bytes()
        after = path.lstat()
        assert all(getattr(before, field) == getattr(after, field) for field in FIELDS)
        result[name] = {"pin": pin(raw), "stamp": {field: str(getattr(after, field)) for field in FIELDS}}
    return result


def test_ids(raw):
    return sorted(cls.name + "." + item.name for cls in ast.parse(raw).body
                  if isinstance(cls, ast.ClassDef) for item in cls.body
                  if isinstance(item, ast.FunctionDef) and item.name.startswith("test_"))


def main():
    started = time.monotonic()
    absolute_deadline = started + 300
    OUTPUT.mkdir(mode=0o700, exist_ok=False)
    manifest_raw = (ROOT / "manifest.json").read_bytes()
    manifest = json.loads(manifest_raw)
    before = snapshot(sorted(manifest["source"]))
    save("source-before.json", before)
    assert {name: row["pin"] for name, row in before.items()} == manifest["source"]
    owner_path = SOURCE / ".github/scripts/hia_native_prepare.py"
    owner_raw = owner_path.read_bytes()
    assert pin(owner_raw) == manifest["owner"]
    spec = importlib.util.spec_from_file_location("_exact_r12_owner_workflow", owner_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    owner_methods = [n.name for n in next(n for n in ast.parse(owner_raw).body
                     if isinstance(n, ast.ClassDef) and n.name == "Owner").body
                     if isinstance(n, ast.FunctionDef)]
    assert len(owner_methods) == 8
    report = {"schema": "hepta.runtime.regular-real-os.workflow-controls.v1", "status": "HOLD",
              "parent_commit": manifest["parent_commit"], "manifest": pin(manifest_raw),
              "controller": pin(Path(__file__).read_bytes()), "parent_python": sys.version,
              "parent_executable": sys.executable, "child_executable": sys.executable,
              "cwd": str(SOURCE), "qualification_seconds": 300,
              "each_group_seconds": 60, "cleanup_seconds": 3,
              "source_files": len(before), "original_owner": pin(owner_raw),
              "all_eight_original_owner_methods": owner_methods,
              "native_or_rust_workload_executed": False,
              "source20_repeated": False, "original900_qualified": False,
              "groups": [], "error": None}
    first = None
    for name, path, count in GROUPS:
        raw = (SOURCE / path).read_bytes()
        expected = test_ids(raw)
        assert len(expected) == count and len(set(expected)) == count
        assert manifest["groups"][name]["source"] == pin(raw)
        argv = [sys.executable, "-I", "-B", str(SOURCE / path), "-v"]
        group = {"name": name, "command": argv, "source": pin(raw),
                 "expected_ast_ids": expected, "expected_count": count,
                 "qualification_seconds": 60, "cleanup_seconds": 3, "status": "HOLD",
                 "error": None}
        report["groups"].append(group)
        owner = module.Owner()
        child = None
        phase_started = time.monotonic()
        deadline = min(absolute_deadline, phase_started + 60)
        try:
            assert deadline > phase_started
            child = owner.launch(name, argv, OUTPUT, cwd=SOURCE, env=os.environ.copy())
            group["pid"] = child.pid
            group["pid_starttime_ticks"] = module.proc_table()[child.pid]["start_ticks"]
            while child.returncode is None:
                owner.tick()
                assert not owner.interrupted, "original source control externally interrupted"
                assert time.monotonic() < deadline, "original source control deadline exhausted"
                time.sleep(0.005)
            group["returncode"] = child.returncode
            assert child.returncode == 0, "original source control returned nonzero"
            assert time.monotonic() < deadline
        except BaseException as error:
            first = error
            group["error"] = {"type": type(error).__name__, "message": str(error),
                              "traceback": traceback.format_exc()}
        finally:
            group["elapsed_seconds"] = time.monotonic() - phase_started
            try:
                group["cleanup"] = owner.cleanup()
                assert group["cleanup"]["complete"] and group["cleanup"]["observed_echild"]
                assert group["cleanup"]["remaining_children"] == [] and group["cleanup"]["errors"] == []
                assert group["cleanup"]["elapsed_seconds"] < 3
                assert time.monotonic() < absolute_deadline
            except BaseException as error:
                group["cleanup_error"] = {"type": type(error).__name__, "message": str(error)}
                if first is None:
                    first = error
            finally:
                group["owner_events"] = list(owner.events)
                try:
                    owner.close()
                except BaseException as error:
                    group["owner_close_error"] = {"type": type(error).__name__, "message": str(error)}
                    if first is None:
                        first = error
        group["returncode"] = None if child is None else child.returncode
        if child is not None:
            try:
                os.killpg(child.pid, 0)
                group["owned_process_group_absent"] = False
            except ProcessLookupError:
                group["owned_process_group_absent"] = True
        stdout = (OUTPUT / (name + ".stdout")).read_bytes() if (OUTPUT / (name + ".stdout")).exists() else b""
        stderr = (OUTPUT / (name + ".stderr")).read_bytes() if (OUTPUT / (name + ".stderr")).exists() else b""
        group["stdout"], group["stderr"] = pin(stdout), pin(stderr)
        observed = re.findall(r"^test_[A-Za-z0-9_]+ \(__main__\.([A-Za-z0-9_]+\.test_[A-Za-z0-9_]+)\) \.\.\. ok$",
                              stderr.decode("utf-8"), re.MULTILINE)
        group["actual_test_ids"] = sorted(observed)
        group["all_test_ids_match"] = sorted(observed) == expected
        footer = re.search(rb"\nRan " + str(count).encode() + rb" tests in [0-9.]+s\n\nOK\n\Z", stderr)
        if (first is None and group.get("owned_process_group_absent")
                and sorted(observed) == expected and len(observed) == count and footer is not None):
            group["status"] = "PASS_COMPLETE_ORIGINAL_SOURCE_GROUP"
        if group["status"] == "HOLD":
            break
    after = snapshot(sorted(manifest["source"]))
    save("source-after.json", after)
    report["source_before_after_whole_equal"] = before == after
    report["elapsed_seconds"] = time.monotonic() - started
    report["complete_original_source_cases"] = sum(len(g.get("actual_test_ids", [])) for g in report["groups"])
    if (first is None and before == after and len(report["groups"]) == 4
            and all(g["status"] == "PASS_COMPLETE_ORIGINAL_SOURCE_GROUP" for g in report["groups"])
            and report["complete_original_source_cases"] == 46 and time.monotonic() < absolute_deadline):
        report["status"] = "PASS_ALL_46_ORIGINAL_WORKFLOW_SOURCE_CONTROLS"
    if first is not None:
        report["error"] = {"type": type(first).__name__, "message": str(first)}
    report_pin = save("report.json", report)
    with zipfile.ZipFile(ROOT / "original-workflow46.zip", "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(OUTPUT.iterdir()):
            archive.write(path, "actual/" + path.name)
        archive.write(ROOT / "manifest.json", "manifest.json")
        archive.write(Path(__file__), "run_workflow_controls.py")
    with zipfile.ZipFile(ROOT / "original-workflow46.zip") as archive:
        rows = {item.filename: {**pin(archive.read(item)), "crc32": item.CRC} for item in archive.infolist()}
    print(json.dumps({"status": report["status"], "report": report_pin,
                      "zip": pin((ROOT / "original-workflow46.zip").read_bytes()),
                      "members": len(rows), "source_files": len(before),
                      "actual_cases": report["complete_original_source_cases"],
                      "elapsed_seconds": report["elapsed_seconds"]}, sort_keys=True), flush=True)
    return 0 if report["status"].startswith("PASS_") else 1


if __name__ == "__main__":
    raise SystemExit(main())
