"""Run the original 376 + public-entry 6 + aggregate 48 source controls.

This controller requires a separately frozen final commit and its complete
selected Git paths. It never supplies a provisional tuple or executes a native
qualification workload. The original CI step remains 900 seconds; this source
diagnostic uses 300 seconds overall and each unchanged module uses 60 + 3.
"""
from pathlib import Path
import ast
import base64
import gzip
import hashlib
import json
import os
import re
import signal
import stat
import sys
import time
import traceback
import types
import zipfile

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "source"
OUTPUT = ROOT / "actual"
FIELDS = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
          "st_size", "st_mtime_ns", "st_ctime_ns")
PREPARE = ".github/scripts/hia_native_prepare.py"
MODULES = (
    ("current-ci", "test_hia_current_native_ci.py", 21, ("-v",)),
    ("collector-transport", "test_hia_native_collector_transport.py", 29, ("-v",)),
    ("collector-workflow", "test_hia_native_collector_workflow.py", 12, ("-v",)),
    ("shell-profile", "test_hia_shell_process_observer_profile.py", 24, ("-v",)),
    ("shell-pipeline", "test_hia_shell_process_observer_pipeline.py", 33, ("-v",)),
    ("regular-materializer", "test_hia_native_regular_materializer.py", 8, ("-v",)),
    ("real-os-profile", "test_hia_native_shell_real_os_profile.py", 33,
     ("--original-source", "{source}")),
    ("real-os-pipeline", "test_hia_native_shell_real_os_pipeline.py", 27,
     ("--original-source", "{source}", "--original-pipeline", "{source}/scripts/hia_native_pipeline.py")),
    ("filesystem-hex", "test_hia_native_filesystem_hex_profile.py", 64, ("-v",)),
    ("combined-observer", "test_hia_native_observer_pipeline.py", 29, ("-v",)),
    ("view-fixture", "test_hia_native_view_fixture_profile.py", 35, ("-v",)),
    ("fusion-pages", "test_hia_fusion_relation_pages.py", 35, ("-v",)),
    ("single-working", "test_hia_native_single_working_source.py", 26,
     ("-v", "--original-prepare", "{source}/.github/scripts/hia_native_prepare.py")),
    ("public-entry", "test_hia_native_view_public_entry_profile.py", 6, ("-v",)),
    ("aggregate-mutation", "test_hia_native_aggregate_mutation_profile.py", 48, ("-v",)),
)

def require(value, reason):
    if not value:
        raise ValueError(reason)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def stamp(value):
    return {name: str(getattr(value, name)) for name in FIELDS}

def read(path):
    require(path.is_absolute() and path.resolve(strict=True) == path, "ordinary absolute input required")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "ordinary single-link file required")
        result = bytearray()
        while block := os.read(descriptor, 1 << 20):
            result.extend(block)
        require(len(result) == before.st_size
                and stamp(before) == stamp(os.fstat(descriptor)) == stamp(path.lstat()),
                "complete input changed while held")
        return bytes(result), stamp(before)
    finally:
        os.close(descriptor)

def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()

def save(path, value):
    raw = json_bytes(value)
    with path.open("xb") as stream:
        require(stream.write(raw) == len(raw), "metadata write was incomplete")
        stream.flush()
        os.fsync(stream.fileno())
    require(read(path)[0] == raw, "saved metadata readback differs")
    return pin(raw)

def names(root):
    result = []
    for parent, directories, files in os.walk(root, followlinks=False):
        for name in directories:
            require(not (Path(parent) / name).is_symlink(), "source directory is a symbolic link")
        for name in files:
            result.append((Path(parent) / name).relative_to(root).as_posix())
    return sorted(result)

def snapshot(root, rows):
    expected_names = sorted(row["path"] for row in rows)
    require(names(root) == expected_names, "complete sparse source namespace differs")
    result = {}
    for row in rows:
        raw, identity = read(root / row["path"])
        require(pin(raw) == row["pin"] and stat.S_IMODE(int(identity["st_mode"])) == row["mode"],
                "source content or mode differs: " + row["path"])
        result[row["path"]] = {"pin": pin(raw), "stamp": identity}
    require(names(root) == expected_names, "source namespace changed during complete snapshot")
    return result

def git_hash(kind, raw):
    return hashlib.sha1(kind.encode() + b" " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def validate_git(spec):
    runtime = spec["final_runtime"]
    require(type(runtime) is dict and set(runtime) == {"commit", "tree", "raw_commit"},
            "a complete frozen final Runtime commit is required")
    raw = runtime["raw_commit"].encode()
    require(git_hash("commit", raw) == runtime["commit"]
            and raw.split(b"\n", 1)[0] == b"tree " + runtime["tree"].encode(),
            "complete final commit does not bind its tree")
    trees = spec["trees"]
    for sha, entries in trees.items():
        require(type(entries) is list and len({entry["path"] for entry in entries}) == len(entries),
                "duplicate or incomplete Git tree entries")
        chunks = []
        for entry in sorted(entries, key=lambda entry: (entry["path"] + ("/" if entry["type"] == "tree" else "")).encode()):
            name = entry["path"]
            require(type(name) is str and name not in ("", ".", "..") and "/" not in name and "\0" not in name,
                    "one ordinary Git tree component required")
            mode = entry["mode"]
            require((mode, entry["type"]) in (("040000", "tree"), ("100644", "blob"),
                    ("100755", "blob"), ("120000", "blob"), ("160000", "commit")), "unknown Git mode/type")
            chunks.append(mode.lstrip("0").encode() + b" " + name.encode() + b"\0" + bytes.fromhex(entry["sha"]))
        require(git_hash("tree", b"".join(chunks)) == sha, "complete Git tree does not reproduce its SHA")
    for row in spec["files"]:
        parts = row["path"].split("/")
        require(all(part not in ("", ".", "..") for part in parts), "ordinary relative selected source required")
        current = runtime["tree"]
        for at, part in enumerate(parts):
            matches = [entry for entry in trees[current] if entry["path"] == part]
            require(len(matches) == 1, "selected source is absent from final Git tree")
            entry = matches[0]
            if at + 1 < len(parts):
                require(entry["type"] == "tree", "selected source parent is not a Git tree")
                current = entry["sha"]
            else:
                require(entry["type"] == "blob" and entry["mode"] in ("100644", "100755")
                        and entry["sha"] == row["pin"]["git_blob"]
                        and (0o755 if entry["mode"] == "100755" else 0o644) == row["mode"],
                        "selected complete source does not belong to the final commit")
    return {"commit": runtime["commit"], "tree": runtime["tree"], "complete_commit": pin(raw),
            "complete_git_trees": len(trees), "selected_sources": len(spec["files"])}

def owner_module(reference_raw, final_raw):
    def definitions(raw):
        text = raw.decode()
        return {node.name: ast.get_source_segment(text, node)
                for node in ast.parse(text).body if isinstance(node, (ast.ClassDef, ast.FunctionDef))}
    previous, actual = definitions(reference_raw), definitions(final_raw)
    protected = ("require", "proc_table", "Owner")
    require(all(previous[name] == actual[name] for name in protected),
            "original Owner, proc_table or require implementation changed")
    module = types.ModuleType("_r10_final_source_controls_owner")
    module.__file__ = str(SOURCE / PREPARE)
    exec(compile(final_raw, module.__file__, "exec", dont_inherit=True, optimize=0), module.__dict__)
    methods = {name: value for name, value in vars(module.Owner).items() if type(value) is types.FunctionType}
    require(set(methods) == {"__init__", "on_signal", "launch", "observe", "reap", "tick", "cleanup", "close"},
            "original eight Owner methods changed")
    identity = {"reference_whole_source": pin(reference_raw), "actual_whole_source": pin(final_raw),
                "unchanged_complete_definitions": {name: pin(actual[name].encode()) for name in protected},
                "actual_compiled_methods": {name: {
                    "filename": value.__code__.co_filename, "first_line": value.__code__.co_firstlineno,
                    "bytecode_sha256": hashlib.sha256(value.__code__.co_code).hexdigest(),
                    "line_table_sha256": hashlib.sha256(value.__code__.co_linetable).hexdigest(),
                    "exception_table_sha256": hashlib.sha256(value.__code__.co_exceptiontable).hexdigest(),
                } for name, value in methods.items()}}
    return module, identity

def arm(deadline):
    remaining = deadline - time.monotonic()
    require(remaining > 0, "the existing source-control deadline expired")
    signal.setitimer(signal.ITIMER_REAL, remaining)

def alarm(_signum, _frame):
    raise TimeoutError("the existing source-control absolute deadline expired")

def run_group(module, item, overall_deadline):
    label, filename, expected_count, tail = item
    argv = [sys.executable, "-I", "-B", str(SOURCE / ".github/scripts" / filename),
            *[word.format(source=SOURCE) for word in tail]]
    row = {"group": label, "command": argv, "expected_tests": expected_count,
           "module_budget_seconds": 60, "cleanup_budget_seconds": 3, "status": "FAIL"}
    started = time.monotonic()
    child_deadline = min(started + 60, overall_deadline)
    owner, child, primary, cleanup = None, None, None, None
    row["started_monotonic_ns"] = time.monotonic_ns()
    row["deadline_monotonic_seconds"] = child_deadline
    try:
        arm(child_deadline)
        owner = module.Owner()
        environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                       "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
                       "HIA_R10_SOURCE_CONTROL_ROOT": str(ROOT)}
        if "HOME" in os.environ:
            environment["HOME"] = os.environ["HOME"]
        if label == "aggregate-mutation":
            environment.update(AGGREGATE_EPOCH_DATA=str(SOURCE), AGGREGATE_EPOCH_EVIDENCE=str(OUTPUT / "evidence"))
        child = owner.launch(label, argv, OUTPUT, cwd=SOURCE, env=environment)
        raw = Path('/proc', str(child.pid), 'stat').read_text()
        row.update(pid=child.pid, start_ticks=raw[raw.rfind(')') + 2:].split()[19], process_group=child.pid)
        while child.returncode is None:
            owner.tick()
            require(not owner.interrupted, "source-control owner was interrupted")
            require(time.monotonic() < child_deadline, "source-control child exceeded its original deadline")
            if child.returncode is None:
                time.sleep(min(0.01, max(0, child_deadline - time.monotonic())))
        row["child_elapsed_seconds"] = time.monotonic() - started
    except BaseException as error:
        primary = error
        row["error"] = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if owner is not None:
            try:
                cleanup = owner.cleanup()
            except BaseException as error:
                row["cleanup_error"] = {"type": type(error).__name__, "message": str(error),
                                        "traceback": traceback.format_exc()}
                if primary is None:
                    primary = error
            finally:
                row["owner_events"] = owner.events
                row["owner_interrupted"] = owner.interrupted
                row["exit_codes"] = {str(pid): process.returncode for pid, process in owner.processes.items()}
                try:
                    owner.close()
                except BaseException as error:
                    row["owner_close_error"] = {"type": type(error).__name__, "message": str(error),
                                                "traceback": traceback.format_exc()}
                    if primary is None:
                        primary = error
    row["cleanup"] = cleanup
    row["returncode"] = None if child is None else child.returncode
    row["elapsed_seconds"] = time.monotonic() - started
    row["absolute_deadline_expired"] = time.monotonic() >= overall_deadline
    if child is not None:
        try:
            os.killpg(child.pid, 0)
            row["process_group_absent"] = False
        except ProcessLookupError:
            row["process_group_absent"] = True
    else:
        row["process_group_absent"] = True
    streams = {}
    for stream in ("stdout", "stderr"):
        path = OUTPUT / (label + "." + stream)
        if path.exists():
            raw = read(path)[0]
            streams[stream] = raw
            row[stream] = pin(raw)
        else:
            row[stream] = None
    stderr = streams.get("stderr", b"")
    counts = re.findall(rb"\nRan (\d+) tests? in [0-9.]+s\n", stderr)
    row["tests"] = int(counts[0]) if len(counts) == 1 else None
    clean = (type(cleanup) is dict and cleanup.get("complete") is True
             and cleanup.get("observed_echild") is True and cleanup.get("remaining_children") == []
             and cleanup.get("errors") == [] and cleanup.get("cleanup_seconds") == 3
             and cleanup.get("elapsed_seconds", 4) <= 3)
    row["status"] = "PASS" if (primary is None and row["returncode"] == 0 and clean
        and row["process_group_absent"] and row["child_elapsed_seconds"] <= 60
        and not row["absolute_deadline_expired"] and row["tests"] == expected_count
        and stderr.endswith(b"\nOK\n")) else "FAIL"
    save(OUTPUT / (label + ".owner.json"), row)
    return row

def main():
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "isolated no-bytecode Python required")
    require(sys.version_info[:2] == (3, 14), "the original CI Python 3.14 domain is required")
    require(sys.platform == "linux", "the original Linux source-controls environment is required")
    require(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
            and signal.SIGALRM not in signal.sigpending()
            and signal.SIGALRM not in signal.pthread_sigmask(signal.SIG_BLOCK, set()),
            "an existing or blocked deadline cannot be replaced")
    os.umask(0o022)
    preparation_started = time.monotonic()
    compressed = read(ROOT / "input.json.gz")[0]
    require(pin(compressed)["sha256"] == sys.argv[1], "complete source-control input hash differs")
    spec = json.loads(gzip.decompress(compressed))
    require(spec["schema"] == "hia.r10.final-430-source-control-input.v1", "unknown final source input")
    rows, retained_rows = spec["files"], spec["retained_files"]
    require(len(rows) == len({row["path"] for row in rows}) == 211
            and len(retained_rows) == len({row["path"] for row in retained_rows}) == 199,
            "complete source input cardinality differs")
    git_admission = validate_git(spec)
    retained = Path(spec["retained_root"])
    retained_before = snapshot(retained, retained_rows)
    SOURCE.mkdir(mode=0o700)
    OUTPUT.mkdir(mode=0o700)
    (OUTPUT / "evidence").mkdir(mode=0o700)
    save(OUTPUT / "retained-before.json", retained_before)
    retained_by_path = {row["path"]: row for row in retained_rows}
    for row in rows:
        name = row["path"]
        if row.get("copy_from_retained_source") is True:
            require(name in retained_by_path, "copy source is absent from the complete protected retained input")
            raw = read(retained / name)[0]
        else:
            require(type(row.get("content")) is str, "complete new selected source bytes are required")
            raw = row["content"].encode()
        require(pin(raw) == row["pin"], "complete selected source bytes differ: " + name)
        target = SOURCE / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            require(stream.write(raw) == len(raw), "source copy was incomplete")
        target.chmod(row["mode"])
    before = snapshot(SOURCE, rows)
    save(OUTPUT / "source-before.json", before)
    original_owner = read(retained / PREPARE)[0]
    actual_owner = read(SOURCE / PREPARE)[0]
    module, owner_identity = owner_module(original_owner, actual_owner)
    save(OUTPUT / "owner-source-identity.json", owner_identity)
    report = {"schema": "hia.r10.final-430-source-controls.v1", "status": "HOLD", "passed": False,
        "final_runtime": git_admission, "source_input": pin(compressed), "python": sys.version,
        "executable": sys.executable, "groups": [], "original_modules": 13, "original_tests": 376,
        "public_entry_tests": 6, "aggregate_source_tests": 48, "expected_total_tests": 430,
        "original_ci_step_budget_seconds": 900, "development_absolute_seconds": 300,
        "development_module_seconds": 60, "single_cleanup_seconds": 3,
        "native_or_rust_executed": False, "original_aggregate_13_20_39_business_domains_executed": False,
        "native_or_installed_qualification_claimed": False,
        "data_preparation_elapsed_seconds": time.monotonic() - preparation_started}
    tests_started = time.monotonic()
    deadline = tests_started + 300
    previous_alarm = signal.signal(signal.SIGALRM, alarm)
    primary = None
    try:
        arm(deadline)
        for item in MODULES:
            if time.monotonic() >= deadline:
                report["groups"].append({"group": item[0], "status": "NOT_RUN_ABSOLUTE_DEADLINE"})
                continue
            row = run_group(module, item, deadline)
            report["groups"].append(row)
            if not (type(row.get("cleanup")) is dict and row["cleanup"].get("complete")
                    and row.get("process_group_absent")):
                raise RuntimeError("previous source-control process ownership is not closed")
            arm(deadline)
            print(json.dumps({key: row[key] for key in ("group", "status", "tests", "returncode", "elapsed_seconds")}), flush=True)
        after = snapshot(SOURCE, rows)
        retained_after = snapshot(retained, retained_rows)
        save(OUTPUT / "source-after.json", after)
        save(OUTPUT / "retained-after.json", retained_after)
        report["all_source_bytes_modes_nine_fields_unchanged"] = before == after
        report["all_199_retained_files_bytes_modes_nine_fields_unchanged"] = retained_before == retained_after
        report["tests_passed"] = sum(row.get("tests", 0) or 0 for row in report["groups"] if row["status"] == "PASS")
        report["test_elapsed_seconds"] = time.monotonic() - tests_started
        report["passed"] = (len(report["groups"]) == len(MODULES)
            and all(row["status"] == "PASS" for row in report["groups"])
            and report["tests_passed"] == 430 and before == after and retained_before == retained_after
            and time.monotonic() < deadline)
        report["status"] = "SOURCE_CONTROLS_PASS" if report["passed"] else "SOURCE_CONTROLS_FAILED"
    except BaseException as error:
        primary = error
        report["passed"] = False
        report["error"] = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_alarm)
    # An earlier child failure must not discard the independent source readback.
    # These failure-only reads cannot change the original absolute deadline or
    # promote a failed report; their own exceptions remain secondary evidence.
    for label, root, inventory, previous in (("source", SOURCE, rows, before),
            ("retained", retained, retained_rows, retained_before)):
        if (OUTPUT / (label + "-after.json")).exists():
            continue
        try:
            final = snapshot(root, inventory)
            save(OUTPUT / (label + "-after.json"), final)
            report[label + "_failure_readback_unchanged"] = final == previous
        except BaseException as error:
            report[label + "_failure_readback_error"] = {"type": type(error).__name__,
                "message": str(error), "traceback": traceback.format_exc()}
    report["test_elapsed_seconds"] = time.monotonic() - tests_started
    if report["test_elapsed_seconds"] > 300:
        report["passed"], report["status"] = False, "ABSOLUTE_DEADLINE_HOLD"
    report_pin = save(OUTPUT / "report.json", report)
    with zipfile.ZipFile(ROOT / "original-controls.zip", "x", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(OUTPUT.rglob("*")):
            if path.is_file():
                archive.write(path, str(path.relative_to(OUTPUT)))
        archive.write(__file__, "run_final_430.py")
        archive.write(ROOT / "input.json.gz", "input.json.gz")
    with (ROOT / "original-controls.zip").open("rb") as stream:
        os.fsync(stream.fileno())
    archive_raw = read(ROOT / "original-controls.zip")[0]
    print(json.dumps({"passed": report["passed"], "tests_passed": report.get("tests_passed"),
                      "report": report_pin, "archive": pin(archive_raw)}), flush=True)
    elapsed = time.monotonic() - tests_started
    complete = report["passed"] and primary is None and elapsed <= 300
    terminal = {"schema": "hia.r10.final-430-terminal.v1", "completed_within_budget": complete,
                "elapsed_seconds": elapsed, "budget_seconds": 300, "report": report_pin,
                "archive": pin(archive_raw), "exit_code": 0 if complete else 1}
    save(ROOT / ("terminal.json" if complete else "terminal-hold.json"), terminal)
    if complete and time.monotonic() > deadline:
        save(ROOT / "terminal-hold.json", {"reason": "terminal persistence crossed the original deadline",
            "elapsed_seconds": time.monotonic() - tests_started, "original_terminal": terminal})
        complete = False
    raise SystemExit(0 if complete else 1)

if __name__ == "__main__":
    main()
