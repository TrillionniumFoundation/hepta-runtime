"""Measure complete current-source metadata traversal without removing a read.

Copyright (c) 2026 Muvon Un Limited.
This isolated observation does not rerun or qualify the original collector.
"""
from __future__ import annotations
import ast
import gzip
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import statistics
import sys
import time
import types

START = time.monotonic()
DEADLINE = START + 300
HEAD = "24ddfd69abe1e7376a5790c1946f90f78ff4e549"
TREE = "2f5544efbba685878c01031ba7224161bbee4e62"
EXPECTED = (29895, 1185808407, "d88e19b6c7b3ea383329adfadf69ded5d023cbe5528fad77a52252ecb49409e7")
ORDER = ("baseline", "candidate", "candidate", "baseline") * 2
PINS = {
    "preparation": (67738, "98c03b763e8032f104ed3c4fda49daf76934558ee47663bbedc841d6fd6358ad"),
    "ci": (23814, "78157f454806717f7dcd5edf2113e7714355eec1c1daa9423560d288120a47a9"),
    "baseline": (31515, "18c00409f03018345571761f8bef56dbde1a7fba759996dae39c73f13ce9209b"),
    "candidate": (34281, "becd7fd76ac8fa918f4e57fbeaec9eb92db3b331667821a36ec82f6bb877fcc0"),
}


def require(value, message):
    if not value:
        raise ValueError(message)


def remaining():
    value = DEADLINE - time.monotonic()
    require(value > 0, "same 300-second measurement deadline exhausted")
    return value


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read(path, expected=None):
    path = path.absolute()
    require(path.resolve(strict=True) == path, "ordinary pinned source path required")
    named = path.lstat()
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and stamp(before) == stamp(named), "ordinary held source required")
        chunks = []
        while chunk := os.read(descriptor, 1 << 20):
            remaining()
            chunks.append(chunk)
        raw = b"".join(chunks)
        require(len(raw) == before.st_size and stamp(os.fstat(descriptor)) == stamp(before)
                == stamp(path.lstat()), "source changed during complete held read")
        if expected is not None:
            require((len(raw), hashlib.sha256(raw).hexdigest()) == expected, "complete pinned source differs")
        return raw, {**pin(raw), "fields": stamp(before)}
    finally:
        os.close(descriptor)


def module(name, path, expected):
    raw, identity = read(path, expected)
    value = types.ModuleType(name)
    value.__file__ = str(path.absolute())
    sys.modules[name] = value
    exec(compile(raw, value.__file__, "exec", dont_inherit=True, optimize=0), value.__dict__)
    return value, raw, identity


def timed(function):
    remaining()
    wall, cpu = time.perf_counter_ns(), time.process_time_ns()
    result = function()
    elapsed = (time.perf_counter_ns() - wall) / 1e9
    used = (time.process_time_ns() - cpu) / 1e9
    remaining()
    return result, {"wall_seconds": elapsed, "cpu_seconds": used}


def durable(path, raw):
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def main():
    root = Path(os.environ["GITHUB_WORKSPACE"]) / "runtime"
    observer = Path(__file__).absolute().parents[2]
    output = Path(os.environ["RUNNER_TEMP"]) / "hia-r5-directory-traversal-measurement"
    output.mkdir(mode=0o700, exist_ok=False)
    report = {
        "schema": "hepta.runtime.r5-directory-traversal-measurement.v1", "status": "HOLD",
        "source": {"head": HEAD, "tree": TREE}, "observer_head": os.environ["GITHUB_SHA"],
        "seconds": 300, "order": ORDER, "python": sys.executable, "python_version": sys.version,
        "original_collector_whole_job_seconds": 900, "original_collector_qualified": False,
        "native_workloads_reexecuted": False, "candidate_adopted": False,
        "scope": "complete R5 current source; selected snapshot domain; not the historical public58 source",
        "each_arm": "fresh original snapshot, fresh leaf identities, fresh original snapshot",
        "snapshot_calls_removed": 0, "digests_reused_to_admit_source": False,
        "traversal_order_identical_claimed": False, "in_process_measurement": True,
        "filesystem_cache_state_controlled": False, "rows": [],
    }
    completed = False
    def expired(_signum, _frame):
        raise TimeoutError("same 300-second measurement deadline exhausted")
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, remaining())
    try:
        require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
                "isolated unoptimized Python without bytecode writes required")
        require(sys.version_info[:2] == (3, 12), "original Python 3.12 domain required")
        paths = {
            "preparation": root / ".github/scripts/hia_native_prepare.py",
            "ci": root / ".github/scripts/hia_current_native_ci.py",
            "baseline": observer / ".github/scripts/evidence_hia_r5_identity_baseline.py",
            "candidate": observer / ".github/scripts/hia_native_filesystem_hex_profile.py",
        }
        modules, raws, identities = {}, {}, {}
        for name, path in paths.items():
            module_name = "hia_native_prepare" if name == "preparation" else "_measured_" + name
            modules[name], raws[name], identities[name] = module(module_name, path, PINS[name])
        self_raw, self_identity = read(Path(__file__))
        identities["observer"] = self_identity
        report["inputs_before"] = identities
        before_nodes = ast.parse(raws["baseline"]).body
        after_nodes = ast.parse(raws["candidate"]).body
        require(len(before_nodes) == len(after_nodes), "candidate top-level source domain differs")
        changed = []
        for before, after in zip(before_nodes, after_nodes):
            if ast.dump(before) != ast.dump(after):
                require(isinstance(before, ast.FunctionDef) and isinstance(after, ast.FunctionDef)
                        and before.name == after.name == "_identities", "unreviewed implementation difference")
                changed.append(before.name)
        require(changed == ["_identities"], "only the directory-traversal function may differ")
        p, ci, baseline, candidate = (modules[name] for name in ("preparation", "ci", "baseline", "candidate"))
        require(ci.git(observer, "rev-parse", "HEAD").decode().strip() == os.environ["GITHUB_SHA"]
                and not ci.git(observer, "status", "--porcelain=v1", "--untracked-files=all"),
                "measurement observer checkout is not exact and clean")
        (complete_before, all_rows), read_time = timed(lambda: ci.complete_source(root, HEAD))
        require((complete_before["files"], complete_before["bytes"], complete_before["inventory_sha256"]) == EXPECTED
                and complete_before["tree"] == TREE, "complete R5 actual source differs from original CI")
        all_fields_before, identity_time = timed(lambda: baseline._identities(root, all_rows))
        expected, snapshot_time = timed(lambda: p.snapshot(root))
        require(expected and all(name in all_rows and row == all_rows[name] for name, row in expected.items()),
                "selected source snapshot differs from complete Git inventory")
        expected_fields = {name: all_fields_before[name] for name in expected}
        report["complete_source_before"] = complete_before
        report["initial_costs"] = {"full_git_sha_read": read_time, "full_original_identities": identity_time,
                                   "fresh_selected_snapshot": snapshot_time}
        report["selected_source"] = {"files": len(expected), "bytes": sum(row["bytes"] for row in expected.values()),
                                     "inventory": pin(encoded(expected)), "fields": pin(encoded(expected_fields))}
        functions = {"baseline": baseline._identities, "candidate": candidate._identities}
        for index, arm in enumerate(ORDER):
            whole_start = time.perf_counter_ns()
            before, before_cost = timed(lambda: p.snapshot(root))
            require(before == expected, "fresh pre-arm complete source differs")
            actual, identity_cost = timed(lambda: functions[arm](root, before))
            after, after_cost = timed(lambda: p.snapshot(root))
            require(after == before == expected and actual == expected_fields
                    and list(actual) == sorted(expected), "complete original identity/result comparison differs")
            report["rows"].append({"index": index, "arm": arm, "before_snapshot": before_cost,
                                   "identities": identity_cost, "after_snapshot": after_cost,
                                   "total_wall_seconds": (time.perf_counter_ns() - whole_start) / 1e9,
                                   "full_source_before_after_equal": True, "all_eight_fields_equal": True,
                                   "fresh_regular_leaf_opens": len(expected)})
        (complete_after, after_rows), final_read_time = timed(lambda: ci.complete_source(root, HEAD))
        all_fields_after, final_identity_time = timed(lambda: baseline._identities(root, after_rows))
        require(complete_after == complete_before and after_rows == all_rows
                and all_fields_after == all_fields_before, "complete final source bytes/mode/Git/8stat differ")
        after_inputs = {}
        for name, path in paths.items():
            _raw, after_inputs[name] = read(path, PINS[name])
        _raw, after_inputs["observer"] = read(Path(__file__))
        require(after_inputs == identities and _raw == self_raw, "whole observation inputs changed")
        report["inputs_after"] = after_inputs
        report["complete_source_after"] = complete_after
        report["final_costs"] = {"full_git_sha_read": final_read_time, "full_original_identities": final_identity_time}
        medians = {}
        for arm in functions:
            rows = [row for row in report["rows"] if row["arm"] == arm]
            medians[arm] = {"identities_wall_seconds": statistics.median(row["identities"]["wall_seconds"] for row in rows),
                            "identities_cpu_seconds": statistics.median(row["identities"]["cpu_seconds"] for row in rows),
                            "whole_pair_wall_seconds": statistics.median(row["total_wall_seconds"] for row in rows)}
        report["medians"] = medians
        report["candidate_over_baseline"] = {
            "identity_wall": medians["candidate"]["identities_wall_seconds"] / medians["baseline"]["identities_wall_seconds"],
            "whole_pair_wall": medians["candidate"]["whole_pair_wall_seconds"] / medians["baseline"]["whole_pair_wall_seconds"]}
        custody = encoded({"complete_inventory_before": all_rows, "complete_inventory_after": after_rows,
                           "complete_fields_before": all_fields_before, "complete_fields_after": all_fields_after,
                           "selected_inventory": expected, "selected_fields": expected_fields})
        compressed = gzip.compress(custody, mtime=0)
        require(gzip.decompress(compressed) == custody, "complete source custody gzip roundtrip differs")
        durable(output / "complete-source-custody.json.gz", compressed)
        report["complete_source_custody"] = {"encoded": pin(compressed), "decoded": pin(custody)}
        report["status"] = "MEASURED_EQUAL_SOURCE_RESULTS"
        report["elapsed_before_final_save"] = time.monotonic() - START
        remaining()
        durable(output / "report.json", encoded(report))
        print(encoded(report).decode(), end="", flush=True)
        remaining()
        completed = True
    except BaseException as error:
        completed = False
        report["status"] = "HOLD"
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        report["elapsed_seconds"] = time.monotonic() - START
        path = output / ("terminal-hold.json" if (output / "report.json").exists() else "report.json")
        durable(path, encoded(report))
        print(encoded(report).decode(), end="", flush=True)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    return 0 if completed else 1


if __name__ == "__main__":
    raise SystemExit(main())
