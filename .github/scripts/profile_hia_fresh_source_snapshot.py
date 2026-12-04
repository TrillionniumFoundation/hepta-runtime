"""Compare four fresh whole-source scans without replacing a qualified reader.

This fixed ABBA diagnostic runs the original complete inode reader and the
explicit fresh scanner over the same original 0a source tree. Every invocation
hashes all selected bytes. The old reader, native build and original 15-minute
qualification remain unchanged; this experiment cannot qualify any of them.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import stat
import sys
import time
import types

ORIGINAL_OBSERVER = "profile_hia_original_materialize.py"
ORIGINAL_OBSERVER_PIN = (11044, "be149bf607a4f02c28dab049148255baa053a0afc676341357a622347f5c36cd")
ORIGINAL_READER = "tests/hia_native/historical_public58/inode_source_projection.py"
ORIGINAL_READER_PIN = (21164, "ab9bcb80d18a9d6a9eba4da46ca26ecdd130ef451dfef2fbfd4a8d68de6c0bfc")
FRESH_READER = "hia_fresh_source_snapshot.py"
FRESH_READER_PIN = (12165, "0979b8d4394f438771e5ba624bf6fba1753d69371bd63a847b0faab3e95e18c2")
ORDER = ("original", "fresh", "fresh", "original")
EXPECTED_FILES = 25418
EXPECTED_BYTES = 1040665635


def require(value, message):
    if not value:
        raise ValueError(message)


def physical(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def raw_file(path):
    path = path.absolute()
    require(path.resolve(strict=True) == path, "ordinary source path required")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode), "ordinary source file required")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read()
        require(len(raw) == before.st_size and physical(os.fstat(descriptor)) == physical(before)
                and physical(path.lstat()) == physical(before), "complete source read changed")
        return raw, physical(before)
    finally:
        os.close(descriptor)


def captured(path, pin, name):
    raw, stamp = raw_file(path)
    require((len(raw), hashlib.sha256(raw).hexdigest()) == pin and stat.S_IMODE(stamp[2]) == 0o644,
            "whole executable observer source or mode differs: " + name)
    module = types.ModuleType(name)
    module.__file__ = str(path.absolute())
    exec(compile(raw, module.__file__, "exec"), module.__dict__)
    require(raw_file(path) == (raw, stamp), "source changed during captured execution")
    return module, (raw, stamp)


def readers(source):
    directory = Path(__file__).absolute().parent
    utility, utility_identity = captured(directory / ORIGINAL_OBSERVER, ORIGINAL_OBSERVER_PIN,
                                        "_frozen_original_source_diagnostic")
    old, old_identity = captured(source / ORIGINAL_READER, ORIGINAL_READER_PIN,
                                "_whole_original_inode_source_reader")
    fresh, fresh_identity = captured(directory / FRESH_READER, FRESH_READER_PIN,
                                    "_whole_fresh_source_reader")
    custody = [(directory / ORIGINAL_OBSERVER, utility_identity),
               (source / ORIGINAL_READER, old_identity),
               (directory / FRESH_READER, fresh_identity)]
    return utility, old, fresh, custody


def recheck(custody):
    for path, expected in custody:
        require(raw_file(path) == expected, "executed observer source changed")


def expected_names(git_files, old):
    return {name for name in git_files if name in old.ROOT_FILES or
            (name.split("/", 1)[0] in old.DIRECTORIES and "/" in name
             and "__pycache__" not in Path(name).parts and Path(name).suffix != ".pyc")}


def admit(value, git_files, old, utility):
    require(set(value) == expected_names(git_files, old), "complete selected source names differ")
    utility.admit_snapshot(value, git_files)
    require(len(value) == EXPECTED_FILES and sum(row["bytes"] for row in value.values()) == EXPECTED_BYTES,
            "fixed full-size original source workload differs")


def child(args):
    source, output = args.source.absolute(), args.output.absolute()
    utility, old, fresh, custody = readers(source)
    original_git = utility.git_identity(source)
    baseline = old.snapshot(source)
    admit(baseline, original_git, old, utility)
    baseline_pin = utility.save(output / "SOURCE.json", {
        "source": {"commit": utility.HEAD, "tree": utility.TREE}, "selected_files": baseline})
    rows = []
    error = None
    try:
        for index, role in enumerate(ORDER):
            recheck(custody)
            start_cpu, start_wall = time.process_time_ns(), time.monotonic_ns()
            value = old.snapshot(source) if role == "original" else fresh.snapshot(
                source, old.DIRECTORIES, old.ROOT_FILES)
            elapsed_wall, elapsed_cpu = time.monotonic_ns() - start_wall, time.process_time_ns() - start_cpu
            require(value == baseline, "complete scan result differs from original bytes, modes or names")
            recheck(custody)
            complete = utility.save(output / ("sample-%02d.json" % index), value)
            rows.append({"index": index, "role": role, "elapsed_wall_ns": elapsed_wall,
                         "elapsed_process_cpu_ns": elapsed_cpu, "complete_inventory": complete,
                         "files": len(value), "file_bytes": sum(row["bytes"] for row in value.values()),
                         "same_complete_result": True})
        terminal = old.snapshot(source)
        require(terminal == baseline and utility.git_identity(source) == original_git,
                "complete original source or Git identity changed after four scans")
        recheck(custody)
    except BaseException as caught:
        error = type(caught).__name__ + ": " + str(caught)
        raise
    finally:
        utility.save(output / "ABBA.json", {
            "schema": "hepta.runtime.fresh-source-snapshot-abba.v1",
            "source": {"commit": utility.HEAD, "tree": utility.TREE},
            "original_reader": {"path": ORIGINAL_READER, "bytes": ORIGINAL_READER_PIN[0],
                                "sha256": ORIGINAL_READER_PIN[1]},
            "fresh_reader": {"path": FRESH_READER, "bytes": FRESH_READER_PIN[0],
                             "sha256": FRESH_READER_PIN[1]},
            "fixed_order": list(ORDER), "baseline": baseline_pin, "samples": rows,
            "error": error, "passed": error is None and len(rows) == 4,
            "each_scan_reads_every_selected_byte": True,
            "historical_reader_replaced": False, "native_executed": False,
            "materialization_executed": False, "current_gate_qualified": False,
            "measurement_scope": "one fresh selected-source snapshot, not the complete materializer",
        })


def parent(args):
    source, output = args.source.absolute(), args.output.absolute()
    require(not output.exists() and not output.is_relative_to(source), "fresh external output required")
    output.mkdir(mode=0o700, parents=True)
    utility, old, fresh, custody = readers(source)
    preparation = utility.load_prepare(source)
    utility.git_identity(source)
    owner = preparation.Owner()
    process, error, cleanup = None, None, None
    command = [sys.executable, "-I", "-B", str(Path(__file__).absolute()),
               "--source", str(source), "--output", str(output), "--child"]
    began = time.monotonic_ns()
    deadline = time.monotonic() + 840
    try:
        process = owner.launch("four-whole-source-scans", command, output)
        while process.returncode is None:
            owner.tick()
            if owner.interrupted:
                raise InterruptedError("source scanner experiment interrupted")
            if time.monotonic() >= deadline:
                raise TimeoutError("source scanner experiment exceeded original diagnostic 840 seconds")
            time.sleep(0.02)
        require(process.returncode == 0 and owner.observed_echild,
                "four complete scans did not finish with ECHILD")
        recheck(custody)
    except BaseException as caught:
        error = type(caught).__name__ + ": " + str(caught)
    finally:
        try:
            cleanup = owner.cleanup()
            utility.save(output / "RESULT.json", {
                "schema": "hepta.runtime.fresh-source-snapshot-owner.v1",
                "source": {"commit": utility.HEAD, "tree": utility.TREE},
                "command": command, "fixed_order": list(ORDER),
                "elapsed_ns": time.monotonic_ns() - began,
                "wall_limit_seconds": 840, "original_hosted_job_minutes": 15,
                "returncode": None if process is None else process.returncode,
                "cleanup": cleanup, "events": owner.events, "error": error,
                "passed": error is None and cleanup["complete"],
                "native_executed": False, "materialization_executed": False,
                "current_gate_qualified": False,
            })
        finally:
            owner.close()
    require(error is None and cleanup["complete"], error or "original process owner cleanup failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--child", action="store_true")
    args = parser.parse_args()
    require(__debug__ and sys.platform == "linux" and sys.flags.isolated and sys.dont_write_bytecode,
            "Linux -I -B with original assertions required")
    (child if args.child else parent)(args)


if __name__ == "__main__":
    main()
