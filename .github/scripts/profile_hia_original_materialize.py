"""Profile the exact retained source materializer; never execute a native build.

This diagnostic changes only the observer: the complete retained reader is
compiled from the original admitted bytes and cProfile records its calls. The
original normalization, terminal source-map checks and process owner remain in
use. This is not a qualification receipt or a replacement for the 15 minute gate.
"""
from pathlib import Path
import argparse
import cProfile
import hashlib
import json
import os
import pstats
import stat
import subprocess
import sys
import time
import types

sys.dont_write_bytecode = True
HEAD = "0a7727ea05da105dc13269b87c437d8f38c682f3"
TREE = "73517c4b4313dad8d7eece4bd9d3463026717e01"
PREPARE = ".github/scripts/hia_native_prepare.py"
MATERIALIZE = "tests/hia_native/historical_public58/materialize.py"
PINS = {
    PREPARE: (57999, "386529ae8578858a57b10b74f2e75a8b52338ed2f05c065500afac6a822d5d3f"),
    MATERIALIZE: (29625, "1514929fd5ba64584da8879bd5956f03652353cadf25c31346f53bd2253a515b"),
}


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def stamp(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def read(path):
    path = path.absolute()
    require(path.resolve(strict=True) == path, "source path must be ordinary")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode), "ordinary regular file required")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read()
        require(len(raw) == before.st_size
                and stamp(os.fstat(descriptor)) == stamp(before)
                and stamp(path.lstat()) == stamp(before), "file changed during complete read")
    finally:
        os.close(descriptor)
    return raw, stamp(before)


def exact_source(root, name):
    raw, physical = read(root / name)
    require((len(raw), digest(raw)) == PINS[name], "complete original reader differs")
    require(stat.S_IMODE(physical[2]) == 0o644, "original reader mode differs")
    return raw, physical


def save(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return {"bytes": len(raw), "sha256": digest(raw)}


def load_prepare(source):
    raw, physical = exact_source(source, PREPARE)
    module = types.ModuleType("_original_native_preparation_profile")
    module.__file__ = str(source / PREPARE)
    # Captured source is executed directly, so a valid timestamp pyc cannot
    # substitute a different bootstrap implementation before source admission.
    exec(compile(raw, module.__file__, "exec"), module.__dict__)
    require(exact_source(source, PREPARE) == (raw, physical), "preparation changed during load")
    return module


def git_identity(source):
    def git(*args):
        return subprocess.check_output(
            ["git", "--no-replace-objects", "-C", str(source), *args],
            stderr=subprocess.PIPE)
    require(git("rev-parse", "HEAD").decode().strip() == HEAD
            and git("rev-parse", "HEAD^{tree}").decode().strip() == TREE,
            "only the exact original Runtime source is admitted")
    entries = {}
    for line in git("ls-tree", "-rz", "--full-tree", "HEAD").split(b"\0"):
        if not line:
            continue
        header, name = line.split(b"\t", 1)
        mode, kind, blob = header.decode().split()
        require(kind == "blob" and mode in ("100644", "100755"), "ordinary Git leaves required")
        entries[name.decode()] = {"git_blob": blob, "mode": int(mode[-3:], 8)}
    return entries


def admit_snapshot(snapshot, git_files):
    require(snapshot, "complete selected original source must be nonempty")
    for name, row in snapshot.items():
        require(name in git_files and row["git_blob"] == git_files[name]["git_blob"]
                and row["mode"] == git_files[name]["mode"],
                "selected source bytes or Git mode differ: " + name)


def profiled_child(args):
    source, output = args.source.absolute(), args.output.absolute()
    raw, physical = exact_source(source, MATERIALIZE)
    namespace = {"__name__": "__main__", "__file__": str(source / MATERIALIZE),
                 "__package__": None, "__builtins__": __builtins__}
    code = compile(raw, namespace["__file__"], "exec")
    sys.argv = [namespace["__file__"], "--source", str(source), "--output", str(output)]
    profiler = cProfile.Profile()
    started = time.monotonic_ns()
    outcome = {"completed": False, "error": None}
    try:
        profiler.runcall(exec, code, namespace)
        require(exact_source(source, MATERIALIZE) == (raw, physical),
                "retained materializer changed during execution")
        outcome["completed"] = True
    except BaseException as error:
        outcome["error"] = type(error).__name__ + ": " + str(error)
        raise
    finally:
        ended = time.monotonic_ns()
        profiler.dump_stats(str(args.evidence / "original-materialize.pstats"))
        stats = pstats.Stats(profiler)
        rows = []
        for (filename, line, function), (primitive, total, own, cumulative, callers) in stats.stats.items():
            rows.append({"file": filename, "line": line, "function": function,
                         "primitive_calls": primitive, "total_calls": total,
                         "own_seconds": own, "cumulative_seconds": cumulative,
                         "callers": [{"file": key[0], "line": key[1], "function": key[2],
                                      "counts": value} for key, value in sorted(callers.items())]})
        rows.sort(key=lambda row: (-row["cumulative_seconds"], row["file"], row["line"], row["function"]))
        save(args.evidence / "PROFILE.json", {
            "schema": "hepta.runtime.original-materialize-profile.v1",
            "source": {"commit": HEAD, "tree": TREE},
            "reader": {"path": MATERIALIZE, "bytes": len(raw), "sha256": digest(raw)},
            "outcome": outcome, "elapsed_ns": ended - started,
            "cprofile_instrumented": True, "statistics_are_not_uninstrumented_timings": True,
            "native_executed": False, "native_gate_qualified": False,
            "all_original_reader_functions": rows,
        })


def parent(args):
    source, output = args.source.absolute(), args.output.absolute()
    require(not output.exists(), "fresh independent diagnostic output required")
    output.mkdir(mode=0o700, parents=True)
    original = load_prepare(source)
    git_files = git_identity(source)
    before = original.snapshot(source)
    admit_snapshot(before, git_files)
    save(output / "SOURCE.json", {"commit": HEAD, "tree": TREE, "selected_files": before})
    qualification = output / "qualification"
    historical_input, mapping_evidence = original.mapped_paths(qualification)
    stages = []
    started = time.monotonic_ns()
    normalization = original.normalize_source(source, historical_input, mapping_evidence)
    stages.append({"stage": "original_normalize_source", "elapsed_ns": time.monotonic_ns() - started})
    # The retained materializer's full bytes remain identical in this explicit
    # historical-input view. Only the entry observer enables cProfile.
    exact_source(historical_input, MATERIALIZE)
    command = [sys.executable, "-I", "-B", str(Path(__file__).absolute()),
               "--source", str(historical_input), "--output", str(qualification),
               "--evidence", str(output), "--child"]
    owner = original.Owner()
    child, error = None, None
    cleanup = None
    started = time.monotonic_ns()
    # This diagnostic has a stricter 840-second child ceiling inside the same
    # original 15-minute hosted job ceiling. It does not modify any product gate.
    deadline = time.monotonic() + 840
    try:
        child = owner.launch("original-materialize", command, output)
        while child.returncode is None:
            owner.tick()
            if owner.interrupted:
                raise InterruptedError("original materializer diagnostic interrupted")
            if time.monotonic() >= deadline:
                raise TimeoutError("source-only diagnostic exceeded 840 seconds")
            time.sleep(0.02)
        require(child.returncode == 0 and owner.observed_echild,
                "retained materializer did not complete with ECHILD")
        stages.append({"stage": "original_materialize_instrumented", "elapsed_ns": time.monotonic_ns() - started})
        started = time.monotonic_ns()
        original.verify_source_map(source, historical_input, mapping_evidence)
        after = original.snapshot(source)
        require(after == before and git_identity(source) == git_files, "original selected source changed")
        stages.append({"stage": "original_terminal_source_map_and_git", "elapsed_ns": time.monotonic_ns() - started})
    except BaseException as caught:
        error = type(caught).__name__ + ": " + str(caught)
    finally:
        try:
            cleanup = owner.cleanup()
            save(output / "RESULT.json", {
                "schema": "hepta.runtime.original-materialize-diagnostic.v1",
                "source": {"commit": HEAD, "tree": TREE}, "command": command,
                "normalization": normalization, "stages": stages,
                "returncode": None if child is None else child.returncode,
                "cleanup": cleanup, "events": owner.events,
                "interrupted_signal": owner.interrupted, "error": error,
                "passed": error is None and cleanup["complete"],
                "native_executed": False, "native_gate_qualified": False,
                "current_workflow_qualified": False, "historical_pass_relabelled": False,
            })
        finally:
            owner.close()
    require(error is None and cleanup["complete"], error or "owner cleanup incomplete")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--child", action="store_true")
    args = parser.parse_args()
    require(__debug__ and sys.platform == "linux", "Linux with assertions enabled is required")
    if args.child:
        require(args.evidence is not None and args.evidence.is_dir(), "owned profile evidence directory required")
        profiled_child(args)
    else:
        require(args.evidence is None, "parent evidence is fixed beneath its fresh output")
        parent(args)


if __name__ == "__main__":
    main()
