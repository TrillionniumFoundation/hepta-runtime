"""Overlap the two original source controls with original materialization.

This source-only scheduling profile preserves both source-control commands in
their original serial order and the original materializer command.  It does
not launch native preparation.  The unchanged workflow owns the whole-job
15-minute deadline; this helper never starts a replacement 900-second clock.
Every child belongs to the complete, unmodified current preparation Owner.
"""
from __future__ import annotations

import argparse
import ast
import builtins
import ctypes
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time
import traceback
import types

PROFILE = "source-admission-overlap-v1"
SELF = ".github/scripts/hia_native_prepare_source_pair.py"
OWNER = ".github/scripts/hia_native_prepare.py"
CONTROL_PATHS = (".github/scripts/test_hia_native_prepare.py",
                 ".github/scripts/test_hia_native_prepare_transport.py")
IMPLEMENTATIONS = (SELF, OWNER, *CONTROL_PATHS,
                   ".github/scripts/hia_native_prepare_transport.py",
                   ".github/scripts/hia_native_single_working_source.py")
OWNER_SOURCE_SHA256 = "d5a688c6a48b9fb20ce7119917834dcb0e37792f6222d25986ab3b958f67a947"
PROC_TABLE_SOURCE_SHA256 = "c8263fbca518b69990d251cca7ec700b1220dc7744bda140a6d8cf770ed2cfe3"
REQUIRE_SOURCE_SHA256 = "3fdec831bc6a8b34347d709354ae8fde3c062ad2c902f070ba93171e01685951"
OWNER_METHODS = ("__init__", "on_signal", "launch", "observe", "reap", "tick", "cleanup", "close")


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def stamp(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid, s.st_gid,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def read_regular(path):
    path = Path(path)
    require(path.is_absolute() and path == path.resolve(strict=True), "ordinary absolute file path required")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "ordinary singly-linked file required")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        require(stamp(os.fstat(fd)) == stamp(before), "file changed at open")
        raw = bytearray()
        while block := os.read(fd, 1 << 20):
            raw.extend(block)
            require(len(raw) <= before.st_size, "file grew during complete read")
        require(len(raw) == before.st_size and stamp(os.fstat(fd)) == stamp(before)
                and stamp(path.lstat()) == stamp(before), "file changed during complete read")
        return bytes(raw), stamp(before)
    finally:
        os.close(fd)


def code_identity(code):
    def constant(value):
        if isinstance(value, types.CodeType):
            return {"code": code_identity(value)}
        if isinstance(value, tuple):
            return {"tuple": [constant(item) for item in value]}
        if isinstance(value, bytes):
            return {"bytes": value.hex()}
        return {"type": type(value).__name__, "repr": repr(value)}
    return {"filename": code.co_filename, "firstlineno": code.co_firstlineno,
            "name": code.co_name, "qualname": code.co_qualname,
            "bytecode": code.co_code.hex(), "linetable": code.co_linetable.hex(),
            "exceptiontable": code.co_exceptiontable.hex(), "consts": [constant(x) for x in code.co_consts],
            "names": list(code.co_names), "varnames": list(code.co_varnames),
            "freevars": list(code.co_freevars), "cellvars": list(code.co_cellvars),
            "argcount": code.co_argcount, "posonlyargcount": code.co_posonlyargcount,
            "kwonlyargcount": code.co_kwonlyargcount, "flags": code.co_flags,
            "nlocals": code.co_nlocals, "stacksize": code.co_stacksize}


def load_owner(raw, path):
    text = raw.decode("utf-8", "strict")
    tree = ast.parse(text, str(path))
    definitions = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
    require(hashlib.sha256(ast.get_source_segment(text, definitions["Owner"]).encode()).hexdigest()
            == OWNER_SOURCE_SHA256, "all eight original Owner methods must remain complete")
    require(hashlib.sha256(ast.get_source_segment(text, definitions["proc_table"]).encode()).hexdigest()
            == PROC_TABLE_SOURCE_SHA256, "complete original proc_table must remain unchanged")
    require(tuple(n.name for n in definitions["Owner"].body if isinstance(n, ast.FunctionDef))
            == OWNER_METHODS, "original eight Owner method domain differs")
    require(hashlib.sha256(ast.get_source_segment(text, definitions["require"]).encode()).hexdigest()
            == REQUIRE_SOURCE_SHA256, "complete original require must remain unchanged")
    compiled = compile(raw, str(path), "exec", dont_inherit=True, optimize=0)
    module = types.ModuleType("hia_source_pair_complete_current_owner")
    module.__file__ = str(path)
    # Bootstrap only the three fixed complete definitions, using the actual
    # code objects from the complete original compilation. Recompiling a
    # smaller AST can change compiler decisions even with identical positions.
    # No other repository top-level statement runs before owned Git admission.
    module.__dict__.update(__builtins__=vars(builtins), ctypes=ctypes, os=os, Path=Path, signal=signal,
                           subprocess=subprocess, sys=sys, time=time)
    class_code = next(n for n in compiled.co_consts if isinstance(n, types.CodeType) and n.co_name == "Owner")
    require_code = next(n for n in compiled.co_consts if isinstance(n, types.CodeType) and n.co_name == "require")
    proc_code = next(n for n in compiled.co_consts if isinstance(n, types.CodeType) and n.co_name == "proc_table")
    module.require = types.FunctionType(require_code, module.__dict__)
    module.proc_table = types.FunctionType(proc_code, module.__dict__)
    module.Owner = builtins.__build_class__(types.FunctionType(class_code, module.__dict__), "Owner")
    method_codes = {n.co_name: n for n in class_code.co_consts if isinstance(n, types.CodeType)}
    for name in OWNER_METHODS:
        require(code_identity(getattr(module.Owner, name).__code__) == code_identity(method_codes[name]),
                "actual compiled original Owner method differs: " + name)
    require(code_identity(module.proc_table.__code__) == code_identity(proc_code), "actual proc_table code differs")
    require(code_identity(module.require.__code__) == code_identity(require_code), "actual require code differs")
    return module, {"whole_source": pin(raw), "path": str(path),
                    "class_source_sha256": OWNER_SOURCE_SHA256, "proc_table_source_sha256": PROC_TABLE_SOURCE_SHA256,
                    "require_source_sha256": REQUIRE_SOURCE_SHA256,
                    "methods": {name: code_identity(getattr(module.Owner, name).__code__) for name in OWNER_METHODS},
                    "proc_table": code_identity(module.proc_table.__code__)}


def bind_sources(source, expected_head, git_run):
    source = Path(source)
    require(source.is_absolute() and source == source.resolve(strict=True), "ordinary absolute source root required")
    require(len(expected_head) == 40 and all(c in "0123456789abcdef" for c in expected_head), "exact expected source commit required")
    head = git_run(["git", "--no-optional-locks", "-C", str(source), "rev-parse", "HEAD"]).decode().strip()
    require(head == expected_head, "actual source HEAD differs from the workflow checkout")
    rows, raws = {}, {}
    for name in IMPLEMENTATIONS:
        entry = git_run(["git", "--no-optional-locks", "-C", str(source), "ls-tree", "-z", head, "--", name])
        raw, identity = read_regular(source / name)
        expected = b"100644 blob " + pin(raw)["git_blob"].encode() + b"\t" + name.encode() + b"\0"
        require(entry == expected and stat.S_IMODE(identity[2]) == 0o644, "complete current Git source differs: " + name)
        rows[name] = {**pin(raw), "stat": list(identity)}
        raws[name] = raw
    actual_self, _ = read_regular(Path(__file__).absolute())
    require(Path(__file__).absolute() == source / SELF and actual_self == raws[SELF], "actual helper is not the admitted source file")
    return rows, raws


def verify_sources(source, before):
    after = {}
    for name in before:
        raw, identity = read_regular(Path(source) / name)
        after[name] = {**pin(raw), "stat": list(identity)}
    require(after == before, "selected implementation source changed during source phase")
    return after


def plan(source, output, profile_output, cwd):
    source, output, profile_output, cwd = map(Path, (source, output, profile_output, cwd))
    require(source == cwd / "runtime", "original runtime checkout and working directory required")
    require(output.is_absolute() and profile_output.is_absolute() and output.parent == profile_output.parent,
            "original output and profile location required")
    require(output.name == "hia-historical-public58" and profile_output.name == "hia-historical-public58-profile.json",
            "original qualification output names required")
    require(not output.is_relative_to(source) and not source.is_relative_to(output), "source/output roots must be disjoint")
    commands = [
        ["python3", "-I", "-B", "runtime/" + name, "-v"] for name in CONTROL_PATHS]
    materialize = ["python3", "-I", "-B", "runtime/" + OWNER, "materialize",
                   "--historical-materializer-profile", "single-working-v1", "--source", str(source), "--output", str(output)]
    return {"controls": commands, "materialize": materialize, "cwd": str(cwd), "profile_output": str(profile_output)}


class ChildFailure(RuntimeError):
    def __init__(self, name, command, returncode):
        super().__init__("original " + name + " returned " + str(returncode))
        self.name, self.command, self.returncode = name, list(command), returncode


def save_json(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    with Path(path).open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return pin(raw)


def streams(evidence):
    result = {}
    for path in sorted(Path(evidence).iterdir()):
        if path.suffix not in (".stdout", ".stderr"):
            continue
        require(path.stem in ("source-control-1", "source-control-2", "materialize")
                or (path.stem.startswith("git-") and path.stem[4:].isdigit()),
                "unknown source-phase raw stream")
        raw, identity = read_regular(path)
        result[path.name] = {**pin(raw), "stat": list(identity)}
    return result


def publish_materializer_stdout(evidence, destination, expected):
    raw, identity = read_regular(Path(evidence) / "materialize.stdout")
    require({**pin(raw), "stat": list(identity)} == expected, "materializer full stdout changed before publication")
    destination = Path(destination)
    require(destination.is_absolute() and destination.parent == destination.parent.resolve(strict=True), "ordinary profile output parent required")
    require(not destination.exists() and not destination.is_symlink(), "profile output must be absent")
    # The original shell redirection uses a normal 0644 file.  Publish the same
    # complete bytes only after both original controls and all owner checks.
    with destination.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o644)
        written = stream.write(raw)
        require(type(written) is int and written == len(raw), "complete profile stdout write required")
        stream.flush(); os.fsync(stream.fileno())
    final_raw, _ = read_regular(destination)
    require(final_raw == raw, "published profile stdout differs")
    return pin(final_raw)


def execute_pair(owner_module, execution, evidence, metadata, *, final_source_check, preflight=None):
    """The scheduler alone; production calls it with the whole-Git-bound plan."""
    evidence = Path(evidence)
    require(evidence.is_absolute() and evidence.parent == evidence.parent.resolve(strict=True),
            "ordinary absolute evidence parent required")
    evidence.mkdir(mode=0o700, parents=False, exist_ok=False)
    require(len(execution["controls"]) == 2, "both original serial controls required")
    require(not Path(execution["profile_output"]).exists() and not Path(execution["profile_output"]).is_symlink(),
            "profile stdout is not create-only")
    report = {"schema": "hepta.runtime.source-admission-overlap.v1", "profile": PROFILE, "status": "HOLD",
              **metadata, "commands": execution, "started_at_ns": time.monotonic_ns(), "children": [],
              "workflow_whole_job_seconds": 900, "new_900_clock_started": False, "cleanup_seconds": 3,
              "native_preparation_launched": False, "complete_profile_stdout_published": False,
              "source_control_order_changed": False, "materialization_overlaps_source_controls": True}
    owner = None
    first_error = None
    first_traceback = None
    launched = {}
    def fail(error):
        nonlocal first_error, first_traceback
        if first_error is None:
            first_error = error
            first_traceback = traceback.format_exc()
        else:
            BaseException.add_note(first_error, "additional source-phase failure: " + type(error).__name__ + ": " + str(error))
    def launch(name, command):
        prior = set(owner.processes)
        row = {"name": name, "command": list(command), "pid": None, "start_ticks": None,
               "started_at_ns": time.monotonic_ns(), "returncode": None}
        report["children"].append(row)
        error = None
        child = None
        try:
            child = owner.launch(name, command, evidence, cwd=execution["cwd"], env=None)
        except BaseException as caught:
            error = caught
        try:
            born = set(owner.processes) - prior
            require(len(born) <= 1, "one direct child registration per original launch required")
            if born:
                child = owner.processes[born.pop()]
                launched[name] = child
                birth = owner_module.proc_table().get(child.pid)
                require(birth is not None and birth["ppid"] == os.getpid(), "actual direct child identity required")
                row.update(pid=child.pid, start_ticks=birth["start_ticks"], ppid=birth["ppid"])
        except BaseException as caught:
            if error is None:
                error = caught
            else:
                BaseException.add_note(error, "launch identity observation: " + repr(caught))
        if error is not None:
            raise error
        require(child is not None and launched.get(name) is child,
                "original launch returned no registered child")
        return child
    try:
        owner = owner_module.Owner()
        if preflight is not None:
            def git_run(command):
                name = "git-" + str(len(report.get("git_commands", [])))
                child = launch(name, command)
                while child.returncode is None:
                    owner.tick()
                    if owner.interrupted:
                        raise InterruptedError("source admission interrupted before original commands")
                    time.sleep(0.01)
                if child.returncode != 0:
                    raise ChildFailure(name, command, child.returncode)
                require(owner.observed_echild, "source Git admission left an owned descendant")
                raw, _ = read_regular(evidence / (name + ".stdout"))
                report.setdefault("git_commands", []).append({"name": name, "command": list(command),
                    "pid": child.pid, "returncode": child.returncode, "stdout": pin(raw)})
                return raw
            report.update(preflight(git_run))
        control = launch("source-control-1", execution["controls"][0])
        materialize = launch("materialize", execution["materialize"])
        second_launched = False
        while True:
            owner.tick()
            if owner.interrupted:
                raise InterruptedError("source preparation interrupted by original workflow owner")
            for row in report["children"]:
                if row["name"] not in launched:
                    continue
                child = launched[row["name"]]
                if child.returncode is not None and row["returncode"] is None:
                    row.update(returncode=child.returncode, finished_at_ns=time.monotonic_ns())
                if child.returncode not in (None, 0):
                    raise ChildFailure(row["name"], row["command"], child.returncode)
            if control.returncode == 0 and not second_launched:
                control = launch("source-control-2", execution["controls"][1])
                second_launched = True
            if second_launched and control.returncode == 0 and materialize.returncode == 0:
                require(owner.observed_echild, "source phase left an owned descendant")
                break
            time.sleep(0.02)
        report["implementation_after"] = final_source_check()
    except BaseException as error:
        fail(error)
    finally:
        if owner is not None:
            try:
                report["registered_processes"] = [{"pid": pid, "command": child.args,
                    "direct_pidfd_registered": pid in owner.direct_pidfds}
                    for pid, child in owner.processes.items()]
                report["cleanup"] = owner.cleanup()
                report["interrupted_signal"] = owner.interrupted
                report["events"] = owner.events
                for row in report["children"]:
                    if row["name"] in launched:
                        row["returncode"] = launched[row["name"]].returncode
                for row in report["registered_processes"]:
                    row["returncode"] = owner.processes[row["pid"]].returncode
                require(report["cleanup"]["complete"] and report["cleanup"]["observed_echild"]
                        and report["cleanup"]["remaining_children"] == [] and report["cleanup"]["errors"] == [],
                        "original owner cleanup did not complete")
            except BaseException as error:
                fail(error)
            finally:
                try:
                    owner.close()
                except BaseException as error:
                    fail(error)
    try:
        report["streams"] = streams(evidence)
        replay_logs(evidence, report)
        if first_error is None:
            expected_streams = {row["name"] + "." + suffix
                                for row in report["children"] for suffix in ("stdout", "stderr")}
            require(set(report["streams"]) == expected_streams,
                    "every original source-phase stream must be retained")
            report["implementation_before_publication"] = final_source_check()
            report["published_profile"] = publish_materializer_stdout(evidence, execution["profile_output"],
                                                                       report["streams"]["materialize.stdout"])
            require(streams(evidence) == report["streams"], "complete source phase streams changed at terminal readback")
            report["implementation_final"] = final_source_check()
            report["complete_profile_stdout_published"] = True
            report["status"] = "SOURCE_PHASE_PAIR_COMPONENTS_PASS"
    except BaseException as error:
        fail(error)
    if first_error is not None:
        report["status"] = "HOLD"
        report["error"] = {"type": type(first_error).__name__, "message": str(first_error),
                           "traceback": first_traceback, "notes": getattr(first_error, "__notes__", [])}
    report["finished_at_ns"] = time.monotonic_ns()
    report["elapsed_seconds"] = (report["finished_at_ns"] - report["started_at_ns"]) / 1e9
    save_json(evidence / "source-pair-result.json", report)
    # No native preparation is present in this helper.  A nonzero exit prevents
    # every subsequent original normal-success step, including native prepare.
    if report.get("interrupted_signal"):
        return 128 + report["interrupted_signal"], report
    if isinstance(first_error, ChildFailure):
        code = first_error.returncode
        return (code if 0 < code < 256 else 128 - code if code < 0 else 1), report
    return (0 if first_error is None else 1), report


def replay_logs(evidence, report):
    # Retain independent raw files, then present the original command streams
    # in their original control order.  Materializer stdout stays redirected.
    for name in ("source-control-1", "source-control-2", "materialize"):
        for suffix, stream in (("stdout", sys.stdout.buffer), ("stderr", sys.stderr.buffer)):
            key = name + "." + suffix
            if key not in report.get("streams", {}) or (name == "materialize" and suffix == "stdout"):
                continue
            raw, identity = read_regular(Path(evidence) / key)
            require({**pin(raw), "stat": list(identity)} == report["streams"][key], "original stream changed before log publication")
            count = stream.write(raw)
            require(type(count) is int and count == len(raw), "complete original log publication required")
            stream.flush()


def main():
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            "original isolated non-optimized bytecode-free Python required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=(PROFILE,), required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--expected-source-head", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--profile-output", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    source = args.source.absolute()
    owner_raw, owner_stamp = read_regular(source / OWNER)
    module, identity = load_owner(owner_raw, source / OWNER)
    execution = plan(source, args.output.absolute(), args.profile_output.absolute(), Path.cwd())
    evidence = args.evidence.absolute()
    require(evidence.parent == args.output.absolute().parent and evidence.name == "hia-source-admission-overlap",
            "independent original runner-temp evidence directory required")
    before = {}
    def preflight(git_run):
        bound, raws = bind_sources(source, args.expected_source_head, git_run)
        require(raws[OWNER] == owner_raw, "whole admitted Owner differs from the fixed-definition bootstrap")
        require(bound[OWNER]["stat"] == list(owner_stamp), "Owner identity changed during bootstrap admission")
        before.update(bound)
        return {"implementation_before": bound}
    code, report = execute_pair(module, execution, evidence,
        {"source": str(source), "source_head": args.expected_source_head,
         "owner_identity": identity, "environment_inherited": True, "HOME_reassigned": False,
         "original_commands_preserved": True, "original_source_guards_preserved": True},
        final_source_check=lambda: verify_sources(source, before), preflight=preflight)
    print(json.dumps({"profile": PROFILE, "status": report["status"], "evidence": str(evidence),
                      "native_preparation_launched": False}, sort_keys=True), flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
