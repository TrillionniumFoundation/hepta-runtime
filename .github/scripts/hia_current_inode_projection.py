"""Execute the current inode projection with an explicitly bound fresh scanner.

The retained inode reader is an unchanged admission/reference input. Its project
and verify bodies have separate, checked current copies below; only their source
snapshot dependency and explicit original-helper qualification change. No original
module global, historical file, assertion, source selection or budget is patched.
This source-only entry does not qualify an installed Worker or a native product.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import types


SELF = ".github/scripts/hia_current_inode_projection.py"
SCANNER = ".github/scripts/hia_fresh_source_snapshot.py"
ORIGINAL = "tests/hia_native/historical_public58/inode_source_projection.py"
ORIGINAL_PIN = {"bytes": 21164,
    "sha256": "ab9bcb80d18a9d6a9eba4da46ca26ecdd130ef451dfef2fbfd4a8d68de6c0bfc",
    "git_blob": "729e85356bfeeda919bba80e278bf900859d16bf", "mode": 0o644}
SCANNER_PIN = {"bytes": 12165,
    "sha256": "0979b8d4394f438771e5ba624bf6fba1753d69371bd63a847b0faab3e95e18c2",
    "git_blob": "32056899a2a80220598d211c7fbc9077ef2323c9", "mode": 0o644}
DIRECTORIES = ("native", "asm", "scripts", "src", "tests", ".github", "authoring",
               "vendor", "runtime_support", "qualification")
ROOT_FILES = ("Cargo.toml", "Cargo.lock", "rustfmt.toml", "README.md", "AGENTS.md")
_FIELDS = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid", "st_size",
           "st_mtime_ns", "st_ctime_ns")
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY
_FILE_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK


def require(value, reason):
    if not value:
        raise ValueError("current inode execution: " + reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _physical(info):
    return tuple(getattr(info, field) for field in _FIELDS)


def _ancestor(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)


def _capture(root, name):
    """Capture a bounded source file through ordinary directory descriptors."""
    root = Path(root)
    relative = Path(name)
    require(root.is_absolute() and os.fspath(root) == os.path.abspath(root),
            "canonical absolute source root required")
    require(not relative.is_absolute() and relative.parts and
            all(part not in ("", ".", "..") for part in relative.parts), "ordinary source name")
    path = root / relative
    directory = os.open("/", _DIRECTORY_FLAGS)
    descriptor = None
    try:
        ancestors = [_ancestor(os.fstat(directory))]
        for part in path.parts[1:-1]:
            child = os.open(part, _DIRECTORY_FLAGS, dir_fd=directory)
            try:
                info = os.fstat(child)
                require(stat.S_ISDIR(info.st_mode), "ordinary source ancestor")
                ancestors.append(_ancestor(info))
            except BaseException:
                os.close(child)
                raise
            os.close(directory)
            directory = child
        descriptor = os.open(path.name, _FILE_FLAGS, dir_fd=directory)
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= 1 << 20,
                "bounded ordinary execution source")
        blocks = []
        remaining = before.st_size
        while remaining:
            block = os.read(descriptor, min(65536, remaining))
            require(block, "execution source truncated")
            blocks.append(block)
            remaining -= len(block)
        require(os.read(descriptor, 1) == b"", "execution source grew")
        require(_physical(os.fstat(descriptor)) == _physical(before) ==
                _physical(os.stat(path.name, dir_fd=directory, follow_symlinks=False)),
                "execution source descriptor/path changed")
        raw = b"".join(blocks)
        return raw, {**pin(raw), "mode": stat.S_IMODE(before.st_mode)}, {
            "physical": _physical(before), "ancestors": tuple(ancestors)}
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(directory)


def _function(raw, name):
    source = raw.decode("utf-8")
    nodes = [node for node in ast.parse(source).body
             if isinstance(node, ast.FunctionDef) and node.name == name]
    require(len(nodes) == 1, "one complete declared function: " + name)
    return (ast.get_source_segment(source, nodes[0]) + "\n").encode()


_QUALIFIED = ("admit", "require", "expected_inventory", "regular", "pin", "check_retained", "read")


def _current_function(original, name):
    """Declare the exact whole-source forward relation for one current body."""
    old = _function(original, name)
    current = old.replace(("def " + name + "(source, output):").encode(),
                          ("def _" + name + "_current(source, output, execution):").encode(), 1)
    require(current != old and b"execution." not in old, "original function signature or scope")
    for helper in _QUALIFIED:
        current = current.replace((helper + "(").encode(),
                                  ("execution.original." + helper + "(").encode())
    current = current.replace(b"snapshot(", b"execution.snapshot(")
    current = current.replace(b"source / FIXTURE", b"source / execution.original.FIXTURE")
    inverse = current.replace(("def _" + name + "_current(source, output, execution):").encode(),
                              ("def " + name + "(source, output):").encode(), 1)
    for helper in _QUALIFIED:
        inverse = inverse.replace(("execution.original." + helper + "(").encode(),
                                  (helper + "(").encode())
    inverse = inverse.replace(b"execution.snapshot(", b"snapshot(")
    inverse = inverse.replace(b"source / execution.original.FIXTURE", b"source / FIXTURE")
    require(inverse == old, "complete original projection inverse")
    return old, current


class CurrentInodeExecution:
    """An explicit execution capsule; no mutation of the retained module."""

    def __init__(self, source, expected_execution_sha256):
        require(sys.flags.isolated == 1 and sys.dont_write_bytecode and sys.flags.optimize == 0,
                "isolated -I -B execution with original assertions required")
        require(type(expected_execution_sha256) is str and len(expected_execution_sha256) == 64
                and all(ch in "0123456789abcdef" for ch in expected_execution_sha256),
                "explicit frozen current execution SHA256 required")
        self.source = Path(source).absolute()
        self.inputs = {name: _capture(self.source, name) for name in (SELF, ORIGINAL, SCANNER)}
        own, own_pin, _ = self.inputs[SELF]
        require(own_pin["sha256"] == expected_execution_sha256 and own_pin["mode"] == 0o644,
                "current execution source differs from its explicit owner pin")
        require(Path(__file__).absolute() == self.source / SELF,
                "current execution must be loaded from the declared source")
        original, original_pin, _ = self.inputs[ORIGINAL]
        scanner, scanner_pin, _ = self.inputs[SCANNER]
        require(original_pin == ORIGINAL_PIN and scanner_pin == SCANNER_PIN,
                "retained reader or fresh scanner bytes/blob/mode changed")
        self.relations = {}
        for name, calls in (("project", 3), ("verify", 2)):
            old, expected = _current_function(original, name)
            actual = _function(own, "_" + name + "_current")
            require(actual == expected, "current whole function forward relation changed: " + name)
            require(old.count(b"snapshot(") == calls and actual.count(b"execution.snapshot(") == calls,
                    "all original source snapshot calls must remain")
            self.relations[name] = {"original": pin(old), "current": pin(actual),
                                    "original_snapshot_calls": calls, "whole_inverse_exact": True}
        self.original = self._load("hia_retained_inode_admission", ORIGINAL, original)
        self.scanner = self._load("hia_current_fresh_source_scanner", SCANNER, scanner)
        require(self.original.DIRECTORIES == DIRECTORIES and self.original.ROOT_FILES == ROOT_FILES,
                "exact original source selection changed")
        self.snapshots = []
        self.terminal()

    def _load(self, name, relative, raw):
        module = types.ModuleType(name)
        module.__file__ = str(self.source / relative)
        exec(compile(raw, module.__file__, "exec"), module.__dict__)
        return module

    def terminal(self):
        require({name: _capture(self.source, name) for name in self.inputs} == self.inputs,
                "current/retained/scanner execution sources changed")

    def snapshot(self, source):
        self.terminal()
        started = time.monotonic_ns()
        result = self.scanner.snapshot(Path(source).absolute(), DIRECTORIES, ROOT_FILES)
        ended = time.monotonic_ns()
        self.terminal()
        self.snapshots.append({"root": str(Path(source).absolute()), "files": len(result),
            "bytes": sum(row["bytes"] for row in result.values()),
            "inventory": pin(canonical(result)), "started_ns": started,
            "ended_ns": ended, "elapsed_ns": ended - started, "fresh_complete_scan": True})
        return result

    def project(self, source, output):
        self.terminal()
        result = _project_current(source, output, self)
        self.terminal()
        return result

    def verify(self, source, output):
        self.terminal()
        result = _verify_current(source, output, self)
        self.terminal()
        return result

    def evidence(self):
        self.terminal()
        return {"schema": "hepta.runtime.current-inode-execution.v1",
            "source": str(self.source), "execution_sources": {
                name: {"content": row[1], "physical": row[2]} for name, row in self.inputs.items()},
            "whole_function_relations": self.relations, "snapshots": self.snapshots,
            "retained_source_files_modified": False, "retained_module_globals_modified": False,
            "fresh_scanner_explicitly_selected": True, "snapshot_results_cached": False,
            "scope": "Current project/verify execute their explicitly qualified copies; original admission and retained source files stay intact.",
            "historical_execution_relabelled": False, "native_product_qualified": False,
            "whole_worker_qualified": False, "original_deadlines_extended": False}


def materialize_current(execution, source, output, check_only):
    """Keep the original child materializer and all surrounding checks."""
    source = source.absolute()

    def compose(destination):
        retained = destination.with_name(destination.name + ".inode207")
        boundary = execution.project(source, retained)
        command = [sys.executable, "-I", "-B", str(retained / execution.original.MATERIALIZER),
                   "--source", str(retained)]
        command += ["--check-only"] if check_only else ["--output", str(destination)]
        completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for suffix, raw in (("stdout", completed.stdout), ("stderr", completed.stderr)):
            with retained.with_name(retained.name + ".original." + suffix).open("xb") as stream:
                stream.write(raw)
        require(completed.returncode == 0, "unchanged original public207 materializer failed: "
                + completed.stderr.decode(errors="replace"))
        execution.verify(source, retained)
        result = json.loads(completed.stdout)
        result["inode_source_boundary"] = boundary
        return result

    if check_only:
        with tempfile.TemporaryDirectory(prefix="hia-current-fresh-inode-materialize-") as directory:
            return compose(Path(directory) / "profile")
    require(output is not None, "materializer output is required")
    return compose(output.absolute())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("project", "verify", "materialize"))
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--execution-sha256", required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args(argv)
    source, receipt = args.source.absolute(), args.receipt.absolute()
    require(receipt.parent.resolve(strict=True) == receipt.parent and
            not receipt.exists() and not receipt.is_symlink() and
            not receipt.is_relative_to(source), "fresh independent execution receipt required")
    require(args.action == "materialize" or not args.check_only, "check-only is a materializer action")
    execution = None
    result = None
    report = {"schema": "hepta.runtime.current-inode-command.v1", "status": "STARTED",
              "action": args.action, "native_product_qualified": False, "whole_worker_qualified": False}
    try:
        execution = CurrentInodeExecution(source, args.execution_sha256)
        if args.action == "materialize":
            result = materialize_current(execution, source, args.output, args.check_only)
        else:
            require(args.output is not None, "projection output is required")
            result = getattr(execution, args.action)(source, args.output.absolute())
        report.update(status="PASS_SOURCE_RELATION", result=result, execution=execution.evidence())
    except BaseException as error:
        report.update(status="FAIL", error={"type": type(error).__name__, "message": str(error)})
        if execution is not None:
            try:
                report["execution"] = execution.evidence()
            except BaseException as terminal_error:
                report["terminal_error"] = {"type": type(terminal_error).__name__, "message": str(terminal_error)}
        raise
    finally:
        with receipt.open("xb") as stream:
            stream.write(canonical(report))
    public_result = dict(result)
    public_result["current_inode_execution_receipt"] = str(receipt)
    public_result["current_inode_execution_receipt_identity"] = pin(receipt.read_bytes())
    print(json.dumps(public_result, sort_keys=True))
    return 0


def _project_current(source, output, execution):
    source, output = source.absolute(), output.absolute()
    profile, current, retained = execution.original.admit(source)
    execution.original.require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(source)
            and not source.is_relative_to(output), "fresh independent projection destination required")
    receipt_path = output.with_name(output.name + ".inode-source-custody.json")
    inventory_path = output.with_name(output.name + ".inode-source-files.json")
    execution.original.require(all(not p.exists() and not p.is_symlink() for p in (receipt_path, inventory_path)),
            "projection receipts already exist")
    before = execution.snapshot(source)
    expected = execution.original.expected_inventory(before, profile, source)
    restores = set(profile["restore"]) | set(profile["entry_originals"])
    output.mkdir(mode=0o700)
    for name, old_identity in before.items():
        raw, mode = execution.original.regular(source, name)
        execution.original.require({**execution.original.pin(raw), "mode": mode} == old_identity, "source changed before copy: " + name)
        if name in profile["exclude_current_bound"]:
            continue
        if name in restores:
            raw, mode = execution.original.regular(source / execution.original.FIXTURE, name)
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(mode)
    execution.original.require(execution.snapshot(output) == expected, "complete projected source bytes or modes differ")
    execution.original.require(execution.snapshot(source) == before, "current source changed during projection")
    execution.original.check_retained(output, profile, retained)
    execution.original.admit(source)
    inventory_raw = (json.dumps(dict(current_files=before, retained_files=expected),
                               sort_keys=True, separators=(",", ":")) + "\n").encode()
    with inventory_path.open("xb") as stream:
        stream.write(inventory_raw)
    result = dict(schema="hepta.historical-public58.inode-source-custody.v1",
                  status="INODE_SOURCE_PROJECTED", source=str(source), output=str(output),
                  source_files=len(before), retained_files=len(expected),
                  current_binding=profile["current_binding"], retained_binding=profile["retained_binding"],
                  restored_paths=sorted(restores), excluded_paths=sorted(profile["exclude_current_bound"]),
                  inventory=dict(path=str(inventory_path), **execution.original.pin(inventory_raw)),
                  complete_current_and_retained_bytes_and_modes_checked=True,
                  complete_original_entry_inverses_exact=True, original_reader_and_assertions_unchanged=True,
                  native_or_rust_executed=False, historical_pass_relabelled=False,
                  whole_runtime_replaced=False, old_stack_removal_qualified=False)
    with receipt_path.open("x") as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write("\n")
    return result


def _verify_current(source, output, execution):
    source, output = source.absolute(), output.absolute()
    profile, current, retained = execution.original.admit(source)
    receipt = json.loads(execution.original.read(output.parent, output.name + ".inode-source-custody.json"))
    execution.original.require(receipt["schema"] == "hepta.historical-public58.inode-source-custody.v1"
            and receipt["status"] == "INODE_SOURCE_PROJECTED" and receipt["source"] == str(source)
            and receipt["output"] == str(output), "source custody receipt identity differs")
    execution.original.require(all(receipt[k] is False for k in ("native_or_rust_executed", "historical_pass_relabelled",
            "whole_runtime_replaced", "old_stack_removal_qualified")), "source-only receipt scope differs")
    raw = execution.original.read(output.parent, output.name + ".inode-source-files.json")
    execution.original.require(receipt["inventory"] == dict(path=str(output.with_name(output.name + ".inode-source-files.json")), **execution.original.pin(raw)),
            "complete source inventory changed")
    inventory = json.loads(raw)
    before = execution.snapshot(source)
    expected = execution.original.expected_inventory(before, profile, source)
    execution.original.require(inventory == dict(current_files=before, retained_files=expected)
            and execution.snapshot(output) == expected and receipt["source_files"] == len(before)
            and receipt["retained_files"] == len(expected), "complete source boundary differs")
    execution.original.require(receipt["restored_paths"] == sorted(set(profile["restore"]) | set(profile["entry_originals"]))
            and receipt["excluded_paths"] == sorted(profile["exclude_current_bound"])
            and receipt["current_binding"] == profile["current_binding"]
            and receipt["retained_binding"] == profile["retained_binding"], "exact projection domain changed")
    execution.original.check_retained(output, profile, retained)
    return receipt


if __name__ == "__main__":
    raise SystemExit(main())
