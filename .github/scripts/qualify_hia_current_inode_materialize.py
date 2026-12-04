"""Exercise the explicit current inode scanner in the full retained composition.

Only new source qualification files are added to the frozen Runtime parent.
Original normalization, source admission, materializer, assertions and process
owner remain unchanged. This source composition does not launch a native Worker.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time
import types

BASE = "0a7727ea05da105dc13269b87c437d8f38c682f3"
SELF = ".github/scripts/qualify_hia_current_inode_materialize.py"
CURRENT = ".github/scripts/hia_current_inode_projection.py"
PREPARE = ".github/scripts/hia_native_prepare.py"
PINS = {
    PREPARE: (57999, "386529ae8578858a57b10b74f2e75a8b52338ed2f05c065500afac6a822d5d3f"),
    CURRENT: (20170, "09476e96f7f89cf13f8d78758840bc0afaca8b5e1b705d7acecdbd2be3487a9f"),
    ".github/scripts/hia_fresh_source_snapshot.py":
        (12165, "0979b8d4394f438771e5ba624bf6fba1753d69371bd63a847b0faab3e95e18c2"),
    "tests/hia_native/historical_public58/inode_source_projection.py":
        (21164, "ab9bcb80d18a9d6a9eba4da46ca26ecdd130ef451dfef2fbfd4a8d68de6c0bfc"),
    "tests/hia_native/historical_public58/materialize.py":
        (29625, "1514929fd5ba64584da8879bd5956f03652353cadf25c31346f53bd2253a515b"),
}
ADDITIONS = {
    CURRENT, SELF, ".github/scripts/hia_fresh_source_snapshot.py",
    ".github/scripts/test_hia_current_inode_projection.py",
    ".github/workflows/hia-current-inode-materialize.yml",
    "docs/qualification/hia-current-inode-materialize.md",
    "docs/evidence/hia-current-inode-materialize-20261204/AUTHOR-RELATION.json",
    "docs/evidence/hia-current-inode-materialize-20261204/finite-controls/COMMAND.json",
    "docs/evidence/hia-current-inode-materialize-20261204/finite-controls/RESULT.json",
    "docs/evidence/hia-current-inode-materialize-20261204/finite-controls/stdout",
    "docs/evidence/hia-current-inode-materialize-20261204/finite-controls/stderr",
}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def physical(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def read(path):
    path = path.absolute()
    require(path.resolve(strict=True) == path, "ordinary complete source path required")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode), "ordinary complete source file required")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read()
        require(len(raw) == before.st_size and physical(os.fstat(descriptor)) ==
                physical(before) == physical(path.lstat()), "complete source changed during read")
    finally:
        os.close(descriptor)
    return raw, physical(before)


def save(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return pin(raw)


def execution_sources(source, observer_sha256):
    result = {}
    for name, expected in PINS.items():
        raw, info = read(source / name)
        require((len(raw), hashlib.sha256(raw).hexdigest()) == expected
                and stat.S_IMODE(info[2]) == 0o644, "complete execution input changed: " + name)
        result[name] = (raw, info)
    raw, info = read(source / SELF)
    require(hashlib.sha256(raw).hexdigest() == observer_sha256
            and Path(__file__).absolute() == source / SELF
            and stat.S_IMODE(info[2]) == 0o644, "explicit current observer differs")
    result[SELF] = (raw, info)
    return result


def git_identity(source, commit):
    def git(*arguments):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(source), *arguments],
                                       stderr=subprocess.PIPE)
    require(git("rev-parse", "HEAD").decode().strip() == commit,
            "actual current commit differs from the declared workflow revision")
    require(git("rev-list", "--parents", "-n", "1", "HEAD").decode().split() == [commit, BASE],
            "one exact unchanged Runtime parent required")
    changes = git("diff-tree", "--no-commit-id", "--name-status", "-r", "HEAD").decode().splitlines()
    require(len(changes) == len(ADDITIONS) and
            {tuple(row.split("\t")) for row in changes} == {("A", name) for name in ADDITIONS},
            "only declared new current qualification files may differ")
    entries = {}
    for line in git("ls-tree", "-rz", "--full-tree", "HEAD").split(b"\0"):
        if not line:
            continue
        header, name = line.split(b"\t", 1)
        mode, kind, blob = header.decode().split()
        require(kind == "blob" and mode in ("100644", "100755"), "ordinary Git leaf required")
        entries[name.decode()] = {"git_blob": blob, "mode": int(mode[-3:], 8)}
    return {"commit": commit, "tree": git("rev-parse", "HEAD^{tree}").decode().strip(),
            "parent": BASE, "added_paths": sorted(ADDITIONS), "files": entries}


def admit_snapshot(snapshot, identity):
    require(snapshot, "complete selected current source is empty")
    for name, row in snapshot.items():
        require(name in identity["files"] and all(row[key] == identity["files"][name][key]
                for key in ("git_blob", "mode")), "current source bytes or Git mode differ: " + name)


def run(args):
    source, output = args.source.absolute(), args.output.absolute()
    require(sys.platform == "linux" and sys.flags.isolated == 1 and sys.dont_write_bytecode
            and sys.flags.optimize == 0, "isolated Linux execution and original assertions required")
    require(re.fullmatch("[0-9a-f]{40}", args.source_commit)
            and re.fullmatch("[0-9a-f]{64}", args.observer_sha256), "explicit immutable identities required")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(source)
            and not source.is_relative_to(output), "fresh independent evidence output required")
    output.mkdir(mode=0o700)
    started = time.monotonic_ns()
    deadline = started + 840 * 1_000_000_000
    originals, identity, before, original, owner, child = None, None, None, None, None, None
    stages, command, cleanup, error = [], None, None, None
    normalization, source_map, current_receipt = None, None, None
    try:
        originals = execution_sources(source, args.observer_sha256)
        identity = git_identity(source, args.source_commit)
        original = types.ModuleType("hia_original_preparation_for_explicit_current_inode")
        original.__file__ = str(source / PREPARE)
        exec(compile(originals[PREPARE][0], original.__file__, "exec"), original.__dict__)
        require(execution_sources(source, args.observer_sha256) == originals,
                "complete observer/admission sources changed during load")
        owner = original.Owner()
        mark = time.monotonic_ns()
        before = original.snapshot(source)
        admit_snapshot(before, identity)
        save(output / "SOURCE.json", {"identity": {k: v for k, v in identity.items() if k != "files"},
             "selected_files": before, "execution_sources": {
                 name: {**pin(raw), "physical": info} for name, (raw, info) in originals.items()}})
        stages.append({"name": "complete_initial_source_custody", "elapsed_ns": time.monotonic_ns() - mark})
        qualification = output / "qualification"
        historical_input, mapping_evidence = original.mapped_paths(qualification)
        mark = time.monotonic_ns()
        normalization = original.normalize_source(source, historical_input, mapping_evidence)
        stages.append({"name": "unchanged_complete_source_normalization", "elapsed_ns": time.monotonic_ns() - mark})
        require(read(historical_input / CURRENT)[0] == originals[CURRENT][0],
                "explicit current execution changed during original normalization")
        current_receipt_path = output / "current-inode-execution.json"
        command = [sys.executable, "-I", "-B", str(historical_input / CURRENT), "materialize",
                   "--source", str(historical_input), "--output", str(qualification),
                   "--execution-sha256", PINS[CURRENT][1], "--receipt", str(current_receipt_path)]
        require(time.monotonic_ns() < deadline, "source preparation exhausted original diagnostic budget")
        mark = time.monotonic_ns()
        child = owner.launch("current-materialize", command, output)
        while child.returncode is None:
            owner.tick()
            if owner.interrupted:
                raise InterruptedError("current materializer observer interrupted")
            if time.monotonic_ns() >= deadline:
                raise TimeoutError("complete source diagnostic exceeded unchanged 840-second cap")
            time.sleep(0.02)
        require(child.returncode == 0 and owner.observed_echild,
                "current materializer did not complete with original owner ECHILD")
        stages.append({"name": "explicit_current_inode_and_original_remaining_materializer",
                       "elapsed_ns": time.monotonic_ns() - mark})
        current_raw, _ = read(current_receipt_path)
        current_receipt = json.loads(current_raw)
        require(current_receipt["status"] == "PASS_SOURCE_RELATION"
                and len(current_receipt["execution"]["snapshots"]) == 5
                and current_receipt["execution"]["native_product_qualified"] is False
                and current_receipt["execution"]["retained_module_globals_modified"] is False,
                "full original three-plus-two current snapshots did not complete")
        mark = time.monotonic_ns()
        source_map = original.verify_source_map(source, historical_input, mapping_evidence)
        after = original.snapshot(source)
        require(after == before and git_identity(source, args.source_commit) == identity,
                "complete original source or Git identity changed")
        require(execution_sources(source, args.observer_sha256) == originals,
                "complete execution source terminal identity changed")
        stages.append({"name": "unchanged_complete_terminal_source_map_and_git",
                       "elapsed_ns": time.monotonic_ns() - mark})
        require(time.monotonic_ns() <= deadline, "terminal verification exceeded original diagnostic cap")
    except BaseException as caught:
        error = {"type": type(caught).__name__, "message": str(caught)}
    finally:
        try:
            cleanup = None if owner is None else owner.cleanup()
            passed = error is None and cleanup is not None and cleanup["complete"]
            save(output / "RESULT.json", {
                "schema": "hepta.runtime.current-inode-materialize-diagnostic.v1",
                "source_commit": args.source_commit, "source_parent": BASE, "observer_sha256": args.observer_sha256,
                "status": "PASS_SOURCE_COMPOSITION" if passed else "FAIL",
                "started_ns": started, "finished_ns": time.monotonic_ns(), "qualification_seconds": 840,
                "cleanup_seconds": 3, "hosted_job_minutes": 15, "stages": stages, "command": command,
                "returncode": None if child is None else child.returncode, "normalization": normalization,
                "source_map": source_map, "current_receipt": current_receipt, "cleanup": cleanup,
                "events": [] if owner is None else owner.events, "error": error,
                "only_first_inode_layer_replaced": True, "all_other_original_reader_layers_unchanged": True,
                "historical_pass_relabelled": False, "native_executed": False,
                "native_gate_qualified": False, "whole_worker_qualified": False})
        finally:
            if owner is not None:
                owner.close()
    require(error is None and cleanup is not None and cleanup["complete"],
            str(error or "original process ownership incomplete"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--observer-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    run(parser.parse_args())


if __name__ == "__main__":
    main()
