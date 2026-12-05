#!/usr/bin/env python3
"""Run only fixed source controls under the unchanged 120+3 process owner."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import traceback
import types

EVIDENCE = "docs/evidence/hia-current-source-root-boundary-20261204-b1359"
MANIFEST = EVIDENCE + "/FINITE-INPUTS.json"
MANIFEST_SHA256 = "e6277fbe409bf71da9e7094c3d9e21486deffd95dda51fe40e6085d88751d727"
OWNER = EVIDENCE + "/ORIGINAL-OWNER.py"
OWNER_SHA256 = "36946082b3345f45ee2b28f1f810a22936d182a586cd0404154dfb01b3bd53a2"
SELF = ".github/scripts/qualify_hia_current_source_root_controls.py"
WORKFLOW = ".github/workflows/hia-current-source-root-controls.yml"


def require(value, message):
    if not value:
        raise RuntimeError(message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def stamp(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def file_bytes(path, maximum=4 << 20):
    require(path.is_absolute() and ".." not in path.parts, "absolute nontraversing file required")
    descriptors = []
    try:
        descriptors.append(os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC))
        for component in path.parts[1:-1]:
            descriptors.append(os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                       dir_fd=descriptors[-1]))
        parent = descriptors[-1]
        descriptors.append(os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                                   dir_fd=parent))
        descriptor = descriptors[-1]
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 <= before.st_size <= maximum,
                "bounded ordinary single-link file required")
        data = bytearray()
        while len(data) <= before.st_size:
            part = os.read(descriptor, min(65536, before.st_size + 1 - len(data)))
            if not part:
                break
            data.extend(part)
        require(len(data) == before.st_size
                and stamp(before) == stamp(os.fstat(descriptor))
                == stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
                "complete file or physical identity changed")
        return bytes(data), stamp(before)
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def metadata(root, expected):
    environment = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1")
    def git(*arguments):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *arguments],
                                       env=environment, stderr=subprocess.PIPE, timeout=20)
    require(re.fullmatch("[0-9a-f]{40}", expected) and git("rev-parse", "HEAD").decode().strip() == expected,
            "exact control-source commit required")
    tree = git("rev-parse", expected + "^{tree}").decode().strip()
    listing = git("ls-tree", "-r", "-z", expected)
    entries = {}
    for row in listing.split(b"\0"):
        if row:
            header, name = row.split(b"\t", 1)
            mode, kind, identity = header.decode("ascii").split(" ")
            name = name.decode("utf-8")
            require(name and not name.startswith("/") and "\\" not in name
                    and all(part not in ("", ".", "..") for part in name.split("/"))
                    and name not in entries, "Git metadata entry differs")
            entries[name] = {"mode": mode, "kind": kind, "git_blob": identity}
    return {"commit": expected, "tree": tree, "complete_listing": pin(listing)}, entries


def snapshot(root, paths, entries):
    result = {}
    for name in paths:
        require(name in entries and entries[name]["kind"] == "blob" and entries[name]["mode"] == "100644",
                "selected finite input is not a normal committed source file")
        raw, physical = file_bytes(root / name)
        actual = pin(raw)
        require(actual["git_blob"] == entries[name]["git_blob"] and stat.S_IMODE(physical[2]) == 0o644,
                "selected complete source bytes or mode differ from Git")
        result[name] = {**actual, "mode": 0o644, "physical": physical}
    return result


def closed(result):
    cleanup = result.get("cleanup", {})
    return (result.get("subreaper_enabled") is True and result.get("event_overflow") is False
            and cleanup.get("complete") is True and cleanup.get("observed_echild") is True
            and cleanup.get("leader_reaped") is True and cleanup.get("deadline_exceeded") is False
            and cleanup.get("remaining_direct_children") == [] and cleanup.get("errors") == []
            and type(cleanup.get("elapsed_ns")) is int and 0 <= cleanup["elapsed_ns"] <= 3_000_000_000)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--expected-source", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root, output = args.source.absolute(), args.output.absolute()
    require(sys.platform == "linux" and sys.flags.isolated and sys.dont_write_bytecode,
            "Linux Python -I -B required")
    require(root.resolve(strict=True) == root and output.parent.resolve(strict=True) == output.parent
            and not output.exists() and not output.is_relative_to(root) and not root.is_relative_to(output),
            "canonical source and new independent evidence directory required")
    output.mkdir(mode=0o700)
    started = time.monotonic_ns()
    report = {"schema": "hepta.runtime.current-root-boundary-finite-controls.v1", "status": "HOLD",
              "native_product_executions": 0, "MCP_or_model_calls": 0,
              "installed_parent_qualified": False, "whole_runtime_physical_inventory": False,
              "interpreter": {"path": sys.executable, "version": sys.version},
              "commands": [], "errors": [], "original_qualification_seconds": 120, "cleanup_seconds": 3}
    def save():
        report["elapsed_ns"] = time.monotonic_ns() - started
        target = output / "SUMMARY.json"
        temporary = output / "SUMMARY.next"
        with temporary.open("xb") as stream:
            stream.write(encoded(report))
        os.replace(temporary, target)
    try:
        require(Path(__file__).absolute() == root / SELF, "finite runner path differs")
        manifest_raw, _ = file_bytes(root / MANIFEST)
        require(pin(manifest_raw)["sha256"] == MANIFEST_SHA256, "fixed finite input manifest differs")
        manifest = json.loads(manifest_raw)
        require(manifest["schema"] == "hepta.runtime.current-root-boundary-finite-inputs.v1"
                and manifest["qualification_seconds"] == 120 and manifest["cleanup_seconds"] == 3,
                "finite manifest scope or budget differs")
        paths = tuple(row["path"] for row in manifest["files"]) + (SELF, MANIFEST, WORKFLOW)
        require(len(paths) == len(set(paths)), "duplicate fixed source path")
        source, entries = metadata(root, args.expected_source)
        before = snapshot(root, paths, entries)
        for row in manifest["files"]:
            require({key: before[row["path"]][key] for key in ("bytes", "sha256", "git_blob", "mode")} ==
                    {key: row[key] for key in ("bytes", "sha256", "git_blob", "mode")},
                    "frozen finite source input differs")
        report["source"] = source
        report["source_before"] = before
        report["fixed_manifest"] = pin(manifest_raw)
        save()
        owner_raw, _ = file_bytes(root / OWNER)
        require(pin(owner_raw)["sha256"] == OWNER_SHA256, "original owner source differs")
        owner = types.ModuleType("root_boundary_original_owner")
        owner.__file__ = str(root / OWNER)
        exec(compile(owner_raw, owner.__file__, "exec"), owner.__dict__)
        environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8",
                       "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
        expected = [("relations", ".github/scripts/verify_hia_current_source_root_relations.py", None),
                    ("scope", "tests/test_hia_current_runtime_source_scope.py", 49),
                    ("selector", ".github/scripts/test_hia_common_candidate_current_scope.py", 41),
                    ("workspace", "tests/test_hia_current_installed_workspace_scope_adapter.py", 31)]
        require([(row["label"], row["script"], row["expected_tests"]) for row in manifest["tests"]] == expected,
                "finite execution list differs")
        for label, script, count in expected:
            require(snapshot(root, paths, entries) == before, "input changed before next finite command")
            folder = output / label
            folder.mkdir(mode=0o700)
            command = [sys.executable, "-I", "-B", str(root / script)]
            if label == "relations":
                command += ["--source", str(root)]
            result = owner.run_owned(command, cwd=output, env=environment,
                stdout_path=folder / "stdout", stderr_path=folder / "stderr",
                receipt_path=folder / "owner.json", qualification_seconds=120, cleanup_seconds=3)
            originals = {}
            for name in ("stdout", "stderr", "owner.json", "owner.json.request.json",
                         "owner.json.stdout.log", "owner.json.stderr.log"):
                path = folder / name
                if path.exists():
                    contents, physical = file_bytes(path, 16 << 20)
                    originals[name] = {**pin(contents), "physical": physical}
            stdout, _ = file_bytes(folder / "stdout", 16 << 20)
            stderr, _ = file_bytes(folder / "stderr", 16 << 20)
            matched_count = True if count is None else bool(re.search(
                rb"\nRan " + str(count).encode() + rb" tests in [^\n]+\n\nOK\n?$", stderr))
            success = (result.get("status") == "OWNED_PROCESS_COMPLETED"
                       and type(result.get("returncode")) is int and result["returncode"] == 0
                       and type(result.get("supervisor_returncode")) is int and result["supervisor_returncode"] == 0
                       and result.get("exit_observed_before_deadline") is True
                       and result.get("timed_out") is False and closed(result) and matched_count)
            row = {"label": label, "command": command, "expected_tests": count, "complete_count_matched": matched_count,
                   "passed": success, "owner": result, "originals": originals}
            report["commands"].append(row)
            save()
            # Preserve the actual finite unittest/source-relation text in the
            # original job log as well as its separately retained raw files.
            sys.stdout.write("FINITE_COMMAND " + json.dumps({"label": label, "passed": success, "owner": result}, sort_keys=True) + "\n")
            sys.stdout.write(stdout.decode("utf-8", "strict"))
            sys.stdout.write(stderr.decode("utf-8", "strict"))
            sys.stdout.flush()
            if not closed(result):
                break
        require(metadata(root, args.expected_source) == (source, entries), "control Git identity changed")
        after = snapshot(root, paths, entries)
        report["source_after"] = after
        report["source_unchanged"] = after == before
        require(after == before, "control source bytes or physical identity changed")
        report["status"] = ("PASS" if len(report["commands"]) == len(expected)
                            and all(row["passed"] for row in report["commands"]) else "FAILED")
    except BaseException as error:
        report["errors"].append({"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()})
    finally:
        save()
        print("FINITE_SUMMARY " + json.dumps(report, sort_keys=True, separators=(",", ":")), flush=True)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
