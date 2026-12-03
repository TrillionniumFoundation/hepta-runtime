#!/usr/bin/env python3
"""Apply this experimental patch only to the complete frozen upstream tree."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

HERE = Path(__file__).resolve().parent
EXPECTED = {"codex-rs/codex-api/src/lib.rs","codex-rs/codex-api/src/maintenance_bound_tests.rs","codex-rs/codex-api/src/maintenance_bound.rs","codex-rs/codex-api/src/maintenance_http_tests.rs","codex-rs/codex-api/src/maintenance_http.rs","codex-rs/codex-api/src/maintenance_journal_tests.rs","codex-rs/codex-api/src/maintenance_journal.rs"}

def require(value, reason):
    if not value:
        raise ValueError(reason)

def git(root, *args):
    result = subprocess.run(["git", *args], cwd=root, capture_output=True, check=True)
    return result.stdout

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    source = args.source.resolve(strict=True)
    output = args.output.resolve()
    require(not output.is_relative_to(source), "evidence must be outside the immutable source tree")
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    manifest = json.loads((HERE / "manifest.json").read_bytes())
    report = {"schema": "hepta.runtime.codex-bound-patch-application.v1",
              "model_requests": 0, "provider_admitted": False, "status": "HOLD"}
    try:
        require(set(item["path"] for item in manifest["files"]) == EXPECTED, "patch scope changed")
        tree = git(source, "rev-parse", "HEAD^{tree}").decode().strip()
        require(tree == manifest["upstream_tree"], "upstream source tree differs")
        rows = []
        for item in git(source, "ls-tree", "-r", "-z", "HEAD").split(bytes([0])):
            if not item:
                continue
            meta, name = item.split(b"\t", 1)
            mode, kind, blob = meta.decode().split()
            path = name.decode("utf-8")
            require(kind == "blob" and mode in ("100644", "100755", "120000"),
                    "unregistered upstream member kind")
            rows.append((path, mode, blob))
        require(len(rows) == manifest["upstream_file_count"], "incomplete upstream tree")
        observed = set()
        for directory, dirs, names in os.walk(source, followlinks=False):
            parent = Path(directory)
            if parent == source:
                dirs[:] = [name for name in dirs if name != ".git"]
                names = [name for name in names if name != ".git"]
            for name in list(dirs):
                if (parent / name).is_symlink():
                    names.append(name); dirs.remove(name)
            observed.update(str((parent / name).relative_to(source)) for name in names)
        require(observed == {path for path, _mode, _blob in rows}, "source has missing or extra files")
        for path, mode, expected in rows:
            member = source / path
            state = member.lstat()
            if mode == "120000":
                require(stat.S_ISLNK(state.st_mode), "source symlink mode changed")
                require(member.resolve(strict=True).is_relative_to(source), "source symlink escaped")
                raw = os.readlink(member).encode()
            else:
                require(stat.S_ISREG(state.st_mode) and state.st_nlink == 1,
                        "source member is not one ordinary file")
                require(bool(state.st_mode & 0o111) == (mode == "100755"), "source executable mode changed")
                raw = member.read_bytes()
            actual = hashlib.sha1(b"blob " + str(len(raw)).encode() + bytes([0]) + raw).hexdigest()
            require(actual == expected, "source blob differs: " + path)
        patch = HERE / "stage1.patch"
        git(source, "apply", "--check", "--whitespace=error-all", str(patch))
        git(source, "apply", "--whitespace=error-all", str(patch))
        for item in manifest["files"]:
            raw = (source / item["path"]).read_bytes()
            require(len(raw) == item["bytes"] and sha(raw) == item["sha256"], "applied source differs")
        report.update(status="APPLIED", upstream_commit_observed=git(source, "rev-parse", "HEAD").decode().strip(),
                      upstream_tree=tree, verified_upstream_files=len(rows),
                      patch_sha256=sha(patch.read_bytes()), files=manifest["files"])
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        (output / "report.json").write_text(json.dumps(report, sort_keys=True) + "\n")
        print(json.dumps(report, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
