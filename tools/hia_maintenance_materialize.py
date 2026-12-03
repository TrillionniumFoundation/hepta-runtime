#!/usr/bin/env python3
"""Export an explicit historical Python source closure without solution diffs.

No fetch, diff, commit-log read, model request or qualification is implicit.
The registration must already pin the real commit; source inventory is verified
from Git objects before any provider can receive the public task view.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def materialize(repository, commit, output):
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", "--git-dir=" + str(repository), *args], timeout=30)
    if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
        raise ValueError("exact historical commit required")
    if git("cat-file", "-t", commit).strip() != b"commit":
        raise ValueError("parent is not a Git commit")
    tree = git("rev-parse", commit + "^{tree}").decode().strip()
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    source = output / "source"
    source.mkdir(mode=0o700)
    rows = []
    for row in git("ls-tree", "-rz", commit).split(b"\0"):
        if not row:
            continue
        meta, name = row.split(b"\t", 1)
        mode, kind, obj = meta.decode().split()
        name = name.decode("utf-8")
        if not (name.startswith(("hepta/", "tools/")) and name.endswith(".py")):
            continue
        if kind != "blob" or mode not in ("100644", "100755") or ".." in Path(name).parts:
            raise ValueError("historical Python closure contains unsupported path mode")
        raw = git("cat-file", "blob", obj)
        if hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() != obj:
            raise ValueError("historical Git blob bytes changed")
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with path.open("xb") as stream:
            stream.write(raw)
        path.chmod(int(mode, 8) & 0o777)
        rows.append({"path": name, "git_blob": obj, "sha256": hashlib.sha256(raw).hexdigest(),
                     "bytes": len(raw), "mode": int(mode, 8) & 0o777})
    if not rows:
        raise ValueError("parent has no declared package/tool Python closure")
    report = {"schema": "hepta.runtime.historical-source-export.v1", "commit": commit,
              "tree": tree, "source": str(source.resolve()), "files": sorted(rows, key=lambda x: x["path"]),
              "scope": "all tracked hepta/ and tools/ Python modules; other repository data is not exported",
              "solution_diff_read": False, "git_history_exposed_to_model": False,
              "full_repository_tests_executed": False}
    (output / "source-manifest.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--git-dir", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = materialize(args.git_dir, args.commit, args.output)
    print(json.dumps({"commit": report["commit"], "tree": report["tree"],
                      "files": len(report["files"]), "bytes": sum(row["bytes"] for row in report["files"])}))


if __name__ == "__main__":
    main()
