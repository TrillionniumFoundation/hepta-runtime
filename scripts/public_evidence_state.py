#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check public documentary derivatives without replaying original execution.

The initial publication selects two immutable Git trees. Explicit ordered
revisions may select new bytes for named derivatives from further immutable
Git subjects. Current files must match the final selected bytes and modes. Neither historical PASS fields nor old embedded output digests
are imported as current execution evidence. Original receipt consumers remain
strict and must use the original bytes from their existing private custodian.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
RECORD = "docs/PUBLIC_EVIDENCE_PROVENANCE_20261224.json"
SCHEMA = "hepta.runtime.public-evidence-provenance.v1"
REVISION_SCHEMA = "hepta.runtime.public-evidence-provenance.v2"
MAX_FILE_BYTES = 64 * 1024 * 1024
DOCUMENTARY_ROOTS = ("docs/", "experiments/", "hia/qualification/", "qualification/", "research/")


class EvidenceStateError(ValueError):
    """The declared publication and observed documentary bytes disagree."""


def require(condition, message):
    if not condition:
        raise EvidenceStateError(message)


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate publication field: " + key)
        value[key] = item
    return value


def invalid_constant(_value):
    raise EvidenceStateError("nonfinite publication number")


def physical_path(root, name):
    require(type(name) is str, "documentary path must be text")
    relative = PurePosixPath(name)
    require(name == relative.as_posix() and not relative.is_absolute()
            and name and ".." not in relative.parts and "\\" not in name,
            "noncanonical documentary path")
    path = root / name
    require(path.resolve() == path, "documentary path contains a symbolic link")
    return path


def stable_bytes(root, name):
    path = physical_path(root, name)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_size <= MAX_FILE_BYTES,
            "documentary file type or size differs: " + name)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        require((before.st_dev, before.st_ino) == (opened.st_dev, opened.st_ino),
                "documentary file changed before capture: " + name)
        raw = stream.read(MAX_FILE_BYTES + 1)
        after = os.fstat(stream.fileno())
    named = path.lstat()
    identity = lambda value: (value.st_dev, value.st_ino, value.st_mode,
                             value.st_size, value.st_mtime_ns, value.st_ctime_ns)
    require(identity(before) == identity(opened) == identity(after) == identity(named)
            and len(raw) == named.st_size,
            "documentary file changed during capture: " + name)
    return raw, "100755" if named.st_mode & 0o111 else "100644"


def git(root, *arguments):
    environment = dict(os.environ)
    environment["GIT_NO_LAZY_FETCH"] = "1"
    result = subprocess.run(["git", "--no-replace-objects", "-C", str(root), *arguments],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=30, check=False, env=environment)
    require(result.returncode == 0,
            "publication Git inputs unavailable; fetch the exact recorded commits")
    return result.stdout


def read_record(root, record=RECORD):
    raw, _mode = stable_bytes(root, record)
    value = json.loads(raw, object_pairs_hook=unique_object, parse_constant=invalid_constant)
    expected = {"schema", "repository", "source", "publication", "derivative_count",
                "notice_paths", "scope", "original_execution_replay", "qualification_imported"}
    require(type(value) is dict, "invalid documentary publication record")
    revised = value.get("schema") == REVISION_SCHEMA
    if revised:
        expected.add("revisions")
    require(set(value) == expected
            and value["schema"] in (SCHEMA, REVISION_SCHEMA)
            and value["repository"] == "TrillionniumFoundation/hepta-runtime"
            and value["scope"] == "public_documentary_derivatives_only"
            and value["original_execution_replay"] == "UNAVAILABLE_FROM_DERIVATIVES"
            and value["qualification_imported"] is False,
            "invalid documentary publication scope")
    for name in ("source", "publication"):
        subject = value[name]
        require(type(subject) is dict and set(subject) == {"commit", "tree"}
                and all(type(subject[key]) is str
                        and re.fullmatch(r"[0-9a-f]{40}", subject[key])
                        for key in ("commit", "tree")), "invalid publication Git subject")
    require(value["source"] != value["publication"], "publication did not select a new subject")
    require(type(value["derivative_count"]) is int and value["derivative_count"] > 0,
            "invalid derivative count")
    notices = value["notice_paths"]
    require(type(notices) is list and len(notices) == len(set(notices))
            and all(type(name) is str and name.startswith("docs/") for name in notices),
            "invalid publication notices")
    if revised:
        revisions = value["revisions"]
        require(type(revisions) is list and 1 <= len(revisions) <= 64,
                "invalid documentary revision inventory")
        subjects = {value["source"]["commit"], value["publication"]["commit"]}
        for revision in revisions:
            require(type(revision) is dict and set(revision) == {"publication", "paths"},
                    "invalid documentary revision fields")
            subject = revision["publication"]
            require(type(subject) is dict and set(subject) == {"commit", "tree"}
                    and all(type(subject[key]) is str
                            and re.fullmatch(r"[0-9a-f]{40}", subject[key])
                            for key in ("commit", "tree"))
                    and subject["commit"] not in subjects,
                    "invalid documentary revision subject")
            subjects.add(subject["commit"])
            paths = revision["paths"]
            require(type(paths) is list and 1 <= len(paths) <= value["derivative_count"]
                    and all(type(name) is str for name in paths)
                    and len(paths) == len(set(paths)),
                    "invalid documentary revision paths")
            for name in paths:
                physical_path(root, name)
                require(name.startswith(DOCUMENTARY_ROOTS),
                        "revision selects a non-documentary path")
    return value


def required_commits(publication):
    """List exact fetch inputs; this does not validate documentary content."""
    return [publication["source"]["commit"], publication["publication"]["commit"],
            *[row["publication"]["commit"] for row in publication.get("revisions", [])]]


def selected_tree(root, subject):
    commit = subject["commit"]
    actual_tree = git(root, "rev-parse", "--verify", commit + "^{tree}").decode().strip()
    require(actual_tree == subject["tree"], "publication commit/tree binding differs")
    values = {}
    for row in git(root, "ls-tree", "-r", "-z", subject["tree"]).split(b"\0"):
        if not row:
            continue
        metadata, raw_path = row.split(b"\t", 1)
        mode, kind, blob = metadata.decode("ascii").split()
        name = raw_path.decode("utf-8")
        require(name not in values, "duplicate Git tree path")
        values[name] = (mode, kind, blob)
    return values


def publication_entries(root, record=RECORD):
    root = Path(root).resolve(strict=True)
    publication = read_record(root, record)
    source = selected_tree(root, publication["source"])
    published = selected_tree(root, publication["publication"])
    added = set(published) - set(source)
    require(added == set(publication["notice_paths"])
            and not set(source) - set(published),
            "publication adds or removes undeclared documentary subjects")
    changed = {name: (source[name], published[name]) for name in source.keys() & published.keys()
               if source[name] != published[name]}
    require(len(changed) == publication["derivative_count"], "published derivative set/count differs")
    for name, (before, after) in changed.items():
        require(name.startswith(DOCUMENTARY_ROOTS)
                and before[0] == after[0] and before[0] in ("100644", "100755")
                and before[1] == after[1] == "blob" and before[2] != after[2],
                "publication changes an undeclared source kind: " + name)
    for revision in publication.get("revisions", []):
        revised_tree = selected_tree(root, revision["publication"])
        for name in revision["paths"]:
            require(name in changed, "revision must select an original public derivative: " + name)
            original, previous = changed[name]
            selected = revised_tree.get(name)
            require(selected is not None and selected[0] == previous[0]
                    and selected[1] == "blob"
                    and selected[2] not in (original[2], previous[2]),
                    "revision changes derivative kind or does not select new public bytes: " + name)
            changed[name] = (original, selected)
    return root, publication, changed, {name: published[name] for name in added}


def check_current(root, name, selected):
    raw, mode = stable_bytes(root, name)
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    require(selected == (mode, "blob", blob), "current public derivative differs: " + name)
    return len(raw)


def original_input_state(root, name, record=RECORD):
    """Return a positive derivative classification, never original authenticity."""
    root = Path(root).resolve(strict=True)
    if not (root / record).exists():
        return None
    root, publication, changed, _notices = publication_entries(root, record)
    if name not in changed:
        return None
    before, after = changed[name]
    check_current(root, name, after)
    subject = publication["publication"]
    for revision in publication.get("revisions", []):
        if name in revision["paths"]:
            subject = revision["publication"]
    return {"state": "PUBLIC_DERIVATIVE_REQUIRES_ORIGINAL", "path": name,
            "source_commit": publication["source"]["commit"], "source_blob": before[2],
            "publication_commit": subject["commit"],
            "publication_blob": after[2], "original_execution_replayed": False,
            "qualification_imported": False}


def check_retained_documentary_input(root, name, original_bytes, record=RECORD):
    """Bind a public copy to retained original bytes without replaying it."""
    state = original_input_state(root, name, record)
    require(state is not None, "retained documentary input has no publication binding: " + name)
    original_blob = hashlib.sha1(
        b"blob " + str(len(original_bytes)).encode("ascii") + b"\0" + original_bytes
    ).hexdigest()
    require(state["source_blob"] == original_blob,
            "retained original differs from publication source: " + name)
    return state


def audit(root, record=RECORD):
    root, publication, changed, notices = publication_entries(root, record)
    total = sum(check_current(root, name, after) for name, (_before, after) in sorted(changed.items()))
    for name, selected in sorted(notices.items()):
        check_current(root, name, selected)
    result = {"schema": "hepta.runtime.public-evidence-state.v1",
            "status": "PUBLIC_DERIVATIVES_VERIFIED", "scope": publication["scope"],
            "source": publication["source"], "publication": publication["publication"],
            "derivative_count": len(changed), "derivative_bytes": total,
            "notice_count": len(notices),
            "original_execution_replay": "UNAVAILABLE_FROM_DERIVATIVES",
            "qualification_imported": False, "native_or_mcp_qualified": False,
            "production_activated": False}
    if "revisions" in publication:
        result["schema"] = "hepta.runtime.public-evidence-state.v2"
        result["revisions"] = publication["revisions"]
        result["revised_derivative_count"] = len({
            name for revision in publication["revisions"] for name in revision["paths"]})
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--record", default=RECORD)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--require-original-replay", action="store_true")
    mode.add_argument("--required-commits", action="store_true",
                      help="print exact fetch inputs without checking or replaying evidence")
    args = parser.parse_args(argv)
    try:
        if args.required_commits:
            print("\n".join(required_commits(read_record(args.root, args.record))))
            return 0
        result = audit(args.root, args.record)
        if args.require_original_replay:
            result["status"] = "ORIGINAL_EVIDENCE_REQUIRED"
        print(json.dumps(result, sort_keys=True))
        return 2 if args.require_original_replay else 0
    except (EvidenceStateError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(json.dumps({"status": "PUBLIC_EVIDENCE_INVALID", "error": str(error),
                          "qualification_imported": False}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
