"""Complete current PublicLifecycle source relation.

The predecessor graph and both predecessor packers remain fixed inputs.
This reader verifies complete byte forward/inverse maps and actual file modes;
it grants no cold-build, service, public-routing or production qualification.
"""
from __future__ import annotations
import copy
import hashlib
import json
import os
from pathlib import Path
import stat

RELATION = "native/public_lifecycle_source_successor.json"
RELATION_SHA = "a9c779fe9c3b576ad1abf5a0817142b2ccd2e76efc60202821cceeef88f2347a"
OLD_GRAPH_SHA = "696ade3be6e40dd004d6d1f283a34b882c74d16b38ef1749916659acbf81c165"
CURRENT_GRAPH_SHA = "f2de620fc48b7e556815a2d55f54495ed81d564baf3405007080620d0fcc9976"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def _pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate source relation key")
        result[key] = value
    return result


def _read(root, name, mode=0o644):
    relative = Path(name)
    require(not relative.is_absolute() and relative.parts
            and ".." not in relative.parts and "." not in relative.parts,
            "unconfined source relation path")
    root = Path(root).resolve(strict=True)
    path = root
    for component in relative.parts[:-1]:
        path /= component
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode),
                "source relation parent is not a physical directory")
    path /= relative.parts[-1]
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == mode,
            "source relation file type or mode changed: " + name)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(descriptor)
        require((opened.st_dev, opened.st_ino) == (before.st_dev, before.st_ino),
                "source relation file replaced before read")
        chunks = []
        while True:
            block = os.read(descriptor, 1 << 20)
            if not block:
                break
            chunks.append(block)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    terminal = path.lstat()
    fields = lambda value: (value.st_dev, value.st_ino, value.st_size,
                            value.st_mode, value.st_mtime_ns, value.st_ctime_ns)
    require(fields(before) == fields(opened) == fields(after) == fields(terminal),
            "source relation file changed during read")
    raw = b"".join(chunks)
    require(len(raw) == before.st_size, "source relation byte extent changed")
    return raw


def _relation(root):
    raw = _read(root, RELATION)
    require(sha(raw) == RELATION_SHA, "fixed complete public source relation changed")
    value = json.loads(raw, object_pairs_hook=_pairs)
    require(value["schema"] == "hepta.public-lifecycle.complete-source-successor.v1",
            "public source successor schema changed")
    return value


def required_sources(root):
    value = _relation(root)
    names = {RELATION, value["predecessor_graph"]["path"], value["producer"]["path"]}
    for row in value["sources"]:
        names.update((row["path"], row["predecessor"]["path"]))
    return names


def _pin(root, row):
    raw = _read(root, row["path"], row["mode"])
    require(len(raw) == row["bytes"] and sha(raw) == row["sha256"],
            "complete public source endpoint changed: " + row["path"])
    return raw


def _graph_change(document, row, forward):
    path = row["path"]
    require(path and path[0] in ("modules", "packers", "pack_stages",
                                "executable_bytes", "executable_sha256"),
            "source successor alters another graph domain")
    parent = document
    for key in path[:-1]:
        require(type(key) is int if isinstance(parent, list) else type(key) is str,
                "source successor graph path type changed")
        parent = parent[key]
    key = path[-1]
    before, after = (row["before"], row["after"]) if forward else (row["after"], row["before"])
    require(parent[key] == before, "complete graph source map endpoint changed")
    parent[key] = copy.deepcopy(after)


def validate(root, current_graph_raw):
    relation = _relation(root)
    require(sha(current_graph_raw) == CURRENT_GRAPH_SHA
            and relation["current_graph"]["sha256"] == CURRENT_GRAPH_SHA,
            "current graph differs from its complete source successor")
    require(_pin(root, relation["current_graph"]) == current_graph_raw,
            "current graph changed between admission reads")
    previous_raw = _pin(root, relation["predecessor_graph"])
    require(sha(previous_raw) == OLD_GRAPH_SHA, "original complete public graph changed")
    previous = json.loads(previous_raw, object_pairs_hook=_pairs)
    current = json.loads(current_graph_raw, object_pairs_hook=_pairs)
    require(encoded(previous) == previous_raw and encoded(current) == current_graph_raw,
            "complete canonical graph bytes changed")
    forward = copy.deepcopy(previous)
    paths = set()
    for change in relation["graph_changes"]:
        path = tuple(change["path"])
        require(path not in paths, "duplicate graph source successor site")
        paths.add(path)
        _graph_change(forward, change, True)
    require(encoded(forward) == current_graph_raw, "complete graph forward map differs")
    for change in reversed(relation["graph_changes"]):
        _graph_change(forward, change, False)
    require(encoded(forward) == previous_raw, "complete graph inverse map differs")
    _pin(root, relation["producer"])
    seen = set()
    packer_count = 0
    for row in relation["sources"]:
        require(row["path"] not in seen, "duplicate complete source endpoint")
        seen.add(row["path"])
        before = _pin(root, row["predecessor"])
        after = _pin(root, row)
        replay = before
        if row["kind"] == "packer":
            edits = row["edits"]
            require([item["function"] for item in edits] == ["f0", "f8", "f10"],
                    "packer successor changes another function domain")
            require(row["unchanged_function_count"] == (14, 15)[row["part"]],
                    "complete unchanged packer function domain changed")
            for edit in edits:
                a, b = bytes.fromhex(edit["before_hex"]), bytes.fromhex(edit["after_hex"])
                require(a and b and replay.count(a) == 1, "complete predecessor function is not unique")
                replay = replay.replace(a, b, 1)
            require(replay == after, "complete packer byte forward map differs")
            for edit in reversed(edits):
                a, b = bytes.fromhex(edit["before_hex"]), bytes.fromhex(edit["after_hex"])
                require(replay.count(b) == 1, "complete current function is not unique")
                replay = replay.replace(b, a, 1)
            packer_count += 1
        else:
            require(row["kind"] == "semantic", "unknown current source successor kind")
            edit = row["edit"]
            at = edit["offset"]
            a, b = bytes.fromhex(edit["before_hex"]), bytes.fromhex(edit["after_hex"])
            require(type(at) is int and 0 <= at <= len(before)
                    and before[at:at+len(a)] == a, "complete semantic source edit differs")
            replay = before[:at] + b + before[at+len(a):]
            require(replay == after, "complete semantic source forward map differs")
            require(replay[at:at+len(b)] == b, "current semantic source edit differs")
            replay = replay[:at] + a + replay[at+len(b):]
        require(replay == before, "complete source byte inverse map differs")
    require(packer_count == 2 and len(seen) == 8,
            "complete changed public source domain differs")
    require(relation["scope"] == {"fresh_cold_qualified": False,
                                  "whole_runtime_replaced": False,
                                  "production_activated": False},
            "source relation claims an unexecuted qualification")
    return {"status": "COMPLETE_SOURCE_RELATION_PASS",
            "source_endpoints": len(seen), "graph_changes": len(paths),
            "predecessor_graph_sha256": OLD_GRAPH_SHA,
            "current_graph_sha256": CURRENT_GRAPH_SHA}
