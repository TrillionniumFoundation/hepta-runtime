#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read the complete main/HIA Rust tuples without relabelling old execution.

Every accepted source and mode is read again at the terminal boundary. A
private, short lived view supplies the exact preceding tuple to the unchanged
historical reader; its result is explicitly nested under the new relation.
"""
from pathlib import Path
import ast
import hashlib
import json
import os
import stat
import tempfile

HERE = "authoring/main_runtime_composition/"
RELATION = HERE + "rust_inputs.json"
PROFILE = "current-main69-hia589-v1"
PARENTS = ["589059d4a2e0704e6b8a3cdf6fe93efc6868e005",
           "69b34953bc4fd3bedc2170374a993df08c2fad69"]
FIELDS = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")


def require(ok, why):
    if not ok:
        raise ValueError(why)


def pin(raw, mode=None):
    result = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
              "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
    if mode is not None:
        result["mode"] = mode
    return result


def identity(raw):
    return {key: value for key, value in pin(raw).items() if key != "git_blob"}


def read(root, name, captures):
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts
            and relative.as_posix() == name, "main tuple path is not canonical")
    path = root / relative
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and stat.S_IMODE(before.st_mode) == 0o644, "ordinary complete main input required: " + name)
    stamp = tuple(getattr(before, key) for key in FIELDS)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        opened = os.fstat(descriptor)
        require(stat.S_ISREG(opened.st_mode)
                and stamp == tuple(getattr(opened, key) for key in FIELDS),
                "main input changed before descriptor capture: " + name)
        chunks, size = [], 0
        while size <= before.st_size:
            chunk = os.read(descriptor, min(1 << 20, before.st_size + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        raw = b"".join(chunks)
        after, selected = os.fstat(descriptor), path.lstat()
        require(len(raw) == before.st_size
                and stamp == tuple(getattr(after, key) for key in FIELDS)
                and stamp == tuple(getattr(selected, key) for key in FIELDS),
                "main input changed while read: " + name)
    finally:
        os.close(descriptor)
    if name in captures:
        require(captures[name] == (raw, stamp), "main input identity changed between reads: " + name)
    captures[name] = (raw, stamp)
    return raw


def terminal(root, captures):
    for name, (raw, stamp) in tuple(captures.items()):
        require(read(root, name, captures) == raw, "main input changed at terminal read: " + name)


def reverse(raw, row):
    require(pin(raw, 0o644) == row["current"], "complete main tuple endpoint differs")
    prior = raw.decode()
    for change in reversed(row["changes"]):
        require(change["count"] == 1 and change["before"] and change["after"]
                and prior.count(change["after"]) == 1, "main tuple inverse is ambiguous")
        prior = prior.replace(change["after"], change["before"], 1)
    require(pin(prior.encode(), 0o644) == row["prior"], "complete main tuple preimage differs")
    replay = prior
    for change in row["changes"]:
        require(replay.count(change["before"]) == 1, "main tuple forward replay is ambiguous")
        replay = replay.replace(change["before"], change["after"], 1)
    require(replay.encode() == raw, "complete main tuple replay differs")
    return prior.encode()


def selected(root, kind, expected):
    root = Path(root).resolve(strict=True)
    captures = {}
    if not (root / RELATION).exists():
        return None
    raw = read(root, RELATION, captures)
    require(pin(raw) == expected, "complete fixed main Rust relation differs")
    relation = json.loads(raw)
    require(relation["schema"] == "hepta.runtime.main-rust-input-relations.v1"
            and relation["profile"] == PROFILE and relation["source_parents"] == PARENTS
            and set(relation["groups"]) == {"production", "reference"}
            and relation["whole_prior_source_inverse_exact"] is True
            and all(relation[key] is False for key in (
                "current_product_qualified", "historical_pass_relabelled", "production_activated")),
            "main Rust relation scope differs")
    reader = read(root, HERE + "read_relation.py", captures)
    require(pin(reader) == relation["reader"], "complete main Rust reader differs")
    group = relation["groups"][kind]
    names = ({"src/mcp/mod.rs", "src/mcp/runtime/jobs.rs", "src/mcp/server.rs"}
             if kind == "production" else
             {"src/mcp/hia_provider.rs", "src/mcp/runtime/config.rs", "src/mcp/runtime/config_tests.rs"})
    require(set(group["files"]) == names, "complete main Rust group domain differs")
    actual = {}
    for name in sorted(names):
        if not (root / name).exists():
            return None  # The unchanged preceding reader owns absent/old inputs.
        actual[name] = read(root, name, captures)
    if any(pin(actual[name], 0o644) != row["current"] for name, row in group["files"].items()):
        terminal(root, captures)
        return None
    previous = {}
    for name, row in group["files"].items():
        require(row["fixture"] == HERE + "retained/" + name, "main Rust fixture path differs")
        previous[name] = read(root, row["fixture"], captures)
        require(reverse(actual[name], row) == previous[name], "whole retained main preimage differs: " + name)
    auxiliary = {}
    for name, expected_auxiliary in group["auxiliary"].items():
        auxiliary[name] = read(root, name, captures)
        require(pin(auxiliary[name], 0o644) == expected_auxiliary, "preceding Rust authority changed: " + name)
    terminal(root, captures)
    return root, relation, group, actual, previous, auxiliary, captures


def private_view(directory, files):
    view = Path(directory).resolve(strict=True)
    for name, raw in files.items():
        target = view / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        target.chmod(0o644)
    return view


def historical(root, kind, expected, preceding):
    value = selected(root, kind, expected)
    if value is None:
        return preceding(root)
    root, relation, group, actual, previous, auxiliary, captures = value
    with tempfile.TemporaryDirectory(prefix="hia-main-rust-") as directory:
        view = private_view(directory, {**auxiliary, **previous})
        restored, prior_receipt = preceding(view)
        require(all((view / name).read_bytes() == raw for name, raw in {**auxiliary, **previous}.items()),
                "preceding Rust reader changed its complete private input")
    prior_key = "source_pair" if kind == "production" else "source_profile"
    require(prior_receipt[prior_key] == group["prior_profile"], "preceding Rust profile differs")
    terminal(root, captures)
    current = {name: pin(raw, 0o644) for name, raw in actual.items()}
    receipt = {**prior_receipt, prior_key: PROFILE,
        "current_files": current, "complete_source_tuple": current,
        "source_parents": PARENTS, "current_product_source_commit": None,
        "complete_main_rust_source_relation": expected,
        "preceding_source_relation": prior_receipt,
        "source_inputs": {name: pin(raw, 0o644) for name, (raw, _) in captures.items()},
        "whole_prior_source_inverse_exact": True, "historical_admission_only": True,
        "current_product_qualified": False, "historical_pass_relabelled": False,
        "production_activated": False}
    return restored, receipt


def fixture_root(root, kind, expected):
    value = selected(root, kind, expected)
    if value is None:
        return Path(root)
    terminal(value[0], value[-1])
    return Path(root) / HERE / "retained"


def configuration(root, expected, preceding, pins, retained, retained_proof, author, rust):
    value = selected(root, "reference", expected)
    if value is None:
        return preceding(root)
    root, relation, group, actual, previous, auxiliary, captures = value
    inputs = {name: read(root, name, captures) for name in (*pins, retained, retained_proof)}
    require(hashlib.sha256(previous[rust]).hexdigest() == pins[rust],
            "complete preceding configuration owner differs")
    literals = [ast.literal_eval(node.value).encode() for node in ast.parse(inputs[author]).body
                if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name)
                and target.id == "RUST_CONDITION" for target in node.targets)]
    require(len(literals) == 1 and actual[rust].count(literals[0]) == previous[rust].count(literals[0]) == 1,
            "actual current Rust operator predicate differs")
    with tempfile.TemporaryDirectory(prefix="hia-main-config-") as directory:
        files = {**inputs, rust: previous[rust]}
        view = private_view(directory, files)
        raw, original = preceding(view)
        require(all((view / name).read_bytes() == content for name, content in files.items()),
                "preceding configuration reader changed its input")
    terminal(root, captures)
    proof = {**original, "schema": "hepta.runtime.public-observation-current-config-main69.v1",
        "source_inputs": {name: identity(content) for name, (content, _) in captures.items()},
        "preceding_complete_configuration_composition": original,
        "complete_main_rust_source_relation": expected, "source_parents": PARENTS,
        "whole_current_rust_configuration_inverse_exact": True,
        "actual_current_operator_predicate_unchanged": True,
        "whole_current_rust_crate_qualified": False}
    return raw, proof
