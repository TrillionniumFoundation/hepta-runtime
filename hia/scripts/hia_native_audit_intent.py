# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose both audit-owner continuations after the complete current adapter.

This module supplies mechanical assembly only. The default native builder must
also compile the paired outer HIA owner and the two inner roles, and verify their
physical source/image manifests before packing. Source composition is not native
execution or rollout qualification.
"""
from __future__ import annotations

import copy
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import types

HERE = "authoring/jobs_audit_intent"
PARENT = "authoring/public_audit_await"
OUTER_SOURCE = "native/jobs_audit_inode_append_intent.hepta"
OUTER_PIN = {"bytes": 269792, "sha256":
             "e610c42e5b164673ad2cbcd883f69fc0fda729f68237089a0e9af8ded12d2650"}
INNER_PINS = {
    "audit": {"bytes": 155262, "sha256":
              "0c0ac2b579898e2caad217882245808325941e61add76fe77ea39e6a75d3294f"},
    "registry": {"bytes": 299977, "sha256":
                 "b0790a22dc669068b67ab45a74c47009b9a78efd8a9e780887de71523a11c36e"},
}
PREVIOUS = {"bytes": 1101463, "sha256":
            "6875595dad31d2b63cb0be20d07d3abda82c055b40d1256721a1e444cb2155f3"}
PAIRED = {"bytes": 1113219, "sha256":
          "2998ae066103100acc7d61871fbe88370c3a003f36b9f64cef534a7d01c77ed9"}
GUARDED = {"bytes": 1121168, "sha256":
           "6560f4906e7163c5f83a3d355107f5b681cdb46eb2e4110ea665d02abdff7e9f"}
INPUT_PINS = {
    HERE + "/PROFILE.json": {"bytes": 4803, "sha256":
        "3301415a79c1a0c7048f2c496521b5700cf745b70c1b456e021e694426e0d1d8"},
    HERE + "/COMPOSED_LAYOUT.json": {"bytes": 989, "sha256":
        "f911f5a10f169effa50861682c1b35ad33a0eab1caa565e64f4cff514b4147a5"},
    HERE + "/outer_stat_marker.S": {"bytes": 492, "sha256":
        "cbf8a67bf98145c5ba3405d531a080425bddea6fdf09f87cbab4849c6a7b12cd"},
    PARENT + "/PROFILE.json": {"bytes": 3630, "sha256":
        "8160614fe4c61f7e06af7d23a6fe948d1aeb07f08574156e940a1b2e49ad1a0a"},
    PARENT + "/scheduler.patch": {"bytes": 12894, "sha256":
        "1040330279220b8ba1832b17c045f7672bdd946497a1b37423df826fc6042a22"},
    PARENT + "/node_layout.py": {"bytes": 7997, "sha256":
        "9b45d64d872a1b95474fffc0bb7829493d530ca3c1ace10089e6973f56fe95a5"},
    "authoring/public_process_v1/author_integration.py": {"bytes": 17555, "sha256":
        "b5b5eba533a5cf4b340b1a055b1e5e3c68a126e21b56f64a7e540919db46e280"},
}
# These are the exact reviewed unchanged contexts for the 34 original edits.
# No fuzzy matching, runtime anchor search, or context reduction is admitted.
CONTEXTS = {
    "asm/jobs_audit_pump.S":
        [(5, 6), (6, 6), (6, 6), (6, 6), (6, 6), (6, 6), (6, 5)],
    "scripts/jobs_audit_public_bridge.S":
        [(6, 6), (6, 6), (3, 6), (2, 6), (6, 6), (6, 6), (6, 6), (1, 6)],
    "scripts/runtime_mcp_extra_engine.S": [(6, 0), (6, 0), (6, 2)],
    "scripts/runtime_mcp_task_policy.S": [(6, 6), (6, 6), (6, 6)],
    "scripts/runtime_mcp_task_read.S": [(6, 6)] * 10,
    "scripts/runtime_mcp_task_send.S": [(6, 2)],
    "scripts/runtime_mcp_task_storage.S": [(6, 6), (6, 2)],
}
LIST_FIELDS = {
    "PN_LIST_ACTIVE": (3280, 8),
    "PN_LIST_DESCRIPTORS": (3296, 128),
    "PN_LIST_CONTINUATIONS": (3424, 128),
    "PN_LIST_CONTEXT": (3552, 8),
    "PN_LIST_WORKMAP": (3560, 8),
    "PN_LIST_OUTMAP": (3568, 8),
}
GUARD_ANCHOR = "OPTIONAL_GROUPS = {\n"
GUARD_EXTENSION = (
    "# The complete current process_list owner adds this required field group.\n"
    "WIDTHS.update({\n"
    '    "PN_LIST_ACTIVE": 8, "PN_LIST_DESCRIPTORS": 128,\n'
    '    "PN_LIST_CONTINUATIONS": 128, "PN_LIST_CONTEXT": 8,\n'
    '    "PN_LIST_WORKMAP": 8, "PN_LIST_OUTMAP": 8,\n'
    "})\n\n"
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field: " + key)
        result[key] = value
    return result


def read_regular(path):
    """Read one complete unaliased, single-link source through its descriptor."""
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "source path must be absolute and unaliased")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "source must be a single-link ordinary file")
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink",
              "st_size", "st_mtime_ns", "st_ctime_ns")
    stamp = lambda value: tuple(getattr(value, name) for name in fields)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        require(stamp(os.fstat(descriptor)) == stamp(before),
                "source changed while opening")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read()
        require(stamp(os.fstat(descriptor)) == stamp(before) == stamp(path.lstat())
                and len(raw) == before.st_size, "source changed during full read")
    finally:
        os.close(descriptor)
    return raw


def source_paths():
    return sorted({*INPUT_PINS, *CONTEXTS, OUTER_SOURCE,
                   "scripts/hia_native_audit_intent.py",
                   HERE + "/author_current_inner.py", HERE + "/author_inner.py",
                   HERE + "/author_outer.py", HERE + "/journal.pseudo",
                   HERE + "/timed_audit_base.py", PARENT + "/author.py",
                   PARENT + "/append.pseudo",
                   "authoring/jobs_audit_event/append.pseudo",
                   "authoring/public_publication_v1/source_support.py",
                   "native/jobs_audit_inode_append.hepta",
                   "native/jobs_audit_inode_append_composition.json"})


def once(text, before, after):
    require(text.count(before) == 1 and after not in text,
            "mechanical source anchor differs")
    return text.replace(before, after, 1)


def mechanical_sources(root):
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root,
            "runtime source root must be absolute and unaliased")
    captured = {name: read_regular(root / name) for name in INPUT_PINS}
    for name, expected in INPUT_PINS.items():
        require(identity(captured[name]) == expected, "audit source differs: " + name)
    profile = json.loads(captured[HERE + "/PROFILE.json"], object_pairs_hook=unique)
    relation = json.loads(captured[HERE + "/COMPOSED_LAYOUT.json"], object_pairs_hook=unique)
    parent = json.loads(captured[PARENT + "/PROFILE.json"], object_pairs_hook=unique)
    require(profile["schema"] == "hepta.runtime.jobs-audit-intent-candidate.v1"
            and relation["schema"] == "hepta.runtime.jobs-audit-intent.composed-layout.v1"
            and parent["schema"] == "hepta.runtime.public-slot82-await-candidate.v1",
            "original composition schemas differ")
    require(relation["original_profile"] == INPUT_PINS[HERE + "/PROFILE.json"]
            and relation["continuation_profile"] == INPUT_PINS[PARENT + "/PROFILE.json"]
            and relation["node_layout_guard"] == INPUT_PINS[PARENT + "/node_layout.py"]
            and parent["node_layout_guard"] == relation["node_layout_guard"]
            and relation["audit_offsets"] == [3888, 3896, 3904, 3912]
            and relation["final_combined_layout_required"] is True,
            "original composed layout relation differs")
    paths = list(CONTEXTS)
    require(set(parent["assembly_projection"]) == set(paths)
            and set(profile["outer_close"]["mechanical_sources"]) == set(paths),
            "complete mechanical source domain differs")
    storage = "scripts/runtime_mcp_task_storage.S"
    require(relation["storage_path"] == storage
            and profile["outer_close"]["mechanical_sources"][storage]["after"] == relation["before"]
            and parent["assembly_projection"][storage]["after"] == relation["after"],
            "original composed storage transition differs")
    expected = copy.deepcopy(profile["outer_close"]["mechanical_sources"])
    expected[storage]["after"] = relation["after"]
    reversed_profile = copy.deepcopy(expected)
    reversed_profile[storage]["after"] = relation["before"]
    require(reversed_profile == profile["outer_close"]["mechanical_sources"],
            "whole original mechanical identity inverse differs")
    for name in paths:
        raw = read_regular(root / name)
        require(identity(raw) == expected[name]["before"]
                == parent["assembly_projection"][name]["before"],
                "original mechanical input differs: " + name)
        captured[name] = raw
    patch = captured[PARENT + "/scheduler.patch"]
    require(identity(patch) == parent["scheduler_patch"], "original scheduler patch differs")
    with tempfile.TemporaryDirectory(prefix="hia-audit-paired-") as directory:
        temporary = Path(directory).resolve(strict=True)
        for name in paths:
            path = temporary / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(captured[name])
            path.chmod(0o644)
        for arguments in (["--check"], []):
            result = subprocess.run(["git", "apply", "--unidiff-zero", *arguments, "-"],
                input=patch, cwd=temporary, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=30)
            require(result.returncode == 0,
                    "original scheduler projection failed: " + result.stderr.decode())
        present = {path.relative_to(temporary).as_posix()
                   for path in temporary.rglob("*") if path.is_file()}
        require(present == set(paths), "scheduler projection created an unexpected file")
        projected = {name: read_regular(temporary / name) for name in paths}
    for name in paths:
        require(identity(projected[name]) == parent["assembly_projection"][name]["after"],
                "original continuation output differs: " + name)
    pump = "asm/jobs_audit_pump.S"
    marker = captured[HERE + "/outer_stat_marker.S"]
    require(identity(marker) == profile["outer_close"]["fixed_marker_kernel_body"]
            and identity(projected[pump]) == profile["outer_close"]["pump_source"],
            "original intent marker/pump input differs")
    current = once(projected[pump].decode(), "ja_stat_path:\n    JA_ZEROS 56,1",
        "ja_stat_path:\n    cmp qword ptr [r14 + 56], 0\n    jne ja_stat_intent_marker")
    current = once(current, "\nja_open:\n", "\n" + marker.decode() + "\nja_open:\n")
    projected[pump] = current.encode()
    for name in paths:
        require(identity(projected[name]) == expected[name]["after"],
                "complete paired mechanical output differs: " + name)
    recheck(root, captured)
    return captured, projected, expected


def recheck(root, captured):
    for name, raw in captured.items():
        require(read_regular(root / name) == raw, "composition input changed: " + name)


def flatten(raw, names):
    source = raw.decode()
    for name in sorted(names):
        if name == "_start":
            continue
        alias = name + "_flat"
        if "\n" + name + ":" in source and "\n" + alias + ":" not in source:
            source = source.replace("\n" + name + ":", "\n" + name + ":\n" + alias + ":")
        source = re.sub(r"\b(call|jmp) " + re.escape(name) + r"\b",
                        lambda match: match[1] + " " + alias, source)
        source = source.replace("[rip + " + name + "]", "[rip + " + alias + "]")
    return source


def final_guard(root, assembly):
    """Extend the complete original guard with the actual required list owner."""
    raw = read_regular(Path(root) / (PARENT + "/node_layout.py"))
    require(identity(raw) == INPUT_PINS[PARENT + "/node_layout.py"],
            "complete original node layout guard differs")
    process = read_regular(Path(root) / "authoring/public_process_v1/author_integration.py")
    require(identity(process) == INPUT_PINS["authoring/public_process_v1/author_integration.py"],
            "current process-list source layout differs")
    old = raw.decode()
    require(old.count(GUARD_ANCHOR) == 1 and GUARD_EXTENSION not in old,
            "original layout extension anchor differs")
    new = old.replace(GUARD_ANCHOR, GUARD_EXTENSION + GUARD_ANCHOR, 1)
    require(new.count(GUARD_EXTENSION) == 1 and new.replace(GUARD_EXTENSION, "", 1) == old,
            "whole original node layout guard inverse differs")
    module = types.ModuleType("current_paired_audit_layout")
    module.__file__ = str(Path(root) / (PARENT + "/node_layout.py"))
    exec(compile(new, module.__file__, "exec", dont_inherit=True), module.__dict__)
    guarded, report = module.guarded(assembly)
    fields = {row["name"]: (row["offset"], row["bytes"]) for row in report["fields"]}
    require(all(fields.get(name) == expected for name, expected in LIST_FIELDS.items()),
            "current process-list field offsets differ")
    require(len(fields) == 86, "complete current request-node field domain differs")
    require(read_regular(Path(root) / (PARENT + "/node_layout.py")) == raw
            and read_regular(Path(root) / "authoring/public_process_v1/author_integration.py") == process,
            "layout author changed during final validation")
    report.update(original_guard=identity(raw), derived_guard=identity(new.encode()),
                  complete_original_guard_inverse_exact=True,
                  required_current_process_list_fields=sorted(LIST_FIELDS),
                  after_all_current_public_adapters=True)
    return guarded, report


def derive(root, previous):
    require(isinstance(previous, bytes) and identity(previous) == PREVIOUS,
            "complete current public adapter differs")
    captured, projected, mechanical = mechanical_sources(root)
    text = previous.decode()
    names = set(re.findall(r"^\.global ([A-Za-z_][A-Za-z_0-9]*)$", text, re.M))
    for raw in projected.values():
        names.update(re.findall(r"^\.global ([A-Za-z_][A-Za-z_0-9]*)$", raw.decode(), re.M))
    edits = []
    for path, contexts in CONTEXTS.items():
        original = flatten(captured[path], names)
        expected = flatten(projected[path], names)
        old = original.splitlines(keepends=True)
        new = expected.splitlines(keepends=True)
        operations = [row for row in difflib.SequenceMatcher(
            a=old, b=new, autojunk=False).get_opcodes() if row[0] != "equal"]
        require(len(operations) == len(contexts), "original mechanical edit domain differs: " + path)
        reconstructed = original
        for index, ((kind, i, j, k, l), (left, right)) in enumerate(zip(operations, contexts, strict=True)):
            require(i >= left and j + right <= len(old), "mechanical context exceeds source")
            before = "".join(old[i-left:j+right])
            after = "".join(old[i-left:i]) + "".join(new[k:l]) + "".join(old[j:j+right])
            require(text.count(before) == reconstructed.count(before) == 1
                    and text.count(after) == reconstructed.count(after) == 0,
                    "reviewed current adapter anchor differs: " + path + ":" + str(index))
            text = text.replace(before, after, 1)
            reconstructed = reconstructed.replace(before, after, 1)
            edits.append((path, kind, left, right, before, after))
        require(reconstructed == expected, "complete original projection differs: " + path)
    require(len(edits) == 34 and identity(text.encode()) == PAIRED,
            "complete paired current adapter differs")
    inverse = text
    for _, _, _, _, before, after in reversed(edits):
        require(inverse.count(after) == 1, "complete current inverse anchor differs")
        inverse = inverse.replace(after, before, 1)
    require(inverse.encode() == previous, "whole preceding public adapter inverse differs")
    guarded, layout = final_guard(root, text)
    require(identity(guarded.encode()) == GUARDED, "final guarded public adapter differs")
    recheck(Path(root), captured)
    proof = {
        "schema": "hepta.runtime.current-paired-audit-adapter.v1",
        "before": PREVIOUS, "paired": PAIRED, "guarded": GUARDED,
        "whole_previous_complete_adapter_inverse_exact": True,
        "complete_original_mechanical_projections_reproduced": True,
        "original_composed_profile_inverse_exact": True,
        "source_inputs": {name: identity(raw) for name, raw in captured.items()},
        "mechanical_sources": mechanical,
        "edits": [{"path": path, "kind": kind, "left_context": left, "right_context": right,
                   "before": identity(before.encode()), "after": identity(after.encode())}
                  for path, kind, left, right, before, after in edits],
        "final_node_layout": layout,
        "outer_source": {"path": OUTER_SOURCE, **OUTER_PIN}, "inner_role_sources": INNER_PINS,
        "paired_native_manifests_required_before_pack": True,
        "paired_native_execution_qualified": False, "whole_runtime_qualified": False,
        "production_activated": False, "old_stack_removed": False,
    }
    return guarded.encode(), proof


def extend_adapter(root, previous):
    current, _ = derive(Path(root), previous.encode())
    return current.decode()


def verify_paired_sources(root, inner_sources):
    """Require all three physical HIA sources; manifests are checked by the builder."""
    require(set(inner_sources) == set(INNER_PINS), "both inner audit roles are required")
    outer = read_regular(Path(root) / OUTER_SOURCE)
    require(identity(outer) == OUTER_PIN, "paired outer HIA owner differs")
    inputs = {OUTER_SOURCE: identity(outer)}
    for role, path in inner_sources.items():
        raw = read_regular(Path(path))
        require(identity(raw) == INNER_PINS[role], "paired inner HIA role differs: " + role)
        inputs[role] = {"path": str(path), **identity(raw)}
    return inputs
