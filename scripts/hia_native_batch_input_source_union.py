"""Verify the complete ordinary merge of Batch input source histories."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat

RELATION = "native/batch_plan_input_union_relation_v1.json"
READER = "scripts/hia_native_batch_input_source_union.py"
PROFILE = "native/batch_plan_input_sources.json"
OLD_PROFILE_SHA256 = "9ae0d998f509b362dcd2bba6f1e89eadd00d84e8ece0fc6f2f7b4f22d06c3171"
INCOMING_PROFILE_SHA256 = "5331a23065c850fbfefb3f2b7cfc981544b57b5caa2705b07ba680586ab8afa9"
OLD_COMMIT = "6290a7b82dcfc8e56fd85475f863e48fb4535f88"
INCOMING_COMMIT = "c7363fb2e7560366bffa7ba40764c95b90d975b2"
OLD_PREDECESSOR_ORIGINS = {
    "native/serde_json_span.hepta": "e30d69e6362306690df9615b4a9ea77d754e1aa9",
    "scripts/hia_native_loader.py": "a527fb4ed6ac842d2e6e43974ce28d959f9b8f84",
}
PROGRAM = "native/batch_plan_input.hepta"
BASELINE = "scripts/performance_baselines/batch_plan_input.hepta"
FIXED_ACCESS = frozenset(("f16", "f17", "f18", "f24", "f25", "f30"))
ASCII_STRING = frozenset(("f21", "f22", "f32"))


def need(value, message):
    if not value:
        raise ValueError("Batch input source union: " + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            need(key not in value, "duplicate JSON field")
            value[key] = item
        return value
    def nonfinite(_):
        raise ValueError("Batch input source union: nonfinite JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)


def relative(name):
    need(type(name) is str and name != "", "source name is not a string")
    value = PurePosixPath(name)
    need(not value.is_absolute() and ".." not in value.parts and value.as_posix() == name,
         "source path escaped root")
    return value


def regular(path, *, mode=None):
    path = Path(path).absolute()
    need(path.resolve(strict=True) == path, "source file or parent redirected")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "source is not a singly owned regular file")
    if mode is not None:
        need(stat.S_IMODE(before.st_mode) == mode, "source mode changed")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(descriptor)
        need((opened.st_dev, opened.st_ino) == (before.st_dev, before.st_ino), "source replaced during open")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read()
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    final = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    need(tuple(getattr(before, key) for key in fields) ==
         tuple(getattr(after, key) for key in fields) ==
         tuple(getattr(final, key) for key in fields) and len(raw) == before.st_size,
         "source changed during complete read")
    return raw


def identity(raw, mode):
    need(mode in ("100644", "100755"), "source Git mode changed")
    return {"bytes": len(raw), "sha256": sha(raw), "mode": mode,
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def payload(row):
    need(set(row) == {"bytes", "sha256", "mode", "git_blob", "base64"}, "endpoint source fields differ")
    raw = base64.b64decode(row["base64"], validate=True)
    need(identity(raw, row["mode"]) == {key: row[key] for key in ("bytes", "sha256", "mode", "git_blob")},
         "complete endpoint bytes or Git blob differ")
    return raw


def endpoint(value, commit, profile_sha):
    need(set(value) == {"profile_commit", "profile", "files", "file_origins"} and
         value["profile_commit"] == commit, "original source endpoint changed")
    profile = payload(value["profile"])
    need(sha(profile) == profile_sha, "original fixed profile replaced")
    pins = decode(profile)
    need(type(pins) is dict and set(value["files"]) == set(pins), "original endpoint scope changed")
    expected_origins = {name: commit for name in pins}
    if commit == OLD_COMMIT:
        expected_origins.update(OLD_PREDECESSOR_ORIGINS)
    need(value["file_origins"] == expected_origins, "fixed predecessor source origins changed")
    result = {}
    for name, digest in pins.items():
        relative(name)
        raw = payload(value["files"][name])
        need(sha(raw) == digest, "original full-file pin differs")
        result[name] = raw
    return result


def forward_inverse(old, edits):
    need(type(edits) is list, "source operations are not ordered")
    forward = []
    inverse = []
    cursor = 0
    new_cursor = 0
    for row in edits:
        need(set(row) == {"offset", "before", "after"} and type(row["offset"]) is int,
             "source operation fields differ")
        start = row["offset"]
        before = base64.b64decode(row["before"], validate=True)
        after = base64.b64decode(row["after"], validate=True)
        need(cursor <= start <= len(old) and old[start:start + len(before)] == before and before != after,
             "source operation preimage differs")
        copied = old[cursor:start]
        forward.extend((copied, after))
        new_cursor += len(copied)
        inverse.append((new_cursor, after, before))
        new_cursor += len(after)
        cursor = start + len(before)
    forward.append(old[cursor:])
    current = b"".join(forward)
    restored = []
    cursor = 0
    for offset, before, after in inverse:
        need(cursor <= offset and current[offset:offset + len(before)] == before,
             "inverse operation preimage differs")
        restored.extend((current[cursor:offset], after))
        cursor = offset + len(before)
    restored.append(current[cursor:])
    need(b"".join(restored) == old, "complete inverse differs from fixed endpoint")
    return current


def functions(raw):
    matches = list(re.finditer(rb"(?m)^fn (f[0-9]+)\(", raw))
    need(matches, "HIA function table is absent")
    names = [m.group(1).decode() for m in matches]
    need(names == ["f" + str(n) for n in range(len(names))], "HIA function inventory or order changed")
    values = {name: raw[match.start():matches[index + 1].start() if index + 1 < len(matches) else len(raw)]
              for index, (name, match) in enumerate(zip(names, matches))}
    return raw[:matches[0].start()], values


def merged_program(old, incoming, baseline):
    base_header, base = functions(baseline)
    old_header, left = functions(old)
    incoming_header, right = functions(incoming)
    need(base_header == old_header == incoming_header and len(base) == 32 and
         len(left) == 32 and len(right) == 33, "complete function endpoints differ")
    left_delta = {name for name in left if left[name] != base.get(name)}
    right_delta = {name for name in right if right[name] != base.get(name)}
    need(left_delta == FIXED_ACCESS and right_delta == ASCII_STRING and
         not left_delta & right_delta, "reviewed disjoint function changes differ")
    current = old_header + b"".join(left[name] if name in FIXED_ACCESS else right[name] for name in right)
    header, joined = functions(current)
    reverse_left = header + b"".join(left[name] if name in ASCII_STRING else joined[name] for name in left)
    reverse_right = header + b"".join(right[name] if name in FIXED_ACCESS else joined[name] for name in right)
    need(reverse_left == old and reverse_right == incoming,
         "whole-program inverse failed for one normal merge parent")
    return current


def verify(root, pins, *, profile_sha256, relation_sha256):
    root = Path(root).absolute()
    need(root.resolve(strict=True) == root and root.is_dir(), "source root redirected")
    profile_raw = regular(root / PROFILE, mode=0o644)
    need(sha(profile_raw) == profile_sha256 and decode(profile_raw) == pins, "current profile differs")
    relation_raw = regular(root / RELATION, mode=0o644)
    need(sha(relation_raw) == relation_sha256, "fixed union relation differs")
    relation = decode(relation_raw)
    need(set(relation) == {"schema", "ours", "ours_physical", "incoming", "current_files", "edits", "scope"} and
         relation["schema"] == "hepta.runtime.batch-input-source-union.v1", "relation fields differ")
    need(relation["scope"] == {
        "native_executed": False, "fresh_original_comparison_complete": False,
        "public_route_replaced": False, "whole_runtime_replaced": False},
        "source proof claimed execution qualification")
    ours = endpoint(relation["ours"], OLD_COMMIT, OLD_PROFILE_SHA256)
    incoming = endpoint(relation["incoming"], INCOMING_COMMIT, INCOMING_PROFILE_SHA256)
    physical = relation["ours_physical"]
    need(set(physical) == {"commit", "files", "predecessor_edits"} and
         physical["commit"] == OLD_COMMIT and set(physical["files"]) == set(ours) and
         set(physical["predecessor_edits"]) == set(ours),
         "complete physical merge-parent scope changed")
    parent = {}
    for name, descriptor in physical["files"].items():
        raw = payload(descriptor)
        need(forward_inverse(ours[name], physical["predecessor_edits"][name]) == raw,
             "fixed-profile to physical-parent reconstruction differs: " + name)
        parent[name] = raw
    need({name for name in ours if ours[name] != parent[name]} == set(OLD_PREDECESSOR_ORIGINS),
         "original stale profile boundary changed")
    files = relation["current_files"]
    need(set(files) == set(ours) | set(incoming) and set(relation["edits"]) == set(files) and
         set(pins) == set(files) | {RELATION, READER}, "complete current source inventory differs")
    need(pins[RELATION] == relation_sha256 and
         pins[READER] == sha(regular(root / READER, mode=0o644)), "reader source binding differs")
    current = {}
    for name, expected in files.items():
        relative(name)
        need(set(expected) == {"bytes", "sha256", "mode", "git_blob"}, "current source descriptor differs")
        raw = regular(root / name, mode=int(expected["mode"], 8) & 0o777)
        need(identity(raw, expected["mode"]) == expected and sha(raw) == pins[name],
             "complete current source or mode differs: " + name)
        need(name in parent and forward_inverse(parent[name], relation["edits"][name]) == raw,
             "complete source forward reconstruction differs: " + name)
        current[name] = raw
    need(merged_program(parent[PROGRAM], incoming[PROGRAM], ours[BASELINE]) == current[PROGRAM],
         "complete HIA source is not the reviewed normal union")
    composition = decode(current["native/batch_plan_input_composition.json"])
    need(composition["source_sha256"] == sha(current[PROGRAM]) and
         composition["derivation_history"] == [
             {"parent": OLD_COMMIT, "composition": decode(ours["native/batch_plan_input_composition.json"])},
             {"parent": INCOMING_COMMIT, "composition": decode(incoming["native/batch_plan_input_composition.json"])}],
         "original derivation receipts were changed or misattributed")
    return {"schema": "hepta.runtime.batch-input-source-union-admission.v1",
            "source_count": len(files), "profile_sha256": profile_sha256,
            "relation_sha256": relation_sha256, "full_forward_and_inverse": True,
            "both_complete_parent_programs_reconstructed": True,
            "original_profile_physical_mismatches_preserved": sorted(OLD_PREDECESSOR_ORIGINS),
            "native_executed": False, "whole_runtime_replaced": False}
