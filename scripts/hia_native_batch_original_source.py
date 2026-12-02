"""Construct an explicit original-reference view of the complete current Batch input closure.

The seven HIA owners, corpus, original methods, limits, and evidence readers are
copied without changes. Only the whole Rust reference file is projected to its
original fixed version; the original Rust slices are identical in both files.
This module does not execute or qualify the Runtime.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys

RELATION = "native/batch_plan_input_original_source_relation_v1.json"
RELATION_SHA256 = "85177dcbef782503698baa2cb81f1a5c4457c074be266f8362f17c2684576353"
REFERENCE = "native/historical_batch_input_original/server.rs"
REFERENCE_SHA256 = "ea43d13d2e870188abc33afca771eb3f5ecacdf982a56467c7b7c2fa0fa81d0d"
SERVER = "src/mcp/server.rs"
PROFILE = "native/batch_plan_input_sources.json"
PROFILE_SHA256 = "07a6eb1e815b39a4c8942d6096cb2a3ea51a5c17cea8e501f5222014d62847fa"
UNION_READER = "scripts/hia_native_batch_input_source_union.py"
UNION_READER_SHA256 = "0851cd7f11ecac2a54b3683934067d689efab6ff8b6a70ecb2b1db617aab5e31"
UNION_RELATION_SHA256 = "98258d58ed060471513e689ffb088b12f506d5aaf62ce5c7d16ff9281b312c16"
IDENTITY_FIELDS = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
                   "st_size", "st_mtime_ns", "st_ctime_ns")


def need(condition, message):
    if not condition:
        raise ValueError("Batch original source relation: " + message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            need(key not in value, "duplicate JSON field")
            value[key] = item
        return value
    def nonfinite(value):
        raise ValueError("Batch original source relation: nonfinite JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)


def relative(name):
    need(type(name) is str and name, "invalid relative source name")
    path = PurePosixPath(name)
    need(not path.is_absolute() and ".." not in path.parts and
         path.as_posix() == name, "source name escaped its root")
    return path


def full_identity(value):
    return {name: getattr(value, name) for name in IDENTITY_FIELDS}


def regular(path):
    path = Path(path).absolute()
    need(path.resolve(strict=True) == path, "redirected source path")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
         "source must be an ordinary single-link file")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(descriptor)
        need(full_identity(opened) == full_identity(before), "source changed at open")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read()
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    need(full_identity(before) == full_identity(after) == full_identity(path.lstat())
         and len(raw) == before.st_size, "source changed during complete read")
    mode = "100755" if stat.S_IMODE(before.st_mode) == 0o755 else "100644"
    need(stat.S_IMODE(before.st_mode) in (0o644, 0o755), "noncanonical source mode")
    pin = {"bytes": len(raw), "sha256": digest(raw), "mode": mode,
           "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
    return raw, pin, full_identity(before)


def read_pinned(root, name, expected):
    relative(name)
    raw, pin, identity = regular(root / name)
    need(pin == expected, "complete source identity changed: " + name)
    return raw, identity


def directories(root, names):
    root = Path(root).absolute()
    paths = {root}
    for name in names:
        relative(name)
        path = (root / name).parent
        while path != root:
            need(path.is_relative_to(root), "directory chain escaped its root")
            paths.add(path)
            path = path.parent
    result = {}
    for path in sorted(paths):
        need(path.resolve(strict=True) == path, "redirected input directory")
        before = path.lstat()
        need(stat.S_ISDIR(before.st_mode), "input parent is not a directory")
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            need(full_identity(os.fstat(descriptor)) == full_identity(before) ==
                 full_identity(path.lstat()), "input directory changed during admission")
        finally:
            os.close(descriptor)
        name = "." if path == root else path.relative_to(root).as_posix()
        result[name] = full_identity(before)
    return result


def terminal_current(root, relation, identities, admitted_directories):
    for name, expected in relation["current_sources"].items():
        _, observed = read_pinned(root, name, expected)
        need(observed == identities[name], "source identity changed after complete admission: " + name)
    for name in (RELATION, REFERENCE):
        _, _, observed = regular(root / name)
        need(observed == identities[name], "authority input changed after complete admission")
    need(directories(root, identities) == admitted_directories,
         "input directory chain changed after complete admission")


def module(path, name, verified_bytes):
    need(type(verified_bytes) is bytes, "module requires admitted complete bytes")
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    exec(compile(verified_bytes, str(path), "exec"), value.__dict__)
    return value


def sections(raw):
    start = raw.index(b'#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]\n'
                      b'#[serde(rename_all = "snake_case")]\npub enum BatchEditOperationType')
    end = raw.index(b'#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]\n'
                    b'pub struct ExtractLinesParams', start)
    schema_start = raw.index(b"fn line_endpoint_schema(")
    schema_end = raw.index(b"\n}\n", schema_start) + 3
    return {"line_endpoint_schema": raw[schema_start:schema_end],
            "batch_types_and_deserializer": raw[start:end]}


def verify_current(root):
    root = Path(root).absolute()
    need(root.resolve(strict=True) == root and root.is_dir(), "redirected source root")
    relation_raw, _, relation_identity = regular(root / RELATION)
    need(digest(relation_raw) == RELATION_SHA256, "fixed complete relation changed")
    relation = decode(relation_raw)
    need(set(relation) == {"schema", "origin", "current_sources", "reference_source",
                          "server_edits", "oracle_files", "scope"}, "relation fields changed")
    need(relation["schema"] == "hepta.runtime.batch-input-original-source-relation.v1",
         "relation schema changed")
    need(relation["scope"] == {
        "native_executed": False, "fresh_original_comparison_complete": False,
        "public_route_replaced": False, "whole_runtime_replaced": False,
        "only_projected_source": SERVER}, "source relation claimed execution")
    rows = relation["current_sources"]
    need(type(rows) is dict and SERVER in rows and PROFILE in rows and UNION_READER in rows,
         "incomplete current source domain")
    admitted_directories = directories(root, set(rows) | {RELATION, REFERENCE})
    current, identities = {}, {RELATION: relation_identity}
    for name, expected in rows.items():
        current[name], identities[name] = read_pinned(root, name, expected)
    need(digest(current[PROFILE]) == PROFILE_SHA256 and
         digest(current[UNION_READER]) == UNION_READER_SHA256, "fixed source profile changed")
    union = module(root / UNION_READER, "_batch_original_source_union", current[UNION_READER])
    union_proof = union.verify(root, decode(current[PROFILE]),
                               profile_sha256=PROFILE_SHA256,
                               relation_sha256=UNION_RELATION_SHA256)
    need(relation["reference_source"]["path"] == REFERENCE, "reference asset changed")
    reference, identities[REFERENCE] = read_pinned(
        root, REFERENCE, relation["reference_source"]["identity"])
    need(len(reference) == 178908 and digest(reference) == REFERENCE_SHA256,
         "original complete Rust source changed")
    need(union.forward_inverse(reference, relation["server_edits"]) == current[SERVER],
         "complete reference-to-current forward or inverse relation changed")
    manifest_name = "tests/hia_native/batch_edit_params_oracle/source_manifest.json"
    manifest = decode(current[manifest_name])
    need(manifest["source"] == SERVER and manifest["source_bytes"] == len(reference) and
         manifest["source_sha256"] == digest(reference), "original whole-source pin changed")
    old_sections, now_sections = sections(reference), sections(current[SERVER])
    need(old_sections == now_sections, "original semantic source slices changed")
    for name, raw in old_sections.items():
        need({"bytes": len(raw), "sha256": digest(raw)} == manifest["sections"][name],
             "original complete slice pin changed")
    need(b"\n".join(old_sections.values()) ==
         current["tests/hia_native/batch_edit_params_oracle/src/original.rs"],
         "original extracted Rust code changed")
    plan = decode(current["tests/hia_native/batch_plan_input_oracle/source_manifest.json"])
    need(plan["typed_manifest"] == manifest and
         digest(current[plan["editable_source"]]) == plan["editable_source_sha256"],
         "original EditableContent source domain changed")
    here = "tests/hia_native/batch_plan_input_oracle/"
    need(sorted(name for name in rows if name.startswith(here)) == relation["oracle_files"],
         "complete original oracle file inventory changed")
    terminal_current(root, relation, identities, admitted_directories)
    return relation, current, reference, identities, union_proof, admitted_directories


def inventory(root):
    result = set()
    for path in root.rglob("*"):
        info = path.lstat()
        need(not path.is_symlink(), "source view contains a link")
        need(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode),
             "source view contains a special file")
        if stat.S_ISREG(info.st_mode):
            result.add(path.relative_to(root).as_posix())
    return result


def verify_view(root, view, *, before=None):
    relation, current, reference, identities, union_proof, source_directories = verify_current(root)
    view = Path(view).absolute()
    need(view.resolve(strict=True) == view and view.is_dir(), "redirected reference view")
    view_directories = directories(view, current)
    need(inventory(view) == set(current), "reference view file domain changed")
    view_identities = {}
    for name, raw in current.items():
        actual, observed, identity = regular(view / name)
        expected = reference if name == SERVER else raw
        need(actual == expected and observed["mode"] == relation["current_sources"][name]["mode"],
             "reference view is not the complete declared projection: " + name)
        view_identities[name] = identity
    if before is not None:
        need(before["source_identities"] == identities, "current input changed during execution")
        need(before["view_identities"] == view_identities, "reference view changed during execution")
        need(before["source_directories"] == source_directories, "source parent directory changed during execution")
        need(before["view_directories"] == view_directories, "view parent directory changed during execution")
    oracle = view / "tests/hia_native/batch_plan_input_oracle"
    verifier = module(oracle / "run.py", "_batch_original_unmodified_verifier",
                      current["tests/hia_native/batch_plan_input_oracle/run.py"])
    need(verifier.verify(view, oracle) ==
         decode(current["tests/hia_native/batch_plan_input_oracle/source_manifest.json"]),
         "unchanged original verifier refused the reference view")
    terminal_current(Path(root).absolute(), relation, identities, source_directories)
    need(inventory(view) == set(current), "reference view domain changed during verification")
    for name, identity in view_identities.items():
        _, _, terminal_identity = regular(view / name)
        need(terminal_identity == identity, "view input changed during original verification")
    need(directories(view, current) == view_directories, "view directory chain changed during verification")
    return {"schema": "hepta.runtime.batch-input-original-source-view.v2",
            "source_root": str(Path(root).absolute()), "view_root": str(view),
            "relation_sha256": RELATION_SHA256, "complete_source_count": len(current),
            "source_identities": identities, "view_identities": view_identities,
            "source_directories": source_directories, "view_directories": view_directories,
            "checked_modules_executed_from_verified_bytes": True,
            "source_sha256": {name: digest(raw) for name, raw in sorted(current.items())},
            "view_sha256": {name: digest(reference if name == SERVER else raw)
                            for name, raw in sorted(current.items())},
            "only_projected_source": SERVER, "full_forward_and_inverse": True,
            "original_semantic_slices_identical": True,
            "original_full_verifier_passed": True, "native_source_union": union_proof,
            "native_executed": False, "fresh_original_comparison_complete": False,
            "public_route_replaced": False, "whole_runtime_replaced": False}


def materialize(root, view):
    relation, current, reference, _, _, _ = verify_current(root)
    view = Path(view).absolute()
    need(not view.exists() and not view.is_symlink(), "reference view must be new")
    view.mkdir(parents=True, mode=0o700)
    for name, raw in current.items():
        target = view / name
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = reference if name == SERVER else raw
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(int(relation["current_sources"][name]["mode"], 8) & 0o777)
    return verify_view(root, view)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    parser = argparse.ArgumentParser()
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--view", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    proof = materialize(args.runtime, args.view)
    with args.report.open("xb") as stream:
        stream.write((json.dumps(proof, sort_keys=True, indent=2) + "\n").encode())
    print(json.dumps({"source_view": str(args.view), "source_files": proof["complete_source_count"],
                      "report_sha256": digest(args.report.read_bytes())}, sort_keys=True))
