#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose the retained operator cwd predicate with the current catalog owner.

The current catalog digest and every other current validator byte are retained.
The sole policy change is the complete original observation author's f98 splice.
This source relation establishes neither native nor installed qualification.
"""
from pathlib import Path
import argparse
import ast
import hashlib
import json
import stat

P = "authoring/public_process_v1/"
AUTHOR = P + "author_observation_config_validation.py"
OLD = "native/config_validation_span_native_jobs_current_catalog.hepta"
CURRENT = "native/config_validation_span_native_jobs_current_catalog_v2.hepta"
CURRENT_PROOF = "native/config_validation_span_native_jobs_current_catalog_v2_composition.json"
RETAINED = P + "staged/public_process_config_validation_operator_cwd_v1.hepta"
RETAINED_PROOF = P + "staged/public_process_config_validation_operator_cwd_v1_composition.json"
OUTPUT = "public_observation_config_validation"
RUST = "src/mcp/runtime/config.rs"
PINS = {
    AUTHOR: "b871a360eb6178244d8cfbf96fa318fa6ff52d90df031d16e5016bac8a381494",
    OLD: "08045c488f788dfbed7bd9daeac4635e17921066d6f346d051f96eb46c500631",
    CURRENT: "c34bd3b098321c8b3382352bb0e1e5c6bd29ffc598b97b04b51b1afce0520c81",
    CURRENT_PROOF: "a6a1da740d51f0bcbfd1775125c8a6a47a07d189c4ab2ccd2beb0d45ae685b66",
    RUST: "229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc",
}


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def derive(runtime):
    root = Path(runtime).resolve(strict=True)
    captures = {}
    for name in (*PINS, RETAINED, RETAINED_PROOF):
        path = root / name
        before = path.lstat()
        require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
                and stat.S_IMODE(before.st_mode) == 0o644, "ordinary validator input required")
        raw = path.read_bytes()
        after = path.lstat()
        require(all(getattr(before, field) == getattr(after, field) for field in
                    ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")),
                "validator input changed while reading: " + name)
        require(name not in PINS or pin(raw)["sha256"] == PINS[name], "complete validator input differs: " + name)
        captures[name] = raw
    # Read only the original literal splice and Rust predicate; do not import
    # the original author or replace its implementation with a fresh one.
    literals = {}
    for node in ast.parse(captures[AUTHOR]).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in {"OLD", "NEW", "RUST_CONDITION"}:
                    literals[target.id] = ast.literal_eval(node.value).encode()
    require(set(literals) == {"OLD", "NEW", "RUST_CONDITION"}, "original policy literals differ")
    before, after = literals["OLD"], literals["NEW"]
    require(captures[RUST].count(literals["RUST_CONDITION"]) == 1, "actual Rust operator predicate differs")
    original, current, retained = (captures[name] for name in (OLD, CURRENT, RETAINED))
    retained_proof = json.loads(captures[RETAINED_PROOF])
    require(retained_proof["source"] == pin(retained)
            and retained_proof["complete_original_bytes"] == pin(original)
            and retained_proof["whole_original_program_inverse_exact"] is True,
            "complete retained operator composition differs")
    require(original.count(before) == current.count(before) == 1
            and original.replace(before, after, 1) == retained,
            "original operator transformation differs")
    combined = current.replace(before, after, 1)
    require(combined.count(after) == 1 and combined.replace(after, before, 1) == current,
            "complete current validator inverse differs")
    catalog = json.loads(captures[CURRENT_PROOF])
    changes = catalog["catalog_constant_changes"]
    require(catalog["source"] == pin(current) and len(changes) == 9
            and catalog["changed_functions"] == ["f57"]
            and catalog["whole_prior_program_inverse_exact"] is True,
            "current catalog digest relation differs")
    replay_old, replay_operator = original, retained
    for change in changes:
        old, new = (change[key].encode() for key in ("old_line", "new_line"))
        require(change["function"] == "f57" and old != new
                and replay_old.count(old) == replay_operator.count(old) == 1,
                "current catalog digest splice differs")
        replay_old = replay_old.replace(old, new, 1)
        replay_operator = replay_operator.replace(old, new, 1)
    require(replay_old == current and replay_operator == combined,
            "catalog and operator composition paths do not commute")
    inverse = combined
    for change in reversed(changes):
        old, new = (change[key].encode() for key in ("old_line", "new_line"))
        require(inverse.count(new) == 1, "catalog inverse is ambiguous")
        inverse = inverse.replace(new, old, 1)
    require(inverse == retained, "complete original observation validator inverse differs")
    require(all((root / name).read_bytes() == raw for name, raw in captures.items()),
            "validator source changed before final readback")
    proof = {
        "schema": "hepta.runtime.public-observation-current-config.v1",
        "source": pin(combined), "current_base": pin(current), "retained_operator": pin(retained),
        "source_inputs": {name: pin(raw) for name, raw in captures.items()},
        "operator_change": {"before": before.decode(), "after": after.decode(), "function": "f98"},
        "catalog_constant_changes": changes,
        "whole_current_validator_inverse_exact": True,
        "whole_original_observation_validator_inverse_exact": True,
        "catalog_and_operator_composition_commute": True,
        "current_catalog_digest_retained": True,
        "original_four_sandbox_rejections_and_absolute_cwd_validation_retained": True,
        "native_executed": False, "public_route_qualified": False, "whole_runtime_qualified": False,
    }
    return combined, proof


def _main_capture_regular(root, name, expected_mode=None):
    import os
    import stat
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts,
            "ordinary relative source path required")
    path = root / relative
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode),
            "ordinary source file required: " + str(name))
    require(expected_mode is None or stat.S_IMODE(before.st_mode) == expected_mode,
            "ordinary main source mode differs: " + str(name))
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    stamp = tuple(getattr(before, key) for key in fields)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        opened = os.fstat(descriptor)
        require(stat.S_ISREG(opened.st_mode)
                and stamp == tuple(getattr(opened, key) for key in fields),
                "main source changed before descriptor capture: " + str(name))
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
                and stamp == tuple(getattr(after, key) for key in fields)
                and stamp == tuple(getattr(selected, key) for key in fields),
                "main source changed while read: " + str(name))
    finally:
        os.close(descriptor)
    return raw, stat.S_IMODE(before.st_mode)


regular = _main_capture_regular


def _main_config_reader(source):
    import types
    import hashlib
    source = Path(source).resolve(strict=True)
    def regular(base, name):
        return _main_capture_regular(base, name, expected_mode=0o644)
    def pin(raw):
        return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
    relation_path = "authoring/main_runtime_composition/rust_inputs.json"
    if not (source / relation_path).exists():
        return None
    relation_raw, relation_mode = regular(source, relation_path)
    require(pin(relation_raw) == {'bytes': 25882, 'sha256': 'f80e364b55c39bb115eeb21654c96e867525413d23499d605118e1b886316ee9', 'git_blob': '7f8fe502e237ef936180f30a07e6b369fed2491a'} and relation_mode == 0o644,
            "complete fixed main Rust source relation differs")
    name = "authoring/main_runtime_composition/read_relation.py"
    raw, mode = regular(source, name)
    require(pin(raw) == {'bytes': 10182, 'git_blob': 'bb9928160cc4abf3ef69d84d4520415000e62ee6', 'sha256': '2496666eb92281cf502605debbb9164df8a247c9fa3487a396e0a9a2991e79af'} and mode == 0o644,
            "complete fixed main Rust reader differs")
    owner = types.ModuleType("main_runtime_rust_relation")
    owner.__file__ = str(source / name)
    exec(compile(raw, owner.__file__, "exec", dont_inherit=True), owner.__dict__)
    return owner


_main_previous_derive = derive


def derive(runtime):
    owner = _main_config_reader(runtime)
    return (_main_previous_derive(runtime) if owner is None else owner.configuration(
        runtime, {'bytes': 25882, 'sha256': 'f80e364b55c39bb115eeb21654c96e867525413d23499d605118e1b886316ee9', 'git_blob': '7f8fe502e237ef936180f30a07e6b369fed2491a'}, _main_previous_derive, PINS,
        RETAINED, RETAINED_PROOF, AUTHOR, RUST))


def verify_selected(runtime):
    root = Path(runtime)
    raw, proof = derive(root)
    require((root / ("native/" + OUTPUT + ".hepta")).read_bytes() == raw,
            "selected observation validator differs")
    require((root / ("native/" + OUTPUT + "_composition.json")).read_bytes() == encoded(proof),
            "selected observation validator composition differs")
    return raw, proof


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw, proof = derive(args.runtime)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / (OUTPUT + ".hepta")).write_bytes(raw)
    (args.output / (OUTPUT + "_composition.json")).write_bytes(encoded(proof))
    print(json.dumps({"source": pin(raw), "composition": pin(encoded(proof)), "native_executed": False}, sort_keys=True))
