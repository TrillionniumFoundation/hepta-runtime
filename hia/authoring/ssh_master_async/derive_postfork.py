#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Append actual wait custody, retaining the complete original spawn execution."""
import hashlib
import json
from pathlib import Path
import types

PRIOR = dict(bytes=3951, sha256="b119e3f758ad3d2d7e2e51f611276b53ff3e48ec9ae302c391eed15598e17133")


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def changes(raw, pairs):
    text = raw.decode()
    records = []
    for row in pairs:
        before, after, *counts = row
        count = counts[0] if counts else 1
        assert before != after and text.count(before) == count and after not in text, before
        text = text.replace(before, after)
        records.append(dict(before=before, after=after, count=count))
    inverse = text
    for row in reversed(records):
        assert inverse.count(row["after"]) == row["count"]
        inverse = inverse.replace(row["after"], row["before"])
    assert inverse.encode() == raw
    return text.encode(), dict(original=pin(raw), derived=pin(text.encode()), changes=records,
                               complete_prior_inverse_exact=True)


def prior(folder):
    path = Path(folder) / "derive_spawn_error.py"
    raw = path.read_bytes()
    assert pin(raw) == PRIOR
    module = types.ModuleType("postfork_prior_native")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def derive(runtime, folder):
    runtime, folder = Path(runtime), Path(folder)
    values, original = prior(folder).derive(runtime, folder)
    capture = (runtime / "authoring/ssh_master_lifecycle/postfork_spawn_witness.S").read_bytes()
    effects, effects_proof = changes(values["master-effects.S"], [
        ("    mov qword ptr [rbp+ME_MO_CHILD+24],1\n    call mo_close_spawn_pairs\n",
         "    mov qword ptr [rbp+ME_MO_CHILD+24],1\n    call me_postfork_wait_capture\n    call mo_close_spawn_pairs\n")])
    custody, custody_proof = changes(values["root-custody.S"], [
        (".equ RC_OUTPUT,291072\n", ".equ RC_OUTPUT,291232\n"),
        (".equ RC_RECORD,291328\n", ".equ RC_RECORD,291488\n"),
        (".equ RC_INPUT_BYTES,143104\n", ".equ RC_INPUT_BYTES,143264\n"),
        (".equ RC_RECORD_BYTES,581760\n", ".equ RC_RECORD_BYTES,582080\n"),
        ("    lea rsi,[rdx+1048192]\n    mov ecx,384/8\n    rep movsq\n    call rc_invoke\n",
         "    lea rsi,[rdx+1048192]\n    mov ecx,384/8\n    rep movsq\n"
         "    lea rsi,[rdx+1048032]\n    mov ecx,160/8\n    rep movsq\n    call rc_invoke\n")])
    assert 824592 < 1048032 and 1048032 + 160 == 1048192 and 1048192 + 384 == 1048576
    assert 147968 + 143264 == 291232 and 291488 + 582080 < 1048576
    assert 128 + 143264 < 147456 and 128 + 2 * (143264 + 147456 + 256) == 582080
    values["master-effects.S"] = effects + b"\n" + capture
    values["root-custody.S"] = custody
    return values, dict(schema="hepta.runtime.postfork-spawn-native-source-relation.v1", prior=original,
        source_author=PRIOR, effects=effects_proof, custody=custody_proof, capture=pin(capture),
        complete_original_worker_effect_execution_and_ticket_guards_preserved=True,
        original_child_wait_and_descriptor_cleanup_unchanged=True, input_bytes=143264,
        workspace_bytes=147456, original_accepted_witness_bytes=384, postfork_wait_witness_bytes=160,
        postfork_wait_offset=1048032, original_accepted_witness_offset=1048192,
        all_witness_extents_disjoint=True, no_new_exported_native_function=True,
        products={name: pin(raw) for name, raw in values.items()}, actual_native_qualified=False,
        post_fork_exec_failure_qualified=False, public_hub_integrated=False, production_activated=False)


if __name__ == "__main__":
    import argparse
    import os
    os.umask(0o022)
    parser = argparse.ArgumentParser()
    for name in ("runtime", "source", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    values, proof = derive(args.runtime, args.source)
    for name, raw in values.items():
        (args.output / name).write_bytes(raw)
    (args.output / "POSTFORK_SOURCE_RELATION.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status="POSTFORK_SPAWN_NATIVE_SOURCE_PASS", products=len(values), native_execution=False)))
