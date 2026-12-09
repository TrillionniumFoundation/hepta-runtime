#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Extend the exact accepted-spawn owner with an original post-fork wait proof."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import types

PRIOR = dict(bytes=16640, sha256="54f32b98b35f53a0c460ef3dd54df2e0b5d84aae49e1b0e42e69d281b2799728")
SUPPORT = "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
IMPORT = "1b4d6de0115336311904226c2ed77f8579aaa1bb5515fa904050d42988a8d912"
CHANGES = [
    ("    if length(s)!=143104 or read64(s,0)!=REQUEST:\n", "    if length(s)!=143264 or read64(s,0)!=REQUEST:\n"),
    ("    copy_range(w,s,128,0,143104)\n", "    copy_range(w,s,128,0,143264)\n"),
    ("    put(w,48,143104)\n", "    put(w,48,143264)\n"),
    ("get(w,48)!=143104", "get(w,48)!=143264"),
    ("    i=0\n    while i<143104:\n", "    i=0\n    while i<143264:\n"),
    ("    put(o,224,143104)\n", "    put(o,224,143264)\n"),
    ("    if read64(s,m+184)!=0 or read64(s,e+376)==0:\n",
     "    if read64(s,c+24)!=1 or read64(s,57536)!=0 or read64(s,e+376)==0:\n"
     "        i=143104\n        while i<143264:\n            if byte(s,i)!=0:\n                return 0\n            i=i+1\n"
     "    if read64(s,m+184)!=0 or read64(s,e+376)==0:\n"),
    ("        if read64(s,e+376)!=0:\n            return accepted_spawn_failure_proof(s)\n",
     "        if read64(s,e+376)!=0:\n            if read64(s,c+24)==1:\n                return postfork_spawn_failure_proof(s)\n"
     "            return accepted_spawn_failure_proof(s)\n"),
]


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def relation(folder):
    original = (folder / "spawn_error_custody.pseudo").read_bytes()
    assert pin(original) == PRIOR
    actual = (folder / "postfork_custody.pseudo").read_bytes()
    text = original.decode()
    records = []
    for before, after in CHANGES:
        assert before != after and text.count(before) == 1 and after not in text, before
        text = text.replace(before, after, 1)
        records.append(dict(before=before, after=after, count=1))
    assert actual.decode().startswith(text + "\ndef postfork_spawn_failure_proof(")
    extra = actual.decode()[len(text):]
    nodes = ast.parse(extra).body
    assert len(nodes) == 1 and isinstance(nodes[0], ast.FunctionDef)
    assert nodes[0].name == "postfork_spawn_failure_proof"
    inverse = text
    for before, after in reversed(CHANGES):
        assert inverse.count(after) == 1
        inverse = inverse.replace(after, before, 1)
    assert inverse.encode() == original
    old = next(n for n in ast.parse(original).body if isinstance(n, ast.FunctionDef)
               and n.name == "accepted_spawn_failure_proof")
    kept = next(n for n in ast.parse(actual).body if isinstance(n, ast.FunctionDef)
                and n.name == "accepted_spawn_failure_proof")
    assert ast.dump(old, include_attributes=False) == ast.dump(kept, include_attributes=False)
    return actual, dict(original=PRIOR, changes=records, helper=pin(extra.encode()),
                       derived=pin(actual), complete_prior_inverse_exact=True,
                       original_pre_fork_proof_body_unchanged=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    folder = root / "authoring/ssh_master_lifecycle"
    args.output = args.output.absolute()
    args.output.mkdir(parents=True, exist_ok=False)
    source = (root / "native/ssh_capture_future.hepta").read_bytes()
    assert pin(source)["sha256"] == IMPORT
    support_raw = (root / "authoring/public_publication_v1/source_support.py").read_bytes()
    assert pin(support_raw)["sha256"] == SUPPORT
    support = types.ModuleType("postfork_source_support")
    exec(compile(support_raw, "source_support.py", "exec", dont_inherit=True), support.__dict__)
    pseudo, source_relation = relation(folder)
    constants = dict(SHORT=0xFFFFFFFE, INVALID=0xFFFFFFFF, MAXIMUM=0xFFFFFFFFFFFFFFFF,
                     WAIT=0xFFFFFFDF)
    magic = dict(REQUEST="HRCUQ001", RESULT="HRCUR001", STATE="HRCU0001", ROOT_NATIVE="HSRA0001",
                 ROOT_TRANSFERRED="HRACT001", ROOT_STATE="HSMR0001", ROOT_RESULT="HSMRR001",
                 PARENT_RESULT="HSMOR001", SPAWN_RESULT="HSMPS001", SPAWN_ACCEPTANCE="HSPFA001",
                 MASTER_ACK="HSMOA001", MASTER_EFFECT="HSMOE001", POSTFORK_WAIT="HSPFW001")
    constants.update({key: int.from_bytes(value.encode(), "little") for key, value in magic.items()})
    raw, aliases, proof = support.compile_new(support.tools(args.hepta), source,
        dict(read64="f4", get="f5", put="f6"), pseudo.decode(), constants, "runtime_postfork_spawn_custody")
    proof.update(schema="hepta.runtime.postfork-spawn-custody-author.v1", aliases=aliases,
        constants=constants, author=pin(Path(__file__).read_bytes()), pseudo=pin(pseudo),
        source_relation=source_relation, source_support=pin(support_raw), input_bytes=143264,
        workspace_bytes=147456, output_bytes=256, accepted_parent_witness_bytes=384,
        actual_postfork_wait_witness_bytes=160, complete_original_child_record_bytes=96,
        original_pre_fork_and_live_child_domains_preserved=True,
        original_pid_wait_return_and_complete_child_bound=True,
        no_signal_or_reap_policy_added=True, runtime_python_required=False, runtime_c_required=False,
        runtime_rust_required=False, actual_native_qualified=False,
        post_fork_exec_failure_qualified=False, public_hub_integrated=False, production_activated=False)
    (args.output / "postfork_custody.hepta").write_bytes(raw)
    (args.output / "postfork_custody_composition.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")}), flush=True)


if __name__ == "__main__":
    os.umask(0o022)
    main()
