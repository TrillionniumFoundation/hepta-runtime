#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Project the complete host map from the real installed op16 arena."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE = Path(__file__).resolve().parent
PINS = {
    "native/host_processes_config_native_jobs.hepta":
        "e6f2f6bbb8cc9a53b0033798430c95543fdbc97fd4fc04265db722dfb387c14f",
    "native/host_processes_config_native_jobs_composition.json":
        "28341febce0a59614064674385ff8a1fd7016dce0e98f2a438258677839ec2c1",
    "authoring/public_publication_v1/source_support.py":
        "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "authoring/public_process_v1/pool_profile_policy.pseudo":
        "e06dfc93f19006e714ffc6dea67c9419889d4ed8863e32c26081d12d45e55826",
    "src/mcp/runtime/ssh_observation_profile.rs":
        "5ed536fbbc748b4f76095fb17614a053d25070bdd6f32ea728e03cad851f7b82",
}


def derive(runtime, hepta):
    inputs = {name: (runtime / name).read_bytes() for name in PINS}
    for name, raw in inputs.items():
        assert hashlib.sha256(raw).hexdigest() == PINS[name], name
    name = "authoring/public_publication_v1/source_support.py"
    support = ModuleType("pool_hosts_source_support")
    support.__file__ = str(runtime / name)
    exec(compile(inputs[name], support.__file__, "exec", dont_inherit=True), support.__dict__)
    policy = inputs["authoring/public_process_v1/pool_profile_policy.pseudo"].decode()
    nodes = [n for n in ast.parse(policy).body if isinstance(n, ast.FunctionDef) and n.name == "valid_name"]
    assert len(nodes) == 1
    node = nodes[0]
    selected = "\n".join(policy.splitlines()[node.lineno - 1:node.end_lineno]) + "\n"
    assert {n.func.id for n in ast.walk(node) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)} == {"byte"}
    # The complete pre-existing predicate is copied as one AST source interval.
    # Its byte() primitive uses the same bounded HIA buffer-load semantics.
    helpers = """def byte(s:readbuf,at:u64) -> u64:
    start=choose(at<=length(s)-8,at,length(s)-8)
    return (load(s,start)>>((at-start)*8))&255
"""
    message = "observation profile requires literal SSH aliases"
    assert inputs["src/mcp/runtime/ssh_observation_profile.rs"].count(message.encode()) == 1
    raw_message = message.encode()
    lines = ["def literal_error(o:mutbuf) -> u32:",
             f"    if length(o)<{64 + len(raw_message)}:",
             f"        return growth(o,2,{64 + len(raw_message)})",
             f"    header(o,1,0,{len(raw_message)})"]
    at = 0
    while at + 8 <= len(raw_message):
        lines.append(f"    put(o,{64 + at},{int.from_bytes(raw_message[at:at+8], 'little')})")
        at += 8
    lines.extend(f"    store(o,{64 + i},{raw_message[i]})" for i in range(at, len(raw_message)))
    lines.append(f"    return {64 + len(raw_message)}")
    original = inputs["native/host_processes_config_native_jobs.hepta"]
    composition = json.loads(inputs["native/host_processes_config_native_jobs_composition.json"])
    assert composition["source"] == support.identity(original) and composition["config_operation"] == 16
    roots = {name: composition["names"][name] for name in
             ("admit_snapshot", "equal", "growth", "put", "schema_init", "valid_utf8")}
    roots["load"] = composition["names"]["read64"]
    constants = dict(INVALID=0xffffffff, SHORT=0xfffffffe, MAX_OUTPUT=4294901760)
    constants.update({name: support.WORD(value) for name, value in {
        "REQUEST": "HPOCPQ01", "RESPONSE": "HPOCPR01", "MESSAGE": "HRCFGM01", "IDENTITY": "HRCFGI01"}.items()})
    path = HERE / "pool_profile_hosts.pseudo"
    pseudo = path.read_bytes()
    authored = pseudo.decode() + "\n\n" + selected + "\n" + helpers + "\n" + "\n".join(lines)
    raw, aliases, proof = support.compile_new(support.tools(hepta), original, roots, authored,
        constants, "runtime_public_process_pool_profile_hosts_v1")
    assert path.read_bytes() == pseudo
    assert all((runtime / name).read_bytes() == data for name, data in inputs.items())
    proof.update(schema="hepta.runtime.pool-profile-hosts-author.v1", aliases=aliases,
        original_references={name: support.identity(data) for name, data in inputs.items()},
        author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(pseudo),
        original_valid_name_complete_source=support.identity(selected.encode()),
        config_operation=16, complete_original_arena_admission=True,
        all_hosts_in_original_btree_order=True, names_and_targets_unmodified=True,
        no_public_snapshot_input=True, installed_configuration_qualified=False,
        full_profile_qualified=False, public_pool_qualified=False)
    return raw, support.ENCODE(proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    raw, proof = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    stem = args.output / "public_process_pool_profile_hosts_v1"
    stem.with_suffix(".hepta").write_bytes(raw)
    stem.with_name(stem.name + "_composition.json").write_bytes(proof)


if __name__ == "__main__":
    main()
