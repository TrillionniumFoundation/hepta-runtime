#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author complete Profile load/full/checked/boundary composition."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE = Path(__file__).resolve().parent
PINS = {
    "authoring/public_publication_v1/source_support.py": "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/host_processes_config_native_jobs.hepta": "e6f2f6bbb8cc9a53b0033798430c95543fdbc97fd4fc04265db722dfb387c14f",
    "native/host_processes_config_native_jobs_composition.json": "28341febce0a59614064674385ff8a1fd7016dce0e98f2a438258677839ec2c1",
    "src/mcp/runtime/ssh_observation_profile.rs": "5ed536fbbc748b4f76095fb17614a053d25070bdd6f32ea728e03cad851f7b82",
    "src/mcp/runtime/ssh_observation_validation.rs": "a03afdff594755032acf748f8f0cff433086969865fcfc72ac8d1e06abc31c55",
    "authoring/public_process_v1/pool_profile_policy.pseudo": "e06dfc93f19006e714ffc6dea67c9419889d4ed8863e32c26081d12d45e55826",
}
ERRORS = (
    "observation profile must explicitly authorize bounded cached authentication",
    "observation profile requires its direct current SSH agent",
    "observation policy or credential profile changed",
)
LAYOUT = dict(ACTION=256, SHADOW=384, SOURCE=512, RECORDS=270336,
    PATHS=274432, POLICY_OUT=602112, CURRENT=606208, SPEC=1048576,
    CONFIG_RAW=3145728, RESOLUTIONS=4194304, TEMP=12582912,
    ERROR=30408704, INPUT=33554432, HOSTS=37748736,
    PARENT_STAMP=271296, POLICY_DIGEST=271376)
PHASES = ("P_FILE_PATH", "P_SPEC_PATH", "P_CONFIG", "P_CURRENT_POLICY",
    "P_FILE", "P_SPEC", "P_ENV_LOAD", "P_ENV_VERIFY", "P_RES_LOAD",
    "P_RES_VERIFY_LOAD", "P_RES_VERIFY", "P_HOSTS", "P_DIRECTORY_LOAD",
    "P_DIRECTORY_VERIFY", "P_DIGEST_LOAD", "P_DIGEST_VERIFY", "P_CURRENT",
    "P_ERRNO", "P_TERMINAL")

def writer(name, message):
    raw = message.encode()
    lines = [f"def {name}(o:mutbuf,at:u64) -> u64:"]
    cursor = 0
    while cursor + 8 <= len(raw):
        lines.append(f"    put(o,at+{cursor},{int.from_bytes(raw[cursor:cursor+8], 'little')})")
        cursor += 8
    lines.extend(f"    store(o,at+{i},{raw[i]})" for i in range(cursor, len(raw)))
    lines.append(f"    return {len(raw)}")
    return "\n".join(lines)

def literals():
    out = [writer("literal_ssh", "/usr/bin/ssh")]
    dispatch = ["def error_text(o:mutbuf,at:u64,code:u64) -> u64:"]
    for i, message in enumerate(ERRORS, 1):
        out.append(writer("profile_error_" + str(i), message))
        dispatch.extend((f"    if code=={i}:", f"        return profile_error_{i}(o,at)"))
    out.append("\n".join((*dispatch, "    return 0")))
    raw = b"hepta-observation-ssh-pool/v1"
    equal = ["def schema_equal(s:readbuf,at:u64,n:u64) -> u64:",
        f"    if n!={len(raw)}:", "        return 0"]
    for i, value in enumerate(raw):
        equal.extend((f"    if byte(s,at+{i})!={value}:", "        return 0"))
    out.append("\n".join((*equal, "    return 1")))
    return "\n\n".join(out)

def derive(runtime, hepta):
    inputs = {name: (runtime / name).read_bytes() for name in PINS}
    assert all(hashlib.sha256(value).hexdigest() == PINS[name] for name, value in inputs.items())
    original_profile = inputs["src/mcp/runtime/ssh_observation_profile.rs"]
    for value in (*ERRORS, "/usr/bin/ssh", "hepta-observation-ssh-pool/v1"):
        assert value.encode() in original_profile
    path = runtime / "authoring/public_publication_v1/source_support.py"
    support = ModuleType("pool_capability_source_support")
    support.__file__ = str(path)
    exec(compile(inputs[path.relative_to(runtime).as_posix()], str(path), "exec", dont_inherit=True), support.__dict__)
    policy = inputs["authoring/public_process_v1/pool_profile_policy.pseudo"].decode()
    selected = []
    for name in ("valid_hex", "hex_digit"):
        nodes = [n for n in ast.parse(policy).body if isinstance(n, ast.FunctionDef) and n.name == name]
        assert len(nodes) == 1
        selected.append(ast.get_source_segment(policy, nodes[0]))
    imported = "\n\n".join(selected) + "\n"
    baseline = inputs["native/host_processes_config_native_jobs.hepta"]
    composition = json.loads(inputs["native/host_processes_config_native_jobs_composition.json"])
    assert composition["source"] == support.identity(baseline)
    roots = {name: composition["names"][name] for name in ("valid_utf8", "put")}
    roots["load"] = composition["names"]["read64"]
    constants = dict(LAYOUT, INVALID=0xffffffff, SHORT=0xfffffffe,
        CALL=0xfffffff0, GROW=0xffffffd0, MAXIMUM=(1 << 64)-1,
        NEGATIVE_ERRNO=(1 << 64)-4095, MAX_OUTPUT=4294901760,
        V_FILE=1, V_RESOLUTION=2, V_NEXT=3, V_FINISH=4)
    constants.update({name: i for i, name in enumerate(PHASES, 1)})
    constants.update({name: support.WORD(value) for name, value in dict(
        REQUEST="HPOPCQ01", RESPONSE="HPOPCP01", STATE="HPOPCS01",
        EFFECT="HPOPCX01", ACK="HPOPCA01", GROW_MAGIC="HGRWS002",
        POLICY_REQUEST="HPOPP001", POLICY_RESPONSE="HPOPR001",
        FILE_REQUEST="HPOFQ001", FILE_RESPONSE="HPOFR001",
        RES_REQUEST="HPOSQ001", RES_RESPONSE="HPOSR001",
        SPEC_REQUEST="HPOSJQ01", SPEC_RESPONSE="HPOSJP01",
        ENV_RESPONSE="HPOENV01", HOST_RESPONSE="HPOCPR01",
        DIRECTORY_REQUEST="HPODQ001", DIRECTORY_RESPONSE="HPODR001",
        CONFIG_RESPONSE="HRCFGM01", ERRNO_REQUEST="HMDERQ01", ERRNO_RESPONSE="HMDERR01").items()})
    path = HERE / "pool_profile_capability.pseudo"
    pseudo = path.read_bytes()
    raw, aliases, proof = support.compile_new(support.tools(hepta), baseline, roots,
        pseudo.decode() + "\n\n" + imported + "\n" + literals(), constants,
        "runtime_public_process_pool_profile_capability_v1")
    assert path.read_bytes() == pseudo
    assert all((runtime / name).read_bytes() == value for name, value in inputs.items())
    proof.update(schema="hepta.runtime.pool-profile-capability-author.v1", aliases=aliases,
        author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(pseudo),
        original_references=PINS, complete_original_hex_predicate= support.identity(imported.encode()),
        layout=LAYOUT, phases=dict(enumerate(PHASES, 1)),
        original_profile_methods=["load", "verify_files", "verify_files_checked", "verify_boundaries", "verify_policy"],
        original_call_order_preserved=True, per_verification_private_workspace=True,
        initial_environment_capability=True, installed_config_operations=[3, 16],
        full_profile_behavior_qualified=False, agent_lookup_qualified=False,
        retained_worker_lifecycle_qualified=False, public_pool_qualified=False)
    return raw, support.ENCODE(proof)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    raw, proof = derive(a.runtime.resolve(strict=True), a.hepta.resolve(strict=True))
    a.output.mkdir(parents=True, exist_ok=False)
    (a.output / "public_process_pool_profile_capability_v1.hepta").write_bytes(raw)
    (a.output / "public_process_pool_profile_capability_v1_composition.json").write_bytes(proof)

if __name__ == "__main__":
    main()
