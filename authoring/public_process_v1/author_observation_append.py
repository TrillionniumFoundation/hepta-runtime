#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Connect frozen observation events to the retained HIA audit continuation."""

import argparse
import ast
import json
from pathlib import Path
from types import ModuleType


HERE = Path(__file__).resolve().parent
PROFILE = "authoring/public_audit_await/PROFILE.json"
INTENT_PROFILE = "authoring/jobs_audit_intent/PROFILE.json"
OWNER = "native/jobs_audit_inode_append.hepta"
COMPOSITION = "native/jobs_audit_inode_append_composition.json"
APPEND = "authoring/jobs_audit_event/append.pseudo"
UPLOAD = "runtime_support/binary_upload/authoring/root/source/runtime-upload-audit-draft/native-v1/append/delta.pseudo"
SUPPORT = "authoring/public_publication_v1/source_support.py"
PROFILE_SHA256 = "8160614fe4c61f7e06af7d23a6fe948d1aeb07f08574156e940a1b2e49ad1a0a"
INTENT_PROFILE_SHA256 = "3301415a79c1a0c7048f2c496521b5700cf745b70c1b456e021e694426e0d1d8"


def functions(text):
    return {node.name: ast.get_source_segment(text, node) for node in ast.parse(text).body}


def one(text, before, after):
    if text.count(before) != 1:
        raise ValueError("original append source anchor differs: " + before)
    return text.replace(before, after)


def main():
    command = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        command.add_argument("--" + name, type=Path, required=True)
    command.add_argument("--audit-intent", type=Path, required=True,
                         help="output of the original jobs_audit_intent/author_outer.py")
    args = command.parse_args()
    inputs = {name: (args.runtime / name).read_bytes()
              for name in (PROFILE, INTENT_PROFILE, OWNER, COMPOSITION, APPEND, UPLOAD, SUPPORT)}
    support = ModuleType("process_observation_append_support")
    exec(compile(inputs[SUPPORT], str(args.runtime / SUPPORT), "exec"), support.__dict__)
    support.require(support.SHA(inputs[PROFILE]) == PROFILE_SHA256, "await profile differs")
    profile = json.loads(inputs[PROFILE])
    for path in (OWNER, COMPOSITION, APPEND, SUPPORT):
        support.require(support.identity(inputs[path]) == profile["sources"][path], "append identity differs: " + path)
    composition = json.loads(inputs[COMPOSITION])
    constants = {**composition["constants"], "ACTION": 256, "STAT": 384, "STAMP": 1024,
                 "TEMP_STAMP": 1440, "TOKEN": 1536, "FROZEN_REQUEST": support.WORD("HPOAQ001")}
    api = support.tools(args.hepta)
    support.require(support.SHA(inputs[INTENT_PROFILE]) == INTENT_PROFILE_SHA256, "intent profile differs")
    intent = json.loads(inputs[INTENT_PROFILE])["outer_close"]
    path = args.audit_intent / OWNER
    pump = args.audit_intent / "asm/jobs_audit_pump.S"
    retained, mechanical = path.read_bytes(), pump.read_bytes()
    support.require(support.identity(retained) == intent["installed_candidate"], "exact intent owner differs")
    support.require(support.identity(mechanical) == intent["mechanical_sources"]["asm/jobs_audit_pump.S"]["after"],
                    "exact intent pump differs")
    module = api[3](retained).as_dict()["module"]
    aliases = composition["names"]
    support.require(support.SHA(inputs[UPLOAD]) == "0867f13f1cb6f59130336479b47df49bcba5716cf7b2fbc2333dc844c1e2694e",
                    "admitted upload append policy differs")
    original = functions(inputs[APPEND].decode())
    original.update(functions(inputs[UPLOAD].decode()))
    policy = (HERE / "observation_append.pseudo").read_bytes()
    entry = one(original["append_entry"], "append_admitted(s)", "request_admitted(s)")
    entry = one(entry, "result = append_step(s,o,w,phase)", "result = prepared_step(s,o,w,phase)")
    continuation = one(original["begin_step"], "append_admitted(s)", "request_admitted(s)")
    continuation = one(continuation, """        copy_range(w,w,path_region(w,7),path_region(w,1),read64(w,80)+1)
        put(w,624,read64(w,80))
        return effect(w,10,2,path_region(w,7),read64(w,624),511,0,0)""",
                       "        return open_prepared(w)")
    continuation = one(continuation, "        return effect(w,22,6,0,0,0,0,0)\n    if phase==22:", """        if read64(s,0)==FROZEN_REQUEST:
            return effect(w,25,23,read64(w,184),6,0,0,0)
        return effect(w,22,6,0,0,0,0,0)
    if phase==25:
        if io_error(w)!=0:
            return fail(w,0,io_error(w))
        return effect(w,26,5,read64(w,184),STAT,0,0,0)
    if phase==26:
        return locked_metadata(w)
    if phase==22:""")
    reserve = one(original["begin_request"], """    host=read64(s,24)
    subject=read64(s,32)
    payload=FIXED_BYTES-5+read64(s,40)+20+escape_size(s,64+n,host)+escape_size(s,64+n+host,subject)""",
                  """    frozen=read64(s,0)==FROZEN_REQUEST
    payload=read64(s,24)
    if frozen==False:
        host=read64(s,24)
        subject=read64(s,32)
        payload=FIXED_BYTES-5+read64(s,40)+20+escape_size(s,64+n,host)+escape_size(s,64+n+host,subject)""")
    reserve = one(reserve, "    return effect(w,1,1,TIME,16,0,0,0)",
                  """    if frozen:
        copy_range(w,s,read64(w,120),64+n,payload)
        put(w,112,payload)
        return open_prepared(w)
    return effect(w,1,1,TIME,16,0,0,0)""")
    changed = ("append_entry", "begin_step", "begin_request")
    added = tuple(functions(policy.decode()))
    delta = "\n\n".join((entry, continuation, reserve, policy.decode()))
    raw, names, proof = support.compile_delta(api, retained, aliases, delta, constants, module)
    support.require(set(proof["generated_functions"]) == {names[name] for name in (*changed, *added)},
                    "append delta affected unexpected functions")
    restored, _, _ = support.compile_delta(api, raw, names,
                                           "\n\n".join(original[name] for name in changed),
                                           constants, module)
    restored = api[3](restored).as_dict()
    restored["functions"] = [item for item in restored["functions"]
                             if item["name"] not in {names[name] for name in added}]
    inverse, _ = support.checked_program(api, restored)
    support.require(inverse == retained, "frozen request inverse differs from the whole retained intent owner")
    support.require(all((args.runtime / name).read_bytes() == raw
                        for name, raw in inputs.items()), "original append source changed")
    support.require(path.read_bytes() == retained and pump.read_bytes() == mechanical,
                    "projected intent source changed")
    proof.update(schema="hepta.runtime.public-process.observation-append-author.v1",
                 aliases=names, author=support.identity(Path(__file__).read_bytes()),
                 pseudo=support.identity(policy),
                 retained_intent_source=support.identity(retained), retained_intent_inverse_exact=True,
                 retained_intent_pump=support.identity(mechanical),
                 original_references={name: support.identity(raw) for name, raw in inputs.items()},
                 public_route_qualified=False)
    args.output.mkdir(parents=True, exist_ok=False)
    prefix = args.output / "public_process_observation_append_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name + "_composition.json").write_bytes(support.ENCODE(proof))


if __name__ == "__main__":
    main()
