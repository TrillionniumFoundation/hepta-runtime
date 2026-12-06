#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the complete Core verify_files/verify_profile_for continuation."""
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE=Path(__file__).resolve().parent
PINS={
    "authoring/public_publication_v1/source_support.py":"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/extract_body_adapter.hepta":"eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964",
    "native/extract_body_adapter_composition.json":"15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b",
    "src/mcp/runtime/ssh_observation_pool.rs":"6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a",
    "src/mcp/runtime/ssh_observation_profile.rs":"5ed536fbbc748b4f76095fb17614a053d25070bdd6f32ea728e03cad851f7b82",
    "src/mcp/runtime/ssh_observation_validation.rs":"a03afdff594755032acf748f8f0cff433086969865fcfc72ac8d1e06abc31c55",
    "src/mcp/runtime/ssh_observation_activity.rs":"1c3b835852bdff2917d60fdf91ed7273a56dbc20b854d5272586f1e7f45f3adf",
    "authoring/public_process_v1/pool_validation.pseudo":"b262cf4963e5373d56429135a534ba823ade670b4ba07605edde75d9f15b46a6",
}
ERRORS=("observation profile check stopped","observation SSH credential identity changed","observation agent already bound")

def errors():
    result=[]
    dispatch=["def error_text(o:mutbuf,at:u64,code:u64) -> u64:"]
    for i,text in enumerate(ERRORS,1):
        raw=text.encode();lines=[f"def core_error_{i}(o:mutbuf,at:u64) -> u64:"]
        at=0
        while at+8<=len(raw):
            lines.append(f"    put(o,at+{at},{int.from_bytes(raw[at:at+8],'little')})");at+=8
        lines.extend(f"    store(o,at+{j},{raw[j]})" for j in range(at,len(raw)))
        lines.append(f"    return {len(raw)}")
        result.append("\n".join(lines));dispatch.extend((f"    if code=={i}:",f"        return core_error_{i}(o,at)"))
    result.append("\n".join((*dispatch,"    return 0")))
    return "\n\n".join(result)

def derive(runtime,hepta):
    inputs={name:(runtime/name).read_bytes() for name in PINS}
    assert all(hashlib.sha256(raw).hexdigest()==PINS[name] for name,raw in inputs.items())
    pool=inputs["src/mcp/runtime/ssh_observation_pool.rs"]
    for text in ERRORS:assert text.encode() in pool
    assert b"ProfileCheckScope::Request => !error.is::<profile::AgentLookupDeadline>()" in pool
    assert b"self.profile.verify_boundaries(&|| ticket.check_current())?;" in pool
    path=runtime/"authoring/public_publication_v1/source_support.py"
    support=ModuleType("pool_core_author_support");support.__file__=str(path)
    exec(compile(inputs[path.relative_to(runtime).as_posix()],str(path),"exec",dont_inherit=True),support.__dict__)
    baseline=inputs["native/extract_body_adapter.hepta"]
    composition=json.loads(inputs["native/extract_body_adapter_composition.json"])
    assert composition["source"]==support.identity(baseline)
    roots={name:composition["aliases"][name] for name in ("load","get","put")}
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,CALL=0xfffffff0,WAIT=0xffffffdf,GROW=0xffffffd0,
        MAXIMUM=(1<<64)-1,WORK_BYTES=4259840,MAX_CHILD=2097152,MAX_DIAGNOSTIC=2096896,
        ACTION=256,SHADOW=384,SOURCE=512,AGENT_REQUEST=8192,IDENTITY=12736,BOUND=12544,
        DIAGNOSTIC=32768,CHILD=2129920)
    for name,word in dict(REQUEST="HPCVQ001",RESPONSE="HPCVR001",STATE="HPCVS001",EFFECT="HPCVX001",ACK="HPCVA001",
        GROW_MAGIC="HGRWS002",PROFILE_RESPONSE="HPOPCP01",ROOT_RESPONSE="HPORR001",
        VALIDATION_RESPONSE="HPOVR001",AGENT_REQUEST_MAGIC="HPOASQ01",AGENT_RESPONSE="HPOASR01").items():constants[name]=support.WORD(word)
    phases=("P_LOAD_FILES","P_ROOT","P_AGENT_CLOCK","P_SELECT","P_STOP_FIRST","P_STOP_LAST","P_AGENT","P_AGENT_RETIRE",
        "P_BIND","P_READ_BOUND","P_AGENT_BUDGET","P_VALIDATION_BUDGET","P_SUBMIT_VALIDATION","P_POLL_VALIDATION","P_FINISH_VALIDATION","P_FREEZE","P_WAIT_AGENT","P_WAIT_VALIDATION","P_TERMINAL")
    constants.update({name:i for i,name in enumerate(phases,1)})
    pseudo=(HERE/"pool_core_verification.pseudo").read_bytes()
    raw,aliases,proof=support.compile_new(support.tools(hepta),baseline,roots,pseudo.decode()+"\n\n"+errors(),constants,
        "runtime_public_process_pool_core_verification_v1")
    assert (HERE/"pool_core_verification.pseudo").read_bytes()==pseudo
    assert all((runtime/name).read_bytes()==value for name,value in inputs.items())
    proof.update(schema="hepta.runtime.pool-core-verification-author.v1",aliases=aliases,author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo),original_references=PINS,work_bytes=constants["WORK_BYTES"],
        validation_hia_unchanged=True,worker_then_owner_full_then_boundary=True,two_complete_validation_rounds=True,
        same_absolute_deadline=True,agent_lookup_deadline_request_exception=True,private_select_start_capability_required=True,private_select_budget_capability_required=True,
        tokio_select_source_sha256="a1f6cb8d20a378653f2dda59d7137567b07896d76051c19e471812aab86e5229",
        shared_engine_query_lease_required=True,public_pool_qualified=False,core_behavior_qualified=False)
    return raw,support.ENCODE(proof)

if __name__=="__main__":
    import argparse
    p=argparse.ArgumentParser()
    for name in ("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();raw,proof=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True))
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/"public_process_pool_core_verification_v1.hepta").write_bytes(raw)
    (a.output/"public_process_pool_core_verification_v1_composition.json").write_bytes(proof)
