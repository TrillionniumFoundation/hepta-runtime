#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the complete original PrivateRoot lifecycle as a HIA continuation."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE=Path(__file__).resolve().parent
PREFIX="public_process_pool_private_root_v1"
PINS={
 "authoring/public_publication_v1/source_support.py":"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
 "native/extract_body_adapter.hepta":"eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964",
 "native/extract_body_adapter_composition.json":"15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b",
 "src/mcp/runtime/ssh_observation_pool.rs":"6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a",
 "src/mcp/runtime/ssh_observation_profile.rs":"5ed536fbbc748b4f76095fb17614a053d25070bdd6f32ea728e03cad851f7b82",
 "authoring/public_process_v1/pool_profile_policy.pseudo":"e06dfc93f19006e714ffc6dea67c9419889d4ed8863e32c26081d12d45e55826",
}
TEXTS=(
 "observation socket entropy unavailable",
 "observation socket path is too long for OpenSSH temporary publication",
 "observation private socket root changed",
 "observation private root identity unavailable at ",
 "; reconciliation required",
 "observation private root stamp unavailable; reconciliation required",
 "observation private root not empty; reconciliation required",
 "hp-o-",
)

def literals():
    dispatch=["def literal(o:mutbuf,at:u64,code:u64) -> u64:"]
    functions=[]
    for index,text in enumerate(TEXTS,1):
        raw=text.encode();lines=[f"def literal_{index}(o:mutbuf,at:u64) -> u64:"]
        at=0
        while at+8<=len(raw):
            lines.append(f"    put(o,at+{at},{int.from_bytes(raw[at:at+8],'little')})");at+=8
        lines.extend(f"    store(o,at+{i},{raw[i]})" for i in range(at,len(raw)))
        lines.append(f"    return {len(raw)}");functions.append("\n".join(lines))
        dispatch.extend((f"    if code=={index}:",f"        return literal_{index}(o,at)"))
    dispatch.append("    return 0")
    return "\n\n".join((*functions,"\n".join(dispatch)))

def derive(runtime,hepta):
    inputs={name:(runtime/name).read_bytes() for name in PINS}
    assert all(hashlib.sha256(raw).hexdigest()==PINS[name] for name,raw in inputs.items())
    for text in TEXTS:
        assert text.encode() in inputs["src/mcp/runtime/ssh_observation_pool.rs"]
    sp="authoring/public_publication_v1/source_support.py"
    support=ModuleType("pool_private_root_author_support");support.__file__=str(runtime/sp)
    exec(compile(inputs[sp],support.__file__,"exec",dont_inherit=True),support.__dict__)
    baseline=inputs["native/extract_body_adapter.hepta"]
    composition=json.loads(inputs["native/extract_body_adapter_composition.json"])
    assert composition["source"]==support.identity(baseline)
    roots={name:composition["aliases"][name] for name in ("load","get","put")}
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,CALL=0xfffffff0,GROW=0xffffffd0,
        MAXIMUM=(1<<64)-1,NEGATIVE_ERRNO=(1<<64)-4095,INTERRUPTED=(1<<64)-4,
        ACTION=256,SHADOW=384,SOURCE=65536,PARENT=1024,NAME=6144,PATH=8192,PART=12288,
        PARENT_STAMP=20480,IDENTITY=20560,TEMP_STAMP=20640,RANDOM=20800,
        POLICY_IN=24576,POLICY_OUT=32768,CONTEXT=40960)
    for name,word in dict(REQUEST="HPORQ001",RESPONSE="HPORR001",STATE="HPORS001",EFFECT="HPORX001",ACK="HPORA001",
        PROFILE_RESPONSE="HPOPCP01",DIRECTORY_REQUEST="HPODQ001",DIRECTORY_RESPONSE="HPODR001",
        ENTROPY_RESPONSE="HPERNR01",METADATA_RESPONSE="PJRSMR01",POLICY_REQUEST="HPOPP001",
        POLICY_RESPONSE="HPOPR001",ERRNO_REQUEST="HMDERQ01",ERRNO_RESPONSE="HMDERR01",GROW_MAGIC="HGRWS002").items():
        constants[name]=support.WORD(word)
    phases=("P_PROFILE","P_PATH_POLICY","P_OPEN_ROOT","P_OPENAT","P_OPEN_CLOSE",
        "P_ENTROPY","P_PID","P_MKDIR","P_CREATE_STAT","P_VERIFY_STAT","P_VERIFY_UID","P_VERIFY_PATH",
        "P_VERIFY_PARENT_UID","P_VERIFY_PARENT","P_SUCCESS_PARENT_CLOSE","P_DROP_UID","P_DROP_PATH",
        "P_DROP_STAT","P_DROP_PARENT_UID","P_DROP_PARENT","P_DROP_REMOVE","P_DROP_CLOSE",
        "P_ERRNO","P_CLEAN_CURRENT","P_CLEAN_PENDING","P_CLEAN_ROOT","P_CLEAN_PARENT","P_SHUTDOWN_REMOVE","P_TERMINAL")
    constants.update({name:i for i,name in enumerate(phases,1)})
    pseudo=(HERE/"pool_private_root.pseudo").read_bytes()
    raw,aliases,proof=support.compile_new(support.tools(hepta),baseline,roots,pseudo.decode()+"\n\n"+literals(),constants,
        "runtime_public_process_pool_private_root_v1")
    assert all((runtime/name).read_bytes()==value for name,value in inputs.items())
    assert (HERE/"pool_private_root.pseudo").read_bytes()==pseudo
    proof.update(schema="hepta.runtime.pool-private-root-author.v1",aliases=aliases,
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo),original_references=PINS,
        request_header_bytes=64,response_header_bytes=224,action_offset=256,action_bytes=128,
        dynamic_error_and_child_buffers=True,profile_is_actual_private_borrow=True,
        original_unpinned_created_path_is_retained_for_reconciliation=True,
        original_drop_short_circuit_path_then_fd_then_parent=True,
        original_drop_never_removes_nonempty_or_unproven_directory=True,
        same_process_entropy_and_metadata_anchors_required=True,
        private_root_behavior_qualified=False,public_pool_qualified=False,whole_runtime_qualified=False)
    return raw,support.ENCODE(proof),pseudo

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();raw,proof,pseudo=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True))
    a.output.mkdir(parents=True,exist_ok=False)
    for suffix,data in ((".hepta",raw),("_composition.json",proof),(".pseudo",pseudo)):
        (a.output/(PREFIX+suffix)).write_bytes(data)
    print(json.dumps(dict(status="PASS",source=dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()))))

if __name__=="__main__":main()
