#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author original descriptor-checked private directory and socket identities."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType
HERE=Path(__file__).resolve().parent
PINS={
 "authoring/public_publication_v1/source_support.py":"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
 "native/extract_body_adapter.hepta":"eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964",
 "native/extract_body_adapter_composition.json":"15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b",
 "src/mcp/runtime/ssh_observation_profile.rs":"5ed536fbbc748b4f76095fb17614a053d25070bdd6f32ea728e03cad851f7b82",
 "authoring/public_process_v1/pool_profile_policy.pseudo":"e06dfc93f19006e714ffc6dea67c9419889d4ed8863e32c26081d12d45e55826",
}
ERRORS=("observation socket has no parent","observation socket name missing","observation socket parent changed")
def errors():
    lines=["def error_text(o:mutbuf,at:u64,code:u64) -> u64:"]
    functions=[]
    for i,message in enumerate(ERRORS,1):
        data=message.encode(); body=[f"def literal_error_{i}(o:mutbuf,at:u64) -> u64:"]
        at=0
        while at+8<=len(data):
            body.append(f"    put(o,at+{at},{int.from_bytes(data[at:at+8],'little')})");at+=8
        body.extend(f"    store(o,at+{j},{data[j]})" for j in range(at,len(data)))
        body.append(f"    return {len(data)}"); functions.append("\n".join(body))
        lines.extend((f"    if code=={i}:",f"        return literal_error_{i}(o,at)"))
    return "\n\n".join((*functions,"\n".join((*lines,"    return 0"))))
def derive(runtime,hepta):
    inputs={name:(runtime/name).read_bytes() for name in PINS}
    assert all(hashlib.sha256(value).hexdigest()==PINS[name] for name,value in inputs.items())
    for message in ERRORS:
        assert message.encode() in inputs["src/mcp/runtime/ssh_observation_profile.rs"]
    sp="authoring/public_publication_v1/source_support.py"
    support=ModuleType("pool_directory_author_support");support.__file__=str(runtime/sp)
    exec(compile(inputs[sp],support.__file__,"exec",dont_inherit=True),support.__dict__)
    baseline=inputs["native/extract_body_adapter.hepta"]
    composition=json.loads(inputs["native/extract_body_adapter_composition.json"])
    assert composition["source"]==support.identity(baseline)
    roots={name:composition["aliases"][name] for name in ("load","get","put")}
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,CALL=0xfffffff0,GROW=0xffffffd0,
        MAXIMUM=(1<<64)-1,NO_FD=(1<<64)-1,NEGATIVE_ERRNO=(1<<64)-4095,INTERRUPTED=(1<<64)-4,
        ACTION=256,SHADOW=384,SOURCE=512,PARENT=8192,NAME=12288,PART=16384,
        STAMP=20480,PARENT_STAMP=20560,TEMP_STAMP=20640,POLICY_IN=24576,POLICY_OUT=32768,ERROR=36864)
    for name,value in dict(REQUEST="HPODQ001",RESPONSE="HPODR001",STATE="HPODS001",EFFECT="HPODX001",ACK="HPODA001",
        GROW_MAGIC="HGRWS002",POLICY_REQUEST="HPOPP001",POLICY_RESPONSE="HPOPR001",ERRNO_REQUEST="HMDERQ01",ERRNO_RESPONSE="HMDERR01").items():
        constants[name]=support.WORD(value)
    phases=("P_PATH","P_ROOT","P_OPENAT","P_PARENT_CLOSE","P_STAT","P_DIRECTORY","P_DIRECTORY_CLOSE",
        "P_SOCKET","P_SOCKET_POLICY","P_ERRNO","P_CLEAN_CURRENT","P_CLEAN_PENDING","P_CLEAN_RETAINED","P_TERMINAL")
    constants.update({name:i for i,name in enumerate(phases,1)})
    path=HERE/"pool_profile_directory.pseudo";pseudo=path.read_bytes()
    raw,aliases,proof=support.compile_new(support.tools(hepta),baseline,roots,pseudo.decode()+"\n\n"+errors(),constants,
        "runtime_public_process_pool_profile_directory_v1")
    assert path.read_bytes()==pseudo and all((runtime/name).read_bytes()==data for name,data in inputs.items())
    proof.update(schema="hepta.runtime.pool-profile-directory-author.v1",aliases=aliases,
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo),original_references=PINS,
        action_offset=256,action_bytes=128,work_bytes=65536,complete_source_retained=True,
        shared_metadata_anchor_for_file_metadata=True,original_raw_fstatat_for_socket=True,
        public_pool_qualified=False,full_profile_qualified=False)
    return raw,support.ENCODE(proof)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();raw,proof=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True))
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/"public_process_pool_profile_directory_v1.hepta").write_bytes(raw)
    (a.output/"public_process_pool_profile_directory_v1_composition.json").write_bytes(proof)
if __name__=="__main__":main()
