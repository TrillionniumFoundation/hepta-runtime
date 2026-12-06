#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the actual ring 0.17.14 / getrandom 0.2.17 Linux fallback owner."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE=Path(__file__).resolve().parent
PREFIX="public_process_pool_entropy_v1"
RUNTIME_PINS={
    "authoring/public_publication_v1/source_support.py":"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/extract_body_adapter.hepta":"eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964",
    "native/extract_body_adapter_composition.json":"15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b",
    "src/mcp/runtime/ssh_observation_pool.rs":"6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a",
}
DEPENDENCY_PINS={
    "ring/src/rand.rs":"fb8708fe62706fe7f7c7aad5f7df9f65ca19def5fabac9616375e9f1e532f4b8",
    "getrandom/src/lib.rs":"50dbe3913bc42b354bfedd773b54540d569215cc4615140f549fd6be7266f24d",
    "getrandom/src/linux_android_with_fallback.rs":"620577d889d92916aeed62ac0e4f711725fddb7e7bb331f02474160104354e8e",
    "getrandom/src/use_file.rs":"9a743fbf324120cfb4fd23c925f6b756edb3898f269654bc50dc5a73d6329266",
    "getrandom/src/util_libc.rs":"39fddfc06948dbd65c4dc696f71d32cf158c5ca91632afa78cbc4c22e0192502",
    "getrandom/src/lazy.rs":"21764d7cffe5177a331ec37758cc550c6e3be8c5f6fdfb7606053dafbe6a994b",
    "getrandom/src/error.rs":"ab5b82ddb8304e8ad75d905d7dc5ba8deec92096930e81e87d7a28f3da382dee",
    "getrandom/Cargo.toml":"032d84ffe843860402ec2339ae4179be20fd6f432109e595a3fa83be54893ec7",
}

def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def derive(runtime,hepta,ring,getrandom):
    inputs={str(runtime/name):(runtime/name).read_bytes() for name in RUNTIME_PINS}
    assert all(pin(inputs[str(runtime/name)])["sha256"]==sha for name,sha in RUNTIME_PINS.items())
    dependencies={}
    for name,sha in DEPENDENCY_PINS.items():
        base,relative=name.split("/",1)
        path=({"ring":ring,"getrandom":getrandom}[base])/relative
        raw=path.read_bytes();assert pin(raw)["sha256"]==sha,name
        dependencies[name]=pin(raw);inputs[str(path)]=raw
    sp="authoring/public_publication_v1/source_support.py"
    support=ModuleType("pool_entropy_author_support");support.__file__=str(runtime/sp)
    exec(compile(inputs[str(runtime/sp)],support.__file__,"exec",dont_inherit=True),support.__dict__)
    baseline=inputs[str(runtime/"native/extract_body_adapter.hepta")]
    composition=json.loads(inputs[str(runtime/"native/extract_body_adapter_composition.json")])
    assert composition["source"]==support.identity(baseline)
    roots={name:composition["aliases"][name] for name in ("load","get","put")}
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,CALL=0xfffffff0,
        MAXIMUM=(1<<64)-1,NEGATIVE=1<<63,ERRNO_NOT_POSITIVE=(1<<31)+1,UNEXPECTED=(1<<31)+2,
        ACTION=256,SHADOW=384,SOURCE=1024,DATA=8192,WORK_BYTES=12288)
    for name,text in dict(REQUEST="HPERNQ01",RESPONSE="HPERNR01",STATE="HPERNS01",EFFECT="HPERNX01",ACK="HPERNA01").items():
        constants[name]=support.WORD(text)
    phases=("P_HAS","P_PROBE","P_HAS_STORE","P_FD","P_FD_LOCKED","P_LOCK",
        "P_RANDOM_OPEN","P_URANDOM_OPEN","P_POLL","P_RANDOM_CLOSE","P_FD_STORE","P_UNLOCK","P_FILL","P_TERMINAL")
    constants.update({name:i for i,name in enumerate(phases,1)})
    pseudo=(HERE/"pool_entropy.pseudo").read_bytes()
    raw,aliases,proof=support.compile_new(support.tools(hepta),baseline,roots,pseudo.decode(),constants,
        "runtime_public_process_pool_entropy_v1")
    assert all(Path(name).read_bytes()==value for name,value in inputs.items())
    assert (HERE/"pool_entropy.pseudo").read_bytes()==pseudo
    proof.update(schema="hepta.runtime.pool-entropy-author.v1",aliases=aliases,
        author=pin(Path(__file__).read_bytes()),pseudo=pin(pseudo),original_references=RUNTIME_PINS,
        dependency_references=dependencies,target="x86_64-unknown-linux-gnu",
        required_ring_features=["alloc","default","dev_urandom_fallback"],required_getrandom_features=[],
        request_header_bytes=64,response_header_bytes=64,work_bytes=12288,maximum_bytes=4096,
        action_offset=256,action_bytes=128,shared_process_entropy_anchor_required=True,
        relaxed_load_and_store_are_separate_actions=True,original_fallback_descriptor_never_closed=True,
        actual_entropy_syscalls_qualified=False,private_root_qualified=False,public_pool_qualified=False)
    return raw,support.ENCODE(proof),pseudo

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","ring","getrandom","output"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    raw,proof,pseudo=derive(*(getattr(a,n).resolve(strict=True) for n in ("runtime","hepta","ring","getrandom")))
    a.output.mkdir(parents=True,exist_ok=False)
    for suffix,data in ((".hepta",raw),("_composition.json",proof),(".pseudo",pseudo)):
        (a.output/(PREFIX+suffix)).write_bytes(data)
    print(json.dumps(dict(status="PASS",source=pin(raw),composition=pin(proof))))

if __name__=="__main__":main()
