#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain actual accepted pre-fork failure custody without inventing a child."""
import argparse,ast,hashlib,json,os,types
from pathlib import Path
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
PRIOR=dict(bytes=13202,sha256="51233237f2923b7bf99e1685118452d0836503164d5bceacf7bb57c0a46bb606")
SUPPORT="2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
IMPORT="1b4d6de0115336311904226c2ed77f8579aaa1bb5515fa904050d42988a8d912"
CHANGES=[{"before":"    if length(s)!=142720 or read64(s,0)!=REQUEST:\n","after":"    if length(s)!=143104 or read64(s,0)!=REQUEST:\n","count":1},{"before":"    copy_range(w,s,128,0,142720)\n","after":"    copy_range(w,s,128,0,143104)\n","count":1},{"before":"    put(w,48,142720)\n","after":"    put(w,48,143104)\n","count":1},{"before":"get(w,48)!=142720","after":"get(w,48)!=143104","count":1},{"before":"    i=0\n    while i<142720:\n","after":"    i=0\n    while i<143104:\n","count":1},{"before":"    put(o,224,142720)\n","after":"    put(o,224,143104)\n","count":1},{"before":"    if read64(s,57536)==0:\n        return prequeue_unspawned_proof(s)\n","after":"    if read64(s,m+184)!=0 or read64(s,e+376)==0:\n        i=142720\n        while i<143104:\n            if byte(s,i)!=0:\n                return 0\n            i=i+1\n    if read64(s,57536)==0:\n        if read64(s,e+376)!=0:\n            return accepted_spawn_failure_proof(s)\n        return prequeue_unspawned_proof(s)\n","count":1}]
def relation(folder):
    original=(folder/"prequeue_custody.pseudo").read_bytes();assert pin(original)==PRIOR
    actual=(folder/"spawn_error_custody.pseudo").read_bytes();text=original.decode()
    for row in CHANGES:
        assert text.count(row["before"])==row["count"]==1 and row["after"] not in text
        text=text.replace(row["before"],row["after"],1)
    assert actual.decode().startswith(text+"\ndef accepted_spawn_failure_proof(")
    extra=actual.decode()[len(text):];tree=ast.parse(extra)
    assert len(tree.body)==1 and isinstance(tree.body[0],ast.FunctionDef) and tree.body[0].name=="accepted_spawn_failure_proof"
    inverse=text
    for row in reversed(CHANGES):
        assert inverse.count(row["after"])==row["count"]==1
        inverse=inverse.replace(row["after"],row["before"],1)
    assert inverse.encode()==original
    return actual,dict(original=PRIOR,changes=CHANGES,helper=pin(extra.encode()),derived=pin(actual),complete_prior_inverse_exact=True)
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for n in ("runtime","hepta","output"):parser.add_argument("--"+n,type=Path,required=True)
    a=parser.parse_args();root=a.runtime.resolve(strict=True);folder=root/"authoring/ssh_master_lifecycle"
    a.output=a.output.absolute();a.output.mkdir(parents=True,exist_ok=False)
    source=(root/"native/ssh_capture_future.hepta").read_bytes();assert pin(source)["sha256"]==IMPORT
    support_raw=(root/"authoring/public_publication_v1/source_support.py").read_bytes();assert pin(support_raw)["sha256"]==SUPPORT
    support=types.ModuleType("accepted_spawn_error_source_support");exec(compile(support_raw,"source_support.py","exec",dont_inherit=True),support.__dict__)
    pseudo,source_relation=relation(folder)
    constants=dict(SHORT=0xFFFFFFFE,INVALID=0xFFFFFFFF,MAXIMUM=0xFFFFFFFFFFFFFFFF,WAIT=0xFFFFFFDF)
    magic=dict(REQUEST="HRCUQ001",RESULT="HRCUR001",STATE="HRCU0001",ROOT_NATIVE="HSRA0001",ROOT_TRANSFERRED="HRACT001",
        ROOT_STATE="HSMR0001",ROOT_RESULT="HSMRR001",PARENT_RESULT="HSMOR001",SPAWN_RESULT="HSMPS001",
        SPAWN_ACCEPTANCE="HSPFA001",MASTER_ACK="HSMOA001",MASTER_EFFECT="HSMOE001")
    constants.update({k:int.from_bytes(v.encode(),"little") for k,v in magic.items()})
    raw,aliases,proof=support.compile_new(support.tools(a.hepta),source,dict(read64="f4",get="f5",put="f6"),
        pseudo.decode(),constants,"runtime_accepted_spawn_error_custody")
    proof.update(schema="hepta.runtime.accepted-spawn-error-custody-author.v1",aliases=aliases,constants=constants,
        author=pin(Path(__file__).read_bytes()),pseudo=pin(pseudo),source_relation=source_relation,source_support=pin(support_raw),
        input_bytes=143104,workspace_bytes=147456,output_bytes=256,complete_actual_parent_ack_bytes=192,
        accepted_continuation_witness_bytes=384,old_root_work_result_cleanup_attempt_unchanged=True,
        all_prior_postspawn_and_unadmitted_cancellation_proof_domains_preserved=True,
        no_new_child_or_receipt_fabricated=True,failed_exec_after_fork_not_qualified=True,
        runtime_python_required=False,runtime_c_required=False,runtime_rust_required=False,
        actual_native_qualified=False,public_hub_integrated=False,production_activated=False)
    (a.output/"spawn_error_custody.hepta").write_bytes(raw)
    (a.output/"spawn_error_custody_composition.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":
    os.umask(0o022);main()
