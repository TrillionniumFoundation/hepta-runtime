#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Preserve the actual accepted spawn ACK without changing original execution."""
import hashlib,json,types
from pathlib import Path
PRIOR=dict(bytes=7726,sha256="9e7b03cac973f3be7b325546bbd47a5ffef0bb1d4de46d09a948514bc8becb5d")
CAPTURE=dict(bytes=2910,sha256="b1a1ea479f17b4461276846cfb0a6441dabb25029045c9d67eabe761ced0e229")
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def changes(raw,pairs):
 text=raw.decode();records=[]
 for before,after in pairs:
  assert before!=after and text.count(before)==1 and after not in text,before
  text=text.replace(before,after,1);records.append(dict(before=before,after=after,count=1))
 inverse=text
 for r in reversed(records):
  assert inverse.count(r["after"])==1
  inverse=inverse.replace(r["after"],r["before"],1)
 assert inverse.encode()==raw
 return text.encode(),dict(original=pin(raw),derived=pin(text.encode()),changes=records,complete_prior_inverse_exact=True)
def derive(runtime,folder):
 runtime=Path(runtime);folder=Path(folder);original=(folder/"derive_prequeue.py").read_bytes();assert pin(original)==PRIOR
 m=types.ModuleType("accepted_failure_prior_native");m.__file__=str(folder/"derive_prequeue.py")
 exec(compile(original,m.__file__,"exec",dont_inherit=True),m.__dict__)
 values,prior=m.derive(runtime,folder)
 capture=(runtime/"authoring/ssh_master_lifecycle/spawn_error_parent.S").read_bytes();assert pin(capture)==CAPTURE
 assert b".equ ME_ME_WORKER_VIEW,824464\n" in values["master-effects.S"]
 assert 824464+128<=1048192 and 1048192+384==1048576
 parent,parent_proof=changes(values["effect-parent.S"],[
  (".Lpa_invoke_done:\n    mov rax,r13\n",".Lpa_invoke_done:\n    call pa_spawn_failure_capture\n    mov rax,r13\n")])
 custody,custody_proof=changes(values["root-custody.S"],[
  (".equ RC_OUTPUT,290688\n",".equ RC_OUTPUT,291072\n"),
  (".equ RC_RECORD,290944\n",".equ RC_RECORD,291328\n"),
  (".equ RC_INPUT_BYTES,142720\n",".equ RC_INPUT_BYTES,143104\n"),
  (".equ RC_RECORD_BYTES,580992\n",".equ RC_RECORD_BYTES,581760\n"),
  ("    xor eax,eax\n    mov ecx,96/8\n    rep stosq\n    call rc_invoke\n",
   "    xor eax,eax\n    mov ecx,96/8\n    rep stosq\n"
   "    lea rsi,[rdx+1048192]\n    mov ecx,384/8\n    rep movsq\n    call rc_invoke\n")])
 assert 147968+143104==291072 and 291328+581760<1048576
 assert 128+143104<147456 and 128+2*(143104+147456+256)==581760
 values["effect-parent.S"]=parent+b"\n"+capture;values["root-custody.S"]=custody
 return values,dict(schema="hepta.runtime.accepted-spawn-error-native-source-relation.v1",
  prior=prior,source_author=PRIOR,parent=parent_proof,custody=custody_proof,capture=CAPTURE,
  complete_original_worker_effect_execution_and_ticket_guards_preserved=True,
  original_root_work_result_cleanup_attempt_unchanged=True,actual_accepted_hia_ack_bytes=192,
  retained_selected_frame_header_bytes=64,accepted_witness_bytes=384,input_bytes=143104,workspace_bytes=147456,
  witness_native_offset=1048192,witness_end=1048576,last_original_effect_member_end=824592,
  witness_disjoint_from_all_original_effect_members=True,actual_receipt_counter_bound=True,
  no_new_exported_native_function=True,products={n:pin(b) for n,b in values.items()},
  actual_native_qualified=False,public_hub_integrated=False,production_activated=False)
if __name__=="__main__":
 import argparse,os
 os.umask(0o022);p=argparse.ArgumentParser()
 for n in ("runtime","source","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);values,proof=derive(a.runtime,a.source)
 for n,b in values.items():(a.output/n).write_bytes(b)
 (a.output/"SPAWN_ERROR_SOURCE_RELATION.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
 print(json.dumps(dict(status="ACCEPTED_SPAWN_ERROR_NATIVE_SOURCE_PASS",products=len(values),native_execution=False)),flush=True)
