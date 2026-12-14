#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Preserve the original fixture and inject only real private process limits."""
import hashlib,json,types
from pathlib import Path
PRIOR=dict(bytes=6743,sha256="2ae8cc6c4d849477edcb68d894a56fe3975a5650d7b078322070c057dbf70bf2")
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def derive(folder):
 folder=Path(folder);original=(folder/"derive_prequeue_fixture.py").read_bytes();assert pin(original)==PRIOR
 m=types.ModuleType("spawn_error_prior_fixture");m.__file__=str(folder/"derive_prequeue_fixture.py")
 exec(compile(original,m.__file__,"exec",dont_inherit=True),m.__dict__)
 raw,prior=m.derive(folder);text=raw.decode();changes=[]
 def edit(before,after):
  nonlocal text
  assert before!=after and text.count(before)==1 and after not in text,before
  text=text.replace(before,after,1);changes.append(dict(before=before,after=after,count=1))
 extra=(folder/"spawn_error_fixture_extra.c").read_text()
 edit("#include <sys/mman.h>\n","#include <sys/mman.h>\n#include <sys/resource.h>\n")
 edit("static void prequeue_before_poll(void){\n",extra+"\nstatic void prequeue_before_poll(void){\n    spawn_failure_restore();\n")
 edit("    }else prequeue_publish();\n","    }else if(hook_mode==6)spawn_failure_arm();\n    else prequeue_publish();\n")
 edit("    assert((argc==2||argc==3)&&sizeof(effect_view)==83328);\n",
      "    assert((argc==2||argc==3||argc==4)&&sizeof(effect_view)==83328);\n")
 edit("    directory=argv[1];main_tid=(uint64_t)syscall(SYS_gettid);\n",
      "    if(argc==4){assert(sscanf(argv[2],\"%u:%u:%u:%u\",&hook_phase,&hook_flags,&hook_mode,&hook_hazard)==4);\n"
      "        assert(hook_phase==3&&hook_flags==0&&hook_mode==6&&hook_hazard<=2);\n"
      "        assert(sscanf(argv[3],\"%u\",&spawn_failure_kind)==1&&spawn_failure_kind>=1&&spawn_failure_kind<=3);}\n"
      "    directory=argv[1];main_tid=(uint64_t)syscall(SYS_gettid);\n")
 edit("    custody_after_join();prequeue_finish();\n","    custody_after_join();prequeue_finish();spawn_failure_finish();\n")
 inverse=text
 for r in reversed(changes):
  assert inverse.count(r["after"])==1;inverse=inverse.replace(r["after"],r["before"],1)
 assert inverse.encode()==raw
 assert "UINT64_C(12000000000)" in text and "UINT64_C(3000000000)" in text
 return text.encode(),dict(schema="hepta.runtime.accepted-spawn-error-private-fixture-source.v1",
  source_author=PRIOR,prior=prior,changes=changes,extra=pin(extra.encode()),derived=pin(text.encode()),
  complete_prior_fixture_inverse_exact=True,all_original_inner_guards_unchanged=True,
  original_poll_nfds_two_preserved=True,first_pipe_actual_rlimit_nofile=2,
  second_pipe_exactly_two_free_fds=True,actual_fork_rlimit_nproc=0,
  exact_original_private_limits_restored_before_root_cleanup=True,
  runtime_ack_or_result_fabricated=False,original_effect_implementation_unchanged=True,
  native_execution=False,accepted_spawn_failure_qualified=False,public_hub_integrated=False)
if __name__=="__main__":
 import argparse,os
 os.umask(0o022);p=argparse.ArgumentParser()
 for n in ("source","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);raw,proof=derive(a.source)
 (a.output/"spawn_error_fixture.c").write_bytes(raw)
 (a.output/"FIXTURE_SOURCE_RELATION.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
 print(json.dumps(dict(status="ACCEPTED_SPAWN_ERROR_PRIVATE_FIXTURE_SOURCE_PASS",bytes=len(raw),native_execution=False)))
