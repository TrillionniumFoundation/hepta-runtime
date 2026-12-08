#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Preserve twelve and thirty-two cases, then derive nine actual failed spawns."""
import ast,hashlib,json,types
from pathlib import Path
PRIOR=dict(bytes=4372,sha256="59b57cb5406c0a7cb0e84851ae9c4e36f79fe9d38a5aa99fa4d6fb6d0bcf4eaa")
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def derive(runtime,folder):
 folder=Path(folder);raw=(folder/"derive_prequeue_cases.py").read_bytes();assert pin(raw)==PRIOR
 m=types.ModuleType("spawn_error_all_original_cases");m.__file__=str(folder/"derive_prequeue_cases.py")
 exec(compile(raw,m.__file__,"exec",dont_inherit=True),m.__dict__)
 original,prior=m.derive(runtime,folder);source=original["qualify_prequeue_cases.py"];text=source.decode();changes=[]
 extra=(folder/"spawn_error_case_extra.py").read_text()
 tree=ast.parse(text);fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="worker")
 lines=text.splitlines(keepends=True);old="".join(lines[fn.lineno-1:fn.end_lineno])
 def edit(before,after,count=1):
  nonlocal text
  assert before!=after and text.count(before)==count and after not in text,before
  text=text.replace(before,after);changes.append(dict(before=before,after=after,count=count))
 edit(old,extra.rstrip("\n"))
 edit("str(folder), PREQUEUE_CASE_OPTION], stdin=subprocess.PIPE",
      "str(folder), PREQUEUE_CASE_OPTION, str(SPAWN_FAILURE_KIND)], stdin=subprocess.PIPE")
 edit('"trace=execve,clone,clone3,fork,vfork,setpgid,getpgrp,getpid,prctl,pipe2,fcntl,dup3,read,write,close,"',
      '"trace=execve,clone,clone3,fork,vfork,setpgid,getpgrp,getpid,prctl,pipe2,fcntl,dup3,read,write,close,prlimit64,getrlimit,setrlimit,"')
 edit('    assert report["status"] == "PREQUEUE_THIRTY_TWO_CASES_EXECUTED"\n',
      '    assert report["status"] == "ACCEPTED_SPAWN_ERROR_NINE_CASES_EXECUTED"\n')
 edit('assert observed["status"] == "PREQUEUE_THIRTY_TWO_CASES_EXECUTED" and not observed["cleanup_errors"]',
      'assert observed["status"] == "ACCEPTED_SPAWN_ERROR_NINE_CASES_EXECUTED" and not observed["cleanup_errors"]')
 edit('report.update(status="PREQUEUE_THIRTY_TWO_CASES_EXECUTED", passed=len(observed["cases"]),',
      'report.update(status="ACCEPTED_SPAWN_ERROR_NINE_CASES_EXECUTED", passed=len(observed["cases"]),')
 inverse=text
 for row in reversed(changes):
  assert inverse.count(row["after"])==row["count"]
  inverse=inverse.replace(row["after"],row["before"])
 assert inverse.encode()==source
 def method(t,name):
  return next(n for n in ast.parse(t).body if isinstance(n,ast.FunctionDef) and n.name==name)
 assert 'timeout=110)' in text and 'self.process.wait(timeout=8)' in text
 for name in ("verify_trace","prequeue_hook","trace_lines"):
  assert ast.dump(method(source,name),include_attributes=False)==ast.dump(method(text,name),include_attributes=False)
 values=dict(original);values["qualify_spawn_error_cases.py"]=text.encode()
 return values,dict(schema="hepta.runtime.accepted-spawn-error-case-source.v1",prior=prior,source_author=PRIOR,
  original_twelve_program=pin(values["qualify_prequeue_original.py"]),
  original_thirty_two_program=pin(source),additional_program=pin(text.encode()),
  extra=pin(extra.encode()),changes=changes,complete_prior_additional_program_inverse_exact=True,
  original_twelve_and_thirty_two_programs_byte_exact=True,original_private_namespace_and_finally_unchanged=True,
  original_all_time_limits_unchanged=True,additional_cases=9,actual_native_qualified=False,
  accepted_spawn_failure_qualified=False,public_hub_integrated=False)
if __name__=="__main__":
 import argparse,os
 os.umask(0o022);p=argparse.ArgumentParser()
 for n in ("runtime","source","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);values,proof=derive(a.runtime,a.source)
 for name,raw in values.items():(a.output/name).write_bytes(raw)
 (a.output/"CASE_SOURCE_RELATION.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
 print(json.dumps(dict(status="ACCEPTED_SPAWN_ERROR_CASE_SOURCE_PASS",products=len(values),additional_cases=9,native_execution=False)))
