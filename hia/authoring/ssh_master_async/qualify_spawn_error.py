#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify real accepted pipe/fork failures after all original prequeue domains."""
import ast,ctypes,hashlib,json,os,time,traceback,types
from pathlib import Path
PRIOR=dict(bytes=16391,sha256="aaf2d35b539f5417786b2e5bb8b00946c39e415494045dad0e85b5186f30760a")
EXTRA=("derive_spawn_error.py","derive_spawn_error_cases.py","derive_spawn_error_fixture.py",
 "read_spawn_error.py","spawn_error_case_extra.py","spawn_error_fixture_extra.c",
 "qualify_spawn_error.py","SPAWN_ERROR_OWNER.md")
RUNTIME_INPUTS=tuple("authoring/ssh_master_lifecycle/"+n for n in (
 "author_spawn_error_custody.py","spawn_error_custody.pseudo","spawn_error_custody.hepta",
 "spawn_error_custody_composition.json","spawn_error_parent.S"))
GENERATED_ORIGINAL="independent-owned-master-spawn-error-twelve"
GENERATED_PRIOR="independent-owned-master-spawn-error-thirtytwo"
GENERATED_FAILED="independent-owned-master-spawn-error-nine"
def pin(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def module(path,name,raw=None):
 raw=path.read_bytes() if raw is None else raw
 m=types.ModuleType(name);m.__file__=str(path)
 exec(compile(raw,str(path),"exec",dont_inherit=True),m.__dict__);return m
def construction(prior,folder,sources):
 raw=sources["qualify_prequeue.py"];assert pin(raw)==PRIOR
 node=next(n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name=="construct")
 lines=raw.decode().splitlines(keepends=True);old="".join(lines[node.lineno-1:node.end_lineno])
 text=old;changes=[]
 def edit(a,b,count=1):
  nonlocal text
  assert a!=b and text.count(a)==count and b not in text,a
  text=text.replace(a,b);changes.append(dict(before=a,after=b,count=count))
 start=text.index("    for name in RUNTIME_INPUTS:")
 end=text.index('    area=context.args.output/',start)
 edit(text[start:end],"""    for name in RUNTIME_INPUTS:
        require(name not in context.sources,"accepted failure input already captured")
        context.source_identity[name]=driver.git_file(context.root,context.args.runtime_commit,name)
        context.sources[name]=read(context.root/name)
    meta=json.loads(context.sources[RUNTIME_INPUTS[3]])
    require(meta["source"]==pin(context.sources[RUNTIME_INPUTS[2]]),"accepted failure authored source differs")
    manifest=context.compiler.compile("current-spawn-error-custody",context.root/RUNTIME_INPUTS[2],
        standalone=None,buffer_profile="standard")
    context.manifests["spawn_error_custody"]=manifest
    context.members["spawn_error_custody"]=context.compiler.manifests[str(manifest)]
""")
 for a,b in (
  ('"prequeue-build"','"spawn-error-build"'),
  ('"derive_prequeue.py"','"derive_spawn_error.py"'),
  ('"derive_prequeue_fixture.py"','"derive_spawn_error_fixture.py"'),
  ('"derive_prequeue_cases.py"','"derive_spawn_error_cases.py"'),
  ('"read_prequeue.py"','"read_spawn_error.py"'),
  ('("custody","prequeue_custody")','("custody","spawn_error_custody")'),
  ('"custody":("prequeue_custody","ssh_root_custody_hia")','"custody":("spawn_error_custody","ssh_root_custody_hia")'),
  ('"PREQUEUE_SOURCE_RELATION.json"','"SPAWN_ERROR_SOURCE_RELATION.json"'),
  ('"PREQUEUE_CASE_RELATION.json"','"SPAWN_ERROR_CASE_RELATION.json"'),
  ('"PREQUEUE_FIXTURE_RELATION.json"','"SPAWN_ERROR_FIXTURE_RELATION.json"'),
  ('"PREQUEUE_PARENT_READER_RELATION.json"','"SPAWN_ERROR_PARENT_READER_RELATION.json"'),
  ('"PREQUEUE_CUSTODY_READER_RELATION.json"','"SPAWN_ERROR_CUSTODY_READER_RELATION.json"'),
  ('"hepta.runtime.current-prequeue-build.v1"','"hepta.runtime.current-accepted-spawn-error-build.v1"'),
  ('actual_fresh_current_images=8','actual_fresh_current_images=9')):
  edit(a,b,text.count(a))
 inverse=text
 for row in reversed(changes):
  assert inverse.count(row["after"])==row["count"]
  inverse=inverse.replace(row["after"],row["before"])
 assert inverse==old
 m=types.ModuleType("accepted_spawn_construction")
 m.__dict__.update(prior.__dict__)
 m.RUNTIME_INPUTS=RUNTIME_INPUTS;m.EXTRA=EXTRA
 exec(compile(text,"accepted_spawn_construction.py","exec",dont_inherit=True),m.__dict__)
 return m.construct,text.encode(),dict(original=pin(old.encode()),derived=pin(text.encode()),
  changes=changes,complete_prior_construction_inverse_exact=True,original_checks_and_timeouts_preserved=True)
def main():
 folder=Path(__file__).resolve(strict=True).parent
 raw=(folder/"qualify_prequeue.py").read_bytes();assert pin(raw)==PRIOR
 prior=module(folder/"qualify_prequeue.py","accepted_spawn_complete_original_prequeue",raw)
 old_extra=prior.EXTRA;prior.EXTRA=(*prior.EXTRA,*EXTRA);assert len(prior.EXTRA)==len(set(prior.EXTRA))
 captured={};old_construct=prior.construct
 def capture(context,base,folder,driver,sources):
  build=old_construct(context,base,folder,driver,sources)
  captured.update(context=context,base=build,driver=driver,sources=sources);return build
 prior.construct=capture
 # Exact original root, worker, parent, effects, custody, 12 SSH cases and
 # 32 prequeue cases run first; no previous PASS receipt supplies execution.
 prior.main()
 context,base,driver,sources=(captured[k] for k in ("context","base","driver","sources"))
 read,put,require=driver.read,driver.put,driver.require
 before=read(context.args.output/"PREQUEUE_QUALIFICATION.json")
 require(json.loads(before)["status"]=="CURRENT_PREQUEUE_NATIVE_PASS","complete original prequeue gate failed")
 report=dict(schema="hepta.runtime.accepted-spawn-error-qualification.v1",status="INCOMPLETE",
  runtime=context.compiler.runtime_tuple,compiler=context.compiler.identity,qualification_author=context.author,
  runtime_source_subdirectory=driver.git(context.root,"rev-parse","--show-prefix").decode().strip(),
  qualification_author_subdirectory=driver.git(folder.parents[1],"rev-parse","--show-prefix").decode().strip(),
  complete_prior_qualification=pin(before),original_prequeue_program=PRIOR,
  original_prequeue_program_body_changed=False,accepted_spawn_failure_qualified=False,
  post_fork_exec_failure_qualified=False,complete_master_async_integrated=False,
  public_hub_integrated=False,production_activated=False)
 start=time.monotonic_ns()
 try:
  construct,source,relation=construction(prior,folder,sources)
  put(context.args.output/"SPAWN_ERROR_CONSTRUCTION.py",source)
  put(context.args.output/"SPAWN_ERROR_CONSTRUCTION_RELATION.json",relation)
  build=construct(context,base,folder,driver,sources)
  report["construction"]=pin(read(build/"BUILD.json"))
  previous=context.program
  names={GENERATED_ORIGINAL:("qualify_prequeue_original.py","original_twelve_program"),
   GENERATED_PRIOR:("qualify_prequeue_cases.py","original_thirty_two_program"),
   GENERATED_FAILED:("qualify_spawn_error_cases.py","additional_program")}
  def program(relative,builder=False):
   if relative not in names:return previous(relative,builder=builder)
   require(not builder,"private cases cannot construct images")
   filename,key=names[relative];path=build/filename;body=read(path)
   proof=json.loads(read(build/"SPAWN_ERROR_CASE_RELATION.json"))
   require(pin(body)==proof[key],"actual accepted failure case source changed")
   m=types.ModuleType("accepted_spawn_"+key);m.__file__=str(path);m.GENERATED_PROGRAM_SHA256=pin(body)["sha256"]
   exec(compile(body,str(path),"exec",dont_inherit=True),m.__dict__)
   context.relations[relative]=proof;return m
  context.program=program
  root_reader=module(folder/"read_root.py","accepted_spawn_root_reader")
  parent_reader=module(folder/"read_parent.py","accepted_spawn_parent_reader")
  reader=module(folder/"read_spawn_error.py","accepted_spawn_complete_reader")
  trace=context.program("authoring/ssh_master_lifecycle/qualify_owner.py",builder=False)
  for key,label in ((GENERATED_ORIGINAL,"spawn-error-original-twelve"),
                    (GENERATED_PRIOR,"spawn-error-original-thirtytwo"),
                    (GENERATED_FAILED,"spawn-error-failed-nine")):
   report[label+"_stage"]=context.invoke(key,label,
    ["--runtime",context.root,"--build",build,"--output",context.args.output/label])
   if key==GENERATED_ORIGINAL:
    observed=reader.inspect_original(context,context.args.output/label,driver,root_reader,parent_reader,trace)
   elif key==GENERATED_PRIOR:
    observed=reader.inspect_additional(context,context.args.output/label,driver,root_reader,parent_reader,trace,
      context.program(key,builder=False))
   else:
    observed=reader.inspect_failed(context,context.args.output/label,driver,root_reader,parent_reader,trace,
      context.program(key,builder=False))
   report[label+"_readback"]=observed
  context.recheck();require(len(context.compiler.manifests)==9,"actual fresh compilation count differs")
  report.update(status="CURRENT_ACCEPTED_SPAWN_ERROR_NATIVE_PASS",actual_fresh_current_images=9,
   source_binding=pin(context.compiler.binding_raw),
   new_runtime_inputs={n:context.source_identity[n] for n in RUNTIME_INPUTS},
   accepted_spawn_failure_qualified=True,retained_pre_fork_failure_custody_qualified=True,
   all_original_domains_and_nine_failed_spawns_qualified=True,complete_buffers_terminal_reread=True)
 except BaseException:
  report["error"]=traceback.format_exc();raise
 finally:
  report["elapsed_ns"]=time.monotonic_ns()-start;report["source_transformations"]=context.relations
  put(context.args.output/"SPAWN_ERROR_QUALIFICATION.json",report)
  print(json.dumps(dict(status=report["status"],output=str(context.args.output))),flush=True)
if __name__=="__main__":
 os.umask(0o022);main()
