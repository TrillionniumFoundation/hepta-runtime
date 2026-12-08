#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind retained pre-fork failures to the real accepted HIA ACK and kernel trace."""
import ast,ctypes,gzip,hashlib,json,struct,types
from pathlib import Path
U=lambda b,n=0:struct.unpack_from("<Q",b,n)[0]
MAX=(1<<64)-1
WAIT,KEEP,STAMP,INVALID=0xFFFFFFDF,0xFFFFFFDE,0xFFFFFFDD,0xFFFFFFFF
PRIOR=dict(bytes=32984,sha256="3401648f0e2b3527ed0a0864ce3820224f373ca67fbb8e043134cdc7ae28f404")
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def prior_reader(folder):
 path=Path(folder)/"read_prequeue.py";raw=path.read_bytes();assert pin(raw)==PRIOR
 m=types.ModuleType("spawn_error_prior_complete_reader");m.__file__=str(path)
 exec(compile(raw,str(path),"exec",dont_inherit=True),m.__dict__)
 return m
def parent_reader(folder):return prior_reader(folder).parent_reader(folder)
def accepted_spawn_origin(e,parent_rows,worker,identity):
 a=e["input"];assert len(a)==143104
 m=a[140672:141184];t=a[141184:141440];p=a[141440:141696];r=a[141696:141952]
 v=a[141952:142464];child=a[142464:142560];spawn=a[142560:142624]
 h=a[142720:142848];ack=a[142848:143040];frame=a[143040:143104]
 assert not any(t) and not any(a[142624:142720])
 assert all(U(m,k)==0 for k in (152,160,184,192,200,312,392,432))
 assert U(m,232)==4 and 1<=U(m,240)<=4095
 assert (U(v,72),U(v,80),U(v,88)+1,U(v,96),U(v,104))==(3,U(m,8),U(m,24),0,64)
 assert U(v,264)==U(v,272)==U(v,360)==2 and U(v,296)==U(v,368)==0
 ticket=U(v,376);assert 1<=ticket<=U(p,240) and U(v,352)==ticket
 assert len(child)==96 and all(U(child,k)==(MAX if k in (48,56) else U(m,240) if k==72 else 0) for k in range(0,96,8))
 assert spawn[:8]==b"HSMPS001" and tuple(U(spawn,k) for k in range(8,64,8))==(1,0,0,MAX,MAX,U(m,240),0)
 assert h[:8]==b"HSPFA001" and U(h,8)==1 and not any(h[120:])
 assert tuple(U(h,k) for k in (16,24,32))==(e["parent"],e["worker"],U(v,8))
 assert tuple(U(h,k) for k in (40,48,56,64,72))==(ticket,U(v,88),192,WAIT,2)
 assert tuple(U(h,k) for k in (80,88,96,104,112))==tuple(U(m,k) for k in (8,40,48,56,64))
 assert ack[:8]==b"HSMOA001" and tuple(U(ack,k) for k in (8,16,24,32,40))==(U(m,8),U(v,88),3,0,64)
 assert U(ack,56)<10**9 and (U(ack,48),U(ack,56))<=(U(m,88),U(m,96))
 assert U(ack,64)<=3 and U(ack,64)|U(p,232)==U(p,232)
 assert (U(ack,64)&1)|U(m,104)==U(m,104) and ((U(ack,64)>>1)&1)|U(m,112)==U(m,112)
 assert not any(ack[72:128]) and ack[128:]==spawn
 assert frame[:8]==b"HSMOE001" and (U(frame,8),U(frame,16),U(frame,32),U(frame,40),U(frame,48),U(frame,56))==(3,U(v,88),U(m,48),28,U(m,8),0)
 assert 68<=U(frame,24)<=73728
 actual=[q for q in parent_rows if q["kind"]==2 and len(q["input"])==192 and U(q["input"],24)==3]
 assert len(actual)==1;original=actual[0]
 assert original["state"]==e["parent"] and original["input"]==ack and original["result"]==WAIT
 assert original["output"][:64]==frame and U(original["work"],16)==3 and U(original["work"],24)==U(v,88)
 assert U(original["after_work"],16)==11 and U(original["after_work"],24)==U(v,88)+1
 assert U(original["after_work"],232)==4 and U(original["after_work"],240)==U(m,240)
 assert all(U(original["after_work"],k)==0 for k in (152,160,184,192,200))
 admitted=[q for q in parent_rows if q["kind"]==3 and U(q["input"],64)==3 and
           U(q["input"],88)==ticket and q["result"]==KEEP]
 assert len(admitted)==1 and U(admitted[0]["input"],8)==0
 assert admitted[0]["after_output"][:64]==frame and U(admitted[0]["input"],104)==e["parent"]
 assert U(admitted[0]["input"],96)==e["worker"] and not U(admitted[0]["input"],120)
 return dict(ticket=ticket,sequence=U(v,88),actual_ack_bytes=192,actual_nonroot_receipt=2,
  full_original_parent_hia_ack_bound=True,no_child_ever_forked=True)
def origin_function(folder):
 old=prior_reader(folder);text=(Path(folder)/"read_prequeue.py").read_text();lines=text.splitlines(keepends=True)
 fn=next(n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef) and n.name=="extended_origin")
 raw="".join(lines[fn.lineno-1:fn.end_lineno]).encode()
 raw,relation=old.changes(raw,[
  ('    a=e["input"];m=a[140672:141184];t=a[141184:141440];p=a[141440:141696]\n',
   '    a=e["input"];assert len(a)==143104\n    m=a[140672:141184];t=a[141184:141440];p=a[141440:141696]\n',1),
  ('and not any(a[142624:])','and not any(a[142624:142720])',1),
  ('    if U(m,184)==0:\n',
   '    if U(m,184)!=0 or U(v,376)==0:assert not any(a[142720:])\n'
   '    if U(m,184)==0 and U(v,376)>0:\n        accepted_spawn_origin(e,parent_rows,worker,identity)\n'
   '    elif U(m,184)==0:\n',1)])
 m=types.ModuleType("spawn_error_complete_extended_origin")
 m.U=U;m.MAX=MAX;m.WAIT=WAIT;m.STAMP=STAMP;m.accepted_spawn_origin=accepted_spawn_origin
 exec(compile(raw,"spawn_error_extended_origin.py","exec",dont_inherit=True),m.__dict__)
 return m.extended_origin,raw,relation
def custody_functions(folder):
 old=prior_reader(folder);_,raw,prior=old.custody_functions(folder)
 raw,relation=old.changes(raw,[
  ("580992","581760",1),("(142720,147456,256)","(143104,147456,256)",1),
  ("n,w,o=142720,147456,256","n,w,o=143104,147456,256",1),
  ('e["after_work"][128:142848]','e["after_work"][128:143232]',1)])
 origin,origin_source,origin_relation=origin_function(folder)
 m=types.ModuleType("spawn_error_complete_custody_reader");m.U=U;m.struct=struct;m.extended_origin=origin
 exec(compile(raw,"spawn_error_complete_custody_reader.py","exec",dont_inherit=True),m.__dict__)
 relation.update(prior=prior,origin_relation=origin_relation,origin_source=pin(origin_source),
  original_complete_root_parent_guard_bodies_preserved=True,original_44_refusals_preserved=True,
  appended_actual_acceptance_bytes=384)
 return m,raw,relation
def extended_reader(folder):
 m=prior_reader(folder);m.custody_functions=custody_functions;return m
def facade(context):
 return types.SimpleNamespace(compiler=context.compiler,
  manifests=dict(context.manifests,prequeue_custody=context.manifests["spawn_error_custody"]))
def inspect_original(context,*args):
 return extended_reader(Path(__file__).parent).inspect_original(facade(context),*args)
def inspect_additional(context,*args):
 return extended_reader(Path(__file__).parent).inspect_additional(facade(context),*args)
def accepted_guard_controls(module,rows):
 first,verify=rows[:2];assert len(first["input"])==143104 and U(first["input"],141952+376)>0
 results=[]
 def refused(name,e,expected=INVALID):
  with module.session(output_capacity=len(e["output"]),workspace_capacity=len(e["work"])) as s:
   ctypes.memmove(s._workspace,e["work"],len(e["work"]));ctypes.memmove(s._output,e["output"],len(e["output"]))
   code,out,work=s.invoke_raw(e["input"])
  assert (code,out,work)==(expected,e["output"],e["work"]),name
  results.append(dict(name=name,rejected_without_state_or_output_change=True))
 tests=[]
 def add(name,at,value=None):tests.append((name,at,U(first["input"],at)^1 if value is None else value))
 for name,at,value in [
  ("missing-accepted-witness",142720,0),("unknown-witness-version",142728,2),
  ("missing-witness-ticket",142760,0),("short-actual-ack-length",142776,184),
  ("nonaccepted-hia-return",142784,KEEP),("wrong-receipt-ordinal",142792,1),("witness-reserved",142840,1),
  ("ack-magic",142848,0),("ack-wrong-effect",142872,2),("ack-nonzero-value",142880,1),
  ("ack-short-payload",142888,63),("ack-invalid-nanoseconds",142904,10**9),("ack-invalid-flags",142912,4),
  ("ack-reserved-head",142920,1),("ack-reserved-tail",142968,1),
  ("ack-false-success",142984,0),("ack-live-pid",142992,1),("ack-live-child",143000,1),
  ("ack-live-stderr",143008,3),("ack-live-pidfd",143016,3),("ack-live-group",143032,1),
  ("selected-frame-magic",143040,0),("selected-frame-effect",143048,2),
  ("selected-frame-short-command",143064,67),("selected-frame-long-command",143064,73729),
  ("selected-frame-argc",143080,27),("selected-frame-reserved",143096,1),
  ("missing-actual-spawn-ticket",141952+376,0),("wrong-native-effect",141952+72,2),
  ("native-value-not-zero",141952+96,1),("native-payload-not-complete",141952+104,63),
  ("native-delivery-incomplete",141952+264,1),("native-steps-incomplete",141952+272,1),
  ("native-receipts-incomplete",141952+360,1),("native-group-live",141952+296,1),
  ("native-cancelled-selection",141952+368,1),("master-wrong-primary",140672+232,5),
  ("master-missing-error",140672+240,0),("master-invalid-error",140672+240,4096),
  ("master-control-live",140672+312,1),("master-ready",140672+392,1),
  ("master-isolated",140672+432,1),("master-spawned",140672+184,1),
  ("master-child-live",140672+160,8),("master-child-reaped",140672+192,1),
  ("master-child-released",140672+200,1),("physical-child-live",142464,1),
  ("postfork-exec-failure-owner",142464+16,8),("postfork-exec-failure-reaped",142464+24,1),
  ("physical-child-exit-status",142464+64,1),("physical-child-missing-error",142464+72,0),
  ("physical-child-stderr-live",142464+48,3),("physical-child-pidfd-live",142464+56,3),
  ("physical-spawn-magic",142560,0),("physical-spawn-not-failed",142568,0),
  ("physical-spawn-pid",142576,1),("physical-spawn-child",142584,8),
  ("physical-spawn-group",142616,1),("unexpected-cancel-receipt",141184,1),
  ("native-original-reserved-tail",142624,1)]:
  add(name,at,value)
 for name,at in [
  ("witness-parent",142736),("witness-worker",142744),("witness-effects",142752),
  ("witness-sequence",142768),("witness-generation",142800),("witness-context",142808),
  ("witness-owner",142816),("witness-root-capability",142824),("witness-uid",142832),
  ("ack-generation",142856),("ack-sequence",142864),("ack-errno",143024),
  ("selected-frame-sequence",143056),("selected-frame-owner",143072),("selected-frame-generation",143088),
  ("native-active-ticket",141952+352),("native-generation",141952+80),("native-sequence",141952+88),
  ("physical-spawn-errno",142608)]:
  add(name,at)
 add("ack-clock-after-terminal",142896,U(first["input"],140672+88)+1)
 for name,at,value in tests:
  e=dict(first);raw=bytearray(e["input"]);assert U(raw,at)!=value,name
  struct.pack_into("<Q",raw,at,value);e["input"]=bytes(raw);refused(name,e)
 for name,start,end in (("four-zero-child-fields-without-actual-acceptance",142720,143104),
                        ("missing-complete-actual-ack",142848,143040)):
  e=dict(first);raw=bytearray(e["input"]);raw[start:end]=bytes(end-start);e["input"]=bytes(raw);refused(name,e)
 e=dict(first);e["input"]=e["input"][:-1];refused("short-complete-accepted-snapshot",e)
 for name,at in (("changed-retained-acceptance-witness",128+142720+40),
                 ("changed-retained-complete-ack-tail",128+142848+191)):
  e=dict(verify);raw=bytearray(e["work"]);raw[at]^=1;e["work"]=bytes(raw);refused(name,e)
 e=dict(first);e["output"]=e["output"][:-8];refused("short-accepted-output",e,0xFFFFFFFE)
 e=dict(first);e["work"]=e["work"][:-8];refused("short-accepted-workspace",e,0xFFFFFFFE)
 assert len(results)==len(tests)+7
 return results
def accepted_reader_mutations(seed,origin):
 original,parents,worker,identity=seed;results=[]
 def refused(name,e=original,p=parents,w=worker,i=identity):
  try:origin(e,p,w,i)
  except (AssertionError,ValueError,KeyError,IndexError,struct.error):
   results.append(dict(name=name,rejected=True));return
  raise AssertionError("accepted-spawn observational mutation accepted: "+name)
 for name,at in (("wrong-physical-parent",141440+8),("wrong-physical-worker",141696+8),
  ("wrong-witness-ticket",142760),("wrong-witness-generation",142800),("wrong-witness-owner",142816),
  ("wrong-witness-ordinal",142792),("changed-actual-hia-ack-payload",143024),
  ("changed-selected-native-frame",143072),("changed-complete-master-prefix",140672+240),
  ("changed-original-cancel-receipt",141184),("false-physical-child-owner",142464+16),
  ("false-actual-native-spawn-ticket",141952+376),("unexpected-reserved-tail",142624)):
  e=dict(original);raw=bytearray(e["input"]);raw[at]^=1;e["input"]=bytes(raw);refused(name,e=e)
 e=dict(original);e["input"]=e["input"][:-1];refused("short-accepted-capture",e=e)
 j=next(j for j,q in enumerate(parents) if q["kind"]==2 and len(q["input"])==192 and U(q["input"],24)==3)
 for name,key,at in (("changed-real-parent-ack","input",128+48),
                     ("changed-real-selected-frame","output",32),
                     ("changed-real-accepted-primary","after_work",232)):
  p=[dict(q) for q in parents];raw=bytearray(p[j][key]);raw[at]^=1;p[j][key]=bytes(raw);refused(name,p=p)
 i=dict(identity);i["worker_tid"]+=1;refused("wrong-original-worker-tid",i=i)
 assert len(results)==18
 return results
def accepted_step_mutations(seed,reader):
 rows,parents,inputs,summary,identity,case=seed;results=[]
 def refused(name,rs=rows,ps=parents,ss=summary):
  try:reader.validate_steps(rs,ps,*inputs,ss,identity,case)
  except (AssertionError,ValueError,KeyError,IndexError,struct.error):
   results.append(dict(name=name,rejected=True));return
  raise AssertionError("accepted-spawn ticket mutation admitted: "+name)
 changed=dict(summary);changed["steps"]-=1
 refused("missing-step",rs=rows[:1]+rows[2:],ss=changed)
 changed=dict(summary);changed["steps"]+=1
 refused("duplicate-step",rs=rows[:1]+[rows[1]]+rows[1:],ss=changed)
 ticket=U(inputs[3],376)
 index=next(i for i,q in enumerate(parents) if q["kind"]==3 and U(q["input"],88)>ticket)
 for name,at,value in (("foreign-worker-ticket",96,U(parents[index]["input"],96)^8),
                       ("duplicate-admission-ticket",88,U(parents[index]["input"],88)-1)):
  changed=[dict(q) for q in parents];wire=bytearray(changed[index]["input"])
  struct.pack_into("<Q",wire,at,value);changed[index]["input"]=bytes(wire)
  refused(name,ps=changed)
 refused("missing-admission",ps=parents[:index]+parents[index+1:])
 assert len(results)==5
 return results

def inspect_failed(context,area,driver,root_reader,parent_journal_reader,trace_reader,case_program):
 read,put=driver.read,driver.put;folder=Path(__file__).parent
 old=prior_reader(folder);prior,_,parent_relation=old.parent_reader(folder);ext,_,custody_relation=custody_functions(folder)
 origin,_,origin_relation=origin_function(folder)
 report=json.loads(read(area/"worker-report.json"));expected=case_program.spawn_error_cases()
 assert report["status"]=="ACCEPTED_SPAWN_ERROR_NINE_CASES_EXECUTED" and len(report["cases"])==9
 assert [x["name"] for x in report["cases"]]==[x["name"] for x in expected]
 maps=dict(master="prequeue",custody="spawn_error_custody",root="root",wire="wire",control="control",group="group")
 modules={n:context.compiler.open_module(context.manifests[k]) for n,k in maps.items()};entered={};cases=[];guards=None;mutations=None
 try:
  for n,m in modules.items():entered[n]=m.__enter__()
  for case,parameters in zip(report["cases"],expected):
   assert case["passed"] and all(case[k]==v for k,v in parameters.items())
   f=area/case["name"];identity=json.loads(read(f/"owned-identity.json"))
   summary=json.loads(read(f/"owned-summary.json"));cs=json.loads(read(f/"owned-custody-summary.json"))
   assert summary["status"]=="OWNED_MASTER_EFFECTS_PASS" and identity["pid"]==identity["main_tid"]!=identity["worker_tid"]
   raw={n:read(f/("owned-"+n+".bin")) for n in ("parent","root","effects","group","custody")}
   p=parent_journal_reader.records(raw["parent"]);r=root_reader.records(raw["root"],False)
   e=prior.effects(raw["effects"]);assert not raw["group"];g=[]
   retained=bool(parameters["hazard"]);_,root_results=root_reader.validate(entered["root"],r,count=1)
   assert len(root_results[0])==2 and U(root_results[0][-1],64)==(2 if retained else 3)
   old.optional_child_chains(prior,entered,e,g,identity["worker_tid"])
   results,ops=prior.parent_chain(entered["master"],p,r,e,g,read(f/"request.bin"),retained=retained,early=True)
   assert results==[read(f/"result-1.bin")] and ops=={1:2,2:1,3:1}
   assert (U(results[0],8),U(results[0],16),U(results[0],96),U(results[0],104))==(2,1,4,parameters["expected_errno"])
   assert all(U(results[0],k)==0 for k in (56,64,72,80)) and U(results[0],88)==(2 if retained else 3)
   w=read(f/"owned-worker-terminal.bin");v=read(f/"owned-effects-terminal.bin");pv=read(f/"owned-parent-terminal.bin")
   assert len(pv)==83328 and U(pv,16)==5 and U(pv,96)==1 and pv[128:]==p[-1]["after_output"]
   assert len(w)==128 and U(w,24)==MAX and U(w,32)==0 and U(w,88)==1 and U(w,112)==U(w,120)==0
   assert U(w,56)==U(w,64)==U(w,72)==summary["accepted"]==summary["received"]
   assert summary["accepted"]==len(r)+summary["nonroot_worker_steps"]
   assert summary["nonroot_worker_steps"]==summary["nonroot_delivered"]==U(v,112)==U(v,120)==2
   assert U(v,32)==U(v,88)==U(v,104)==0 and U(v,80)==MAX and U(v,96)==len(e)==1
   assert (len(p),len(r),len(e),len(g))==tuple(summary[n] for n in ("parent_hia_calls","root_hia_calls","effect_hia_calls","group_hia_calls"))
   assert summary["native_clear_tid_joined"]
   steps,seed=old.case_steps(area,case,driver,parent_journal_reader,prior,case_parameters=None)
   ticket_refusals=accepted_step_mutations(seed,old)
   pq=seed[3];master,effects=seed[2][2:4];ticket=U(effects,376)
   assert (pq["mode"],pq["phase"],pq["flags"],pq["hazard"])==(6,3,0,parameters["hazard"])
   assert pq["hook_done"] and pq["hook_markers"]==1 and pq["flagger_tid"]==pq["native_cancelled_selections"]==0
   assert steps["accepted"]==summary["accepted"] and steps["spawn_admitted_tickets"]==[ticket] and not steps["selected_cancellations"]
   witness=read(f/"spawn-failure-witness.bin");child=read(f/"spawn-failure-child.bin");spawn=read(f/"spawn-failure-return.bin")
   assert len(witness)==384 and witness==read(f/"spawn-failure-witness-terminal.bin")
   assert child==read(f/"spawn-failure-child-terminal.bin") and spawn==read(f/"spawn-failure-return-terminal.bin")
   accepted=next(q for q in p if q["kind"]==2 and len(q["input"])==192 and U(q["input"],24)==3)
   before_root=read(f/"spawn-failure-parent-before-root.bin")
   assert len(before_root)==83328 and before_root[128:]==accepted["after_output"]
   # parent.h and ssh_master_root_view bind original_sequence at 40,
   # and the outstanding worker ticket at 80.
   assert before_root[:8]==b"HSMRPV01" and U(before_root,8)==accepted["state"]
   assert (U(before_root,16),U(before_root,24),U(before_root,32))==(1,WAIT,0)
   assert U(before_root,40)==U(accepted["after_work"],24)==U(accepted["after_output"],16)
   assert U(before_root,48)==1 and U(before_root,56)==accepted["flags"]
   assert U(before_root,64)==U(w,8) and U(before_root,72)==r[0]["state"]
   assert U(before_root,80)==0 and U(before_root,88)==64+U(accepted["after_output"],24)
   assert U(before_root,96)==0 and U(before_root,104)==accepted["serial"] and not any(before_root[112:128])
   assert witness[128:320]==accepted["input"] and witness[320:]==accepted["output"][:64] and spawn==witness[256:320]
   assert U(witness,40)==ticket==case["actual_kernel_control"]["actual_spawn_ticket"]
   if retained:
    assert case["fixture_root_recovery_after_native_refusal"] and len(raw["custody"])>0
    cr=ext.records(raw["custody"],prior)
    states=[read(f/n) for n in ("owned-root-before-transfer.bin","owned-root-after-transfer.bin","owned-root-after-join.bin","owned-custody-terminal.bin")]
    custody=ext.validate_custody(entered["custody"],cr,*states,r,p,w,identity,cs,prior)
    assert all(q["input"][142720:]==witness and q["input"][142464:142560]==child and q["input"][142560:142624]==spawn for q in cr)
    if guards is None:guards=accepted_guard_controls(entered["custody"],cr);mutations=accepted_reader_mutations((cr[0],p,w,identity),origin)
   else:
    assert not raw["custody"] and not cs["retained"] and cs["calls"]==0
    custody=dict(calls=0,retained=False)
   capsule=types.SimpleNamespace(folder=f,trace=f/"native.trace",worker_identity=identity)
   kernel=case_program.spawn_error_trace(capsule,case["result"],parameters)
   assert kernel==case["actual_kernel_control"] and kernel["actual_ssh_execs"]==0
   captures={}
   for n,b in raw.items():
    zipped=gzip.compress(b,compresslevel=1,mtime=0);assert gzip.decompress(zipped)==b
    put(f/("owned-"+n+".bin.gz"),zipped);captures[n]=dict(journal=pin(b),gzip=pin(zipped),full_buffer_roundtrip=True)
   cases.append(dict(name=case["name"],parameters=parameters,ops=ops,steps=steps,custody=custody,captures=captures,
    admission_observational_mutations=ticket_refusals,
    kernel=kernel,native_calls=len(p)+len(r)+len(e)+custody["calls"],parent_calls=len(p),root_calls=len(r),effect_calls=len(e),
    group_calls=0,accepted=summary["accepted"],delivered=summary["received"],actual_current_ssh_execs=0,
    actual_failed_spawn_hia_ack_bound=True,all_original_hia_bytes_replayed=True))
  assert len(cases)==9 and sum(bool(c["parameters"]["hazard"]) for c in cases)==6 and guards and len(mutations)==18
  return dict(schema="hepta.runtime.accepted-spawn-error-complete-read.v1",status="ACCEPTED_SPAWN_ERROR_NINE_READ_PASS",
   cases=cases,accepted_spawn_custody_guards=guards,observational_mutations=mutations,retained_pre_fork_failure_roots=6,
   native_calls=sum(c["native_calls"] for c in cases),accepted=sum(c["accepted"] for c in cases),
   delivered=sum(c["delivered"] for c in cases),actual_current_ssh_execs=0,actual_failed_pipe_calls=6,actual_failed_fork_calls=3,
   parent_reader_relation=parent_relation,custody_reader_relation=custody_relation,origin_reader_relation=origin_relation,
   whole_buffers_native_replayed=True,kernel_effects_replayed=0,accepted_spawn_failure_before_fork_qualified=True,
   post_fork_exec_failure_qualified=False,complete_master_async_integrated=False,public_hub_integrated=False,production_activated=False)
 finally:
  for n in reversed(list(entered)):modules[n].__exit__(None,None,None)
