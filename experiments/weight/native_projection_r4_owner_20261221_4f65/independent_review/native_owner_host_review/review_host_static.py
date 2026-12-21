"""Six-call desktop host pre-admission: static/pinned bytes only, no native calls."""
import ast,hashlib,json,time
from pathlib import Path
R=Path('/workspace/scratch/4f65de059a71');B=R/'native_projection_r4_owner_preparation';F=B/'host_frozen';O=Path(__file__).resolve().parent/'static_v1'
def sha(b):return hashlib.sha256(b).hexdigest()
def need(v,m):
 if not v:raise ValueError(m)
def unwrap(x):
 while isinstance(x,dict):
  if x.get('status')=='fulfilled' and 'value' in x:x=x['value'];continue
  if 'content' in x:x=json.loads(next(c['text'] for c in x['content'] if c['type']=='text'));continue
  break
 return x
def main():
 t=time.process_time();w=time.monotonic();O.mkdir(exist_ok=False);raw=(F/'PROTOCOL_FROZEN.json').read_bytes()
 need(sha(raw)=='bd3b4074c6a61ebf84d586ad2ebe18d5cd7259a1d27a0700efb54dd955f60fd7','final host protocol')
 p=json.loads(raw);need(len(p['files'])==35 and len(p['host_files'])==7,'frozen closure')
 need(len(set(x['path'] for x in p['files']))==35,'unique local files')
 (O/'PROTOCOL_FROZEN.json').write_bytes(raw);pins=[];py=[]
 for x in p['files']:
  q=F/x['path'];b=q.read_bytes();need(len(b)==x['bytes'] and sha(b)==x['sha256'],'local pin '+x['path']);pins.append(x)
  if q.suffix=='.py':ast.parse(b);py.append(x['path']);dest=O/'source_snapshot'/x['path'];dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(b)
 origins=json.loads((F/'OLD_SYNTHETIC_ORIGINS.json').read_bytes());origin_map={x['path']:x for x in origins['files']}
 need(origins['new_reference_evaluations']==0,'no regenerated references')
 original_bytes=0
 for case in p['cases']:
  for role in ('wire','header','expected'):
   x=case[role];origin=origin_map[x['path']];b=Path(origin['source']).read_bytes()
   need(b==(F/x['path']).read_bytes() and sha(b)==origin['sha256'],'original synthetic bytes')
   original_bytes+=len(b)
 for kernel,indices,names in [('box',[0,2,9],p['cases'][:3]),('r4',[3,5,32],p['cases'][3:])]:
  previous=json.loads((B/('support/'+kernel+'_previous_protocol.json')).read_bytes());mp=Path(previous['input_root'])/previous['input_manifest']['path'];mb=mp.read_bytes()
  need(sha(mb)==previous['input_manifest']['sha256'],'qualified original manifest');cases=json.loads(mb)['cases']
  for index,new in zip(indices,names,strict=True):
   old=cases[index];need(new['expected_status']==old['expected_return' if kernel=='box' else 'expected_native_status'],'original status')
   for newkey,oldkey in [('wire','wire'),('header','binding' if kernel=='box' else 'expected_header'),('expected','output' if kernel=='box' else 'expected_output')]:
    need(new[newkey]['sha256']==old[oldkey]['sha256'] and new[newkey]['bytes']==old[oldkey]['bytes'],'original expected contract')
   if kernel=='r4' and index!=32:need(new['within'] is old['expected_within_radius4'],'radius predicate independent of status')
  old_elfs=list((Path(previous['execution_root'])/'worker').glob('*.so'))
  wanted=p['kernels'][kernel]['file']['sha256'];need(any(sha(q.read_bytes())==wanted for q in old_elfs),'same previously executed ELF')
 host=json.loads((B/'support/HOST_LIBRARY_PROBE_V2.json').read_bytes());hs=unwrap(host['status']);hr=unwrap(host['read']);hv=json.loads(hr['stdout']['text'])
 need(hs['state']=='succeeded' and hs['exit_code']==0 and hs['output_complete'] is True and hs['output_durable'] is True,'saved host probe complete')
 need(hv['files']==p['host_files'] and hv['target_ELF_loads']==hv['target_native_calls']==hv['FENV_function_calls']==0,'seven actual-host pins')
 host0=json.loads((B/'support/HOST_READONLY_TOOL_RECEIPTS.json').read_bytes());v=json.loads(unwrap(host0['read'])['stdout']['text'])
 need(v['machine']=='x86_64' and p['cpu_affinity']==[47] and 47 in v['affinity'],'recorded host/CPU')
 need(v['executable']['sha256']==p['host_files'][0]['sha256'],'interpreter same pin')
 pure=json.loads((F/'support/pure_controls.json').read_bytes());res=json.loads((F/'support/resource_controls.json').read_bytes())
 need(pure['status']==res['status']=='PASS' and len(pure['checks'])==63 and all(x['passed'] and x['accepted']==x['expected_accept'] for x in pure['checks']),'saved63 output/schema controls')
 need(pure['HIA_calls']==res['HIA_calls']==pure['reference_math']==res['new_reference_math']==0,'no actual reference/native qualification')
 need(len(pure['fake_parents'])==len(res['cases'])==2,'two initial plus two focused fake-parent cases')
 for x in res['cases']:
  q=B/'qualification/parent_resource_v2'/('case'+str(x['index']));b=(q/'host_execution_v1/LAUNCH_RESULT.json').read_bytes();a=json.loads(b)
  need(sha(b)==x['LAUNCH_RESULT_sha256'] and a['passed'] is False and a['reaped'] is True and a['child_exit_code']==0 and a['parse_error'] and a['work_accounting']=='UNKNOWN_OR_FAILED_RETAINED_INTENTS','real malformed terminal refusal')
  need(x['observed']==dict(AS=[1073741824]*2,CPU=[30]*2),'actual separate child caps')
  need((q/'host_frozen/launch_host_once.py').read_bytes()==(F/'launch_host_once.py').read_bytes(),'same repaired parent code')
 revision=json.loads((F/'PREEXECUTION_SOURCE_REVISION.json').read_bytes());old=(B/'preparation_revisions/parent_cpu_inheritance_v1/launch_host_once.py').read_bytes()
 need(sha(old)==revision['old_launch_sha256']==origin_map['launch_host_once.py']['sha256'] and sha((F/'launch_host_once.py').read_bytes())==revision['new_launch_sha256'],'preserved unexecuted parent revision')
 need(p['readiness']['actual_artifact_stage_authorized_by_this_protocol'] is False and all(type(x) is int and x==0 for x in p['scope'].values()),'synthetic-host-only scope')
 report=dict(review_status='PASS',protocol_sha256=sha(raw),execution_key=p['execution_key'],local_frozen_files_verified=35,source_ASTs=len(py),saved_actual_host_pins_verified=7,original_synthetic_files_compared=18,original_synthetic_bytes_compared=original_bytes,
  old_case_indices=dict(box=[0,2,9],r4=[3,5,32]),previously_executed_ELFs_unchanged=True,
  preserved_parent_hard_limit_revision_verified=True,pure_controls_observed=63,initial_fake_parent_cases_observed=2,focused_fake_child_limit_cases_observed=2,
  manual_control_findings=['Create-only CLAIM and pinned independent review precede one fork; worker30s/1GiB inherited safely before separate parent10s/256MiB limits.',
   'Strict parser rejects nonmapping/boolean/negative/missing/over-cap/unmatched counters and wrong identity. Parent accepts only complete6-case result, normal reaping, exit0, no timeout/group residue/parse/parent error.',
   'Actual six calls ordered exactly; native/load/FENV intents fsynced before calls. First failure stops remainder; no retry or reference fallback.',
   'Every guarded input/header/output buffer retained before and after; stable inputs, canaries, x87 control+MXCSR and FENV restoration checked.',
   'R4 exact full2048-byte comparison and independent within flag; rejection requires complete sentinel. Box full output normalizes only the separately bounded/search-counter word; empty-box status8 intentionally checks incomplete magic/version/header, not scratch equality.'],
  limitations=['Host-specific functional pre-admission only; no actual model/owner/MCP/artifact call authorized.',
   'Seven saved host files bind interpreter/ctypes and selected libraries, not the whole OS. Runtime rechecks all42 pins before/after.',
   'worker_wall_seconds45 is the parent wait threshold with cleanup/preparation overhead outside; do not claim a strict whole-job45s bound.',
   'Parent source reports wait4 child CPU and worker increment (nested); parent actual CPU is not measured. Keep parent10s cap distinct and do not label child CPU as whole-run CPU.',
   'Canary/control checks are this fixed ABI boundary evidence, not a general memory-safety or all-floating-environment proof.'],
  new_native_calls=0,new_ELF_loads=0,new_FENV_calls=0,new_model_calls=0,new_reference_evaluations=0,new_qualification_replays=0,review_CPU_seconds=time.process_time()-t,review_wall_before_receipt_seconds=time.monotonic()-w)
 (O/'VERIFIED_LOCAL_PINS.json').write_text(json.dumps(pins,sort_keys=True,indent=2)+'\n')
 (O/'INDEPENDENT_REVIEW.json').write_text(json.dumps(report,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
 need(not (F/'INDEPENDENT_REVIEW.json').exists(),'new independent review only');(F/'INDEPENDENT_REVIEW.json').write_bytes((O/'INDEPENDENT_REVIEW.json').read_bytes())
 print(json.dumps(dict(status='PASS',review_sha256=sha((O/'INDEPENDENT_REVIEW.json').read_bytes()),bytes=(O/'INDEPENDENT_REVIEW.json').stat().st_size,CPU_seconds=report['review_CPU_seconds'],file=str(O/'INDEPENDENT_REVIEW.json'))))
if __name__=='__main__':main()
