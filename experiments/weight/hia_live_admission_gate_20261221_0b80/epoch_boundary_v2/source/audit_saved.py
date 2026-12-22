# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read-only independent audit of four malformed-epoch cases; no HIA/model execution."""
import hashlib,json,pathlib,time
ROOT=pathlib.Path(__file__).resolve().parent
V1=ROOT.parent/'wsp0b80-hia-admission-gate-v1'
def read(p):return json.loads(p.read_text())
def check(pin):
 p=pathlib.Path(pin['path']);b=p.read_bytes()
 assert len(b)==pin['bytes'] and hashlib.sha256(b).hexdigest()==pin['sha256'],str(p)
def main():
 start=time.monotonic_ns();p=read(ROOT/'PROTOCOL.json')
 assert hashlib.sha256((ROOT/'PROTOCOL.json').read_bytes()).hexdigest()=='35c889a8e705fee9c1133add543c3d23d124292adb2c87d8b24d9eba433d29f9'
 for x in p['input_pins']+p['frozen_files']:check(x)
 old=read(V1/'event/PROTOCOL.json')
 assert hashlib.sha256((V1/'event/PROTOCOL.json').read_bytes()).hexdigest()==p['previous_protocol_sha256']
 for x in old['frozen_files']:check({**x,'path':str(V1/x['path'])})
 meta=read(ROOT/'actual/ARTIFACT_REFS.json')
 for name,ref in meta['refs'].items():
  assert hashlib.sha256((ROOT/'actual'/(name.upper()+'.json')).read_bytes()).hexdigest()==ref['sha256']
 m,c,e=[read(ROOT/'actual'/(n+'.json')) for n in ['MEASUREMENTS','COST','EVALUATION']]
 w=read(ROOT/'WORKLOAD.json');expected=read(ROOT/'EXPECTED.json')
 raw=read(ROOT/'RAW_RECORDS.json');typed=read(ROOT/'TYPED_RECORDS.json')
 assert len(w['cases'])==m['planned_cases']==len(m['observations'])==8
 assert len(raw)==len(expected)==len(typed)==4
 assert m['planned_workload_complete'] is True and e['report_complete'] is True
 assert e['termination_confirmed'] is True and e['adopted'] is False
 core=e['candidate_core_sha256'];native=e['candidate_artifact']['sha256']
 assert core==e['baseline_core_sha256']==p['core_unchanged_sha256']
 assert native==e['baseline_artifact']['sha256']=='e0aec7c8f0715bb57644e691cf1f53f8d965148442a37fb247a718a513fbc625'
 checked=[]
 for i,(case,obs) in enumerate(zip(w['cases'],m['observations'])):
  assert obs['index']==i and obs['function']==case['function'] and obs['arguments']==case['arguments']
  assert len(case['arguments'])==[128,108][i%2]
  assert all(type(v) is int and 0<=v<2**32 for v in case['arguments'])
  wanted=case['expected'];value=expected[i//2][['identity_mask','quality_mask'][i%2]]
  assert wanted=={'status':'returned','values':[value]}
  for channel in ['baseline_native','candidate_native','baseline_vm','candidate_vm']:
   got=obs[channel];assert got['status']=='returned' and got['values']==[value],(i,channel)
   if channel.endswith('_native'):assert got['mismatch'] is False
   else:
    assert got['ledger']['program_sha256']==core
    assert all(v==0 for v in got['ledger']['resources'].values())
  checked.append({'case':i,'record':i//2,'function':case['function'],'value':value,'four_channels_equal':True})
 for i,record in enumerate(raw):
  before=record['original_reference'];after=record['corrected_reference']
  assert before['identity_mask']^after['identity_mask']==16384
  assert after['identity_mask']==expected[i]['identity_mask']==278532
  assert after['quality_mask']==expected[i]['quality_mask']==[16,16,0,0][i]
  assert before['eligible_for_review'] is False and after['eligible_for_review'] is False
  record_bytes=(json.dumps(record['record'],sort_keys=True,separators=(',',':'),ensure_ascii=False)+'\n').encode()
  digest=hashlib.sha256(record_bytes).hexdigest()
  assert digest==record['record_sha256']==typed[i]['record_sha256']
  words=[int.from_bytes(bytes.fromhex(digest)[j:j+4],'little') for j in range(0,32,4)]
  ia,qa=w['cases'][2*i]['arguments'],w['cases'][2*i+1]['arguments']
  assert ia[:8]==qa[1:9]==qa[9:17]==words
 native_calls=vm_calls=0;native_ns={};child_ns={}
 for label in ['baseline','candidate']:
  run=m['native_runs'][label]['normal'];report=run['report']
  assert run['status']=='returned' and run['returncode']==0 and run['termination_confirmed'] is True
  assert report['complete'] is True and report['completed_cases']==report['planned_cases']==8
  assert report['measured_calls']==8 and report['warmup']==0 and report['repetitions']==1
  assert report['artifact_sha256']==native and m['native_runs'][label]['traps']==[]
  native_calls+=report['measured_calls'];native_ns[label]=int(report['total_native_ns']);child_ns[label]=int(run['wall_ns'])
  ref=m['reference_runs'][label]
  assert ref['status']=='returned' and ref['returncode']==0 and ref['termination_confirmed'] is True
  assert ref['report']['complete'] is True
  vm_calls+=len(ref['report']['observations'])
 assert native_calls==vm_calls==16
 status=meta['evaluate_status'].get('structuredContent')
 if status is None:status=json.loads(meta['evaluate_status']['content'][0]['text'])
 assert status['state']=='succeeded' and status['exit_code']==0 and status['terminal_publication_confirmed'] is True
 assert c['entries_truncated'] is False and c['external_costs_complete'] is False
 assert c['full_search_cost_complete'] is False and c['net_optimization_benefit_proved'] is False
 out={'schema':'hepta.wsp.live-admission-epoch-independent-readback.v2',
  'protocol_sha256':'35c889a8e705fee9c1133add543c3d23d124292adb2c87d8b24d9eba433d29f9',
  'records':4,'cases':8,'native_calls':native_calls,'VM_calls':vm_calls,
  'native_execution_observed':True,'observations_compared':32,'mismatches':0,
  'original28_files_unchanged':True,'unchanged_core_sha256':core,'unchanged_native_sha256':native,
  'original_reference_missing_bit':16384,'identity_masks':[x['identity_mask'] for x in expected],
  'quality_masks':[x['quality_mask'] for x in expected],
  'all_rejected_before_and_after_reference_correction':True,'raw_record_pairs_bound':4,
  'native_call_ns_including_ctypes':native_ns,'native_child_wall_ns':child_ns,
  'reference_wall_ns':int(m['reference_wall_ns']),'evaluation_wall_ns':int(c['evaluation_wall_ns_through_report']),
  'cost_prefix_entries':len(c['entries']),'cost_entries_all_attributed_to_this_task':False,
  'external_costs_complete':False,'full_search_cost_complete':False,'net_optimization_benefit_proved':False,
  'scientific_quality_of_A_passed':False,'server_quality_schema_enforcement':False,
  'production_admission':False,'new_Actor':0,'new_DP':0,'new_fit':0,'adopt_calls':0,
  'audit_new_native_or_VM_calls':0,
  'scope':'finite four malformed-epoch records; no universal arbitrary-JSON bitmap-equivalence claim',
  'artifact_readback_shas':{n:r['sha256'] for n,r in meta['refs'].items()},
  'checked_pins':len(p['input_pins'])+len(p['frozen_files'])+len(old['frozen_files']),
  'audit_wall_ns':time.monotonic_ns()-start,'per_case':checked}
 with (ROOT/'actual/INDEPENDENT_READBACK.json').open('x') as f:json.dump(out,f,sort_keys=True,indent=2);f.write('\n')
 print(json.dumps({k:v for k,v in out.items() if k!='per_case'}))
if __name__=='__main__':main()
