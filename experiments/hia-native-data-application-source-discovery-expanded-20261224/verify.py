from pathlib import Path
import copy,hashlib,json,sys
from discover import make,query,X64,A64
root=Path(sys.argv[1]);manifest=Path(sys.argv[2]);out=Path(sys.argv[3])
raw=manifest.read_bytes();m=json.loads(raw)
def canonical(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
expected=make(root);assert raw==canonical(expected) and m==expected
positives=[]
for operation in ('size','canonical_bytes'):
 for target,scope in ((X64,'source_local_observed'),(A64,'source_emulated_observed')):
  for n in (0,1,10,43689,43690,1<<20):
   for stage in (None,24*n+24 if 24*n+24<=1<<20 else 1<<20):
    result=query(m,operation,target,scope,n,stage)
    assert result is not None and result['default_selection'] is None and result['no_execution_or_admission_authority']
    actual=[x['profile'] for x in result['choices']]
    wanted=(['raw_size','size_stream','size_quarter','size_ascii','size_integer'] if target==X64 else ['raw_size','size_ascii']) if operation=='size' else ['full_writer']
    if operation=='canonical_bytes' and n<=43689 and stage is not None and stage>=24*n+24:
     wanted+=['staged','quarter','ascii','word','sort'] if target==X64 else ['quarter','word','sort']
    assert actual==wanted,(operation,target,n,stage,actual,wanted)
    positives.append({'operation':operation,'target':target,'raw_bytes':n,'stage_bytes':stage,'choices':actual})
negative=[]
for name,args in [('unknown_op',('decode',X64,'source_local_observed',2,72)),('windows',('canonical_bytes','x86_64-pc-windows-msvc','source_local_observed',2,72)),('physical_arm',('canonical_bytes',A64,'physical',2,72)),('x64_wrong_scope',('size',X64,'source_emulated_observed',2,72)),('guest_wrong_scope',('size',A64,'source_local_observed',2,72)),('negative_size',('size',X64,'source_local_observed',-1,72)),('oversize',('canonical_bytes',X64,'source_local_observed',(1<<20)+1,72)),('bool_length',('canonical_bytes',X64,'source_local_observed',True,72)),('negative_stage',('canonical_bytes',X64,'source_local_observed',2,-1)),('oversize_stage',('canonical_bytes',X64,'source_local_observed',2,(1<<20)+1)),('bool_stage',('canonical_bytes',X64,'source_local_observed',2,True))]:
 assert query(m,*args) is None;negative.append(name)
assert [r['profile'] for r in query(m,'canonical_bytes',X64,'source_local_observed',8,24*8+23)['choices']]==['full_writer']
for label,edit in [('claimed_production',lambda x:x.update(production_activated=True)),('forged_source',lambda x:x['profiles'][0]['source'].update(sha256='f'*64)),('forged_arm',lambda x:next(p for p in x['profiles'] if p['profile']=='ascii').update(a64_actual_evidence=x['profiles'][0]['a64_actual_evidence'])),('hidden_default',lambda x:x['heldout_context_policy'].update(no_default_selection=False)),('removed_negative',lambda x:x['heldout_context_policy'].update(selected_vs_all_ascii=2))]:
 other=copy.deepcopy(m);edit(other);assert canonical(other)!=canonical(expected);negative.append(label)
report={'schema':'native-data-source-discovery-actual.v1','manifest_sha256':hashlib.sha256(raw).hexdigest(),'actual_positive_queries':len(positives),'actual_negative_controls':len(negative),'positive':positives,'negative':negative,'explicit_stage_short_returns_full_only':True,'actual_profile_source_count':len(m['profiles']),'installed_mcp_qualified':False,'production':False}
out.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps({k:v for k,v in report.items() if k not in ('positive','negative')},sort_keys=True))
