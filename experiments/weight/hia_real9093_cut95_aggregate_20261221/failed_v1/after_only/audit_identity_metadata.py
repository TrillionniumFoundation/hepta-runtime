"""Saved JSON/schema and source bytes only; never invokes RealPlan."""
from pathlib import Path
import hashlib
import json
import os

B=Path(__file__).resolve().parents[1]
A=Path('/tmp/wsp601614-midagg-real9093-recovery-20261221-v1/all147_original')
O=Path(__file__).resolve().parent
def sha(x):return hashlib.sha256(x).hexdigest()
def read(p):return json.loads(Path(p).read_bytes(),parse_float=str)
p=read(B/'source/PROTOCOL_FROZEN.json')
gpath=Path(p['dataset_roles']['geometry']['resolved']);graw=gpath.read_bytes();geometry=read(gpath)
rpath=Path(p['global_result']['resolved']);rraw=rpath.read_bytes();result=read(rpath)
family='5ee65e47f1c4182ad38052b3bec9ced1601a1e4d0a9cf8aab0ac37b48c0356ce'
assert sha(graw)==p['subject']['geometry_sha256']=='e7165d353240dde045c6a2c7b6130fa15029bbab5b336b0b55480fdedb3306be'
assert result['geometry_sha256']==geometry['original_family_report_sha256']==family
checks={
 'parent':result['parent_sha256']==p['subject']['parent_sha256'],
 'mistyped_geometry_file_comparison':result['geometry_sha256']==sha(graw),
 'status':result['status']=='CONDITIONAL_MATHEMATICAL_CORE_COMPLETE',
 'new_parameter_or_checkpoint_selected':result['new_parameter_or_checkpoint_selected'] is False,
 'value_or_ndu_optimum_claimed':result['value_or_ndu_optimum_claimed'] is False,
}
assert checks=={'parent':True,'mistyped_geometry_file_comparison':False,'status':True,
               'new_parameter_or_checkpoint_selected':True,'value_or_ndu_optimum_claimed':True}
rows=result['all147_families'];active=tuple(i for i in range(98) if i not in (25,29,78))
assert len(rows)==147 and len(active)==95
arm_count=0;empty_lists=0
for coordinate,row in enumerate(rows):
 assert row['coordinate']==coordinate
 assert row['status']==('ALL319_CONDITIONAL_CONSTRAINTS_COMPLETED' if coordinate in active else 'PRIOR_GEOMETRIC_EMPTY_NO_NEW_INVERSION')
 if coordinate not in active:continue
 for arm in ('inner','outer'):
  x=row[arm];assert set(x)=={'lower','upper','lower_witness','upper_witness','empty_states','interval'}
  assert type(x['lower']) is int and 0<=x['lower']<1<<64
  assert type(x['upper']) is int and 0<=x['upper']<1<<64
  for k in ('lower_witness','upper_witness'):
   assert x[k] is None or type(x[k]) is int and 0<=x[k]<319
  es=x['empty_states'];assert type(es)is list and all(type(i)is int and 0<=i<319 for i in es)
  assert es==sorted(set(es))
  iv=x['interval'];assert iv is None or type(iv)is list and len(iv)==2 and all(type(i)is int for i in iv) and 0<=iv[0]<=iv[1]<=0xfefffffe
  arm_count+=1;empty_lists+=bool(es)
sources=[]
for name in ('shared147_inverse.py','planning_contracts.py','family_metadata.py'):
 path=A/'preparation/source'/name;raw=path.read_bytes()
 sources.append({'path':str(path),'bytes':len(raw),'sha256':sha(raw)})
assert '"geometry_sha256": FAMILIES_SHA256' in (A/'preparation/source/shared147_inverse.py').read_text()
assert 'FAMILIES_SHA256 = "'+family+'"' in (A/'preparation/source/planning_contracts.py').read_text()
audit={'schema':'hepta.real9093.failed-v1.identity-schema-audit.v1',
 'scope':'saved JSON fields/schema, integer serialization widths, source text and raw hashes only',
 'global_result':{'path':str(rpath),'bytes':len(rraw),'sha256':sha(rraw)},
 'geometry_file':{'path':str(gpath),'bytes':len(graw),'sha256':sha(graw)},
 'five_original_predicates':checks,'original_family_report_sha256':family,
 'correct_identity_chain':'global_result.geometry_sha256 == GEOMETRY_DOMAINS.original_family_report_sha256 == original producer FAMILIES_SHA256; STATE headers and the geometry decoder separately bind full GEOMETRY_DOMAINS file SHA',
 'remaining_saved_global_schema':{'all_family_rows':147,'active_families':95,'prior_empty_families':52,'active_arm_rows':arm_count,'nonempty_empty_state_lists':empty_lists,'all_u64_fields_representable':True,'all_witnesses_in_319_states':True},
 'sources':sources,'new_midpoint_projection_inverse_reference_decoder_target_solver_Actor_DP_calls':0,
 'no_RealPlan_import_or_reexecution':True,'old_original_files_modified':False}
out=O/'IDENTITY_SCHEMA_AFTER_ONLY_AUDIT.json';raw=(json.dumps(audit,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
with out.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
out.chmod(0o600)
assert out.read_bytes()==raw
print(json.dumps({'path':str(out),'bytes':len(raw),'sha256':sha(raw),'five_predicates':checks,'active_arm_rows':arm_count}))
