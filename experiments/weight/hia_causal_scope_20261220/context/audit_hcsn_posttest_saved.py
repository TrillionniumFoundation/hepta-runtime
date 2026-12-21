"""Read only post-test HCSN outputs; no numeric library or model calls."""
import hashlib,json,sys
from pathlib import Path
root=Path('/tmp/hepta-wsp-ef9a-hcsn')
out=Path('/tmp/hepta-wsp-ef9a-runtime-context/HCSN_POSTTEST_SAVED_REVIEW.json')
files={}
def raw(name):
 b=(root/name).read_bytes();files[name]={'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()};return b
def read(name):return json.loads(raw(name))
p=read('POSTTEST_CONVERGENCE_PROTOCOL.json');r=read('POSTTEST_CONVERGENCE_RESULT.json')
source=raw('posttest_convergence.py');fit=read('FIT_DEV.json');decision=read('DECISION_RECEIPT.json')
assert hashlib.sha256(source).hexdigest()==r['source_sha256']==p['source_sha256']
assert files['POSTTEST_CONVERGENCE_PROTOCOL.json']['sha256']==r['protocol_sha256']
assert r['phase']=='POST_TEST_FIT_DEV_ONLY' and r['test_reopened'] is False
assert not any(x=='pendigits.tes' or x.startswith('TEST_') for x in r['root_files_opened'])
checked=[];gaps={'lbfgsb':[],'gradient_cg':[]};grads={'lbfgsb':[],'gradient_cg':[]}
for name,model in r['results'].items():
 parent=raw(name+'.hcsnq')
 for mask,arm in model['arms'].items():
  assert arm['lambda']==fit[name]['selection'][mask]['lambda']
  for method in ('lbfgsb','gradient_cg'):
   a=arm[method];candidate=raw(a['candidate'])
   assert hashlib.sha256(candidate).hexdigest()==a['candidate_sha256']
   assert len(candidate)==len(parent)==1526 and candidate[:806]==parent[:806]
   if mask=='no_bias':assert candidate[1446:]==parent[1446:]
   if mask=='bias_only':assert candidate[806:1446]==parent[806:1446]
   assert a['certified_converged'] is True
   assert a['normalized_gradient']<=p['acceptance']['normalized_original_coordinate_gradient_l2']
   assert 0<=a['objective_gap_stable']<=p['acceptance']['quadratic_gap_over_max_1_Jridge']*max(1.,arm['ridge_objective'])
   assert not any('test' in k.lower() for k in a)
   assert a['fit']['rows']==5999 and a['development']['rows']==1495
   checked.append({'model':name,'mask':mask,'method':method,'candidate_sha256':a['candidate_sha256'],'body76_unchanged':True})
   gaps[method].append(a['objective_gap_stable']);grads[method].append(a['normalized_gradient'])
assert len(checked)==12
assert len(decision['decisions'])==12 and all(d['action']=='REJECT_PROMOTION' for d in decision['decisions'])
assert len(decision['incumbents'])==2 and all(d['action']=='KEEP_ORIGINAL_CHECKPOINT' for d in decision['incumbents'])
assert decision['test_result_sha256']==hashlib.sha256(raw('TEST_RESULT.json')).hexdigest()
assert decision['freeze_sha256']==hashlib.sha256(raw('FREEZE.json')).hexdigest()
result={'schema':'hepta.hcsn.posttest-independent-saved-review.v1','success':True,
 'phase':'POST_TEST_FIT_DEV_ONLY','source_files':files,'checked_candidates':checked,
 'max_saved_gap':{m:max(v) for m,v in gaps.items()},'max_saved_normalized_gradient':{m:max(v) for m,v in grads.items()},
 'actual_numeric_residuals_not_recomputed':True,'same_selected_lambda_verified':True,
 'test_artifacts_absent_from_recorded_open_set':True,'promotion_decision_consistent':True,
 'model_or_training_or_test_calls':0,'new_test_quality_claim':False}
with out.open('x') as f:json.dump(result,f,sort_keys=True,indent=2);f.write('\n')
print(json.dumps({k:v for k,v in result.items() if k not in ('source_files','checked_candidates')},sort_keys=True))
