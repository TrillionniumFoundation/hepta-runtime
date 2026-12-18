"""Offline receipt verification; no native, Actor, optimization or value-DP call."""
from pathlib import Path
import base64,hashlib,json
ROOT=Path(__file__).resolve().parent
def raw(name):return (ROOT/name).read_bytes()
def obj(name):return json.loads(raw(name))
def sha(data):return hashlib.sha256(data).hexdigest()
p=obj('PROTOCOL_FROZEN.json')
assert sha(raw('PROTOCOL_FROZEN.json'))=='7175fb232f2e0f887ce3e2830b2a0acf2acb6e486dcc09f3d917ac7a25f3417c'
for pin in p['source_files']:
    data=raw('source/'+pin['path'])
    assert (len(data),sha(data))==(pin['bytes'],pin['sha256'])
r=obj('evidence/output/RESULT.json');s=obj('evidence/SUPERVISOR_RESULT.json')
assert r['passed'] and s['passed'] and s['result']==r and s['result_sha256']==sha(raw('evidence/output/RESULT.json'))
assert s['exit_code']==0 and s['timed_out'] is False
for key in ('input_freeze','calls','build'):
    pin=r[key];data=raw('evidence/output/'+pin['path'])
    assert (len(data),sha(data))==(pin['bytes'],pin['sha256'])
kernel=base64.b64decode(raw('kernel/f64_first_legal_argmax.so.base64').strip(),validate=True)
assert (len(kernel),sha(kernel))==(r['kernel_bytes'],r['kernel_sha256'])
inputs=obj('evidence/output/INPUTS_FROZEN.json');calls=obj('evidence/output/CALL_RESULTS.json')
assert inputs['native_calls']==inputs['compile_calls']==inputs['Actor_calls']==0
assert len(inputs['cases'])==len(calls)==r['native_calls']==r['native_calls_returned']==233
positive=refusal=0
for i,(case,call) in enumerate(zip(inputs['cases'],calls)):
    assert call['ordinal']==i and case['name']==call['name'] and call['passed']
    assert call['status']==case['expected_status'] and call['input_unchanged'] and call['canaries_unchanged']
    if case['expected_status']==0:
        positive+=1
        assert call['expected_actions_equal'] and call['output_sha256']==case['expected_sha256']
    else:
        refusal+=1
        assert call['complete_output_unchanged']
assert positive==170 and refusal==63
assert all(x['name'].startswith('BP4_') for x in inputs['cases'][:161])
assert sum(x['output_bytes'] for x in inputs['cases'][:161])==71433
assert inputs['BP4_policy_sha256']==r['BP4_policy_sha256']==p['BP4_policy_sha256']
assert obj('evidence/output/EMISSION_RECEIPT.json')['exports']==['hia_f64_first_legal_argmax_v1']
old=obj('source/PRIOR_ATTEMPT_RESULT.json')
assert old['assembly_calls']==old['emission_calls']==1 and old['compile_wrapper_calls']==old['native_calls']==0
assert sha(raw('source/PRIOR_ATTEMPT_RESULT.json'))==r['prior_attempt_result_sha256']
for key in ('assembly_calls','emission_calls','compile_calls','compile_wrapper_calls','native_calls','native_calls_returned','Actor_calls','optimizer_calls','value_DP_passes','model_weight_writes','new_worlds','new_statistical_slots'):
    assert old[key]+r[key]==r['cumulative_counts_including_export_refusal'][key]
print(json.dumps({'passed':True,'saved_rows':71433,'positive_calls':170,'refusal_calls':63,'new_native_calls':0,'model_quality_admission':False},sort_keys=True))

