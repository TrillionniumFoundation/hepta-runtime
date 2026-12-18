"""Verify retained evidence only; zero native/Actor/model invocation."""
from pathlib import Path
import base64,hashlib,json
ROOT=Path(__file__).resolve().parent
def data(n):return (ROOT/n).read_bytes()
def obj(n):return json.loads(data(n))
def sha(b):return hashlib.sha256(b).hexdigest()
p=obj('PROTOCOL_FROZEN.json')
assert sha(data('PROTOCOL_FROZEN.json'))=='33987355e3f4035be17576bb07843d2153e8efe820d985a20b31e60a61e9bf81'
for pin in p['source_files']:
    b=data('source/'+pin['path']);assert (len(b),sha(b))==(pin['bytes'],pin['sha256'])
r=obj('evidence/output/RESULT.json');s=obj('evidence/SUPERVISOR_RESULT.json')
assert r['passed'] and s['passed'] and s['exit_code']==0 and s['timed_out'] is False
assert s['result']==r and s['result_sha256']==sha(data('evidence/output/RESULT.json'))
for key in ('build','calls','input_freeze'):
    pin=r[key];b=data('evidence/output/'+pin['path']);assert (len(b),sha(b))==(pin['bytes'],pin['sha256'])
kernel=base64.b64decode(data('kernel/saved_head_seq48.so.base64').strip(),validate=True)
assert (len(kernel),sha(kernel))==(r['kernel_bytes'],r['kernel_sha256'])
for change in obj('source/EXPERIMENTAL_COMPILER_MANIFEST.json')['changes']:
    assert sha(data('compiler_delta/'+change['path']))==change['after_sha256']
freeze=obj('evidence/output/INPUTS_FROZEN.json');calls=obj('evidence/output/CALL_RESULTS.json')
assert freeze['native_calls']==freeze['assembly_calls']==freeze['emission_calls']==0
assert len(freeze['cases'])==len(calls)==r['native_calls']==r['native_calls_returned']==141
for i,(case,call) in enumerate(zip(freeze['cases'],calls)):
    assert call['ordinal']==i and call['name']==case['name'] and call['export']==case['export']
    assert call['passed'] and call['status']==case['expected_status']
    assert call['input_unchanged'] and call['canaries_unchanged'] and call['mxcsr_restoration_passed']
    assert call['mxcsr_before']==call['mxcsr_after']
    if case['mxcsr'] is not None:assert call['mxcsr_before']==case['mxcsr']
    if case['expected_status']==0:
        assert call['exact_expected_words_equal'] and call['output_sha256']==case['expected_sha256']
    else:assert call['complete_output_unchanged']
old=obj('source/PRIOR_PHASE1_RESULT.json')
assert sha(data('source/PRIOR_PHASE1_RESULT.json'))==r['prior_result_sha256']
assert not old['passed'] and old['native_calls']==old['compile_wrapper_calls']==0
assert old==obj('prior_abi_refusal/evidence/output/RESULT.json')
for key,value in r['cumulative_counts_including_ABI_refusal'].items():assert value==old[key]+r[key]
assert r['cumulative_counts_including_ABI_refusal']['assembly_calls']==4
assert r['cumulative_counts_including_ABI_refusal']['emission_calls']==2
assert r['full71433_saved_state_qualification']=='PENDING' and r['model_quality_admission'] is False
print(json.dumps({'passed':True,'native_calls_in_retained_run':141,'new_native_calls':0,'full71433':'PENDING'},sort_keys=True))
