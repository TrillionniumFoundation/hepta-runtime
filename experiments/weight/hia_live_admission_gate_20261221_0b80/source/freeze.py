# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One preparation/freeze of fixed records; no model, Actor, DP or native execution."""
import copy
import hashlib
import importlib.util
import json
import os
import pathlib
import platform
import sys
import time
from contract import I_BITS,Q_BITS,IDENTITY_FIELDS,QUALITY_FIELDS,layout
from typed_adapter import encode,canonical_bytes
from raw_reference import assess_raw
from generate_native import generate
ROOT=pathlib.Path(__file__).resolve().parent
INPUT=ROOT/'inputs'
EVENT=ROOT/'event'
def sha(b):return hashlib.sha256(b).hexdigest()
def write(path,data):
    if not isinstance(data,(bytes,bytearray)):
        data=(json.dumps(data,sort_keys=True,indent=2,ensure_ascii=False,allow_nan=False)+'\n').encode()
    with path.open('xb') as f:f.write(data)
    return {'path':str(path.relative_to(ROOT)),'bytes':len(data),'sha256':sha(data)}
def main():
    lock=os.open(ROOT/'PREPARE_ONCE.lock',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    os.write(lock,b'one preparation; 0 native/VM/Actor/DP\n');os.close(lock)
    started=time.monotonic_ns()
    for pin in json.loads((INPUT/'ASSET_PINS.json').read_text()):
        data=(INPUT/pin['name']).read_bytes()
        if len(data)!=pin['bytes'] or sha(data)!=pin['sha256']:
            raise ValueError('input pin mismatch '+pin['name'])
    spec=importlib.util.spec_from_file_location('original_admission',INPUT/'original_admission.py')
    old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
    original=old.strict_loads((INPUT/'COUNTERFACTUAL_SCHEMA_CONTROLS.json').read_text())
    assert len(original)==22
    records=[]
    for x in original:
        decision=old.assess(x['evidence'],x['slot'])
        assert decision==x['decision'],x['name']
        records.append({'name':x['name'],'scope':x['scope'],
                        'evidence':x['evidence'],'slot':x['slot'],
                        'original_decision':decision,'source':'original22'})
    ae=old.strict_loads((INPUT/'A_EVIDENCE_BINDING.json').read_text())
    slot=old.strict_loads((INPUT/'A_REVIEW_SLOT.json').read_text())
    records.append({'name':'actual-A-declined','scope':'actual retained A evidence; no new model evaluation',
                    'evidence':ae,'slot':slot,'original_decision':old.assess(ae,slot),
                    'source':'actual-A'})
    fx=old.strict_loads((INPUT/'FIXTURE_REJECTION.json').read_text())
    assert old.assess(fx['proposed'],fx['slot'])==fx['decision']
    records.append({'name':'actual-MCP-misbound-A-fixture','scope':fx['scope'],
                    'evidence':fx['proposed'],'slot':fx['slot'],
                    'original_decision':fx['decision'],'source':'actual-MCP'})
    for name,mutation in [
        ('maximum-u64-generation-valid',lambda e,s:(e.update(generation=str(2**64-1)),s.update(generation=str(2**64-1)))),
        ('generation-over-u64-unsupported',lambda e,s:(e.update(generation=str(2**64)),s.update(generation=str(2**64)))),
        ('net-numerator-over-u64-unsupported',lambda e,s:e['ndu'].update(net_gain_exact=str(2**64))),
        ('mean-denominator-over-u64-unsupported',lambda e,s:e['science']['laws']['independent'].update(mean_root_delta_exact='1/'+str(2**64)))]:
        e,s=copy.deepcopy(original[0]['evidence']),copy.deepcopy(original[0]['slot'])
        mutation(e,s)
        records.append({'name':name,'scope':'synthetic bounded-representation control only',
                        'evidence':e,'slot':s,'original_decision':old.assess(e,s),
                        'source':'four-boundary-controls'})
    assert len(records)==28
    EVENT.mkdir(exist_ok=False)
    (EVENT/'raw_records').mkdir()
    typed=[];expected=[];cases=[];pins=[]
    for i,r in enumerate(records):
        e,s=r['evidence'],r['slot'];w=encode(e,s);answer=assess_raw(e,s)
        # Exact equivalence to the preexisting semantic gate on the old fit domain.
        if i<22 or i in [22,23,24,25]:
            assert answer['eligible_for_review']==r['original_decision']['eligible_for_review'],r['name']
        else:
            assert r['original_decision']['eligible_for_review'] and not answer['eligible_for_review']
            assert answer['quality_mask'] & Q_BITS['RATIONAL_UNSUPPORTED']
        r['record_sha256']=w['record_sha256']
        pins.append(write(EVENT/'raw_records'/f'{i:02}.json',w['record_bytes_utf8'].encode()))
        typed.append({'index':i,'name':r['name'],'record_sha256':w['record_sha256'],
                      'identity':w['identity'],'quality':w['quality'],
                      'arguments':w['arguments']})
        expected.append({'index':i,'name':r['name'],'record_sha256':w['record_sha256'],**answer})
        for f,a,key in [('wsp_identity_gate_v1',w['arguments'][0],'identity_mask'),
                        ('wsp_quality_gate_v1',w['arguments'][1],'quality_mask')]:
            cases.append({'function':f,'arguments':a,
                          'expected':{'status':'returned','values':[answer[key]]}})
    actual=expected[22]
    assert actual['identity_mask']==0
    for name in ['CORE_SCHEMA_UNSUPPORTED','ENTRY_ABI_UNSUPPORTED',
                 'INDEPENDENT_REGRESSION','NDU_UNPRICED','RATIONAL_UNSUPPORTED']:
        assert actual['quality_mask'] & Q_BITS[name]
    assert sum(x['eligible_for_review'] for x in expected)==2
    grammar_controls=['{"x":1,"x":2}','{"x":NaN}','{"x":Infinity}']
    for t in grammar_controls:
        try:old.strict_loads(t)
        except ValueError:pass
        else:raise AssertionError('strict JSON control unexpectedly passed')
    source,stats=generate()
    pins.append(write(EVENT/'admission_gate.hepta',source.encode()))
    pins.append(write(EVENT/'LAYOUT.json',layout()))
    pins.append(write(EVENT/'RAW_RECORDS.json',records))
    pins.append(write(EVENT/'TYPED_RECORDS.json',typed))
    pins.append(write(EVENT/'EXPECTED.json',expected))
    pins.append(write(EVENT/'WORKLOAD.json',{'schema':'hepta.hia.agent.workload.v1',
                     'warmup_iterations':0,'repetitions':1,'cases':cases}))
    pins.append(write(EVENT/'OBJECTIVE.json',{'schema':'hepta.hia.agent.objective.v1',
                 'allow_unchanged':True,'metric':'artifact_bytes','min_improvement_ratio':0,
                 'require_net_benefit':False,'required_claims':['core_admission']}))
    pins.append(write(EVENT/'COST_POLICY.json',{'schema':'hepta.hia.agent.cost-policy.v1',
                 'expected_invocations':'0','external_costs':{'discovery_wall_ns':None,
                     'model_tokens':None,'model_wall_ns':None},'external_costs_complete':False}))
    pins.append(write(EVENT/'GENERATION_STATS.json',stats))
    for name in ['contract.py','typed_adapter.py','raw_reference.py','generate_native.py','freeze.py']:
        p=ROOT/name;b=p.read_bytes();pins.append({'path':name,'bytes':len(b),'sha256':sha(b)})
    protocol={
      'schema':'hepta.wsp.live-admission-kernel-protocol.v1',
      'scope':'bounded two-export HIA v8 functional correctness; no authority or scientific improvement',
      'previous_client_commit':'6d3cb6c9e5c203e328075000e5767193668c6ace',
      'immutable_A_receipt_commit':'dabc65aca450dc104f4feeee98b2006729e79eb7',
      'reviewed_layout_sha256':'cc2c3d0c9522c4934ed6622eb3574600b989047298200298ef792d7ead3f05ca',
      'input_pins':json.loads((INPUT/'ASSET_PINS.json').read_text()),
      'frozen_files':pins,'record_count':28,'case_count':56,
      'planned_paired_native_calls':112,'planned_paired_VM_calls':112,
      'baseline':'exactly the same admitted Core and emitted shared artifact as candidate',
      'oracle':'original raw-JSON reference plus unchanged original assess decisions; does not consume typed args or HIA output',
      'u64_generation_max_threshold':10**19,
      'count_bound_before_sum':10**9,'three_root_sum_max':3*10**9,
      'rational_domain':'canonical signed-magnitude u64 numerator and positive u64 denominator; oversized raw strings retained, payload zero and explicit unsupported tag',
      'no_fraction_truncation':True,
      'actual_A_extra_bounded_refusal':'both exact mean fractions exceed this u64 domain; original regression and unpriced reasons remain',
      'native_limited_proof':'finite functional cases only; no universal backend refinement claim',
      'client_trust_boundary':['strict JSON parsing','canonical typed conversion','evidence authenticity',
                              'pair both exports with one exact record and workload',
                              'immutable receipt retention','parameter transaction and generation ownership'],
      'server_quality_schema_enforcement':False,'UtilityContributionV1_integration':False,
      'execution_authority_granted':False,'production_admission':False,
      'limits':{'Actor':0,'DP':0,'fit':0,'adopt':0},
      'catalog_sha256':'61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8',
      'backend_implementation_sha256':'929d12c5e99c8df5cc8c138aad7e9d527560b31dd8953126beec0a2920f0febe',
      'worker_implementation_sha256':'7f767953145e722f4cf62cbb4e3617fa2f9b388f3940ad926b5bb9a7309ae642',
      'prepare_host':'rog','prepare_python':sys.version,'prepare_platform':platform.platform(),
      'grammar_controls_outer_only':3,'new_Actor_DP_or_native_before_freeze':0}
    protocol_pin=write(EVENT/'PROTOCOL.json',protocol)
    receipt={'schema':'hepta.wsp.admission-kernel-freeze.v1','protocol':protocol_pin,
             'source':next(x for x in pins if x['path']=='event/admission_gate.hepta'),
             'workload':next(x for x in pins if x['path']=='event/WORKLOAD.json'),
             'records':28,'cases':56,'bounded_review_eligible_synthetic_only':2,
             'actual_A_expected':actual,'prepare_wall_ns':time.monotonic_ns()-started,
             'new_native_calls':0,'new_VM_calls':0,'Actor_calls':0,'DP_calls':0}
    write(EVENT/'FREEZE_RECEIPT.json',receipt)
    print(json.dumps(receipt))
if __name__=='__main__':
    try:main()
    except BaseException as exc:
        p=ROOT/'PREPARATION_ERROR.json'
        if not p.exists():p.write_text(json.dumps({'type':type(exc).__name__,'message':str(exc),
                                                 'native_calls':0,'Actor':0,'DP':0})+'\n')
        raise
