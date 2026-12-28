#!/usr/bin/env python3
"""Independent saved-receipt check; never imports or executes either verifier."""
import argparse
import hashlib
import json
import pathlib
import time


def pin(data):
    return {"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}


def main():
    p=argparse.ArgumentParser();p.add_argument('--v2',required=True);p.add_argument('--v1',required=True);p.add_argument('--out',required=True);a=p.parse_args()
    cpu,wall=time.process_time(),time.monotonic();root=pathlib.Path(a.v2);old=pathlib.Path(a.v1);read_pins={}
    def read(name):
        b=(root/name).read_bytes();read_pins[name]=pin(b);return b
    def doc(name):return json.loads(read(name))
    source=read('verify_evidence_v2.py');assert pin(source)=={'bytes':20004,'sha256':'c2798449185eab18a3c75d5a9650219cc27e6c26e245b98c430abd3c68dea133'}
    read('qualify_readonly_v2.py')
    result=doc('qualification_v1/RESULT.public.json');assert pin((root/'qualification_v1/RESULT.public.json').read_bytes())=={'bytes':2915,'sha256':'1b6d5909668818cf0d7c6c226340024e194b3a649ab410d80e28151504fbd8fe'}
    actual=doc('qualification_v1/ACTUAL_VERIFY.stdout.private.json');inv=doc('qualification_v1/ACTUAL_VERIFY.invocation.private.json')
    assert inv['exit_code']==0 and read('qualification_v1/ACTUAL_VERIFY.stderr.private.log')==b''
    assert actual['status']=='verified_complete_saved_binding' and actual['quality_proved'] is False and actual['new_native_calls']==0
    assert actual['generation']=='1' and len(actual['trials'])==1
    assert result['verifier']==pin(source) and result['status']=='passed' and result['case_count']==13
    assert result['new_native_calls']==result['new_model_calls']==0 and result['actual_v1_readonly_CLI_invocations']==1
    assert len(result['cases'])==13 and all(c['new_native_calls']==0 for c in result['cases'])
    expected={'coordinator_generation':'CoordinatorBinding','hia_transaction':'HiaBinding',
        'inverse_adapter_invocation':'NativeReceiptBinding','forward_requires_null_transaction':'HiaBinding',
        'inverse_expected_payload':'NativeReceiptBinding','quality_transaction':'QualityBinding',
        'result_journal_reference':'ResultBinding','result_receipt_reference':'ResultBinding',
        'forward_null_after_rebound_hash':'NativeReceiptBinding','final_restore_event':'EventBinding'}
    negative={c['name']:c for c in result['cases'] if c['status']=='rejected_as_expected'}
    assert set(negative)==set(expected) and all(negative[k]['code']==v for k,v in expected.items())
    mutations=doc('qualification_v1/MUTATIONS.private.json');assert len(mutations)==10
    assert {m['name']:m['expected_error'] for m in mutations}==expected
    special=next(m for m in mutations if m['name']=='forward_null_after_rebound_hash')
    forward=special['files']['HIA_CALL_0001.private.json'].encode();binding=json.loads(special['files']['HIA_BINDING.private.json'])
    assert json.loads(forward)['transaction_id']=='0'*32
    assert binding['forward_native_receipt']=={'file':'HIA_CALL_0001.private.json',**pin(forward)}
    partial=[c for c in result['cases'] if c['status']=='incomplete_as_expected']
    assert [(c['name'],c['saved_receipt_count_lower_bound']) for c in partial]==[('missing_all_partial',0),('forward_only_partial',1)]
    unchanged=doc('qualification_v1/SOURCE_AND_WORKSPACE_UNCHANGED.private.json')
    workspace=old/'qualification_v1/valid_workspace';current={}
    for path in workspace.rglob('*'):
        if path.is_file():
            st=path.stat();current[path.relative_to(workspace).as_posix()]={'identity':pin(path.read_bytes()),'mode':st.st_mode&0o777,'mtime_ns':str(st.st_mtime_ns)}
    assert current==unchanged['workspace']
    assert {n:pin((old/n).read_bytes()) for n in unchanged['source']}==unchanged['source']
    state=json.loads((workspace/'COORDINATOR_STATE.json').read_bytes());marker=json.loads((workspace/'RESEARCH_WORKSPACE.json').read_bytes())
    assert actual['workspace_id']==marker['workspace_id'] and actual['writer_dependencies']==pin((old/'DEPENDENCIES.json').read_bytes())
    row=state['history'][0];trial=workspace/'trials'/row['trial'];t=actual['trials'][0]
    assert t['trial']==row['trial'] and t['generation']==row['generation'] and t['quality_proved'] is False
    assert t['status']=='verified_complete_saved_binding' and t['saved_native_receipt_count']==2
    for field,name in [('plan','PLAN.private.json'),('journal','JOURNAL.json'),('coordinator_binding','COORDINATOR_BINDING.private.json'),('hia_binding','HIA_BINDING.private.json')]:
        assert t[field]==pin((trial/name).read_bytes())
    assert t['native_receipts']==[{'file':name,**pin((trial/name).read_bytes())} for name in ['HIA_CALL_0001.private.json','HIA_CALL_0002.private.json']]
    out={'schema':'hepta.wsp.coordinator-v2-independent-readonly-review.v1','status':'bounded_linkage_gap_closed',
         'verifier':pin(source),'qualification':pin((root/'qualification_v1/RESULT.public.json').read_bytes()),
         'actual_old_cycle_CLI_receipts_read':1,'saved_metadata_negative_cases_read':10,'saved_partial_controls_read':2,
         'old_workspace_files_currently_match_preserved_bytes_modes_mtimes':len(current),
         'old_source_dependency_files_unchanged':len(unchanged['source']),
         'cross_trial_binding_finding_closed_for_complete_saved_cycle':True,
         'quality_passed_JSON_cannot_authorize_acceptance':True,'partial_not_upgraded_to_complete':True,
         'new_verifier_calls':0,'new_native_calls':0,'new_model_calls':0,'new_fault_injection':0,
         'static_scope':'separate fixed-trust-profile reader, shared existing locks, no native imports or old writer migration',
         'limits':['not proof of arbitrary native execution or hostile evidence owner','not model quality','not new crash-window or power-loss qualification'],
         'review_CPU_seconds':time.process_time()-cpu,'review_wall_seconds':time.monotonic()-wall,'read_files':read_pins}
    with pathlib.Path(a.out).open('x') as f:json.dump(out,f,sort_keys=True,indent=2);f.write('\n')
    print(json.dumps({k:out[k] for k in ['status','old_workspace_files_currently_match_preserved_bytes_modes_mtimes','review_CPU_seconds']}))


if __name__=='__main__':main()
