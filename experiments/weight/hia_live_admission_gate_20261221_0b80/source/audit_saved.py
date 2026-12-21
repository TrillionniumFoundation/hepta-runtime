# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Audit retained bytes and all four frozen observation channels; executes no HIA/model."""
import hashlib,json,pathlib,time
ROOT=pathlib.Path(__file__).resolve().parent
EVENT=ROOT/'event';ACTUAL=ROOT/'actual'
def read(p):return json.loads(p.read_text())
def main():
    started=time.monotonic_ns()
    protocol=read(EVENT/'PROTOCOL.json')
    pins=[]
    for x in protocol['input_pins']:
        p=ROOT/'inputs'/x['name'];b=p.read_bytes()
        assert len(b)==x['bytes'] and hashlib.sha256(b).hexdigest()==x['sha256'],str(p)
        pins.append({'path':str(p.relative_to(ROOT)),'sha256':x['sha256']})
    for x in protocol['frozen_files']:
        p=ROOT/x['path'];b=p.read_bytes()
        assert len(b)==x['bytes'] and hashlib.sha256(b).hexdigest()==x['sha256'],str(p)
        pins.append({'path':x['path'],'sha256':x['sha256']})
    meta=read(ACTUAL/'ARTIFACT_REFS.json');refs=meta['refs']
    for name in ['measurements','cost','evaluation']:
        b=(ACTUAL/(name.upper()+'.json')).read_bytes()
        assert hashlib.sha256(b).hexdigest()==refs[name]['sha256'],name
    m,c,e=[read(ACTUAL/(n+'.json')) for n in ['MEASUREMENTS','COST','EVALUATION']]
    w=read(EVENT/'WORKLOAD.json');transport=read(EVENT/'WORKLOAD_TRANSPORT.json')
    assert w==transport and len(w['cases'])==56
    expected=read(EVENT/'EXPECTED.json');typed=read(EVENT/'TYPED_RECORDS.json')
    assert len(expected)==len(typed)==28
    assert m['planned_cases']==56 and len(m['observations'])==56
    assert m['planned_workload_complete'] is True and e['report_complete'] is True
    assert e['termination_confirmed'] is True and e['adopted'] is False
    core=e['candidate_core_sha256'];assert core==e['baseline_core_sha256']
    assert core=='8338290f0a3c2a6b82f7ae1f1349b5863b6b99de04dbe5c19d42e26620904c8d'
    native=e['candidate_artifact']['sha256']
    assert native==e['baseline_artifact']['sha256']=='e0aec7c8f0715bb57644e691cf1f53f8d965148442a37fb247a718a513fbc625'
    checked=[]
    for index,(case,row) in enumerate(zip(w['cases'],m['observations'])):
        assert row['index']==index and row['function']==case['function']
        assert row['arguments']==case['arguments']
        assert len(case['arguments'])==[128,108][index%2]
        assert all(type(x) is int and 0<=x<2**32 for x in case['arguments'])
        wanted=case['expected']
        assert wanted['values']==[expected[index//2][['identity_mask','quality_mask'][index%2]]]
        for channel in ['baseline_native','candidate_native','baseline_vm','candidate_vm']:
            got=row[channel]
            assert got['status']==wanted['status']=='returned'
            assert got['values']==wanted['values'],(index,channel)
            if channel.endswith('_native'):assert got['mismatch'] is False
            else:
                assert got['ledger']['program_sha256']==core
                assert all(v==0 for v in got['ledger']['resources'].values())
        checked.append({'case':index,'record':index//2,'function':case['function'],
                        'value':wanted['values'][0],'four_channels_equal':True})
    native_calls=0;vm_calls=0;native_ns={};child_ns={}
    for label in ['baseline','candidate']:
        run=m['native_runs'][label]['normal'];report=run['report']
        assert run['status']=='returned' and run['returncode']==0 and run['termination_confirmed'] is True
        assert report['complete'] is True and report['completed_cases']==report['planned_cases']==56
        assert report['measured_calls']==56 and report['warmup']==0 and report['repetitions']==1
        assert report['artifact_sha256']==native and m['native_runs'][label]['traps']==[]
        native_calls+=report['measured_calls']
        native_ns[label]=int(report['total_native_ns']);child_ns[label]=int(run['wall_ns'])
        reference=m['reference_runs'][label]
        assert reference['status']=='returned' and reference['returncode']==0 and reference['termination_confirmed'] is True
        assert reference['report']['complete'] is True
        vm_calls+=len(reference['report']['observations'])
    assert native_calls==vm_calls==112
    eligibility=[]
    for i,x in enumerate(expected):
        irow,qrow=m['observations'][2*i:2*i+2]
        actual=irow['candidate_native']['values'][0]==qrow['candidate_native']['values'][0]==0
        assert actual==x['eligible_for_review']
        # Pairing of the two stateless calls remains an explicit client obligation.
        record=(EVENT/'raw_records'/f'{i:02}.json').read_bytes()
        assert hashlib.sha256(record).hexdigest()==x['record_sha256']==typed[i]['record_sha256']
        record_words=[int.from_bytes(bytes.fromhex(x['record_sha256'])[j:j+4],'little') for j in range(0,32,4)]
        assert irow['arguments'][:8]==record_words
        assert qrow['arguments'][1:9]==qrow['arguments'][9:17]==record_words
        eligibility.append(actual)
    assert sum(eligibility)==2 and not eligibility[22]
    a=expected[22]
    assert a['quality_mask']==25231552 and a['identity_mask']==0
    assert c['entries_truncated'] is False
    assert c['external_costs_complete'] is False and c['full_search_cost_complete'] is False
    assert c['net_optimization_benefit_proved'] is False
    status=meta['evaluate_status'].get('structuredContent')
    if status is None:status=json.loads(meta['evaluate_status']['content'][0]['text'])
    assert status['state']=='succeeded' and status['exit_code']==0 and status['terminal_publication_confirmed'] is True
    result={'schema':'hepta.wsp.live-admission-independent-readback.v1',
        'protocol_sha256':hashlib.sha256((EVENT/'PROTOCOL.json').read_bytes()).hexdigest(),
        'native_execution_observed':True,'records':28,'cases':56,'native_calls':native_calls,
        'VM_calls':vm_calls,'observations_compared':224,'mismatches':0,
        'raw_record_pairs_bound':28,'complete_sha256_limb_comparisons':True,
        'bounded_review_eligible_synthetic_only':2,'rejected_records':26,
        'actual_A':a,'core_sha256':core,'native_sha256':native,'native_bytes':int(m['candidate_value']),
        'native_call_ns_including_ctypes':native_ns,'native_child_wall_ns':child_ns,
        'reference_wall_ns':int(m['reference_wall_ns']),
        'evaluation_wall_ns':int(c['evaluation_wall_ns_through_report']),
        'cost_prefix_entries':len(c['entries']),'cost_entries_all_attributed_to_this_task':False,
        'external_costs_complete':False,'full_search_cost_complete':False,
        'net_optimization_benefit_proved':False,'scientific_quality_of_A_passed':False,
        'server_quality_schema_enforcement':False,'production_admission':False,
        'known_reference_boundary':'single invalid/empty epoch on one side not covered by these 28; independent versioned correction required',
        'input_and_frozen_files_verified':len(pins),'artifact_readback_shas':{n:r['sha256'] for n,r in refs.items()},
        'new_Actor':0,'new_DP':0,'new_fit':0,'adopt_calls':0,
        'audit_new_native_or_VM_calls':0,'audit_wall_ns':time.monotonic_ns()-started,
        'per_case':checked}
    with (ACTUAL/'INDEPENDENT_READBACK.json').open('x') as f:json.dump(result,f,sort_keys=True,indent=2);f.write('\n')
    print(json.dumps({k:v for k,v in result.items() if k!='per_case'}))
if __name__=='__main__':main()
