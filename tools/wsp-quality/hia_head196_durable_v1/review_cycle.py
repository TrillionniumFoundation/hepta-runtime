"""Read-only cross-check of head196 native receipts, statistical transport and journals."""
import argparse,hashlib,json,math,os,stat,struct,time
from collections import Counter
from fractions import Fraction as F
from pathlib import Path

def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def obj(p):return json.loads(p.read_bytes())

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,required=True);ap.add_argument('--output',type=Path,required=True)
    a=ap.parse_args();start=time.process_time();root=a.root;run=root/'run_v1'
    result=obj(run/'RESULT.public.json');protocol=obj(run/'PROTOCOL.public.json')
    assert pin((run/'PROTOCOL.public.json').read_bytes())==result['protocol']
    assert result['source_pins']==protocol['source_pins']
    for name,identity in result['source_pins'].items():assert pin((root/name).read_bytes())==identity
    for name,identity in result['inputs'].items():assert pin((root/'inputs'/name).read_bytes())==identity
    assert pin((root/'transaction_recovery.py').read_bytes())['sha256']=='22933aded875c129c404896233b7b33042e9a5aa66d0fd83fd0c4ecc9a001d8e'
    parent=(root/'inputs/PARENT.safetensors').read_bytes();candidate=(root/'inputs/CANDIDATE.safetensors').read_bytes()
    assert len(parent)==len(candidate)==2208
    header=json.loads(parent[8:640]);assert header['head196']=={'dtype':'F64','shape':[196],'data_offsets':[0,1568]}
    assert parent[:640]==candidate[:640]
    assert sum(parent[i:i+8]!=candidate[i:i+8] for i in range(640,2208,8))==164
    packets={law:obj(root/'inputs'/('QUALITY_PACKET_'+law+'.json')) for law in ('learned','independent')}
    for law,packet in packets.items():
        evidence=obj(root/'inputs'/('QUALITY_EVIDENCE_'+law+'.json'))
        assert packet['evidence_sha256']==pin((root/'inputs'/('QUALITY_EVIDENCE_'+law+'.json')).read_bytes())['sha256']
        assert packet['identities']['comparison_id']=='nine-readout-v1/'+law+'/pooled/joint_b17_q-minus-e6'
        assert packet['expected_mask']==30 and packet['external_statistical_validity_verified'] is False
        words=[int(x,16) for x in packet['argument_hex']]
        assert words==packet['arguments'] and words[-2:]==[0,2]
        for field,word in zip(('mean','risk','calls','j'),words[:4]):
            number=struct.unpack('<d',struct.pack('<Q',word))[0]
            bound=F(evidence['improvement_lower_bounds'][field])
            assert math.isfinite(number) and F(number)<=bound<0
    op_counts=Counter();status_counts=Counter();journal_cases=0;quality_rows=0;calls_total=0
    case_dirs=sorted(p for p in run.iterdir() if p.is_dir())
    assert len(case_dirs)==10
    by_case={c['case']:c for c in result['results']}
    for case in case_dirs:
        active=(case/'ACTIVE.safetensors').read_bytes();assert active==parent
        rows=[obj(p) for p in sorted(case.glob('HIA_CALL_*.private.json'))]
        calls_total+=len(rows)
        assert [r['sequence'] for r in rows]==list(range(1,len(rows)+1))
        assert all(type(r['recorded_unix_ns']) is int for r in rows)
        assert all(rows[i]['recorded_unix_ns']<rows[i+1]['recorded_unix_ns'] for i in range(len(rows)-1))
        for row in rows:
            op_counts[row['operation']]+=1
            assert len(row['argument_words_hex'])==6
            if row['operation']=='quality':
                law=row['law'];assert row['native_mask']==30
                assert row['argument_words_hex']==packets[law]['argument_hex']
                assert row['source_comparison']==packets[law]['identities']['comparison_id']
                assert row['native_sha256']==result['inputs']['QUALITY_GATE.so']['sha256']
                assert row['deployment_authorized'] is False
                quality_rows+=1
            else:
                assert row['native_symbol']=='wsp_f64_196_transaction'
                assert row['native_sha256']==result['inputs']['PARAMETER_TRANSACTION.so']['sha256']
                status_counts[str(row['packed_status'])]+=1
                if row['packed_status']:
                    assert row['input_artifact']==row['output_artifact']
                elif row['operation']=='forward':assert row['output_artifact']==pin(candidate)
                else:assert row['output_artifact']==pin(parent)
        journal_path=case/'JOURNAL.json'
        if journal_path.exists():
            journal_cases+=1;journal=obj(journal_path);binding=obj(case/'HIA_BINDING.private.json')
            assert journal['phase']=='rolled_back' and journal['transaction_id']==binding['transaction_id']
            assert binding['journal_owner_source_sha256']=='22933aded875c129c404896233b7b33042e9a5aa66d0fd83fd0c4ecc9a001d8e'
            for role,data in [('parent',parent),('candidate',candidate)]:
                p=case/journal[role]['file'];assert p.read_bytes()==data
                assert stat.S_IMODE(p.stat().st_mode)==0o400
                assert {k:journal[role][k] for k in ('bytes','sha256')}==pin(data)
            reference=binding['forward_native_receipt'];raw=(case/reference['file']).read_bytes()
            assert pin(raw)=={k:reference[k] for k in ('bytes','sha256')}
            assert json.loads(raw)['output_artifact']==pin(candidate)
            events=[json.loads(line) for line in (case/'EVENTS.jsonl').read_bytes().splitlines()]
            assert all(e.get('transaction_id')==journal['transaction_id'] for e in events)
            restores=[e for e in events if e['event']=='parent_restored']
            assert restores and all(e['complete_parent_bytes_equal'] for e in restores)
        else:
            assert not list(case.glob('*.snapshot')) and not (case/'EVENTS.jsonl').exists()
    assert calls_total==19 and op_counts=={'forward':10,'inverse':3,'quality':6}
    assert status_counts=={'0':7,'1':3,'2':2,'3':1} and quality_rows==6 and journal_cases==5
    normal=by_case['normal_hia_rejection']
    assert normal['recoveries'][0]['backend']=='provided_exact_parent' and normal['recoveries'][0]['active_changed']
    assert normal['recoveries'][1]['backend']=='already_parent' and not normal['recoveries'][1]['active_changed']
    for name in ('exception_after_publication','native_inverse_rejected','exception_after_inverse_before_publication'):
        assert by_case[name]['recoveries'][0]['backend']=='host_snapshot'
    crash=by_case['sigkill_publication_window_restart']
    assert crash['owned_child_signal_exit']==-9 and crash['restart_recovery']['previous_phase']=='prepared'
    assert crash['restart_recovery']['backend']=='host_snapshot' and not crash['recovery_worker_received_fixture_or_ELF_paths']
    cost=obj(root/'PROCESS_COST.public.json')
    assert cost['exit_code']==0 and not cost['forced_owned_group_kill'] and cost['stderr']['bytes']==0
    for role in ('stdout','stderr'):
        assert cost[role]==pin((root/('PROCESS_COST.public.'+role+'.private.log')).read_bytes())
    report={'schema':'hepta.wsp.head196-durable-readonly-review.v1','passed':True,
            'source':pin(Path(__file__).read_bytes()),'subject_result':pin((run/'RESULT.public.json').read_bytes()),
            'source_and_input_pins_verified':True,'exact_head196_words_restored_in_all_cases':True,
            'case_directories_checked':10,'native_receipts_checked':19,'native_operations':dict(op_counts),
            'parameter_status_counts':dict(status_counts),'registered_quality_calls_checked':6,
            'same_direction_exact_lower_bounds_and_downward_transport_verified':True,
            'journal_binding_and_snapshot_cases_checked':5,'full_parent_bytes_checked':2208,
            'normal_native_inverse_publication_then_idempotent_host_check_distinguished':True,
            'actual_SIGKILL_restart_recovery_checked':True,'recovery_source_changed':False,
            'new_native_calls_in_review':0,'new_model_or_statistical_evaluations':0,
            'CPU_seconds':time.process_time()-start,
            'proof_and_recovery_boundaries':[
              'The concrete kernel qualification and receipts do not prove full ISA refinement for loops and three borrowed ranges.',
              'Live allocations, correct extents and absence of concurrent native buffer mutation remain caller premises.',
              'The restored file is the new typed head196 projection; outer gzip/JSON checkpoint publication is not performed.',
              'Host RecoveryStore owns flock, immutable snapshots, journal, fsync and file replacement; no pure-HIA file transaction claim.',
              'The normal final already_parent journal marker follows a separately recorded successful provided_exact_parent publication.',
              'Crash injection covers the observed candidate-active prepared-journal window after the native binding receipt; not arbitrary hardware/power-loss positions.',
              'Filesystem durability depends on normal successful fsync semantics; hostile owners/writers and damaged snapshots are not silently overwritten.',
              'Statistical metadata and negative-bound transport do not independently prove sampling/environment premises or authorize deployment.'
            ]}
    raw=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode()
    with a.output.open('xb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    print(json.dumps({'passed':True,'report':pin(raw),'CPU_seconds':report['CPU_seconds']}))
if __name__=='__main__':main()
