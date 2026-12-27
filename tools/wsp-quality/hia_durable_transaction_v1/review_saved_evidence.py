"""Independent readback of the frozen HIA/host durable-cycle evidence."""
import argparse,hashlib,json,tarfile,time
from pathlib import Path
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def main():
    p=argparse.ArgumentParser();p.add_argument('--archive',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();cpu=time.process_time()
    raw=a.archive.read_bytes();assert pin(raw)=={'bytes':43070,'sha256':'932417aae886abb9e596d5d461a9dd5438d91f21485eaad553759db1ae2b11d8'}
    with tarfile.open(a.archive) as t:
        members=t.getmembers();assert len(members)==58 and all(x.isfile() for x in members)
        files={x.name:t.extractfile(x).read() for x in members};assert len(files)==58
    manifest=json.loads(files['PRIVATE_ARCHIVE_MANIFEST.json'])
    assert set(manifest['files'])==set(files)-{'PRIVATE_ARCHIVE_MANIFEST.json'}
    for n,expected in manifest['files'].items():assert pin(files[n])==expected
    parent=files['inputs/PARENT.safetensors'];child=files['inputs/CANDIDATE.safetensors']
    assert len(parent)==len(child)==1656 and parent[:480]==child[:480]
    assert sum(parent[480+8*i:488+8*i]!=child[480+8*i:488+8*i] for i in range(147))==87
    assert sum(x!=y for x,y in zip(parent,child))==606
    result=json.loads(files['run_v1/RESULT.public.json']);assert result['leaf_cases']==5 and result['all_leaf_cases_passed']
    assert result['native_calls']=={'parameter':6,'quality':1} and not result['whole_file_transaction_is_HIA']
    assert pin(files['transaction_recovery.py'])['sha256']=='22933aded875c129c404896233b7b33042e9a5aa66d0fd83fd0c4ecc9a001d8e'
    count={'parameter':0,'quality':0};bindings=0
    for case in ('01_normal_hia_rejection','02_exception_after_publication','03_sigkill_publication_window_restart','04_expected_mismatch','05_replacement_nan'):
        root='run_v1/'+case+'/'
        assert files[root+'ACTIVE.safetensors']==parent
        call_names=sorted(n for n in files if n.startswith(root+'HIA_CALL_'))
        for name in call_names:
            r=json.loads(files[name]);operation=r['operation']
            if operation=='quality':
                count['quality']+=1;assert r['native_mask']==30 and r['external_statistical_validity_verified'] is False
                assert r['argument_words_hex']==json.loads(files['inputs/QUALITY_OBSERVATION.json'])['argument_hex']
                continue
            count['parameter']+=1
            old,new=parent,child
            if operation=='inverse':old,new=child,parent
            expected,replacement=bytearray(old[480:]),bytearray(new[480:]);status=0
            if case=='04_expected_mismatch':expected[146*8]^=1;status=2
            if case=='05_replacement_nan':replacement[146*8:147*8]=(0x7ff8000000000001).to_bytes(8,'little');status=3
            assert r['packed_status']==status and r['abi_status']==0 and r['core_status']==status
            assert r['input_artifact']==pin(old) and r['expected_words']==pin(expected) and r['replacement_words']==pin(replacement)
            assert r['output_artifact']==pin(old if status else new) and r['read_only_inputs_preserved']
            words=[int(x,16) for x in r['argument_words_hex']];assert len(words)==6 and words[1::2]==[1656,1176,1176]
            assert all(words[i]>0 and words[i]+words[i+1]<(1<<64) for i in (0,2,4))
            assert all(words[0]+words[1]<=words[i] or words[i]+words[i+1]<=words[0] for i in (2,4))
        if root+'JOURNAL.json' in files:
            j=json.loads(files[root+'JOURNAL.json']);b=json.loads(files[root+'HIA_BINDING.private.json']);bindings+=1
            assert j['phase']=='rolled_back' and j['transaction_id']==b['transaction_id']
            assert files[root+j['parent']['file']]==parent and files[root+j['candidate']['file']]==child
            ref=b['forward_native_receipt'];assert pin(files[root+ref['file']])=={k:ref[k] for k in ('bytes','sha256')}
            forward=json.loads(files[root+ref['file']]);assert forward['output_artifact']==pin(child) and forward['adapter_invocation_id']==b['adapter_invocation_id']
            events=[json.loads(line) for line in files[root+'EVENTS.jsonl'].splitlines()];assert all(x['transaction_id']==j['transaction_id'] for x in events)
        else:assert not any(n.startswith(root) and (n.endswith('.snapshot') or n.endswith('EVENTS.jsonl')) for n in files)
    assert count=={'parameter':6,'quality':1} and bindings==3
    crash=json.loads(files['run_v1/03_sigkill_publication_window_restart/AFTER_SIGKILL.private.json'])
    assert crash['owned_child_exit']==-9 and crash['journal']['phase']=='prepared' and crash['active']==pin(child)
    restart=json.loads(files['run_v1/03_sigkill_publication_window_restart/RESTART_RECOVERY.private.json'])
    assert restart['backend']=='host_snapshot' and restart['active']==pin(parent) and restart['previous_phase']=='prepared'
    result_by_name={x['case']:x for x in result['results']}
    normal=result_by_name['normal_hia_rejection'];assert normal['recoveries'][0]['backend']=='provided_exact_parent'
    assert result_by_name['exception_after_publication']['recoveries'][0]['backend']=='host_snapshot'
    for name in ('expected_mismatch','replacement_nan'):
        row=result_by_name['invalid_patch_before_publication/'+name];assert row['active_inode_mtime_size_unchanged'] and not row['transaction_started']
    cost=json.loads(files['PROCESS_COST.public.json'])
    out={'schema':'hepta.wsp.hia-durable-independent-readback.v1','passed':True,'archive':pin(raw),'verified_payload_files':57,
         'native_receipts_reviewed':count,'complete_parent_artifacts':5,'owned_published_transactions':3,
         'native_inverse_normal_path':True,'snapshot_exception_and_restart_paths':2,'published_crash_exit':-9,
         'prepublication_rejections':2,'all_receipt_byte_identities_and_journal_bindings_match':True,
         'scope':'source and saved-evidence review; no repeated native call, no additional power-loss or ISA proof',
         'new_native_calls':0,'new_actor_calls':0,'production_adoption':False,'source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
         'review_CPU_seconds':time.process_time()-cpu}
    a.out.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(out))
if __name__=='__main__':main()
