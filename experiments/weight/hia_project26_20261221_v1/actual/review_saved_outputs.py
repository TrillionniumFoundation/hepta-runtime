"""Read-only verification of saved original bytes; never invokes numerical sources."""
from pathlib import Path
from collections import Counter
import hashlib
import json
import os
import stat
import struct
import time

ROOT = Path('/tmp/wsp601614-hia-project26-qualification-preparation-20261221-v1')
ROOT_CONTROL = Path('/tmp/wsp601614-root-v51-recovery-20261221/continuation_v56')


def main():
    wall, cpu = time.monotonic_ns(), time.process_time_ns()
    execution = ROOT/'execution_v1'
    scientific = execution/'scientific'
    destination = ROOT/'actual_retention_v1'
    destination.mkdir(mode=0o700)
    (destination/'root_control').mkdir(mode=0o700)
    def sha(raw): return hashlib.sha256(raw).hexdigest()
    def read(name): return json.loads((execution/name).read_bytes())
    def rows(name): return [json.loads(row) for row in (scientific/name).read_bytes().splitlines()]
    protocol = json.loads((ROOT/'PROTOCOL_FROZEN.json').read_bytes())
    source_rows = []
    for pin in protocol['all_input_pins']:
        p=Path(pin['path']);q=p.resolve(strict=True);st=q.stat();raw=q.read_bytes()
        assert str(q)==pin['resolved'] and len(raw)==pin['bytes'] and sha(raw)==pin['sha256']
        assert stat.S_ISREG(st.st_mode) and st.st_nlink==1
        if pin['private']: assert st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o600
        source_rows.append({'path':str(p),'bytes':len(raw),'sha256':sha(raw)})
    originals = {}
    for p in sorted(execution.rglob('*')):
        if p.is_file():
            raw=p.read_bytes();st=p.lstat()
            assert stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.getuid()
            assert stat.S_IMODE(st.st_mode)==0o600
            originals[str(p.relative_to(execution))]={'bytes':len(raw),'sha256':sha(raw)}
    completion, launch, manifest = (read(n) for n in ('COMPLETION.json','LAUNCH_RESULT.json','OUTPUT_MANIFEST.json'))
    assert completion['passed'] is True and launch['passed'] is True and launch['exit_code']==0
    assert manifest['all_bytes_verified'] is True and not manifest['file_errors']
    assert set(originals)-{'COMPLETION.json','LAUNCH_RESULT.json','OUTPUT_MANIFEST.json'}==set(manifest['files'])
    for name,pin in manifest['files'].items():
        assert originals[name]=={'bytes':pin['bytes'],'sha256':pin['sha256']}
    assert completion['actual_files']==len(manifest['files'])==19
    assert completion['actual_bytes']==sum(x['bytes'] for x in manifest['files'].values())==2606851
    assert completion['launch_result']==originals['LAUNCH_RESULT.json']
    assert completion['output_manifest']==originals['OUTPUT_MANIFEST.json']
    claim=(ROOT/'CLAIM.json').read_bytes()
    assert launch['claim']=={'bytes':len(claim),'sha256':sha(claim)}
    controls={}
    for name in ('PROJECT26_EXECUTE_TOOL_ORIGINAL.json','ROOT_PROJECT26_PREEXECUTION_REVIEW.json'):
        raw=(ROOT_CONTROL/name).read_bytes();p=destination/'root_control'/name
        with p.open('xb') as stream: stream.write(raw)
        p.chmod(0o600);assert p.read_bytes()==raw
        controls[name]={'bytes':len(raw),'sha256':sha(raw)}
    tool=json.loads((destination/'root_control/PROJECT26_EXECUTE_TOOL_ORIGINAL.json').read_bytes())
    assert tool['request']==json.loads((ROOT/'REQUEST_FROZEN.json').read_bytes())['tool_request']
    assert tool['launch']['session_id']==69023 and tool['terminal']['exit_code']==0
    terminal=json.loads(tool['terminal']['output'])
    assert terminal['passed'] is True and terminal['completion']==originals['COMPLETION.json']
    result=read('scientific/RESULT.json');cases=read('scientific/CASE_INPUTS.json')
    calls,reference,events=rows('CALL_RESULTS.jsonl'),rows('REFERENCE_RESULTS.jsonl'),rows('EVENTS.jsonl')
    raw_frames={k:(scientific/n).read_bytes() for k,n in
        [('input','INPUT_FRAMES.bin'),('reference','REFERENCE_FRAMES.bin'),('native','NATIVE_FRAMES.bin')]}
    assert len(cases)==len(calls)==len(reference)==56
    assert all(len(data)==691712 for data in raw_frames.values())
    assert raw_frames['reference']==raw_frames['native']
    assert Counter(c['kind'] for c in cases)=={'semantic':40,'preflight_refusal':16}
    frame_reviews=[]
    for i,(case,got,ref) in enumerate(zip(cases,calls,reference)):
        assert got['ordinal']==ref['ordinal']==i and got['name']==ref['name']==case['id']
        assert got['actual_u64']==got['core_status']==ref['core_status']==case['expected_core_status']
        assert got['wrapper_status']==0 and got['actual_u64_hex']==f"{got['actual_u64']:016x}"
        lo,hi=i*12352,(i+1)*12352
        before,expected,actual=(raw_frames[k][lo:hi] for k in ('input','reference','native'))
        wire=bytes.fromhex(case['wire_hex'])
        lengths=(len(wire),case['output_bytes'],case['work_bytes'])
        header=struct.pack('<8Q',0x0031463632504648,i,*lengths,4096,32,0)
        pages=[bytearray(b'\xcc'*4096) for _ in range(3)]
        for j,body in enumerate((wire,b'\xa5'*lengths[1],b'\x5a'*lengths[2])):
            pages[j][32:32+len(body)]=body
        assert before==header+b''.join(pages)
        if case['kind']=='semantic':
            out=bytes.fromhex(ref['output_hex']);work=bytes.fromhex(ref['workspace_hex'])
            assert len(out)==64 and len(work)==1040
            h=struct.unpack('<8Q',out);lower,upper=case['expected_interval']
            assert h[:3]==(0x0031523632504648,1,1) and h[3]==(upper<<32|lower) and h[7]==0
            pages[1][32:96]=out;pages[2][32:1072]=work
        else:
            assert ref['output_hex'] is None and ref['workspace_hex'] is None
            assert ref['bisection_comparisons']==ref['workspace_bigint_divmod']==0
        assert expected==actual==header+b''.join(pages)
        assert got['input_frame_sha256']==sha(before) and got['reference_frame_sha256']==sha(expected)
        assert got['native_frame_sha256']==sha(actual)
        assert got['frame_offset']==lo and got['frame_bytes']==12352
        assert got['all_pages_equal'] is True and got['input_unchanged'] is True
        assert tuple(int(got['ffi_argument_words'][j],16) for j in (1,3,5))==lengths
        frame_reviews.append({'ordinal':i,'name':case['id'],'status':got['actual_u64'],
            'whole_input_pages_verified':True,'whole_reference_native_pages_equal':True,
            'frame_sha256':sha(actual)})
    expected_events={'before_core_verify':3,'before_machine_emit':2,'before_assembly':1,
        'before_shared_compile':1,'before_linker_process':2,'restrict_own_artifact_mode':1,
        'before_fixture_factory':1,'before_target_library_load':1,
        'before_reference':56,'before_target':56,'target_verified':56}
    assert Counter(e['kind'] for e in events)==expected_events and len(events)==180
    assert [e['event_ordinal'] for e in events]==list(range(180))
    for name in ('before_reference','before_target','target_verified'):
        assert [e['ordinal'] for e in events if e['kind']==name]==list(range(56))
    assert sum(v['bisection_comparisons'] for v in reference)==result['counts']['reference_bisection_comparisons']==1273
    assert sum(v['workspace_bigint_divmod'] for v in reference)==result['counts']['reference_workspace_bigint_divmod']==30
    assert result['passed'] is True and result['error'] is None and result['poisoned_outputs']==[]
    assert result['input_preflight_completed']==len(source_rows)==149
    assert result['host_buffer_counts']=={'allocations':168,'readonly_intents':56,'readonly_returns':56,'closed_mappings':168,'close_errors':[]}
    assert result['counts']['target_returns']==result['counts']['reference_returns']==56
    assert result['counts']['private_helper_calls']==0
    assert result['all_domain_machine_refinement_proved'] is False and result['model_or_dp_calls']==0
    for name,pin in result['evidence_before_result'].items(): assert originals['scientific/'+name]==pin
    build=read('scientific/BUILD_RESULT.json');imports=read('scientific/IMPORTED_SOURCE_CLOSURE.json')
    compiler={p['resolved']:p for p in protocol['compiler_pins']}
    for row in imports:
        assert row['path'] in compiler and compiler[row['path']]['sha256']==row['sha256']
    assert build['artifact_sha256']==originals['scientific/PROJECT26.so']['sha256']
    assert build['artifact_bytes']==51136
    assert build['exports']==['ip_bitlen64','ip_pack_positive_grid','wsp_f32_project26']
    assert build['foreign_buffer_exports']==[['wsp_f32_project26',1040]]
    assert build['binary_inventory']['unresolved_imports']==['abort','memset']
    links=read('scientific/LINK_COMMANDS.json')
    assert len(links)==2 and all(v['status']=='completed' and v['returncode']==0 for v in links)
    assert launch['ordinary_cleanup_signals']==[] and launch['observed_live_descendants_after_wait']==[]
    assert launch['unknown_execution_prefix'] is False and launch['automatic_retry'] is False
    value={'schema':'hia-project26-saved-original-byte-review-v1','passed':True,
        'source_inputs':len(source_rows),'source_input_bytes':sum(v['bytes'] for v in source_rows),
        'all_input_bytes_unchanged':True,'execution_originals':originals,
        'execution_original_count':len(originals),'execution_original_bytes':sum(v['bytes'] for v in originals.values()),
        'claim':launch['claim'],'root_control':controls,'all56_frame_reviews':frame_reviews,
        'case_groups':{'wide_borrow':16,'wide_semantic_edges':24,'preflight_refusals':16},
        'saved_reference_bisection_comparisons':1273,'saved_reference_bigint_divmods':30,
        'actual_hepta_module_count':len(imports),'complete_events':180,
        'resource_original':launch['resource'],'worker_timing_original':result['timing'],
        'new_compiler_imports':0,'new_fixture_or_reference_calls':0,'new_native_calls':0,
        'new_model_DP_training':0,'metadata_review_cpu_ns':time.process_time_ns()-cpu,
        'metadata_review_wall_ns':time.monotonic_ns()-wall}
    raw=(json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
    p=destination/'SAVED_ORIGINAL_BYTE_REVIEW.json'
    with p.open('xb') as stream:stream.write(raw)
    p.chmod(0o600)
    print(json.dumps({'path':str(p),'bytes':len(raw),'sha256':sha(raw),'passed':True,
        'execution_files':len(originals),'execution_bytes':sum(v['bytes'] for v in originals.values()),
        'actual_hepta_modules':len(imports),'new_reference_or_native':0},indent=2))


if __name__=='__main__':main()
