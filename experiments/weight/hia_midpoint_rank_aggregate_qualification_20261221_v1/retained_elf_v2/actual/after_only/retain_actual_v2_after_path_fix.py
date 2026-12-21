"""After-only saved-byte review/archival; no target or reference imports."""
from pathlib import Path
import collections, hashlib, json, os, time, zipfile
B=Path(__file__).resolve().parent
A=B/'actual_v2'; W=A/'worker'
R=Path('/workspace/scratch/601614ff46a5/wsp_root_v63')
C=B/'actual_v2_closeout'; C.mkdir(mode=0o700,exist_ok=True)
start_wall,start_cpu=time.monotonic_ns(),time.process_time_ns()
def load(p): return json.loads(p.read_bytes())
def pin(p):
    b=p.read_bytes();return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def check(p,e):
    a=pin(p);assert a=={k:e[k] for k in ('bytes','sha256')},str(p);return a
def write_new(name,value):
    p=C/name;b=(json.dumps(value,ensure_ascii=False,indent=2)+'\n').encode()
    with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
    p.chmod(0o600);assert p.read_bytes()==b;return p
m=load(A/'ACTUAL_FILE_MANIFEST.json')
assert m['count']==29 and m['complete_readback'] is True
for e in m['files']: check(A/e['path'],e)
assert sum(x['bytes'] for x in m['files'])==m['bytes']==2239996
pack=load(W/'PACK_MANIFEST.json')
assert pack['result_passed'] is True and pack['poisoned']==[]
for n,e in pack['objects'].items():check(W/n,e)
result=load(W/'RESULT.json');launch=load(A/'LAUNCH_RESULT.json');complete=load(A/'COMPLETION.json')
assert result['passed'] is launch['passed'] is complete['passed'] is True
assert launch['full_collection'] and launch['immutable_after']
assert not launch['unknown_execution_prefix'] and launch['cleanup_actions']==[]
assert launch['child_returncode']==launch['raw_wait_status']==0
assert result['pending'] is None and result['automatic_retry'] is False
check(A/'ACTUAL_FILE_MANIFEST.json',complete['actual_files_manifest'])
check(A/'LAUNCH_RESULT.json',complete['launch_result'])
p=load(B/'driver/PROTOCOL_FROZEN.json')
assert result['protocol_sha256']==pin(B/'driver/PROTOCOL_FROZEN.json')['sha256']==launch['protocol_sha256']
before=load(W/'INPUT_BYTE_CHECK_BEFORE.json');after=load(W/'INPUT_BYTE_CHECK_AFTER.json')
assert before==after and len(before)==230
assert len(p['inputs'])==230
for intended,observed in zip(p['inputs'],before):
    assert observed['path']==intended.get('resolved',intended['path'])
    assert observed['role']==intended['role']
    assert (observed['bytes'],observed['sha256'])==(intended['bytes'],intended['sha256'])
planned={x.get('resolved',x['path']):(x['bytes'],x['sha256']) for x in p['inputs']}
assert {x['path']:(x['bytes'],x['sha256']) for x in before}==planned
imports=load(W/'IMPORTED_SOURCE_CLOSURE.json');assert len(imports)==22
for e in imports:
    assert not e['module'].startswith('hepta')
    assert e['path'] in planned and e['sha256']==planned[e['path']][1]
def rows(name):return [json.loads(s) for s in (W/name).read_text().splitlines()]
calls=rows('CALL_RESULTS.jsonl');refs=rows('REFERENCE_RESULTS.jsonl');events=rows('EVENTS.jsonl')
assert len(calls)==len(refs)==40 and len(events)==167
assert [x['event_ordinal'] for x in events]==list(range(167))
phases=dict(collections.Counter(x['phase'] for x in events))
frames={n:(W/n).read_bytes() for n in ('INPUT_FRAMES.bin','REFERENCE_FRAMES.bin','NATIVE_FRAMES.bin')}
assert all(len(b)==513024 for b in frames.values())
assert frames['REFERENCE_FRAMES.bin']==frames['NATIVE_FRAMES.bin']
coverage={n:0 for n in frames};case_records=[]
for i,(c,r) in enumerate(zip(calls,refs)):
    assert c['ordinal']==r['ordinal']==i and c['name']==p['case_names'][i]
    assert c['return_u64']==c['expected_return']==r['status']==p['case_statuses'][i]
    assert c['high32']==0 and c['passed'] and c['whole_mappings_equal']
    assert r['literal_slots_passed'] and r['literal_words_passed']
    assert c['fenv_before_hex']==c['fenv_after_hex'] and c['fenv_original_hex']==c['fenv_restored_hex']
    assert c['mxcsr_before']==c['mxcsr_after'] and c['mxcsr_original']==c['mxcsr_restored']
    for k in ('input_frame','expected_frame','actual_frame'):
        f=c[k];assert f['offset']==coverage[f['path']]
        b=frames[f['path']][f['offset']:f['offset']+f['bytes']]
        assert len(b)==f['bytes'] and hashlib.sha256(b).hexdigest()==f['sha256']
        coverage[f['path']]+=f['bytes']
    case_records.append({'ordinal':i,'name':c['name'],'entry':c['entry'],'return_u64':c['return_u64'],
                         'rounding_mode':c['rounding_mode'],'full_frame_sha256':c['actual_frame']['sha256'],'passed':True})
assert all(n==513024 for n in coverage.values())
assert result['counters']['reference_returns']==result['counters']['target_returns']==40
assert result['compiler_entries']==dict(assemble=0,compile=0,emit=0,verify=0)
assert result['buffer_counts']==dict(allocations=120,close_errors=[],closed_mappings=120,readonly_intents=40,readonly_returns=40)
assert result['fenv_counts']==dict(fegetenv_intents=162,fegetenv_returns=162,fesetenv_intents=80,fesetenv_returns=80)
assert result['ELF_sha256']==pin(W/'midpoint_aggregate.so')['sha256']=='d2297490ebea69fbda179a3ebbdbbf2072c5af1690281a0583608806de6a1712'
assert result['native_external_imports']==['abort','memset'] and not result['native_memset_calls_instrumented']
assert result['memset_calls_implied_by_complete_successful_source_paths']==46
for flag in ('complete_planner_qualified','general_machine_refinement_proved','live_MCP_supported','production_admission','quality_admission','real9093_q_range_qualified'):
    assert result[flag] is False
rr=load(R/'HIA_Midagg40_V2_After_Only_Review.json')
assert rr['all_frames_equal'] and rr['bytes_each']==513024 and rr['frame_sha256']==pin(W/'NATIVE_FRAMES.bin')['sha256']
actual=sorted(q for q in A.rglob('*') if q.is_file());claim=sorted(q for q in (B/'CLAIM_V2').rglob('*') if q.is_file())
assert len(actual)==32 and len(claim)==2
review={'schema':'hepta.midagg40.retained-elf.actual-byte-review.v2','status':'PASSED_AFTER_ONLY','key':result['key'],
 'new_reference_or_target_calls':0,'prior_after_only_failure':'attempt1 used literal-path dictionary instead of the frozen resolved path; libffi alias has unchanged size/SHA; all 230 ordered rows now matched by role/resolved path/size/SHA','actual_file_count':len(actual),'actual_bytes':sum(q.stat().st_size for q in actual),
 'claim_file_count':len(claim),'manifest_payload_count':29,'manifest_payload_bytes':m['bytes'],'input_pin_rows':230,
 'imported_closure_rows':22,'new_compiler_package_imports':0,'full_frame_stream_bytes_each':513024,
 'full_frame_stream_sha256':pin(W/'NATIVE_FRAMES.bin')['sha256'],'cases':case_records,'events':167,'phase_counts':phases,
 'actual_counters':result['counters'],'fenv_counts':result['fenv_counts'],'buffer_counts':result['buffer_counts'],
 'parent_saved_frame_review':pin(A/'SAVED_FRAME_ACCEPTANCE.json'),'root_review':pin(R/'HIA_Midagg40_V2_After_Only_Review.json'),
 'byte_review_CPU_ns':time.process_time_ns()-start_cpu,'byte_review_wall_ns':time.monotonic_ns()-start_wall,
 'files':[{'path':q.relative_to(A).as_posix(),**pin(q)} for q in actual]}
review_path=write_new('ACTUAL_FULL_BYTE_REVIEW.json',review)
root_names=['HIA_Midpoint_Aggregate40_Retained_ELF_V2_Root_Admission.json','HIA_Midagg40_V2_Tool_Originals.json','HIA_Midagg40_V2_After_Only_Review.json']
prep=B/'retention/Hepta_HIA_Midpoint_Aggregate40_Retained_ELF_V2_Preparation_20261221.private.zip'
failure=B.parent/'hia_midagg_qualification_v2/failure_v1_closeout/Hepta_HIA_Midpoint_Aggregate40_V1_Failed_Full_Originals_20261221.private.zip'
entries=[(q,'actual_v2/'+q.relative_to(A).as_posix()) for q in actual]+[(q,'claim_v2/'+q.name) for q in claim]
entries += [(R/n,'root/'+n) for n in root_names]
entries += [(prep,'retained_preparation/'+prep.name),
 (B/'retention/LIBRARY_CREATE_ORIGINAL.json','retained_preparation/LIBRARY_CREATE_ORIGINAL.json'),
 (B/'driver/PREPARATION_LIBRARY_RETENTION.json','retained_preparation/PREPARATION_LIBRARY_RETENTION.json'),
 (failure,'prior_failed_v1/'+failure.name),(review_path,'after_only/'+review_path.name),
 (Path(__file__),'after_only/retain_actual_v2_after_path_fix.py'),
 (B/'retain_actual_v2.py','after_only/retain_actual_v2_original.py'),
 (C/'AFTER_ONLY_REVIEW_ATTEMPT1_TOOL_ORIGINAL.json','after_only/AFTER_ONLY_REVIEW_ATTEMPT1_TOOL_ORIGINAL.json'),
 (C/'AFTER_ONLY_PATH_REPRESENTATION_FIX.patch','after_only/AFTER_ONLY_PATH_REPRESENTATION_FIX.patch')]
archive_rows=[{'name':n,'source':str(q),**pin(q)} for q,n in entries]
archive=C/'Hepta_HIA_Midpoint_Aggregate40_Retained_ELF_V2_Actual_Full_Originals_20261221.private.zip'
am={'schema':'hepta.complete-originals.manifest.v1','key':result['key'],
 'scope':'complete actual/claim/root originals plus exact preparation and prior failure archives','payloads':archive_rows}
with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
    for q,n in entries:z.write(q,n)
    z.writestr('PACKAGE_MANIFEST.json',json.dumps(am,ensure_ascii=False,indent=2)+'\n')
archive.chmod(0o600)
with zipfile.ZipFile(archive) as z:
    assert z.testzip() is None and len(z.infolist())==len(entries)+1
    for q,n in entries:assert z.read(n)==q.read_bytes(),n
ar={'status':'PASSED_FULL_ARCHIVE_READBACK','path':str(archive),**pin(archive),'members':len(entries)+1,
 'payload_bytes':sum(e['bytes'] for e in archive_rows),'new_scientific_calls':0,'actual_byte_review':pin(review_path)}
write_new('ARCHIVE_BYTE_REVIEW.json',ar)
print(json.dumps(ar))
