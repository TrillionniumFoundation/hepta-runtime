"""After-only byte preservation; never imports any target/reference module."""
from pathlib import Path
import hashlib
import json
import os
import stat
import zipfile

BASE=Path(__file__).resolve().parent
ACTUAL=Path('/tmp/wsp601614-real9093-cut95-aggregate-execution-20261221-v1')
ROOT=Path('/workspace/scratch/601614ff46a5/wsp_root_v63')
OUT=BASE/'failure_v1_closeout'
ZIP=Path('/tmp/wsp601614-midagg-real9093-retention-20261221-v1/Hepta_HIA_Real9093_Cut95_Aggregate_Failed_V1_Full_Originals_20261221.private.zip')

def sha(x): return hashlib.sha256(x).hexdigest()
def dec(x): return json.loads(x,parse_float=str)
def enc(x): return (json.dumps(x,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
def put(p,x):
    with p.open('xb') as f: f.write(x);f.flush();os.fsync(f.fileno())
    p.chmod(0o600)
    assert p.read_bytes()==x
def regular(p):
    s=p.lstat()
    assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and p.resolve()==p
    return p.read_bytes()

OUT.mkdir(mode=0o700)
protocol=regular(BASE/'source/PROTOCOL_FROZEN.json')
assert sha(protocol)=='0e52267394f1ea74fcddf02f5034a1c98807cd200a4d9c1b992ba52b1d128234'
result=dec(regular(ACTUAL/'worker/RESULT.json'))
launch=dec(regular(ACTUAL/'LAUNCH_RESULT.json'))
completion=dec(regular(ACTUAL/'COMPLETION.json'))
manifest=dec(regular(ACTUAL/'ACTUAL_FILE_MANIFEST.json'))
pack=dec(regular(ACTUAL/'worker/PACK_MANIFEST.json'))
assert result['passed'] is False and launch['passed'] is False and completion['passed'] is False
assert launch['child_returncode']==1 and launch['full_collection'] is True
assert launch['unknown_execution_prefix'] is False and launch['cleanup_actions']==[]
assert result['error']=="ValueError('original result scope/identity')"
assert result['pending'] is None and result['buffer_counts'] is None
assert result['counters']['plan_bind_intents']==1 and result['counters']['plan_bind_returns']==0
for k in ['ELF_load_intents','ELF_load_returns','target_intents','target_returns',
          'reference_calls','new_projection_target_calls','new_inverse_target_calls',
          'source_generation_assemble_verify_emit_link_calls','Actor_DP_solver_training_calls']:
    assert result['counters'][k]==0
checked=[]
for row in manifest['files']:
    raw=regular(ACTUAL/row['path'])
    assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
    checked.append(row)
assert len(checked)==manifest['count']==14
assert sum(r['bytes'] for r in checked)==manifest['bytes']==70033
for name,row in pack['files'].items():
    raw=regular(ACTUAL/'worker'/name)
    assert len(raw)==row['bytes'] and sha(raw)==row['sha256'] and row['sealed'] is True
assert pack['completed_actual_frames']==pack['completed_call_records']==0
assert pack['events']==1 and pack['poisoned']=={} and pack['open_failures']=={}
assert len(regular(ACTUAL/'worker/CALLS.bin'))==64
assert len(regular(ACTUAL/'worker/EVENTS.bin'))==64
for key,name in [('launch_result','LAUNCH_RESULT.json'),('actual_files_manifest','ACTUAL_FILE_MANIFEST.json')]:
    raw=regular(ACTUAL/name)
    assert completion[key]=={'bytes':len(raw),'sha256':sha(raw)}
review={'schema':'hepta.real9093.failed-v1.after-only-byte-review.v1',
        'scope':'original bytes and metadata only; no target/reference/decoder replay',
        'execution_key':result['key'],'protocol_sha256':sha(protocol),
        'all14_manifest_files_complete':True,'manifest_file_bytes':70033,
        'all_worker_pack_files_complete':True,'actual_call_records':0,'actual_event_records':1,
        'full_collection':True,'unknown_execution_prefix':False,'cleanup_actions':[],
        'normal_exit_code':1,'failed_before_ELF_copy_load_or_buffers':True,
        'reported_counters':result['counters'],
        'original_result_sha256':sha(regular(ACTUAL/'worker/RESULT.json')),
        'original_launch_sha256':sha(regular(ACTUAL/'LAUNCH_RESULT.json')),
        'original_completion_sha256':sha(regular(ACTUAL/'COMPLETION.json')),
        'cost_original_strings':{k:launch[k] for k in ['aggregate_CPU_seconds','parent_elapsed_CPU_seconds','child_wall_seconds','launcher_wall_before_terminal_seconds']},
        'wait4_original':launch['wait4_usage'],
        'new_scientific_calls_by_this_after_only_review':0}
put(OUT/'FAILED_PREFIX_BYTE_REVIEW.json',enc(review))
items={}
for path in sorted(ACTUAL.rglob('*')):
    if path.is_file(): items['actual/'+path.relative_to(ACTUAL).as_posix()]=regular(path)
for path in sorted((BASE/'CLAIM_V1').rglob('*')):
    if path.is_file(): items['claim/'+path.relative_to(BASE/'CLAIM_V1').as_posix()]=regular(path)
for name in ['HIA_Real9093_Cut95_Aggregate_Root_Admission.json','HIA_Real9093_Cut95_Aggregate_Tool_Originals.json']:
    items['root/'+name]=regular(ROOT/name)
for name in ['METHOD_FOR_REVIEW_ZH.md','READY_FOR_ROOT_REVIEW.json','REUSED_SOURCE_MAP.json',
             'source/PROTOCOL_FROZEN.json','source/REQUEST_FROZEN.json',
             'source/PREPARATION_LIBRARY_RETENTION.json','retention/LIBRARY_CREATE_ORIGINAL.json']:
    items['preparation/'+name]=regular(BASE/name)
for path in sorted((BASE/'source').glob('*.py')):
    items['preparation/source/'+path.name]=regular(path)
retention=dec(regular(BASE/'source/PREPARATION_LIBRARY_RETENTION.json'))
archive=Path(retention['archive_pin']['resolved']);raw=regular(archive)
assert len(raw)==retention['archive_pin']['bytes'] and sha(raw)==retention['archive_pin']['sha256']
assert os.getxattr(archive,'user.library-file-id').decode()==retention['library_file_id']
assert os.getxattr(archive,'user.library-file-version')==b'0'
items['preparation_archive/'+archive.name]=raw
items['after_only/FAILED_PREFIX_BYTE_REVIEW.json']=regular(OUT/'FAILED_PREFIX_BYTE_REVIEW.json')
items['after_only/retain_failure_v1.py']=regular(Path(__file__).resolve())
payload=[{'path':k,'bytes':len(v),'sha256':sha(v)} for k,v in sorted(items.items())]
zip_manifest={'schema':'hepta.full-originals.manifest.v1','files':payload,
              'count':len(payload),'payload_bytes':sum(r['bytes'] for r in payload),
              'nested_preparation_archive_identity':retention['archive_pin'],
              'source_library_id':retention['library_file_id']}
items['MANIFEST.json']=enc(zip_manifest)
assert not ZIP.exists()
with zipfile.ZipFile(ZIP,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
    for name,raw in sorted(items.items()):
        info=zipfile.ZipInfo(name,(2026,12,21,0,0,0));info.external_attr=0o600<<16
        info.compress_type=zipfile.ZIP_DEFLATED;z.writestr(info,raw)
ZIP.chmod(0o600)
with zipfile.ZipFile(ZIP) as z:
    assert len(z.infolist())==len(items) and z.testzip() is None
    for name,raw in items.items(): assert z.read(name)==raw
raw=regular(ZIP)
receipt={'archive':str(ZIP),'bytes':len(raw),'sha256':sha(raw),
         'members':len(items),'payload_bytes':zip_manifest['payload_bytes'],
         'full_crc_sha_and_byte_readback':True,'failed_prefix_preserved_unchanged':True,
         'new_scientific_calls':0}
put(OUT/'FAILED_FULL_ARCHIVE_BYTE_REVIEW.json',enc(receipt))
print(json.dumps(receipt))
