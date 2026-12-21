"""After-only full-byte retention using the already reviewed saved-byte checker.

No native load, mathematical oracle, target, RealPlan or original decoder call.
The reused checker is not represented as a second independent arithmetic proof.
"""
from pathlib import Path
import hashlib,json,os,stat,struct,sys,time,zipfile
B=Path(__file__).resolve().parent
A=Path('/tmp/wsp601614-real9093-cut95-aggregate-execution-20261221-v2')
R=Path('/workspace/scratch/601614ff46a5/wsp_root_v63')
OUT=B/'actual_v2_closeout'
Z=Path('/tmp/wsp601614-midagg-real9093-retention-20261221-v2/Hepta_HIA_Real9093_Cut95_Aggregate_Actual_V2_Full_Originals_20261221.private.zip')
def sha(x):return hashlib.sha256(x).hexdigest()
def dec(x):return json.loads(x,parse_float=str)
def enc(x):return (json.dumps(x,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
def read(p):
 p=Path(p);s=p.lstat();assert stat.S_ISREG(s.st_mode)and s.st_nlink==1 and p.resolve()==p
 return p.read_bytes()
def put(p,x):
 with p.open('xb')as f:f.write(x);f.flush();os.fsync(f.fileno())
 p.chmod(0o600);assert p.read_bytes()==x
def ns(text):
 a,_,b=str(text).partition('.');assert len(b)<=9
 return int(a)*1000000000+int((b+'000000000')[:9])
cpu,wall=time.process_time_ns(),time.monotonic_ns();OUT.mkdir(mode=0o700)
protocol=read(B/'source/PROTOCOL_FROZEN.json');p=dec(protocol)
assert sha(protocol)=='27d6b6f7e588d862da2a64354477559909e08f12f51037700cea3ddb88297872'
result=dec(read(A/'worker/RESULT.json'));launch=dec(read(A/'LAUNCH_RESULT.json'))
completion=dec(read(A/'COMPLETION.json'));manifest=dec(read(A/'ACTUAL_FILE_MANIFEST.json'))
assert result['passed']is launch['passed']is completion['passed']is True
assert launch['child_returncode']==launch['raw_wait_status']==0 and launch['full_collection']is True
assert not launch['unknown_execution_prefix']and launch['cleanup_actions']==[]
assert result['pending']is launch['worker_pending']is None
assert result['counters']==launch['worker_counters']
for row in manifest['files']:
 x=read(A/row['path']);assert len(x)==row['bytes']and sha(x)==row['sha256']
assert len(manifest['files'])==manifest['count']==25
assert sum(x['bytes']for x in manifest['files'])==manifest['bytes']==21276652
for key,name in [('launch_result','LAUNCH_RESULT.json'),('actual_files_manifest','ACTUAL_FILE_MANIFEST.json')]:
 x=read(A/name);assert completion[key]=={'bytes':len(x),'sha256':sha(x)}
for pin in p['inputs']:
 x=read(pin['resolved']);assert len(x)==pin['bytes']and sha(x)==pin['sha256']
assert len(p['inputs'])==131 and sum(x['bytes']for x in p['inputs'])==55269019
assert read(A/'worker/INPUT_BYTE_CHECK_BEFORE.json')==read(A/'worker/INPUT_BYTE_CHECK_AFTER.json')
sys.dont_write_bytecode=True
sys.path.insert(0,str(B/'source'))
from saved_actual_check import check
assert not any(name in sys.modules for name in ('real_inputs','run_real_midagg','retained_dataset','saved_projection_adapter','ctypes','_ctypes','numpy','fractions','decimal'))
byte_check=check(p,A/'worker')
assert byte_check==dec(read(A/'SAVED_FRAME_ACCEPTANCE.json'))
assert not any(name in sys.modules for name in ('real_inputs','run_real_midagg','retained_dataset','saved_projection_adapter','ctypes','_ctypes','numpy','fractions','decimal'))
global_result=dec(read(p['global_result']['resolved']))
geometry_raw=read(p['dataset_roles']['geometry']['resolved']);geometry=dec(geometry_raw)
assert sha(geometry_raw)==p['subject']['geometry_sha256']
assert global_result['geometry_sha256']==geometry['original_family_report_sha256']==p['subject']['original_family_report_sha256']
assert global_result['parent_sha256']==geometry['parent_sha256']==p['subject']['parent_sha256']
axis=[i for i in range(98)if i not in (25,29,78)]
empty={arm:sum(global_result['all147_families'][i][arm]['interval']is None for i in axis)for arm in ('inner','outer')}
old=dec(read(p['previous_failed_attempt']['launch']['resolved']))
old_cpu=ns(old['parent_elapsed_CPU_seconds'])+ns(old['wait4_usage']['user_CPU_seconds'])+ns(old['wait4_usage']['system_CPU_seconds'])
new_cpu=ns(launch['parent_elapsed_CPU_seconds'])+ns(launch['wait4_usage']['user_CPU_seconds'])+ns(launch['wait4_usage']['system_CPU_seconds'])
review={'schema':'hepta.real9093-cut95aggregate.actual-v2.after-only-byte-review.v1','passed':True,
 'key':result['key'],'protocol_sha256':sha(protocol),'raw_manifest_files':25,'raw_manifest_bytes':21276652,
 'all131_frozen_inputs_unchanged':True,'frozen_input_bytes':55269019,'before_after_input_reports_identical':True,
 'source_bound_saved_byte_recheck':byte_check,'checker_sha256':sha(read(B/'source/saved_actual_check.py')),
 'checker_scope':'exact already-reviewed saved-byte checker, not a new independent arithmetic oracle',
 'actual_95_family_empty_counts':empty,'prior_geometric_empty_families':52,
 'observed_CPU_ns_from_saved_decimal_components':{'v1_failed':old_cpu,'v2_success':new_cpu,'cumulative_two_attempts':old_cpu+new_cpu},
 'original_launch_timings':{k:launch[k]for k in ('aggregate_CPU_seconds','parent_elapsed_CPU_seconds','child_wall_seconds','launcher_wall_before_terminal_seconds','wait4_usage')},
 'timing_scope':'execution envelope only; not total preparation, agent, Git, Library or project cost',
 'review_CPU_ns_before_archive':time.process_time_ns()-cpu,'review_wall_ns_before_archive':time.monotonic_ns()-wall,
 'native_reference_plan_or_original_decoder_calls_by_review':0,'target_module_imports_by_review':0,
 'ordinary_child_exit_zero':True,'unknown_execution_prefix':False,'cleanup_actions':[],
 'quality_production_full_planner_live_MCP_claimed':False}
put(OUT/'ACTUAL_FULL_BYTE_REVIEW.json',enc(review))
items={}
for directory,prefix in [(A,'actual'),(B/'CLAIM_V2','claim')]:
 for file in sorted(directory.rglob('*')):
  if file.is_file():items[prefix+'/'+file.relative_to(directory).as_posix()]=read(file)
for name in ['HIA_Real9093_Cut95_Aggregate_V2_Root_Admission.json','HIA_Real9093_Cut95_Aggregate_V2_Tool_Originals.json']:
 items['root/'+name]=read(R/name)
for file in sorted((B/'source').iterdir()):
 if file.is_file():items['source/'+file.name]=read(file)
for name in ['METHOD_FOR_REVIEW_ZH.md','READY_FOR_ROOT_REVIEW.json','REUSED_SOURCE_MAP.json',
             'V1_TO_V2_SOURCE_IDENTITY_FIX.diff','SOURCE_BYTE_COMPARISON.json','FREEZER_V1_TO_V2.diff',
             'retention/LIBRARY_CREATE_ORIGINAL.json','retention/PREPARATION_ARCHIVE_BYTE_REVIEW.json']:
 items['preparation/'+name]=read(B/name)
retention=dec(read(B/'source/PREPARATION_LIBRARY_RETENTION.json'))
prep=Path(retention['archive_pin']['resolved']);r=read(prep)
assert len(r)==retention['archive_pin']['bytes']and sha(r)==retention['archive_pin']['sha256']
assert os.getxattr(prep,'user.library-file-id').decode()==retention['library_file_id']
assert os.getxattr(prep,'user.library-file-version')==b'0'
items['complete_preparation/'+prep.name]=r
failed=dec(read(p['previous_failed_attempt']['retention']['resolved']))
fp=Path(failed['archive_path']);r=read(fp)
assert len(r)==failed['bytes']and sha(r)==failed['sha256']
items['complete_previous_failure/'+fp.name]=r
items['after_only/ACTUAL_FULL_BYTE_REVIEW.json']=read(OUT/'ACTUAL_FULL_BYTE_REVIEW.json')
items['after_only/retain_actual_v2.py']=read(Path(__file__).resolve())
rows=[{'path':name,'bytes':len(x),'sha256':sha(x)}for name,x in sorted(items.items())]
archive_manifest={'schema':'hepta.real9093-cut95aggregate.actual-full-archive.v1','files':rows,'count':len(rows),
 'payload_bytes':sum(x['bytes']for x in rows),'new_native_reference_calls_in_closeout':0,
 'complete_preparation_library_id':retention['library_file_id'],'previous_failure_library_id':failed['library_file_id']}
items['ARCHIVE_MANIFEST.json']=enc(archive_manifest)
assert not Z.exists()
with zipfile.ZipFile(Z,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6)as z:
 for name,x in sorted(items.items()):
  i=zipfile.ZipInfo(name,(2026,12,21,0,0,0));i.compress_type=zipfile.ZIP_DEFLATED;i.external_attr=0o600<<16
  z.writestr(i,x)
Z.chmod(0o600)
with zipfile.ZipFile(Z)as z:
 assert len(z.infolist())==len(items)and z.testzip()is None
 for name,x in items.items():assert z.read(name)==x
raw=read(Z)
receipt={'archive':str(Z),'bytes':len(raw),'sha256':sha(raw),'members':len(items),
 'payload_bytes':archive_manifest['payload_bytes'],'full_crc_sha_and_byte_readback':True,
 'actual_9188_native_calls_retained_not_replayed':True,'new_scientific_calls_by_closeout':0,
 'after_only_CPU_ns':time.process_time_ns()-cpu,'after_only_wall_ns':time.monotonic_ns()-wall}
put(OUT/'ACTUAL_ARCHIVE_BYTE_REVIEW.json',enc(receipt))
print(json.dumps(receipt));print(json.dumps({'empty_family_counts':empty,'CPU_ns':review['observed_CPU_ns_from_saved_decimal_components']}))
