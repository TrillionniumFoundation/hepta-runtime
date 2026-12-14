"""Package existing fixed four-arm evidence; no array/model/solver execution."""
from pathlib import Path, PurePosixPath
from fractions import Fraction
import datetime, hashlib, io, json, os, sys, zipfile

PARENT=Path('/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery')
ATTEMPT=PARENT/'q26_b35_four_arm_science_attempt_v3'
OUT=PARENT/'four_arm_v4_actual_publication_20261214_v1'
PREFIX='examples/wsp_q26_b35_four_arm_validation/evidence/v4_actual/'
ZIP_SHA='0f4689f1439092e2f9da1ee3f83f044c9b7488e41998c221bc57879cd47f87e2'
PROTOCOL_SHA='9860b06320f868b70e1aa42060e3b48c89c0a81b8de0bb682f1ff0e8d43cfa64'
COMMIT='c29d01e247cd0574f51d4f37eb75700bc816420a'
def sha(b):return hashlib.sha256(b).hexdigest()
def dump(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
def read(p):
 if p.is_symlink() or not p.is_file():raise ValueError('regular evidence required')
 return p.read_bytes()
def write(p,b):
 with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def approx(x):return float(Fraction(x))

inputs=json.loads(sys.stdin.read())
pr=read(PARENT/'four_arm_source_v4/PROTOCOL_FROZEN.json')
if sha(pr)!=PROTOCOL_SHA:raise ValueError('protocol identity')
protocol=json.loads(pr)
raw=read(ATTEMPT/'four_arm_evidence_private.zip')
if len(raw)!=1188391 or sha(raw)!=ZIP_SHA:raise ValueError('whole archive identity')
expected_public={'ATTEMPT_CLAIM.json','HOST_TRANSPORT_RECEIPT.json','science.stdout.log','science.stderr.log'}
expected_public|={'evidence/'+n for n in protocol['public_output_allowlist'] if n!='FAILURE.json'}
expected_private={'private/'+n for n in protocol['private_required_complete']}|{'private/MANIFEST.json'}
ledger=[];public={};allbytes={}
with zipfile.ZipFile(io.BytesIO(raw)) as z:
 names=z.namelist()
 if len(names)!=28 or len(set(names))!=28 or set(names)!=(expected_public|expected_private):
  raise ValueError('complete archive exact member set')
 for name in sorted(names):
  info=z.getinfo(name)
  if info.is_dir() or PurePosixPath(name).is_absolute() or '..' in PurePosixPath(name).parts:
   raise ValueError('archive member domain')
  b=z.read(name)
  if b!=read(ATTEMPT/name):raise ValueError('archive versus original file mismatch')
  ledger.append({'name':name,'bytes':len(b),'sha256':sha(b),'crc32':info.CRC,'private':name in expected_private})
  allbytes[name]=b
  if name in expected_public:public[name]=b
result=json.loads(allbytes['evidence/RESULTS.json'])
complete=json.loads(allbytes['evidence/COMPLETE.json'])
transport=json.loads(allbytes['HOST_TRANSPORT_RECEIPT.json'])
if result['status']!='measurement_complete' or not result['structural_execution_gates_pass']:
 raise ValueError('measurement not complete')
if result['protocol_sha256']!=PROTOCOL_SHA or transport['protocol_sha256']!=PROTOCOL_SHA or transport['publication_commit']!=COMMIT:
 raise ValueError('execution binding')
if complete['results_sha256']!=sha(allbytes['evidence/RESULTS.json']) or complete['public_manifest_sha256']!=sha(allbytes['evidence/MANIFEST.json']) or complete['private_manifest_sha256']!=sha(allbytes['private/MANIFEST.json']):
 raise ValueError('completion chain')
if any(result['progress'][k]!=v for k,v in protocol['scientific_budget'].items()):
 raise ValueError('actual counter contract')
if transport['input_sha256_before']!=transport['input_sha256_after'] or not transport['completed_measurement']:
 raise ValueError('input preservation or completion')
if transport['failure'] is not None or transport['timed_out'] or transport['child_returncode']!=0:
 raise ValueError('transport terminal state')
for e in result['evaluations']:
 if sha(allbytes['evidence/'+e['public_file']])!=e['public_sha256']:raise ValueError('world report identity')
audit={'schema':'four-arm-v4-complete-archive-identity-v1','utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
 'archive_path':str(ATTEMPT/'four_arm_evidence_private.zip'),'archive_bytes':len(raw),'archive_sha256':ZIP_SHA,
 'members':ledger,'exact_member_set':True,'all_member_CRC_and_SHA_and_original_disk_bytes_checked':True,
 'public_members':len(expected_public),'private_members':len(expected_private),'duplicate_or_directory_members':0,
 'complete_results_manifest_chain_pass':True,'actual_budget_matches_frozen_protocol':True,
 'input_before_after_identical':True,'no_array_decode_or_model_or_solver_or_native_calls':True}
public['ARCHIVE_IDENTITY_AUDIT.json']=dump(audit)
for name,content in inputs['public_additions'].items():
 if '/' in name or PurePosixPath(name).name!=name:raise ValueError('public addition basename')
 public[name]=content.encode()
summary={'schema':'four-arm-v4-derived-public-summary-v1','source_results_sha256':sha(allbytes['evidence/RESULTS.json']),
 'numbers_below_are_rounded_displays_of_stored_exact_Fraction_fields':True,
 'measurement_complete_is_not_an_adoption_claim':True,'evaluations':[],'actual_counters':result['progress'],
 'numerical_profile_before_pass':result['numeric_profile_before']['all_declared_profile_gates_pass'],
 'numerical_profile_after_pass':result['numeric_profile_after']['all_declared_profile_gates_pass'],
 'scientific_wall_seconds':result['wall_seconds'],'launcher_wall_seconds':transport['wall_seconds']}
for e in result['evaluations']:
 rows={}
 for arm,a in e['arms'].items():
  rows[arm]={'root_value':approx(a['root_value_exact']),'root_delta_from_A':approx(a['root_delta_from_A_exact']),
   'negative_states':a['all_state_negative_delta_from_A'],'positive_states':a['all_state_positive_delta_from_A'],
   'all_state_expected_bernoulli_brier':approx(a['all_state_score_implied_expected_bernoulli_brier_exact']),
   'all_state_soft_target_squared_error':approx(a['all_state_score_implied_soft_target_squared_error_exact']),
   'expected_stored_fee':approx(a['expected_stored_fee_exact']),'expected_terminal_reward':approx(a['expected_terminal_reward_exact'])}
 summary['evaluations'].append({'world_id':e['world_id'],'law':e['law'],'arms':rows,
  'normalized_root_interaction':approx(e['normalized_interaction_root_exact']),
  'B_increment_on_Q_root':float(Fraction(e['arms']['Q26_B35']['root_value_exact'])-Fraction(e['arms']['Q26']['root_value_exact']))})
public['RESULT_SUMMARY.json']=dump(summary)
os.umask(0o077);OUT.mkdir(mode=0o700,parents=False,exist_ok=False)
records=[]
for name,b in sorted(public.items()):
 text=b.decode('utf-8')
 records.append({'path':PREFIX+name,'content':text,'bytes':len(b),'sha256':sha(b)})
parts=[];current=[]
for r in records:
 if len(dump({'files':[r]}))>56000:
  if current:parts.append({'files':current,'file_chunks':[]});current=[]
  content=r['content']
  for offset in range(0,len(content),22000):
   fragment=content[offset:offset+22000]
   parts.append({'files':[],'file_chunks':[{'path':r['path'],'file_bytes':r['bytes'],'file_sha256':r['sha256'],
     'character_offset':offset,'total_characters':len(content),'content':fragment,
     'chunk_utf8_bytes':len(fragment.encode()),'chunk_sha256':sha(fragment.encode())}]})
 else:
  if current and len(dump({'files':current+[r]}))>56000:
   parts.append({'files':current,'file_chunks':[]});current=[]
  current.append(r)
if current:parts.append({'files':current,'file_chunks':[]})
part_ledger=[]
for i,part in enumerate(parts,1):
 part.update(schema='four-arm-v4-actual-publication-part-v1',part=i,total_parts=len(parts))
 b=dump(part)
 if len(b)>=60000:raise ValueError('bounded publication part')
 name='PART_%02d.json'%i;write(OUT/name,b)
 part_ledger.append({'file':name,'bytes':len(b),'sha256':sha(b),'complete_files':len(part['files']),'file_chunks':len(part['file_chunks'])})
public_zip=OUT/'four_arm_v4_public_evidence.zip'
with zipfile.ZipFile(public_zip,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
 for name,b in sorted(public.items()):z.writestr(name,b)
b=read(public_zip)
manifest={'schema':'four-arm-v4-publication-manifest-v1','source_commit':COMMIT,'protocol_sha256':PROTOCOL_SHA,
 'actual_scientific_job':'1a276091ed3-10ced-1ac17','public_files':[{k:v for k,v in r.items() if k!='content'} for r in records],
 'parts':part_ledger,'public_zip':{'path':str(public_zip),'bytes':len(b),'sha256':sha(b),'members':len(public)},
 'private_archive':{'path':str(ATTEMPT/'four_arm_evidence_private.zip'),'bytes':len(raw),'sha256':ZIP_SHA,'members':28},
 'file_chunks_reassembly':'sort each path by character_offset; concatenate exact content; UTF-8 size and full SHA must match before publication',
 'collection_only_no_array_model_solver_native':True,'original_attempt_unchanged':True,'production_adoption':False}
mb=dump(manifest);write(OUT/'PUBLICATION_MANIFEST.json',mb)
if read(ATTEMPT/'four_arm_evidence_private.zip')!=raw:raise ValueError('original archive changed while packaging')
print(json.dumps({'status':'evidence_packaged','directory':str(OUT),'manifest_bytes':len(mb),'manifest_sha256':sha(mb),
 'parts':part_ledger,'public_zip':manifest['public_zip'],'public_files':len(public),'private_members_remain_private':len(expected_private),
 'all_28_original_members_verified':True,'new_scientific_calls':0},sort_keys=True),flush=True)
