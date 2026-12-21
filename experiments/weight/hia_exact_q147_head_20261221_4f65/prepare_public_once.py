"""Create a public code/receipt allowlist; raw buffers remain in the complete Library package."""
from pathlib import Path
import hashlib,json,os
ROOT=Path('/workspace/scratch/4f65de059a71')
HERE=Path(__file__).resolve().parent
A=ROOT/'native_exact_q147_head_preparation'
PREFIX='experiments/weight/hia_exact_q147_head_20261221_4f65'
def sha(b):return hashlib.sha256(b).hexdigest()
def gitsha(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def data(o):return (json.dumps(o,ensure_ascii=False,indent=2,sort_keys=True)+'\n').encode()
def write(p,b):
 with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def main():
 entries={}
 def add(rel,p):
  b=p.read_bytes();b.decode('utf-8')
  if rel in entries:raise ValueError('duplicate public path')
  entries[rel]={'path':PREFIX+'/'+rel,'local_path':str(p),'bytes':len(b),'sha256':sha(b),'git_blob_sha1':gitsha(b)}
 for p in sorted(A.iterdir()):
  if p.is_file() and p.suffix in ('.py','.md','.json','.diff'):add(p.name,p)
 for p in sorted((A/'source').iterdir()):
  if p.is_file() and p.suffix in ('.py','.hepta'):add('source/'+p.name,p)
 for p in sorted((A/'preparation_revisions/native104_driver').rglob('*')):
  if p.is_file() and '__pycache__' not in p.parts and p.suffix in ('.py','.json','.diff'):
   add(str(p.relative_to(A)),p)
 for sub in ('host_qualification_v1','host_carry_supplement_v1','terminal_control_v1','terminal_control_v2'):
  for p in sorted((A/sub).iterdir()):
   if p.is_file() and p.name in ('RESULT.json','CLAIM.json','PRIMITIVE_QUALIFICATION_RESULT.json',
      'SYMBOLIC_GENERATION_RESULT.json','CARRY_WITNESS.json','CASE_COMPLETED.json'):
    add(sub+'/'+p.name,p)
 for n in ('CLAIM.json','REQUEST_AND_INPUTS.json','LAUNCH_RESULT.json','PROCESS_GROUP_SAMPLES.json'):
  add('native_execution_v1/'+n,A/'native_execution_v1'/n)
 for n in ('RESULT.json','BUILD_RECEIPT.json','EMISSION_RECEIPT.json','COMMAND_LOG.json','CALL_RESULTS.json'):
  add('native_execution_v1/worker/'+n,A/'native_execution_v1/worker'/n)
 p=json.loads((A/'PROTOCOL_FROZEN.json').read_bytes())
 for x in p['compiler_files']:
  f=Path(p['compiler_root'])/x['path'];b=f.read_bytes()
  if (len(b),sha(b))!=(x['bytes'],x['sha256']):raise ValueError('compiler identity')
  add('compiler_snapshot/'+x['path'],f)
 C=ROOT/'pocket4_audit/native_q147_head_review'
 for n in ('review_control_inputs.py','review_final_admission.py','review_saved_outputs.py',
  'control_input_v1/INDEPENDENT_CONTROL_INPUT_REVIEW.json','final_admission/INDEPENDENT_REVIEW.json',
  'postexecution_v1/INDEPENDENT_EXECUTION_REVIEW.json','postexecution_v1/CASE_BYTE_REVIEW.json'):
  add('independent_review/control/'+n,C/n)
 M=ROOT/'neuron_audit/native_q147_math_review'
 for n in ('INDEPENDENT_MATH_SOURCE_REVIEW_ZH.md','ERRATUM_ACTION_LABEL_ZH.md','check_metadata_once.py',
           'execution_v1/RESULT.json','execution_v1/CLAIM.json','execution_v1/TOOL_RECEIPT.json'):
  add('independent_review/math/'+n,M/n)
 add('upstream_reference/integer_head.py',ROOT/'neuron_audit/e6_n1_storage_preparation/source/integer_head.py')
 add('README.md',HERE/'Hepta_HIA_Exact_Q147_H49_Native_Qualification_20261221_4f65_ZH.md')
 for n in ('SCALAR_SUMMARY.json','LIBRARY_RETENTION.json','N2_SAVED_SCORE_INTEROP_NEXT_SCOPE_ZH.md',
           'build_report_once.py','package_head105_once.py','prepare_public_once.py','PRIVATE_BUNDLE_RECORD.json'):
  add(n,HERE/n)
 if len(entries)>260 or sum(x['bytes'] for x in entries.values())>4<<20:raise ValueError('public package bound')
 manifest={'schema':'wsp.exact-q147-head.public-allowlist.v1','repo':'TrillionniumFoundation/hepta-runtime',
  'branch':'research/wsp-integration-20261221-4f65','base_commit':'2ff6fea50a805b452561c8963ee9cc9d1e364313',
  'scope':'synthetic function code, frozen contracts, scalar observations, saved-output reviews and Library locators',
  'raw_input_buffers_or_ELF_in_Git':False,'compiler_source_snapshot_included':True,
  'checkpoint_weights_or_per_state_private_data_in_Git':False,
  'files':[{k:v for k,v in row.items() if k!='local_path'} for _,row in sorted(entries.items())],
  'manifest_excludes_itself':True}
 write(HERE/'PUBLIC_MANIFEST.json',data(manifest));add('PUBLIC_MANIFEST.json',HERE/'PUBLIC_MANIFEST.json')
 output={'repository':'TrillionniumFoundation/hepta-runtime','branch':manifest['branch'],
  'base_commit':manifest['base_commit'],'prefix':PREFIX,'files':[v for _,v in sorted(entries.items())]}
 write(HERE/'PUBLIC_UPLOAD_MAP.private.json',data(output))
 print(json.dumps({'files':len(entries),'bytes':sum(x['bytes'] for x in entries.values()),
  'manifest_sha256':sha((HERE/'PUBLIC_MANIFEST.json').read_bytes()),'prefix':PREFIX},sort_keys=True))
if __name__=='__main__':main()
