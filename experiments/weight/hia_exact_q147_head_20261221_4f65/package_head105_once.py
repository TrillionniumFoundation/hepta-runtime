"""Stream already completed, independently reviewed evidence; no scientific execution."""
from pathlib import Path
import hashlib,json,os,stat,time,zipfile
ROOT=Path('/workspace/scratch/4f65de059a71')
HERE=Path(__file__).resolve().parent
AUTHOR=ROOT/'native_exact_q147_head_preparation'
TARGET=Path('/tmp/Hepta_HIA_Exact_Q147_H49_Native_Complete_Evidence_20261221_4f65.private.zip')

def digest(b):return hashlib.sha256(b).hexdigest()
def pack(o):return (json.dumps(o,ensure_ascii=False,indent=2,sort_keys=True)+'\n').encode()
def files(root):
 return sorted(p for p in root.rglob('*') if p.is_file() and '__pycache__' not in p.parts and p.suffix!='.pyc')
def main():
 start=time.process_time();wall=time.monotonic()
 if TARGET.exists():raise ValueError('archive exists; reconcile, never overwrite')
 if os.statvfs('/tmp').f_bavail*os.statvfs('/tmp').f_frsize<128<<20:raise ValueError('128MiB archive free-space floor')
 protocol=json.loads((AUTHOR/'PROTOCOL_FROZEN.json').read_bytes())
 review=ROOT/'pocket4_audit/native_q147_head_review/postexecution_v1/INDEPENDENT_EXECUTION_REVIEW.json'
 if not str(json.loads(review.read_bytes())['review_status']).startswith('PASS'):raise ValueError('posterior required')
 sources=[
  ('preparation',AUTHOR),
  ('independent_review/control',ROOT/'pocket4_audit/native_q147_head_review'),
  ('independent_review/math',ROOT/'neuron_audit/native_q147_math_review')]
 entries=[];root_sets={}
 for prefix,base in sources:
  paths=files(base);root_sets[str(base)]=[str(p.relative_to(base)) for p in paths]
  entries.extend((prefix+'/'+str(p.relative_to(base)),p) for p in paths)
 for item in protocol['compiler_files']:
  p=Path(protocol['compiler_root'])/item['path'];b=p.read_bytes()
  if (len(b),digest(b))!=(item['bytes'],item['sha256']):raise ValueError('compiler pin '+item['path'])
  entries.append(('compiler/'+item['path'],p))
 names=['Hepta_HIA_Exact_Q147_H49_Native_Qualification_20261221_4f65_ZH.md',
  'SCALAR_SUMMARY.json','REPORT_TEMPLATE_ZH.md','REPORT_PREEXECUTION_ZH.md',
  'N2_SAVED_SCORE_INTEROP_NEXT_SCOPE_ZH.md','DELIVERY_PLAN.json','build_report_once.py',
  'package_head105_once.py','REPORT_BUILD_TOOL_RECEIPT.json','REPORT_LIBRARY_CREATE_RECEIPT.json',
  'REPORT_LIBRARY_VERIFIED.json']
 entries.extend(('deliverables/'+n,HERE/n) for n in names)
 manifest=[];seen=set()
 for arc,p in entries:
  if arc in seen:raise ValueError('duplicate arc path')
  seen.add(arc)
  st=p.lstat()
  if not stat.S_ISREG(st.st_mode):raise ValueError('no symbolic or special input')
  b=p.read_bytes();manifest.append({'path':arc,'source_path':str(p),'bytes':len(b),'sha256':digest(b)})
 entries.sort(key=lambda x:x[0]);byname={x['path']:x for x in manifest}
 note={
  'scope':'completed synthetic head105 functional qualification, full saved raw observations and independent reviews',
  'protocol_sha256':digest((AUTHOR/'PROTOCOL_FROZEN.json').read_bytes()),
  'synthetic_input_frames':105,'actual_checkpoints_or_models':0,
  'whole_system_images_included':False,
  'external_host_images':'exact interpreter/linker/libc/libm/fenv header identities are in frozen protocol; complete OS is not bundled',
  'compiler_files_included':52,'source_files':len(manifest),
  'frozen_absolute_paths':'retained as historical evidence; independent reproduction requires explicit new roots and unique keys, not original-key replay',
  'N2_actual_interop':'proposal only, not executed in this package',
  'action_label_erratum_retained':True}
 with zipfile.ZipFile(TARGET,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=True) as z:
  for arc,p in entries:
   b=p.read_bytes();m=byname[arc]
   if len(b)!=m['bytes'] or digest(b)!=m['sha256']:raise ValueError('input changed during archive '+arc)
   info=zipfile.ZipInfo(arc,date_time=(2026,12,21,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100600<<16
   z.writestr(info,b)
  z.writestr('ARCHIVE_MANIFEST.json',pack(sorted(manifest,key=lambda x:x['path'])))
  z.writestr('ARCHIVE_SCOPE.json',pack(note))
 with TARGET.open('rb') as f:os.fsync(f.fileno())
 with zipfile.ZipFile(TARGET) as z:
  if len(z.infolist())!=len(manifest)+2 or z.testzip() is not None:raise ValueError('ZIP extent/CRC')
  for m in manifest:
   b=z.read(m['path'])
   if (len(b),digest(b))!=(m['bytes'],m['sha256']):raise ValueError('archive byte verify '+m['path'])
 for arc,p in entries:
  b=p.read_bytes();m=byname[arc]
  if (len(b),digest(b))!=(m['bytes'],m['sha256']):raise ValueError('original changed after archive')
 for prefix,base in sources:
  if root_sets[str(base)]!=[str(p.relative_to(base)) for p in files(base)]:raise ValueError('directory changed during archive')
 b=TARGET.read_bytes();result={
  'status':'COMPLETE_ARCHIVE_ALL_MEMBER_BYTES_AND_ORIGINALS_VERIFIED','path':str(TARGET),
  'bytes':len(b),'sha256':digest(b),'original_files':len(manifest),'zip_members':len(manifest)+2,
  'uncompressed_original_bytes':sum(m['bytes'] for m in manifest),
  'root_file_counts':{k:len(v) for k,v in root_sets.items()},
  'CPU_seconds':time.process_time()-start,'wall_seconds':time.monotonic()-wall,
  'new_native_reference_model_Actor_DP_training_calls':0}
 with (HERE/'PRIVATE_BUNDLE_RECORD.json').open('xb') as f:f.write(pack(result));f.flush();os.fsync(f.fileno())
 print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
