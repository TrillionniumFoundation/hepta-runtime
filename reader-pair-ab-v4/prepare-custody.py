"""Prepare reversible, bounded data-only custody of the complete original AB V4 ZIP."""
import base64,hashlib,json,os
from pathlib import Path
BASE=Path('/tmp/hia-r8-parallel-reader-a0c846c577cc-v1')
OUT=BASE/'actual-ab-v4'
PREFIX='reader-pair-ab-v4'
def pin(raw):
 return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def save_new(path,raw):
 if path.exists():
  assert path.read_bytes()==raw,str(path)
 else:
  fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
  with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
rows=[]
def add(path,name,**extra):
 raw=path.read_bytes();rows.append({'path':str(path),'repository_path':PREFIX+'/'+name,'encoded':pin(raw),**extra})
raw=(OUT/'original.zip').read_bytes()
assert len(raw)==57526452 and pin(raw)['sha256']=='fc603d3e68708fe5ab121bafc7e3523c4eb72e1b6f463ab28ec5a0a2cba5ab79'
parts=OUT/'zip-parts';parts.mkdir(mode=0o700,exist_ok=True)
for number,offset in enumerate(range(0,len(raw),512*1024)):
 block=raw[offset:offset+512*1024];part=parts/('%04d.base64'%number)
 encoded=base64.b64encode(block)+b'\n';assert len(encoded)<=700*1024
 save_new(part,encoded);add(part,'zip-parts/'+part.name,offset=offset,original_part=pin(block),encoding='base64')
whole=pin(raw);del raw
names=['readback.json','independent-analysis.json','jobs-api.json','run-api.json','artifacts-api.json',
       'original-full-job.log','root-v4-source-review.json','v4-readback-tool-terminal.json',
       'v4-independent-analysis-tool-terminal.json','independent-analysis-v1-source.py','independent-analysis-v1-failure.json']
for name in names:add(OUT/name,name)
add(BASE/'read_ab_v4_original.py','readonly-reader.py')
add(BASE/'analyze_ab_v4_original.py','independent-analyzer.py')
add(BASE/'prepare_ab_v4_custody.py','prepare-custody.py')
add(BASE/'service-boundary-v4/actual-publication.json','actual-publication.json')
readback=json.loads((OUT/'readback.json').read_bytes())
for member,item in readback['selected'].items():
 path=Path(item['local'])
 assert pin(path.read_bytes())=={k:item[k] for k in ('bytes','git_blob','sha256')}
 if item['bytes']<=700*1024:add(path,'selected/'+member,original_member=member)
 else:assert any(r['path']==member and r['sha256']==item['sha256'] for r in readback['members'])
report={'schema':'hepta.runtime.original-ab-v4.complete-custody-inputs.v1','status':'COMPLETE_ORIGINAL_AB_SUCCESS_DATA_ONLY',
        'original_run':47287571044,'original_job':144887850635,'artifact_id':15818448032,
        'head':'2ed60e86a4b3c8c3808422c76d9bcfd10cfede7f','zip':whole,'rows':rows,
        'prior_data_head':'f5195e03494c381c068864d7e276ec6148f8dfda','root_review':'ef5c5d4d5c710dcb40ac206a1ee31443fa572037',
        'all_original_failures_preserved':True,'original900_qualified':False,'R9_owner_qualified':False,
        'complete_zip_reconstruction':'Sort base64 rows by offset; base64-decode each entire ASCII blob; require each original_part bytes/SHA; concatenate all 110 adjacent blocks; require whole zip bytes/SHA; then read every original member with the retained readonly reader.',
        'independent_analysis_observer_correction':'V1 of the data-only analyzer compared incompatible stream metadata dictionary schemas and failed before any comparison of native results; full V1 source/tool failure retained. V2 compares exact bytes/SHA and full embedded text, then all original data. No original AB or gate rerun.'}
encoded=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode();save_new(OUT/'custody-inputs.json',encoded)
print(json.dumps({'custody_items':len(rows),'zip_parts':sum(x.get('encoding')=='base64' for x in rows),'inputs':pin(encoded),'whole_zip':whole}))

