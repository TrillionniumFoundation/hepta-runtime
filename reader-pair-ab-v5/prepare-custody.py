"""Prepare reversible, bounded data-only custody of the complete original AB V5 ZIP."""
import base64,hashlib,json,os
from pathlib import Path
BASE=Path('/tmp/hia-r8-parallel-reader-a0c846c577cc-v1')
OUT=BASE/'actual-ab-v5'
PREFIX='reader-pair-ab-v5'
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
assert len(raw)==57483779 and pin(raw)['sha256']=='3279710d821518576be704de597d553251c401fb707752a3ac25371cdbcbc6bb'
parts=OUT/'zip-parts';parts.mkdir(mode=0o700,exist_ok=True)
for number,offset in enumerate(range(0,len(raw),512*1024)):
 block=raw[offset:offset+512*1024];part=parts/('%04d.base64'%number)
 encoded=base64.b64encode(block)+b'\n';assert len(encoded)<=700*1024
 save_new(part,encoded);add(part,'zip-parts/'+part.name,offset=offset,original_part=pin(block),encoding='base64')
whole=pin(raw);del raw
names=['readback.json','independent-analysis.json','jobs-api.json','run-api.json','artifacts-api.json',
       'original-full-job.log','root-v5-source-review.json','v5-readback-tool-terminal.json',
       'v5-independent-analysis-tool-terminal.json','independent-reader-successor.json']
for name in names:add(OUT/name,name)
add(BASE/'read_ab_v5_original.py','readonly-reader.py')
add(BASE/'analyze_ab_v5_original.py','independent-analyzer.py')
add(BASE/'prepare_ab_v5_custody.py','prepare-custody.py')
add(OUT/'actual-publication.json','actual-publication.json')
readback=json.loads((OUT/'readback.json').read_bytes())
for member,item in readback['selected'].items():
 path=Path(item['local'])
 assert pin(path.read_bytes())=={k:item[k] for k in ('bytes','git_blob','sha256')}
 if item['bytes']<=700*1024:add(path,'selected/'+member,original_member=member)
 else:assert any(r['path']==member and r['sha256']==item['sha256'] for r in readback['members'])
report={'schema':'hepta.runtime.original-ab-v5.complete-custody-inputs.v1','status':'COMPLETE_ORIGINAL_AB_SUCCESS_DATA_ONLY',
        'original_run':47303459504,'original_job':144940483660,'artifact_id':15825682990,
        'head':'1227a815d28b1d1cd82e73f4718567d8ac1f96d1','zip':whole,'rows':rows,
        'prior_data_head':'f360f190d03d28e765cc4122490aafd5d4efba5e','root_review':'c1fae48ff94dc524527dca93aed3a16654538a14',
        'all_original_failures_preserved':True,'original900_qualified':False,'R9_owner_qualified':False,
        'complete_zip_reconstruction':'Sort base64 rows by offset; base64-decode each entire ASCII blob; require each original_part bytes/SHA; concatenate all 110 adjacent blocks; require whole zip bytes/SHA; then read every original member with the retained readonly reader.',
        'independent_analysis_scope':'V5 reader and analyzer independently read all original bytes; identity retarget plus parent-overlap event and full materialization-input guard checks. Original V4 reader source retained separately; no original AB or gate rerun.'}
encoded=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode();save_new(OUT/'custody-inputs.json',encoded)
print(json.dumps({'custody_items':len(rows),'zip_parts':sum(x.get('encoding')=='base64' for x in rows),'inputs':pin(encoded),'whole_zip':whole}))

