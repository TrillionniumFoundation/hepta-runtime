"""Read existing PR471 artifact bytes; no product imports or execution."""
import gzip, hashlib, json, zipfile
from pathlib import Path
R=Path('/tmp/runtime-pr471-original-artifact-38b4-v1')
D=R/'selected-originals'; D.mkdir(exist_ok=True)
def pin(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def dump(p,v):
 b=(json.dumps(v,sort_keys=True,indent=2)+'\n').encode();p.write_bytes(b);return pin(b)
def counts(d):
 return {'count':len(d),'passed':sum(v is True for v in d.values()),'not_true':[k for k,v in d.items() if v is not True]}
mraw=(R/'MEMBERS.json').read_bytes(); entries={r['path']:r for r in json.loads(mraw)['entries']}
rb=json.loads((R/'RESULT.json').read_bytes()); assert rb['status']=='PASS' and len(entries)==5917
rows=[]
with zipfile.ZipFile(R/'original-artifact.zip') as z:
 def raw(p):
  b=z.read(p);a=pin(b);e=entries[p];assert all(a[k]==e[k] for k in a),p;return b
 c_raw=raw('hia-common-cold.json');c=json.loads(c_raw)
 q_raw=raw('hia-common-cold.cold/qualification.json');q=json.loads(q_raw)
 n_raw=raw('hia-common-native/report.json');n=json.loads(n_raw)
 l_raw=raw('hia-common-language.json');l=json.loads(l_raw)
 phase=json.loads(raw('hia-common-cold.cold/qualification.evidence/phase-index.json'))
 stages=json.loads(raw('hia-common-stage/stage-outcomes.json'))
 assert pin(q_raw)['sha256']==c['nested_report_sha256']
 for p,s in c['source_manifest'].items(): assert pin(raw('hia-common-cold.cold/source/'+p))['sha256']==s,p
 assert len(c['source_manifest'])==1135 and n['sources']==n['sources_after']
 generations=[]
 for i,g in enumerate(q['generations'],1):
  p='hia-common-cold.cold/qualification.evidence/B%d.image.bin'%i
  ip=pin(raw(p)); assert ip['sha256']==g['produced_sha256']
  generations.append({'generation':i,'artifact':{'path':p,**ip},'receipt':{k:g[k] for k in ['status','case','produced_sha256','produced_bytes','wall_elapsed_ns','native_elapsed_ns']}})
 assert len(generations)==3 and len({g['artifact']['sha256'] for g in generations})==1
 paths=sorted(p for p in entries if p.startswith('hia-common-stage/'))+[
 'hia-common-cold.json','hia-common-language.assertions.json',
 'hia-common-cold.cold/qualification.evidence/phase-index.json',
 'hia-common-language.json','hia-common-cold.cold/qualification.json',
 'hia-common-native/report.json','hia-common-cold.cold/qualification.evidence/B3.image.bin']
 for p in paths:
  b=raw(p)
  if not p.endswith('.bin'):
   for marker in [b'-----BEGIN OPENSSH PRIVATE KEY-----',b'-----BEGIN RSA PRIVATE KEY-----',b'-----BEGIN PRIVATE KEY-----',b'-----BEGIN EC PRIVATE KEY-----']:
    assert marker not in b,'private key serialization in report'
   b.decode('utf-8')
  compressed=len(b)>262144; data=gzip.compress(b,compresslevel=9,mtime=0) if compressed else b
  if compressed: assert gzip.decompress(data)==b
  rel=p+('.gz' if compressed else ''); target=D/rel;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data)
  rows.append({'path':rel,'original_member':p,'original_mode':entries[p]['mode'],'original':pin(b),'stored':pin(data),'encoding':'gzip' if compressed else 'original'})
 mg=gzip.compress(mraw,compresslevel=9,mtime=0);assert gzip.decompress(mg)==mraw;(D/'MEMBERS.json.gz').write_bytes(mg)
 rows.append({'path':'MEMBERS.json.gz','original':pin(mraw),'stored':pin(mg),'encoding':'gzip'})
 checks={k:counts(v) for k,v in [('cold',c['checks']),('qualification',q['checks']),('language',l['checks']),('integration',n['checks'])]}
 assert not any(x['not_true'] for x in checks.values())
 assert checks['cold']['count']==11 and checks['language']['count']==1242 and checks['integration']['count']==117
 result={'schema':'hepta.audit.pr471-audited-original-boundary-summary.v1','status':'PASS',
 'qualification_scope':'original audited CI exact pair only',
 'repository':'TrillionniumFoundation/hepta-runtime','run_id':49467933533,'job_id':152280846191,'artifact_id':16849881801,
 'original_archive':rb['archive'],'all_archive_members_read':{'count':5917,'expanded_bytes':668662463,'crc_and_full_hash':True,'manifest':pin(mraw)},
 'sources':n['sources'],'sources_after_equal':True,
 'cold':{'report':pin(c_raw),'status':c['status'],'checks':checks['cold'],'wall_elapsed_ns':c['wall_elapsed_ns'],
 'qualification_wall_limit_seconds':c['qualification_wall_limit_seconds'],'cleanup_wall_limit_seconds':c['cleanup_wall_limit_seconds'],
 'source_manifest_count':1135,'source_export_full_sha256_match':True,'process_owner':c['process_owner'],'generations':generations,
 'qualification':{'report':pin(q_raw),'status':q['status'],'checks':checks['qualification'],'scope':q.get('scope'),'claims':q.get('claims')},
 'phases':{'report':entries['hia-common-cold.cold/qualification.evidence/phase-index.json'],'count':len(phase['phases']),'completed':phase['completed'],'exceptions':phase['exceptions']}},
 'language':{'report':pin(l_raw),'status':l.get('status'),'checks':checks['language']},
 'integration':{'report':pin(n_raw),'status':n.get('status'),'checks':checks['integration'],'elapsed_ns':n['elapsed_ns'],
 'scope':n['scope'],'top_level_calls':len(n['calls']),'transport_sessions':len(n['transport_sessions']),
 'cleanup_errors':n['cleanup_errors'],'runtime_binary_sha256':n['runtime_binary_sha256']},
 'stage_outcomes':stages,
 'data_readback_scope':{'product_executed':False,'tests_executed':False,'native_executed':False,'source_modified':False,'raw_archive_modified':False},
 'limitations':['The original 70ff/dafd cold timeout remains a separate failed run.',
 'Runtime full Rust CI results remain separate and were pending when this summary was created.',
 'The original native report retains hosted Python Worker JSON and journal.',
 'AArch64 object/proof scenes did not execute on AArch64 target hardware.',
 'The whole ZIP was read and hashed. Publication retains complete selected reports and one byte-identical B3 image, excluding private SSH fixture files.']}
rp=dump(R/'CANONICAL-RESULT.json',result)
mp=dump(R/'ORIGINAL-REPORTS.json',{'schema':'hepta.audit.pr471-selected-original-report-manifest.v1','archive':rb['archive'],'artifact_id':16849881801,'data_only':True,'raw_archive_unchanged':True,'entries':rows})
print(json.dumps({'summary':rp,'manifest':mp,'selected_members':len(rows),'stored_bytes':sum(x['stored']['bytes'] for x in rows),'checks':checks,'phase_count':len(phase['phases'])},sort_keys=True))

