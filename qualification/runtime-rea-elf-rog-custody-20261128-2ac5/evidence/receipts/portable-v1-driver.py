from pathlib import Path
import os,sys,json,hashlib,subprocess,time,stat,gzip
os.umask(0o022);base=Path('/Users/qianqi/work/hia-runtime-rea-elf-20261128-2ac5');source=base/'source';captured=base/'rog-complete-cas-transfer-v1';out=base/'rog-complete-portable-evidence-v1';out.mkdir(mode=0o700,exist_ok=False);(out/'driver.py').write_text(sys.argv[1]);sha=lambda b:hashlib.sha256(b).hexdigest();start=time.monotonic()
q=source/'qualification/runtime-rea-elf-rog-custody-20261128-2ac5';q.mkdir(mode=0o755,exist_ok=False);(q/'evidence/objects').mkdir(parents=True);(q/'evidence/receipts').mkdir()
verifier=sys.argv[2];original=sys.argv[3];assert sha(original.encode())=='f6769e441492ba06c59a6048d170d94f76f45632246cd7441ed656bbec9ce90a'
assert verifier.replace(sys.argv[4],'        manifest_raw = (root / spec["manifest"]).read_bytes()\n')==original
compile(verifier,'verify_evidence.py','exec')
for name,text in [('verify_evidence.py',verifier),('verify_evidence_v1.py',original)]:(q/name).write_text(text);(q/name).chmod(0o755)
result=json.loads((captured/'result.json').read_bytes());manifest_raw=(captured/'manifest.json').read_bytes()
assert result['passed'] and result['archive_bytes']==833508828 and result['archive_sha256']=='bfd5c9af3a668e06c163bc1ade148eb45043a22f6c5205dd2d8b6d619d840cdc'
assert sha(manifest_raw)==result['manifest_sha256']=='f2069a0541dfd9bf9fbcd78ad27d9e52ee3122150ca2c177c72960aa28646b60'
def emit_parts(chunks):
 parts=[];digest=hashlib.sha256();total=0
 for raw in chunks:
  h=sha(raw);rel='evidence/objects/'+h+'.part';p=q/rel
  if p.exists():assert p.read_bytes()==raw
  else:p.write_bytes(raw);p.chmod(0o644)
  parts.append({'path':rel,'bytes':len(raw),'sha256':h});digest.update(raw);total+=len(raw)
 return {'bytes':total,'sha256':digest.hexdigest(),'parts':parts}
archive=captured/'complete.tar.gz';before=archive.stat()
with archive.open('rb')as f:aspec=emit_parts(iter(lambda:f.read(4<<20),b''))
after=archive.stat();assert(before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
assert aspec['bytes']==result['archive_bytes'] and aspec['sha256']==result['archive_sha256']
compressed=gzip.compress(manifest_raw,compresslevel=6,mtime=0);assert gzip.decompress(compressed)==manifest_raw
mspec=emit_parts(compressed[i:i+(4<<20)]for i in range(0,len(compressed),4<<20));mspec['format']='gzip'
for name in ['result.json','active-read.json','selected-roots.json','terminal.json']:(q/'evidence/receipts'/name).write_bytes((captured/name).read_bytes())
spec={'name':'rog-complete-rea-elf-original34-and-stream-roots','format':'complete-cas',**aspec,'manifest_archive':mspec,'manifest_bytes':len(manifest_raw),'manifest_sha256':sha(manifest_raw),'members':result['members'],'directories':result['directories'],'objects':result['objects']}
index={'schema':'hepta.runtime.complete-evidence-index.v2','archives':[spec],'scope':'Full byte custody of the explicitly selected completed ROG REA roots, including the new actual original34 full locked graph and all present artifacts. Historical native34 and public-original target directories that were already absent before capture are not claimed. Mac and Desktop archives remain separate. No whole-runtime or public-parent qualification transfer.'}
(q/'evidence/index.json').write_text(json.dumps(index,sort_keys=True,indent=2)+'\n')
roots=[source/'qualification/runtime-rea-elf-mac-custody-20261128-2ac5',source/'qualification/runtime-rea-elf-desktop-zlib-custody-20261128-2ac5',q]
expected=['aa318af777817bb12aa82b106f0e96a339d57115626d5dc7288650aa0cc7a215','60bb47e82e3aedb8416b5e686c87ac605ab5f9e896d271b58a26f3e5cdb16f21',spec['sha256']]
reads=[]
for i,root in enumerate(roots):
 command=[sys.executable,'-I','-B','-c','import sys,runpy,json;from pathlib import Path;v=runpy.run_path(sys.argv[1]);print(json.dumps(v["verify"](Path(sys.argv[2])),sort_keys=True))',str(q/'verify_evidence.py'),str(root)]
 with(out/f'verify-{i}.stdout').open('xb')as so,(out/f'verify-{i}.stderr').open('xb')as se:r=subprocess.run(command,stdout=so,stderr=se,timeout=300)
 assert r.returncode==0 and not(out/f'verify-{i}.stderr').read_bytes()
 checked=json.loads((out/f'verify-{i}.stdout').read_bytes());assert checked['passed'] and len(checked['archives'])==1 and checked['archives'][0]['sha256']==expected[i]
 reads.append(checked);print(json.dumps({'verification':i,'passed':True,'seconds':checked['seconds']}),flush=True)
(q/'evidence/receipts/independent-portable-readbacks.json').write_text(json.dumps(reads,sort_keys=True,indent=2)+'\n')
claim={'schema':'hepta.runtime.rea-elf-custody-scope.v2','status':'COMPLETE_SELECTED_ARCHIVE_BYTES_VERIFIED','source_commit':'24821a9bc86b5a2faed290a97d6470903a1b77fc','archive':spec['sha256'],'members':result['members'],'objects':result['objects'],'archive_parts':len(aspec['parts']),'manifest_parts':len(mspec['parts']),'logical_bytes':result['logical_bytes'],'verifier_sha256':sha(verifier.encode()),'verifier_original_sha256':sha(original.encode()),'verifier_change':'Only optional lossless gzip manifest parts; original complete archive/member checks unchanged and both prior direct-manifest archives independently verified.','whole_runtime_qualified':False,'legacy_retired':False}
(q/'qualification.json').write_text(json.dumps(claim,sort_keys=True,indent=2)+'\n')
files={str(p.relative_to(q)):{'bytes':p.stat().st_size,'sha256':sha(p.read_bytes()),'mode':stat.S_IMODE(p.stat().st_mode)}for p in sorted(q.rglob('*'))if p.is_file()};assert max(x['bytes']for x in files.values())<8<<20
report={'status':'PORTABLE_ROG_CUSTODY_PREPARED_AND_INDEPENDENTLY_VERIFIED','qualification_root':str(q),'files':len(files),'bytes':sum(x['bytes']for x in files.values()),'archive_parts':len(aspec['parts']),'manifest_parts':len(mspec['parts']),'manifest_raw_bytes':len(manifest_raw),'manifest_gzip_bytes':len(compressed),'archive_sha256':spec['sha256'],'verifier_sha256':sha(verifier.encode()),'independent_readbacks':reads,'seconds':time.monotonic()-start}
(out/'prepared-files.json').write_text(json.dumps(files,sort_keys=True,indent=2)+'\n');(out/'terminal.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report),flush=True)
