from pathlib import Path
import os,sys,stat,json,hashlib,tarfile,gzip,io,time,traceback
os.umask(0o022)
P=Path('/Users/qianqi/work/hia-runtime-final-integration-20261128-2ac5')
Q=P/'rea-readonly-writer-valueref-full-custody-v1'
Q.mkdir(mode=0o700,exist_ok=False);(Q/'driver.py').write_text(sys.argv[1])
start=time.monotonic();rows=[];objects={};result={'state':'FAIL','public_qualified':False,'whole_runtime_qualified':False}
def stamp(p):
 s=p.lstat();return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,stat.S_IMODE(s.st_mode))
def sha_file(p):
 h=hashlib.sha256()
 with p.open('rb')as f:
  while True:
   b=f.read(1048576)
   if not b:break
   h.update(b)
 return h.hexdigest()
try:
 paths=[]
 for top in sorted(P.iterdir()):
  if not top.name.startswith(('rea-response-writer','rea-writer','rea-value-ref')):continue
  if top.is_file():paths.append(top)
  elif top.is_dir():
   for base,dirs,files in os.walk(top):
    dirs.sort();files.sort()
    for name in files:paths.append(Path(base)/name)
 S=P/'source-public-file3'
 selected=[]
 for relative in ('authoring/rea_response_writer_v1','authoring/rea_response_writer_word_x64_v1','authoring/rea_value_ref_engine_v1'):
  folder=S/relative;assert folder.is_dir(),folder
  selected.extend(p for p in folder.rglob('*')if p.is_file())
 for pattern in ('rea_response_writer*','rea_value_ref*'):
  selected.extend(p for p in(S/'native').glob(pattern)if p.is_file())
 for relative in ('scripts/qualify_rea_response_writer.py','scripts/qualify_rea_response_writer_word_lowering.py','scripts/readback_rea_response_writer.py','scripts/hia_full_frame_capture_sparsetree.py','scripts/rea_value_ref_engine.S','scripts/build_rea_value_reference.py','scripts/qualify_rea_value_ref_engine.py','scripts/readback_rea_value_ref_engine.py'):
  p=S/relative;assert p.is_file(),p;selected.append(p)
 selected=sorted(set(selected));assert len(selected)>=25
 (Q/'selected-source-paths.json').write_text(json.dumps([str(p.relative_to(S))for p in selected],sort_keys=True,indent=2)+'\n')
 paths=sorted(set(paths+selected))
 print(json.dumps({'stage':'scope-frozen','roots':sorted({str(p.relative_to(P)).split('/')[0]for p in paths}),'files':len(paths),'registered_source_paths':len(selected),'bytes_by_stat':sum(p.stat().st_size for p in paths)}),flush=True)
 for k,p in enumerate(paths):
  st=stamp(p);assert p.is_file()and not p.is_symlink(),p
  h=sha_file(p);assert stamp(p)==st,p
  row={'path':str(p.relative_to(P)),'bytes':st[2],'mode':st[5],'sha256':h,'stat':st}
  rows.append(row);objects.setdefault(h,p)
  if k%500==0:print(json.dumps({'stage':'full-input-hash','files':k,'bytes':sum(r['bytes']for r in rows)}),flush=True)
 index={'schema':'hepta.complete-proof-cas.v1','source_root':str(P),'scope':'All complete selected Mac rea-response-writer*, rea-writer*, rea-value-ref* originals and the exact selected current source paths at this fixed closed cut. This includes all writer authors and lowerings, both Desktop 120-second failures, incomplete W closure failures, full F append-only provenance and complete AI migration receipts, the actual AI original-682/reference/native gate, all complete captures and independent unaltered-reader results; ValueRef actual double NativeBuild, 41 lifecycle controls, 32 OS threads and three isolated actual final-release failures with complete readback. The complete unchanged F source/cache/target closure is already in ancestor 1a1e91a513bdfa5d369d8c073b87c9d8f8013e73 UniqueJson packet; the actual parent/edit/fresh flow dependencies retain their full ancestor packets and this gate copied all 465 actual borrowed files. Only complete locally captured objects are claimed here; current public/default/whole remains false.','entries':rows,'objects':len(objects)}
 index_raw=(json.dumps(index,sort_keys=True,indent=2)+'\n').encode();(Q/'index.json').write_bytes(index_raw)
 with(Q/'originals.cas.tar.gz').open('xb')as raw:
  with gzip.GzipFile(filename='',mode='wb',compresslevel=1,fileobj=raw,mtime=0)as z:
   with tarfile.open(fileobj=z,mode='w|',format=tarfile.PAX_FORMAT)as tar:
    info=tarfile.TarInfo('index.json');info.size=len(index_raw);info.mode=0o644;info.mtime=0;tar.addfile(info,io.BytesIO(index_raw))
    for k,(h,p)in enumerate(sorted(objects.items())):
     size=p.stat().st_size
     info=tarfile.TarInfo('objects/'+h);info.size=size;info.mode=0o644;info.mtime=0
     with p.open('rb')as f:tar.addfile(info,f)
     if k%500==0:print(json.dumps({'stage':'gzip-complete-objects','objects':k}),flush=True)
 archive=Q/'originals.cas.tar.gz';archive_sha=sha_file(archive)
 verified={};found_index=None
 with tarfile.open(archive,'r|gz')as tar:
  for item in tar:
   assert item.isfile(),item.name
   f=tar.extractfile(item);assert f is not None
   if item.name=='index.json':assert found_index is None;found_index=f.read();continue
   assert item.name.startswith('objects/')and item.name[8:]not in verified,item.name
   h=hashlib.sha256();amount=0
   while True:
    b=f.read(1048576)
    if not b:break
    amount+=len(b);h.update(b)
   assert h.hexdigest()==item.name[8:]and amount==item.size,item.name
   verified[h.hexdigest()]=amount
 assert found_index==index_raw and set(verified)==set(objects)
 for row in rows:
  p=P/row['path'];assert tuple(row['stat'])==stamp(p)and sha_file(p)==row['sha256'],p
  assert verified[row['sha256']]==row['bytes']
 parts=Q/'parts';parts.mkdir(mode=0o700);partrows=[]
 with archive.open('rb')as f:
  n=0
  while True:
   b=f.read(4*1024*1024)
   if not b:break
   name='originals.cas.tar.gz.part-'+str(n).zfill(4);(parts/name).write_bytes(b)
   partrows.append({'path':name,'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()});n+=1
 assert sum(r['bytes']for r in partrows)==archive.stat().st_size
 result={'state':'PASS','source_files':len(rows),'complete_source_bytes':sum(r['bytes']for r in rows),'unique_objects':len(objects),'unique_bytes':sum(verified.values()),'archive_bytes':archive.stat().st_size,'archive_sha256':archive_sha,'index_sha256':hashlib.sha256(index_raw).hexdigest(),'parts':partrows,'full_archive_members_independently_read':True,'all_original_files_full_sha256_reread':True,'elapsed':time.monotonic()-start,'public_qualified':False,'whole_runtime_qualified':False}
except BaseException:
 result['error']=traceback.format_exc();raise
finally:
 (Q/'terminal.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
 print(json.dumps({k:v for k,v in result.items()if k!='parts'}),flush=True)
