"""Independently verify every byte in the two complete response evidence CAS archives."""
from pathlib import Path
import hashlib,json,re,sys,tarfile,time
B=Path(sys.argv[1]).resolve();start=time.monotonic()
package=json.loads((B/'package.json').read_bytes());assert package['schema']=='hepta.runtime.rea-response-evidence-package.v1'
all_objects={};results=[];archive_hashes={}
def full_sha(path):
 h=hashlib.sha256();n=0
 with path.open('rb')as f:
  while True:
   block=f.read(1048576)
   if not block:break
   h.update(block);n+=len(block)
 return n,h.hexdigest()
class Parts:
 def __init__(self,paths):self.paths=iter(paths);self.current=None
 def read(self,n=-1):
  if n<0:raise ValueError('bounded reader required')
  result=bytearray()
  while len(result)<n:
   if self.current is None:
    try:self.current=next(self.paths).open('rb')
    except StopIteration:break
   part=self.current.read(n-len(result))
   if part:result.extend(part)
   else:self.current.close();self.current=None
  return bytes(result)
 def close(self):
  if self.current is not None:self.current.close()
for spec in package['archives']:
 paths=[];whole=hashlib.sha256();size=0
 for row in spec['parts']:
  rel=Path(row['path']);assert not rel.is_absolute()and'..'not in rel.parts
  p=B/rel;assert full_sha(p)==(row['bytes'],row['sha256']);paths.append(p)
  with p.open('rb')as f:
   while True:
    block=f.read(1048576)
    if not block:break
    whole.update(block);size+=len(block)
 assert(size,whole.hexdigest())==(spec['bytes'],spec['sha256'])
 source=Parts(paths);seen=set();manifest=None;required={};local=set();seen_objects=set();logical=0
 try:
  with tarfile.open(fileobj=source,mode='r|gz')as archive:
   for member in archive:
    assert member.isfile()and member.mode==0o400 and member.name not in seen;seen.add(member.name)
    f=archive.extractfile(member)
    if member.name=='manifest.json':
     assert len(seen)==1
     raw=f.read();assert hashlib.sha256(raw).hexdigest()==spec['manifest_sha256']
     manifest=json.loads(raw);assert manifest['schema']in('hepta.runtime.complete-cas.v2','hepta.runtime.complete-cas-overlay.v1')
     for name,row in manifest['members'].items():
      rel=Path(name);assert not rel.is_absolute()and'..'not in rel.parts and row['kind']in('file','symlink')and 0<=row['mode']<=0o7777
      h=row['sha256'];n=row['bytes'];assert re.fullmatch('[0-9a-f]{64}',h)and n>=0
      assert h not in required or required[h]==n;required[h]=n;logical+=n
     if manifest['schema']=='hepta.runtime.complete-cas-overlay.v1':
      assert archive_hashes['desktop']==manifest['base_archive_sha256']
      assert results[0]['manifest_sha256']==manifest['base_manifest_sha256']
      for h,n in manifest['external_objects'].items():assert required[h]==n and all_objects[h]==n
      for alias,row in manifest['archive_aliases'].items():
       assert row['archive']=='desktop'and row['sha256']==archive_hashes['desktop']and row['bytes']==package['archives'][0]['bytes']
      local=set(required)-set(manifest['external_objects'])
     else:local=set(required)
     for name,row in manifest['directories'].items():
      rel=Path(name);assert not rel.is_absolute()and'..'not in rel.parts and 0<=row['mode']<=0o7777
     continue
    assert manifest is not None and re.fullmatch('objects/[0-9a-f]{64}',member.name)
    h=member.name[8:];assert h in local and h not in seen_objects and member.size==required[h];hh=hashlib.sha256();n=0
    while True:
     block=f.read(1048576)
     if not block:break
     hh.update(block);n+=len(block)
    assert n==required[h]and hh.hexdigest()==h;seen_objects.add(h)
    assert h not in all_objects or all_objects[h]==n;all_objects[h]=n
  assert seen_objects==local and seen=={'manifest.json'}|{'objects/'+h for h in local}
  assert all(all_objects[h]==n for h,n in required.items())
 finally:source.close()
 row={'name':spec['name'],'members':len(manifest['members']),'directories':len(manifest['directories']),'objects':len(required),'stored_objects':len(local),'logical_bytes':logical,'archive_bytes':size,'archive_sha256':whole.hexdigest(),'manifest_sha256':spec['manifest_sha256']}
 results.append(row);archive_hashes[spec['name']]=whole.hexdigest()
result={'passed':True,'archives':results,'distinct_objects':len(all_objects),'distinct_object_bytes':sum(all_objects.values()),'all_objects_full_bytes_sha256':True,'all_logical_modes_preserved':True,'product_executed':False,'seconds':time.monotonic()-start}
out=Path(sys.argv[2]);assert not out.exists();out.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
print(json.dumps(result),flush=True)
