import os,sys,json,hashlib,pathlib,resource,signal,time
raw=sys.stdin.buffer.read(1048577);pin=json.loads(sys.argv[1]);root=pathlib.Path(sys.argv[2]);recovery=json.loads(sys.argv[3])
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def need(x,s):
 if not x:raise ValueError(s)
def sync(p):
 fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
def put(p,b):
 with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
 sync(p.parent);need(p.read_bytes()==b,'readback');return ident(b)
need(ident(raw)==pin and len(raw)<=1048576,'packet')
resource.setrlimit(resource.RLIMIT_AS,(134217728,134217728));resource.setrlimit(resource.RLIMIT_CPU,(10,10));signal.alarm(20)
p=json.loads(raw);need(p['schema']=='wsp-rust-target-profile-v2-source','source schema');rows=p['files']
need([x['path'] for x in rows]==['run_adapter_unit_tests.py','SOURCE_AUTHORITY.json'],'exact source pair')
for r in rows:need(ident(r['content'].encode())=={k:r[k] for k in ('bytes','sha256')},'member pin')
need(str(root)==recovery['new_source'] and not root.exists() and root.parent.resolve()==root.parent,'new namespace')
os.umask(0o077);root.mkdir(mode=0o700);sync(root.parent)
done={}
for r in rows:done[r['path']]=put(root/r['path'],r['content'].encode());(root/r['path']).chmod(0o400)
link=put(root/'RECOVERY_LINK.json',(json.dumps(recovery,sort_keys=True,separators=(',',':'))+'\n').encode())
result={'status':'EXACT_SOURCE_STAGED_ONLY','source':str(root),'files':done,'recovery':link,'original_request_replayed':False,'scientific_calls':0,'cargo_calls':0}
receipt=put(root/'STAGE_RESULT.json',(json.dumps(result,sort_keys=True,separators=(',',':'))+'\n').encode())
signal.alarm(0);print(json.dumps({'status':result['status'],'receipt':receipt,'source':str(root)}))
