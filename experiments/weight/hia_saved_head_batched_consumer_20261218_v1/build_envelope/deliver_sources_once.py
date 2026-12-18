"""Create-only transfer of the frozen build source; never runs its worker."""
import base64,hashlib,json,os,resource,signal,sys,time
from pathlib import Path
START=time.monotonic()
resource.setrlimit(resource.RLIMIT_CPU,(10,10))
resource.setrlimit(resource.RLIMIT_AS,(128<<20,128<<20))
resource.setrlimit(resource.RLIMIT_FSIZE,(262144,262144))
signal.alarm(20);os.umask(0o077)
def need(ok,label):
    if not ok:raise ValueError(label)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def write(path,raw):
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    need(path.read_bytes()==raw,'exact immediate readback')
need(len(sys.argv)==3,'packet and SHA only')
raw=base64.b64decode(sys.argv[1],validate=True)
need(0<len(raw)<=131072 and sha(raw)==sys.argv[2],'bounded exact packet')
p=json.loads(raw)
need(p['schema']=='hepta.batched-consumer-build-source-delivery.v1','fixed source-only delivery')
root=Path(p['target'])
need(str(root)=='/home/qian-qi/.local/state/hepta-research/wsp601614-saved-head-batched-consumer-20261218-v1/qualification-source-v1','fixed private destination')
names=['build_once.py','BUILD_PROTOCOL_FROZEN.json','BUILD_EXECUTION_REQUEST_FROZEN.json']
need([f['path'] for f in p['files']]==names,'exact three frozen files')
for f in p['files']:
    b=f['content'].encode();need((len(b),sha(b))==(f['bytes'],f['sha256']),'source pin')
root.mkdir(mode=0o700,exist_ok=False)
write(root/'DELIVERY_CLAIM.json',(json.dumps({'packet_sha256':sha(raw),'automatic_retry':False,'new_compile':0,'new_native':0},sort_keys=True)+'\n').encode())
for f in p['files']:write(root/f['path'],f['content'].encode())
receipt={'schema':'hepta.batched-consumer-build-source-delivery-result.v1','passed':True,
    'packet_sha256':sha(raw),'files':[{k:f[k] for k in ('path','bytes','sha256')} for f in p['files']],
    'new_compile':0,'new_tests':0,'new_native':0,'new_Actor':0,'formatter':0,
    'CPU_seconds':time.process_time(),'wall_seconds':time.monotonic()-START,'automatic_retry':False}
write(root/'DELIVERY_RESULT.json',(json.dumps(receipt,sort_keys=True,indent=2)+'\n').encode())
fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
try:os.fsync(fd)
finally:os.close(fd)
print(json.dumps(receipt,sort_keys=True),flush=True)
