"""Seal already-retained qualification files after an explicit operator review; no native/MCP calls."""
import hashlib,json,os,resource,stat,sys,types
from pathlib import Path
ROOT=Path('/tmp/wsp0b80-runtime-admission-20261221-v1/pocket4_hia_payload_v1')
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def read(path,cap):
 if path.resolve()!=path:raise RuntimeError('source symlink')
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  before=os.fstat(fd)
  if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_size>cap:raise RuntimeError('bounded regular input')
  chunks=[];n=0
  while True:
   part=os.read(fd,min(65536,cap-n+1))
   if not part:break
   n+=len(part)
   if n>cap:raise RuntimeError('read growth cap')
   chunks.append(part)
  after=os.fstat(fd)
  if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):raise RuntimeError('read identity changed')
  return b''.join(chunks)
 finally:os.close(fd)
def main():
 resource.setrlimit(resource.RLIMIT_CPU,(10,12));resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,)*2)
 if len(sys.argv)!=3 or sys.argv[2]!='--root-reviewed-qualification-complete':raise RuntimeError('explicit reviewed invocation required')
 draft_raw=read(ROOT/'PROTOCOL_DRAFT.json',65536)
 if hashlib.sha256(draft_raw).hexdigest()!=sys.argv[1]:raise RuntimeError('reviewed draft identity')
 p=json.loads(draft_raw)
 if p['status']!='DRAFT_FOR_ROOT_SOURCE_REVIEW':raise RuntimeError('wrong source review state')
 code={}
 for item in p['sources']:
  if item['path'] not in ('common.py','mcp_bounded.py','native_stage.py','qualification.py','run_bridge.py','launch.py'):raise RuntimeError('source path')
  raw=read(ROOT/item['path'],32768)
  if pin(raw)!={k:item[k] for k in ('bytes','sha256')}:raise RuntimeError('reviewed source changed')
  code[item['path']]=raw
 for item in p['inputs']:
  if pin(read(ROOT/item['path'],2*1024**2))!={k:item[k] for k in ('bytes','sha256')}:raise RuntimeError('fixed input changed')
 for name in p['pending_qualification_input_names']:
  path=ROOT/'inputs'/name
  if path.is_symlink() or path.resolve()!=path:raise RuntimeError('qualification symlink')
  raw=read(path,2*1024**2)
  if len(raw)>2*1024**2:raise RuntimeError('qualification input size')
  p['inputs'].append({'path':'inputs/'+name,**pin(raw)})
 if sum(x['bytes'] for x in p['inputs'])>4*1024**2:raise RuntimeError('input closure byte cap')
 p['native_kernel']=pin(read(ROOT/'inputs/stage.so',65536))
 p['native_core_sha256']=hashlib.sha256(read(ROOT/'inputs/HIA_CANDIDATE.json',32768)).hexdigest()
 for name in ('common','qualification'):
  module=types.ModuleType(name);module.__file__=str(ROOT/(name+'.py'));sys.modules[name]=module
  exec(compile(code[name+'.py'],module.__file__,'exec'),module.__dict__)
 binding=sys.modules['qualification'].verify(ROOT/'inputs',p)
 p['qualification_binding']=binding
 p['status']='FROZEN_FOR_ONE_REVIEWED_OPERATOR_EVENT'
 p['operator_execution_authorized']=True;p['native_load_authorized']=True
 p['reviewed_source_draft_sha256']=sys.argv[1]
 p['qualification_completed_before_transaction']=True
 p['pending_qualification_input_names']=[]
 raw=(json.dumps(p,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
 if len(raw)>65536:raise RuntimeError('final protocol size')
 path=ROOT/'PROTOCOL.json'
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  view=memoryview(raw)
  while view:
   n=os.write(fd,view)
   if n<=0:raise RuntimeError('short write')
   view=view[n:]
  os.fsync(fd)
 finally:os.close(fd)
 fd=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
 if path.read_bytes()!=raw:raise RuntimeError('protocol readback')
 print(json.dumps({'protocol':pin(raw),'native_kernel':p['native_kernel'],'native_execution':0,'MCP_execution':0},sort_keys=True))
if __name__=='__main__':main()
