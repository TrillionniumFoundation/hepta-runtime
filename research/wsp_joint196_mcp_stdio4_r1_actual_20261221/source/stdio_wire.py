"""Original qualified bounded stdio framing/process receipt helpers.
No launch at import; actual processes remain under the independently verified
owned systemd cgroup. Imported functions preserve original source semantics.
"""
from pathlib import Path
import hashlib,json,os,resource,selectors,signal,subprocess,sys,time,traceback

def sha(b):return hashlib.sha256(b).hexdigest()
def put(path,value):
 b=(json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
 with path.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def pin(v):
 b=Path(v['path']).read_bytes();assert len(b)==v['bytes'] and sha(b)==v['sha256'],v['path']
def protected(p):
 for v in p['protected_files']:pin(v)
 actual=set()
 for root in p['protected_owner_roots']:
  actual.update(str(f) for f in Path(root).rglob('*') if f.is_file())
 assert actual==set(p['protected_owner_paths']),'original owner file set changed'
 return {'files_verified':len(p['protected_files']),'original_owner_paths_verified':len(actual)}

class Wire:
 def __init__(self,label,argv,cwd,env,out,deadline,limit):
  self.out=out;self.deadline=deadline;self.limit=limit;self.label=label;self.pending=b'';self.responses={};self.rows=[];self.nextid=1;self.total=0;self.process=None;self.selector=selectors.DefaultSelector();self.logs={};self.start=time.monotonic();self.cpu0=resource.getrusage(resource.RUSAGE_CHILDREN);self.status={'label':label,'argv':argv,'attempted':True,'started':False,'completed':False,'requests':self.rows}
  out.mkdir(mode=0o700,exist_ok=False);put(out/'PROCESS_ATTEMPTED.json',self.status)
  for stream in ['stdout','stderr']:self.logs[stream]=(out/(stream+'.raw')).open('xb')
 def start_process(self,argv,cwd,env):
  self.process=subprocess.Popen(argv,cwd=cwd,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0,start_new_session=True)
  self.status.update(started=True,pid=self.process.pid);put(self.out/'PROCESS_STARTED.json',self.status)
  for name in ['stdout','stderr']:
   fd=getattr(self.process,name);os.set_blocking(fd.fileno(),False);self.selector.register(fd,selectors.EVENT_READ,name)
 def pump(self):
  assert time.monotonic()<self.deadline,'fixed stdio deadline'
  for key,_ in self.selector.select(min(0.2,max(0,self.deadline-time.monotonic()))):
   b=os.read(key.fileobj.fileno(),65536)
   if not b:self.selector.unregister(key.fileobj);continue
   self.logs[key.data].write(b);self.logs[key.data].flush();self.total+=len(b);assert self.total<=self.limit,'stdio byte cap'
   if key.data=='stdout':
    self.pending+=b
    while b'\n' in self.pending:
     line,self.pending=self.pending.split(b'\n',1)
     if not line.strip():continue
     value=json.loads(line.decode('utf-8'));assert isinstance(value,dict) and value.get('jsonrpc')=='2.0','MCP object response'
     if 'id' in value:
      ident=value['id'];assert ident not in self.responses,'duplicate response ID';self.responses[ident]=value
 def send(self,method,params,notification=False):
  ident=None if notification else self.nextid
  if not notification:self.nextid+=1
  payload={'jsonrpc':'2.0','method':method,'params':params}
  if ident is not None:payload['id']=ident
  ordinal=len(self.rows)+1;row={'ordinal':ordinal,'method':method,'id':ident,'attempted':True,'sent':False,'valid_response':False};self.rows.append(row)
  put(self.out/(f'{ordinal:02d}.REQUEST.json'),payload)
  b=(json.dumps(payload,separators=(',',':'))+'\n').encode();self.process.stdin.write(b);self.process.stdin.flush();row['sent']=True
  if notification:return None
  while ident not in self.responses:
   self.pump()
   assert self.process.poll() is None or ident in self.responses or self.selector.get_map(),'server ended before response'
  value=self.responses.pop(ident);row['valid_response']=True;row['response_error']='error' in value
  put(self.out/(f'{ordinal:02d}.RESPONSE.json'),value);return value
 def stop(self):
  error=None
  try:
   if self.process is not None:
    if self.process.stdin and not self.process.stdin.closed:self.process.stdin.close()
    until=min(self.deadline,time.monotonic()+10)
    while (self.process.poll() is None or self.selector.get_map()) and time.monotonic()<until:self.pump()
    if self.process.poll() is None:
     self.status['termination_required']=True;os.killpg(self.process.pid,signal.SIGKILL);self.process.wait(timeout=5)
    self.status.update(completed=True,exit_code=self.process.returncode)
    if self.pending.strip():raise AssertionError('truncated final JSON response')
    if self.responses:raise AssertionError('unsolicited or unmatched response IDs')
  except BaseException as e:
   error=repr(e);self.status['cleanup_error']=error
   if self.process is not None and self.process.poll() is None:
    os.killpg(self.process.pid,signal.SIGKILL);self.process.wait(timeout=5);self.status.update(completed=True,exit_code=self.process.returncode)
  finally:
   self.status['output_complete']=not self.selector.get_map() and not self.pending.strip()
   self.selector.close()
   for name,f in self.logs.items():
    f.flush();os.fsync(f.fileno());f.close();b=(self.out/(name+'.raw')).read_bytes();self.status[name]={'bytes':len(b),'sha256':sha(b)}
   c=resource.getrusage(resource.RUSAGE_CHILDREN);self.status.update(wall_seconds=time.monotonic()-self.start,CPU_seconds=c.ru_utime+c.ru_stime-self.cpu0.ru_utime-self.cpu0.ru_stime)
   put(self.out/'PROCESS_TERMINAL.json',self.status)
  return self.status
