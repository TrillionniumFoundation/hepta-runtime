"""Frozen real stdio MCP qualification using already-completed owner journals."""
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

def success(response):
 assert isinstance(response,dict) and 'error' not in response and isinstance(response.get('result'),dict),response
 return response['result']
def route_result(response,expected_adapter):
 value=success(response);assert value.get('isError') is not True,value
 found=[]
 for item in value.get('content',[]):
  if item.get('type')!='text':continue
  try:v=json.loads(item.get('text',''))
  except (ValueError,TypeError):continue
  if isinstance(v,dict) and v.get('schema')=='hepta.weight.gzip-f64-mcp-response.research.v1':found.append(v)
 assert len(found)==1,'exactly one typed MCP route result';v=found[0];route=v['route']
 assert route['adapter_source_sha256']==expected_adapter and route['research_MCP_route_installed'] is True
 assert route['original_primitive_profile_owner_MCP_route_installed'] is False and route['original_profile_is_qualification_snapshot'] is True
 assert route['fixed_operator_installation'] is True and route['production_eligible'] is False and route['new_model_quality_evaluation'] is False
 return v

def run_phase(p,label,cfg,out,deadline,enabled):
 env=os.environ.copy();env.update(p['environment']);env.pop('HEPTA_RUNTIME_SEARCH_PYTHONS',None)
 argv=[p['server']['path'],'mcp','--runtime-config',cfg['path'],'--path',p['session_root']]
 wire=None;error=None;result={'label':label,'passed':False,'calls':[]}
 try:
  wire=Wire(label,argv,p['session_root'],env,out,deadline,p['stdio_byte_cap'])
  wire.start_process(argv,p['session_root'],env)
  init=success(wire.send('initialize',{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'frozen-gzip-f64-owner-qualification','version':'1'}}))
  assert init['protocolVersion']=='2025-11-25';wire.send('notifications/initialized',{},notification=True)
  listing=success(wire.send('tools/list',{}));tools={v['name']:v for v in listing['tools']}
  if not enabled:
   assert all(name not in tools for name in p['tools'])
   refusal=wire.send('tools/call',{'name':'weight_gzip_f64_patch','arguments':p['calls'][0]['arguments']})
   assert refusal.get('error',{}).get('code')==p['disabled_error_code'],refusal
   result.update(passed=True,disabled_tool_call_rejected=True,tools_hidden=True)
  else:
   for name in p['tools']:
    t=tools[name];assert t['inputSchema']['additionalProperties'] is False
    assert t['annotations']['readOnlyHint']==(name=='weight_gzip_f64_subject')
   for call in p['calls']:
    response=route_result(wire.send('tools/call',{'name':call['name'],'arguments':call['arguments']}),p['adapter_source_sha256'])
    assert response['route']['kernel']==p['expected_kernel_identity']
    core=response['result']
    if call['kind']=='subject':
     assert core['artifact_id']==call['artifact_id'] and core['target_sha256']==call['target_sha256']
     assert core['complete_head_verified'] is True and core['all_non_q_raw_values_unchanged'] is True
    else:
     assert core['reused'] is True and core['actual_native_patch_calls_this_invocation']==0
     if call['kind']=='validate':
      assert core['outcome']['accepted_research_evidence']==call['accepted'] and core['outcome']['recovery_complete'] is True
      if not call['accepted']:assert core['outcome']['restored_artifact_id']==p['restored_artifact_id']
     else:
      assert core['subject']['artifact_id']==call['artifact_id'] and core['subject']['target_sha256']==call['target_sha256']
    result['calls'].append({'name':call['name'],'kind':call['kind'],'passed':True,'new_native_patch_calls':0})
   result['passed']=True
 except BaseException as e:
  error=repr(e);result.update(passed=False,error=error,traceback=traceback.format_exc())
 finally:
  if wire is not None:
   status=wire.stop();result['process']=status
   if status.get('exit_code')!=0 or status.get('cleanup_error') or status.get('termination_required') or not status.get('output_complete'):result['passed']=False
  else:result['process']={'started':False,'completed':False,'launch_error':error}
  put(out.parent/(label+'.PHASE_RESULT.json'),result)
 return result

def main():
 protocol_path,expected=sys.argv[1:];raw=Path(protocol_path).read_bytes();assert sha(raw)==expected;p=json.loads(raw)
 out=Path(p['output_root']);out.mkdir(mode=0o700,exist_ok=False);put(out/'RUN_STARTED.json',{'protocol_sha256':expected,'pid':os.getpid(),'unix_time':time.time()})
 start=time.monotonic();deadline=start+p['driver_wall_seconds'];before=resource.getrusage(resource.RUSAGE_CHILDREN)
 result={'schema':'hepta.gzip-f64-mcp.real-stdio-retained-qualification.v1','passed':False,'phases':[],'protocol_sha256':expected,'Actor_calls':0,'head_calls':0,'DP_calls':0,'optimizer_calls':0,'new_model_quality_claim':False,'production_service_modified':False,'native_patch_calls':None}
 try:
  os.sched_setaffinity(0,set(p['CPU_affinity']))
  for v in [p['server'],*p['pins'],p['disabled_config'],p['enabled_config']]:pin(v)
  result['protected_before']=protected(p)
  for label,cfg,enabled in [('disabled',p['disabled_config'],False),('enabled',p['enabled_config'],True)]:
   phase=run_phase(p,label,cfg,out/label,deadline,enabled);result['phases'].append(phase);assert phase['passed'],phase.get('error','phase failed')
  result['protected_after']=protected(p)
  assert len(result['phases'])==2 and len(result['phases'][1]['calls'])==6
  result.update(passed=True,native_patch_calls=0,original_owner_bytes_unchanged=True,tools_call_requests=7,enabled_route_calls=6,disabled_refusals=1,original_native_intents=2,original_native_returns=2,original_policy_qualification_repeated=False)
 except BaseException as e:
  result.update(error=repr(e),traceback=traceback.format_exc())
  try:result['protected_after_failure']=protected(p)
  except BaseException as e2:result['protected_after_failure_error']=repr(e2)
 finally:
  child=resource.getrusage(resource.RUSAGE_CHILDREN);own=resource.getrusage(resource.RUSAGE_SELF)
  result.update(wall_seconds=time.monotonic()-start,reaped_children_CPU_seconds=child.ru_utime+child.ru_stime-before.ru_utime-before.ru_stime,own_CPU_seconds=own.ru_utime+own.ru_stime,maximum_child_RSS_KiB=child.ru_maxrss)
  result['server_processes_started']=sum(v.get('process',{}).get('started',False) for v in result['phases']);result['server_processes_completed']=sum(v.get('process',{}).get('completed',False) for v in result['phases'])
  result['sent_tool_requests']=sum(row['sent'] for v in result['phases'] for row in v.get('process',{}).get('requests',[]) if row['method']=='tools/call')
  result['valid_tool_responses']=sum(row['valid_response'] for v in result['phases'] for row in v.get('process',{}).get('requests',[]) if row['method']=='tools/call')
  put(out/'RESULT.json',result);print(json.dumps({'passed':result['passed'],'server_processes_started':result['server_processes_started'],'sent_tool_requests':result['sent_tool_requests'],'native_patch_calls':result['native_patch_calls']}))
 return 0 if result['passed'] else 2
if __name__=='__main__':sys.exit(main())
