# Derived REA public observer; complete predecessor bytes and business AST are retained by its source recipe.
# Every observation executes the current admitted binary; historical results are not transferred.
# Derived combined259 observer v2; full original bytes and business AST are retained by its normal source recipe.
# Historical execution results are not transferred to this new graph.
#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual public MCP health routing, bounded subprocess results and lifecycle.

The controlled child is an explicit transport fixture. OpenSSH authentication
has a separate invocation. Expected values and all parameter outcomes come
from the preserved actual original Rust captures; this is not a rerun of the
complete Rust runtime.
"""
from pathlib import Path
import argparse,ast,tempfile,threading,shlex,fcntl,hashlib,json,math,os,pwd,re,select,shutil,signal,socket,stat,subprocess,sys,time,traceback

PINS={
 'qualification/value/reference.stdin.jsonl':'7b2242027187277f856e63d13c721a2e842a9aa6aaeb79df706be4d3d30ae957',
 'qualification/value/reference.stdout.jsonl':'575928a114d34ae87aae8fe9bb5bfd5e09238f1315740a66eee27e898726ec28',
 'qualification/params/reference.stdin.jsonl':'3f3cbaef4e9ad9da0b2a10bf69e6073c30b35afe38fbf24d366356008ae52ea4',
 'qualification/params/reference.stdout.jsonl':'7d48b6a742a4a6fa6ed3cbbeb0db1ed80a488d47d719f8d044e03d88f34d240a',
}
TOKEN=b'hepta-host-health-v1\n'
ARGS=['-T','-o','BatchMode=yes','-o','ConnectTimeout=8','-o','StrictHostKeyChecking=yes',
 '-o','ForwardAgent=no','-o','ClearAllForwardings=yes','-o','PermitLocalCommand=no',
 '-o','RemoteCommand=none','-o','RequestTTY=no','--']
COMMAND="printf 'hepta-host-health-v1\\n'"

def require(value,label):
 if not value:raise AssertionError(label)
def compact(value):return json.dumps(value,ensure_ascii=False,separators=(',',':'))
def pin(path):
 raw=Path(path).read_bytes();return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['source','manifest','original-package','output']:p.add_argument('--'+name,type=Path,required=True)
 p.add_argument('--session-source',type=Path,required=True)
 p.add_argument('--transport',choices=['controlled','openssh'],required=True)
 args=p.parse_args();source=args.source.resolve();manifest=args.manifest.resolve();md=json.loads(manifest.read_bytes())
 sys.path.insert(0, str(source / 'scripts'))
 from hia_rea_verify_admission import admit_build
 admit_build(source, manifest)
 for key in ['private_instance_fixture','private_task_pump_fixture','private_task_pump_trace','actual_fixture_private_selectors']:
  require(md[key] is False,'actual public default entrypoint required')
 elf=manifest.parent/md['elf'];require(pin(elf)==dict(bytes=md['elf_bytes'],sha256=md['elf_sha256']),'complete ELF identity')
 native_pins={'c442c9c8d0ee847c1c2c9da43690f8767ef88218415aac0d3bfe24dad021f450','3024ad955f5ca422110cee5193238bb1576b6daae76508d0a2146c8c66436237','85334bf1984f546aa5f446b809782eca04666110d3a26f3ff26ca0125e7315e2','b846631f87c645144836abb9513cc4a916ffa118c97367e34352ce58d3d0308d'}
 require(native_pins <= {r['source_sha256'] for r in md['members']},'qualified health members are required')
 original=args.original_package.resolve();records={}
 for name,expected in PINS.items():
  require(pin(original/name)['sha256']==expected,'complete original capture identity: '+name)
  records[name]=[json.loads(line) for line in (original/name).read_bytes().splitlines()]
 templates={}
 for q,r in zip(records['qualification/value/reference.stdin.jsonl'],records['qualification/value/reference.stdout.jsonl'],strict=True):
  if q['host']=='':templates.setdefault((q['platform'],q['status']),r['text'])
 require(len(templates)==10,'all original platform/status templates')
 parameters=list(zip(records['qualification/params/reference.stdin.jsonl'],records['qualification/params/reference.stdout.jsonl'],strict=True))
 require(len(parameters)==1029 and all(isinstance(q,dict) for q,_ in parameters),'complete original parameter domain')
 session_source=args.session_source.resolve();raw=session_source.read_text();node=next(n for n in ast.parse(raw).body if isinstance(n,ast.ClassDef) and n.name=='Session');whole_class=ast.get_source_segment(raw,node)
 namespace=dict(globals());exec(compile(whole_class,str(session_source),'exec'),namespace);Session=namespace['Session']
 out=args.output.absolute();out.mkdir(parents=True,exist_ok=False);started=time.monotonic();cases=[];sessions=[];server=None;argv_file=out/'ssh-arguments.jsonl';marker_dir=out/'markers';marker_dir.mkdir();(out/'control.py').write_bytes(Path(__file__).read_bytes())
 report=dict(schema='hepta.runtime.rea-verify.public-host-health.business.v2',status='RUNNING',transport=args.transport,
  manifest=pin(manifest),elf=pin(elf),source_binding=md['source_binding']['manifest_sha256'],original_captures=PINS,
  session_source=pin(session_source),session_complete_class_sha256=hashlib.sha256(whole_class.encode()).hexdigest(),
  actual_default_public_entrypoint=True,original_full_runtime_rerun=False,public_route_qualified=False,
  whole_runtime_replaced=False,old_path_removed=False,cases=cases)
 def save():
  report['elapsed_seconds']=time.monotonic()-started;(out/'EVIDENCE.json').write_text(json.dumps(report,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
 def record(name,**details):
  cases.append(dict(name=name,passed=True,**details));save();print('PUBLIC_HEALTH_CASE',name,'PASS',flush=True)
 def rows():return [json.loads(line) for line in argv_file.read_bytes().splitlines()] if argv_file.exists() else []
 def locks(folder,held):
  for name in ['controller.owner.lock','controller.lock']:
   fd=os.open(folder/'state'/name,os.O_RDWR|os.O_CLOEXEC)
   try:
    try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:require(held,('lock retained after EOF',name))
    else:require(not held,('lock released before EOF',name))
   finally:os.close(fd)
 def config(folder,hosts):
  path=folder/'config.json';path.write_text(compact(dict(state_dir=str(folder/'state'),controller_workspace_roots=[str(folder)],hosts=hosts)));return path
 def host(target,platform='linux'):
  return dict(ssh_target=target,platform=platform,remote_state_dir='/remote',execution_mode='isolated',allow_execute=False,allow_write=False,allowed_read_path_prefixes=[],allowed_write_path_prefixes=[])
 def session(folder,hosts,env):
  folder.mkdir();path=config(folder,hosts);c=Session(elf,path,folder/'process',env);sessions.append(c);return c,path
 def finish(c,folder):
  start=time.monotonic();c.finish();locks(folder,False);c.close();return time.monotonic()-start
 def value(reply,status,label='public-probe',platform=0,wall=None):
  result=reply.get('result');require(isinstance(result,dict) and result.get('isError') is False,reply)
  require(len(result['content'])==1 and result['content'][0]['type']=='text','complete original health text')
  text=result['content'][0]['text'];decoded=json.loads(text);elapsed=decoded['ssh_roundtrip_ms']
  require(isinstance(elapsed,(int,float)) and math.isfinite(elapsed) and elapsed>=0,'actual monotonic duration')
  if wall is not None:require(elapsed <= wall*1000+2,'public duration exceeds complete observed request interval')
  pattern=r'("ssh_roundtrip_ms": )[^,\n]+'
  actual=re.sub(pattern,r'\1<actual-monotonic>',text)
  wanted=re.sub(pattern,r'\1<actual-monotonic>',templates[(platform,status)])
  wanted=wanted.replace('"host": ""','"host": '+json.dumps(label,ensure_ascii=False))
  require(actual==wanted,('entire original pretty JSON apart from actual clock',actual,wanted))
  require('sensitive-stderr-value' not in text and 'configured-target' not in text,'original redaction boundary')
  return elapsed
 def typed(reply,wanted):
  require(reply.get('error',{}).get('code')==-32602 and reply['error']['message']=='failed to deserialize parameters: '+wanted,('complete original typed error',reply,wanted))
 def error(reply,wanted):
  require(reply.get('result')==dict(content=[dict(type='text',text=wanted)],isError=True),('complete original handler error',reply,wanted))
 def observe_new(before,target):
  seen=rows();require(len(seen)==before+1,'one actual owned child');row=seen[-1]
  require(row['argv']==ARGS+[target,COMMAND],('complete original21 argv',row))
  require(row['stdin']=='/dev/null' and row['stderr']=='/dev/null' and row['stdin_bytes']==0,'original null stdin and redacted stderr')
  require(not Path('/proc',str(row['pid'])).exists(),'completed actual child was not reaped')
  return row
 try:
  bindir=out/'bin';bindir.mkdir();shim=bindir/'ssh';env={'PATH':str(bindir)+':/usr/bin:/bin','HOME':str(out),'LC_ALL':'C'}
  prefix='#!/usr/bin/python3 -I\nimport json,os,sys,time,signal\nfrom pathlib import Path\n'
  prefix+='args=sys.argv[1:];target=args[-2]\n'
  prefix+='row=dict(argv=args,pid=os.getpid(),stdin=os.readlink("/proc/self/fd/0"),stderr=os.readlink("/proc/self/fd/2"),stdin_bytes=len(os.read(0,1)))\n'
  prefix+='fd=os.open('+repr(str(argv_file))+',os.O_WRONLY|os.O_CREAT|os.O_APPEND,0o600);os.write(fd,(json.dumps(row)+"\\n").encode());os.close(fd)\n'
  prefix+='marker=Path('+repr(str(marker_dir))+')/target;marker.write_text(str(os.getpid()))\n'
  if args.transport=='controlled':
   body="""if target in ('pending-a','pending-b','pending-eof'):
 while not marker.with_suffix('.release').exists():time.sleep(0.005)
elif target=='timeout':time.sleep(20)
elif target=='empty':sys.exit(0)
elif target=='banner':os.write(1,b'private-banner\\n')
elif target=='long':os.write(1,b'x'*257);sys.exit(0)
elif target=='binary':os.write(1,b'\\xff\\x00');sys.exit(0)
elif target=='nonzero':os.write(1,b'hepta-host-health-v1\\n');sys.exit(7)
elif target=='signal':os.kill(os.getpid(),signal.SIGTERM)
elif target=='infinite':
 signal.signal(signal.SIGPIPE,signal.SIG_DFL)
 while True:os.write(1,b'x'*4096)
elif target=='stderr':os.write(2,b'sensitive-stderr-value')
os.write(1,b'hepta-host-health-v1\\n')
"""
  else:
   fixture=source/'tests/hia_native/test_native_read_bootstrap.py';raw=fixture.read_text();node=next(n for n in ast.parse(raw).body if isinstance(n,ast.ClassDef) and n.name=='LoopbackSSH');whole=ast.get_source_segment(raw,node);scope=dict(globals());exec(compile(whole,str(fixture),'exec'),scope);server=scope['LoopbackSSH'](out)
   client=out/'ssh_client_config';client.write_text('\n'.join(['Host *',' HostName 127.0.0.1',' Port '+str(server.port),' User '+server.user,' IdentityFile '+str(server.root/'client'),' IdentitiesOnly yes',' UserKnownHostsFile '+str(server.known_hosts),' GlobalKnownHostsFile /dev/null',' StrictHostKeyChecking yes',' BatchMode yes',' LogLevel ERROR','']))
   body='os.execv('+repr(server.ssh)+',['+repr(server.ssh)+',"-F",'+repr(str(client))+',*args])\n'
   report.update(openssh_fixture_source=pin(fixture),openssh_complete_class_sha256=hashlib.sha256(whole.encode()).hexdigest())
  shim.write_text(prefix+body);shim.chmod(0o755)
  labels=['healthy','stderr','empty','banner','long','binary','nonzero','signal','infinite','timeout','pending-a','pending-b','pending-eof'] if args.transport=='controlled' else ['healthy']
  hosts={name:host(name) for name in labels};unicode_label='configured-macos';hosts[unicode_label]=host('healthy','macos');folder=out/'main';c,path=session(folder,hosts,env)
  catalog=c.exchange(dict(jsonrpc='2.0',id=2,method='tools/list'));require(sum(t['name']=='host_health' for t in catalog['result']['tools'])==1,'one original catalog health entry')
  seq=9
  def invoke(arguments):
   nonlocal seq
   seq+=1;return c.call(seq,'host_health',arguments)
  for name,status in ([('healthy',0),('stderr',0),('empty',4),('banner',4),('long',4),('binary',4),('nonzero',2),('signal',2),('infinite',2),('timeout',1)] if args.transport=='controlled' else [('healthy',0)]):
   before=len(rows());start=time.monotonic();reply=invoke({'host':name});wall=time.monotonic()-start;elapsed=value(reply,status,name,wall=wall);row=observe_new(before,name)
   if name=='timeout':require(wall>=9.9 and elapsed>=9900 and wall<20,'original ten-second post-spawn timeout remains')
   record('probe-'+name,actual_pid=row['pid'],elapsed_ms=elapsed,wall_seconds=wall,original_complete_json=True,actual_child_reaped=True)
  before=len(rows());start=time.monotonic();value(invoke({'host':unicode_label}),0,unicode_label,1,time.monotonic()-start);observe_new(before,'healthy');record('configured-macos-without-execution-or-path-permission')
  before=len(rows());error(invoke({'host':'configured-target'}),'unknown host; call host_list for configured names');require(len(rows())==before,'raw target cannot execute');record('only-configured-name-is-authority')
  path.write_bytes(b'changed after installation');before=len(rows());value(invoke({'host':'healthy'}),0,'healthy');observe_new(before,'healthy');locks(folder,True);record('installed-config-retained-after-disk-change')
  if args.transport=='controlled':
   # Every original serde capture is exercised through the actual public SDK.
   before=len(rows());typed_count=0;unknown_count=0
   for query,expected in parameters:
    reply=invoke(query)
    if expected['ok']:
     require(expected['host'] not in hosts,'fixture host overlaps a real probe');error(reply,'unknown host; call host_list for configured names');unknown_count+=1
    else:typed(reply,expected['error']);typed_count+=1
   require(len(rows())==before,'parameter or unconfigured-host rejection must not spawn')
   record('all1029-original-parameter-captures',typed_refusals=typed_count,accepted_then_unknown_host=unknown_count,actual_public_requests=len(parameters),ssh_attempts=0)
   # Two distinct requests retain their own child and complete independently.
   ids=[4000,4001];before=len(rows())
   for identity,name in zip(ids,['pending-a','pending-b'],strict=True):c.send(dict(jsonrpc='2.0',id=identity,method='tools/call',params=dict(name='host_health',arguments={'host':name})))
   deadline=time.monotonic()+10
   while not all((marker_dir/name).exists() for name in ['pending-a','pending-b']):require(time.monotonic()<deadline,'actual pending health children');time.sleep(0.005)
   require(len(rows())==before+2,'both actual child futures were admitted')
   for row in rows()[-2:]:require(Path('/proc',str(row['pid'])).exists(),'pending child disappeared')
   require(c.exchange(dict(jsonrpc='2.0',id=4002,method='ping')).get('result')=={},'ordinary request progresses while two health futures wait')
   c.exchange(dict(jsonrpc='2.0',method='notifications/cancelled',params=dict(requestId=4000,reason='retain original caller future')))
   (marker_dir/'pending-b.release').write_bytes(b'release');reply=c.receive();require(reply['id']==4001,'independent second health completion');value(reply,0,'pending-b')
   require(Path('/proc',str(int((marker_dir/'pending-a').read_text()))).exists(),'ordinary cancellation must not destroy handler future')
   (marker_dir/'pending-a.release').write_bytes(b'release');pid=int((marker_dir/'pending-a').read_text());deadline=time.monotonic()+10
   while Path('/proc',str(pid)).exists():require(time.monotonic()<deadline,'retained cancelled health child did not complete and reap');time.sleep(0.005)
   require(c.exchange(dict(jsonrpc='2.0',id=4003,method='ping')).get('result')=={},'cancelled handler response must be discarded while caller progresses')
   record('two-independent-futures-ping-and-notification-retains-work-discards-response',actual_children=2,cancelled_response_discarded=True)
  finish(c,folder);record('normal-eof-releases-both-installed-locks')
  if args.transport=='controlled':
   folder=out/'missing-executable';c,_=session(folder,{'public-probe':host('healthy')},{'PATH':'/nonexistent/health-probe-path','LC_ALL':'C'});before=len(rows());value(c.call(3,'host_health',{'host':'public-probe'}),3);require(len(rows())==before,'missing executable must not spawn fixture');finish(c,folder);record('real-exec-path-failure-redacted')
   folder=out/'pending-eof';c,_=session(folder,{'public-probe':host('pending-eof')},env);c.send(dict(jsonrpc='2.0',id=3,method='tools/call',params=dict(name='host_health',arguments={'host':'public-probe'})));deadline=time.monotonic()+10
   while not (marker_dir/'pending-eof').exists():require(time.monotonic()<deadline,'EOF fixture child was not spawned');time.sleep(0.005)
   pid=int((marker_dir/'pending-eof').read_text());require(Path('/proc',str(pid)).exists(),'EOF child must be live')
   seconds=finish(c,folder);require(seconds<8 and not Path('/proc',str(pid)).exists(),'original bounded EOF drop must reap actual child');record('caller-eof-drops-live-health-future',actual_pid=pid,seconds=seconds,actual_child_reaped=True)
  require(pin(elf)==dict(bytes=md['elf_bytes'],sha256=md['elf_sha256']),'complete ELF changed during qualification')
  report.update(status='PASS',public_route_qualified=args.transport=='openssh',controlled_public_qualified=args.transport=='controlled',actual_openssh_qualified=args.transport=='openssh',actual_public_processes=len(sessions),actual_ssh_attempts=len(rows()));save();print(json.dumps({k:report[k] for k in ['status','transport','actual_public_processes','actual_ssh_attempts']}),flush=True)
 except BaseException as exc:
  report.update(status='FAIL',error=repr(exc));save();(out/'failure.txt').write_text(traceback.format_exc());raise
 finally:
  for c in sessions:
   try:c.close()
   except BaseException:pass
  if server is not None:server.close()

if __name__=='__main__':main()
