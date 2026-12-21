#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
"""Bounded owner for one fixed-snapshot const B05 aggregate diagnostic."""
import argparse,ctypes,hashlib,importlib.util,json,os,resource,shlex,signal,stat,subprocess,time
from pathlib import Path
_spec=importlib.util.spec_from_file_location('catchup_snapshot_support',Path(__file__).with_name('snapshot_once.py'))
_support=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(_support)
KEYS,enc,stuple,syncdir,write_new,lower=(_support.KEYS,_support.enc,_support.stuple,_support.syncdir,_support.write_new,_support.lower)

def pin(path,cap=67108864):
 path=Path(path);fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC)
 try:
  a=os.fstat(fd)
  if not stat.S_ISREG(a.st_mode) or a.st_size<0 or a.st_size>cap:raise RuntimeError('PIN_SIZE')
  h=hashlib.sha256();n=0
  while True:
   b=os.read(fd,65536)
   if not b:break
   n+=len(b);h.update(b)
   if n>cap:raise RuntimeError('PIN_SIZE')
  z=os.fstat(fd)
  if stuple(a)!=stuple(z) or n!=a.st_size:raise RuntimeError('PIN_CHANGED')
  return {'path':str(path),'bytes':n,'sha256':h.hexdigest(),'stat':stuple(z)}
 finally:os.close(fd)
def check_items(items,root=None):
 out=[]
 for it in items:
  p=Path(it['path']) if root is None else root/it['path'];got=pin(p)
  if got['bytes']!=it['bytes'] or got['sha256']!=it['sha256']:raise RuntimeError('FROZEN_IDENTITY_CHANGED')
  out.append(got)
 return out
def safe_error(e):
 s=str(e);return s if 0<len(s)<=96 and all(c.isupper() or c.isdigit() or c=='_' for c in s) else 'DETAIL_SUPPRESSED'
def group_alive(pid):
 try:os.killpg(pid,0);return True
 except ProcessLookupError:return False
def stop(proc):
 try:os.killpg(proc.pid,signal.SIGTERM)
 except ProcessLookupError:pass
 try:proc.wait(timeout=2)
 except subprocess.TimeoutExpired:
  try:os.killpg(proc.pid,signal.SIGKILL)
  except ProcessLookupError:pass
  proc.wait(timeout=3)
 return proc.returncode is not None and not group_alive(proc.pid)
def phase(argv,cwd,out,label,env,cpu,wall,as_bytes,log_cap=1048576):
 d=out/label;d.mkdir(mode=0o700);syncdir(d.parent)
 write_new(d/'INTENT.json',enc({'argv':argv,'cwd':str(cwd),'CPU_soft':cpu,'CPU_hard':cpu+1,'wall':wall,'AS':as_bytes,'stdout_cap':log_cap,'stderr_cap':log_cap,'attempt':1}))
 start=time.monotonic();before=resource.getrusage(resource.RUSAGE_CHILDREN);proc=None;error=None;reaped=False
 parent=os.getpid()
 def limits():
  lower(resource.RLIMIT_CPU,(cpu,cpu+1));lower(resource.RLIMIT_AS,(as_bytes,as_bytes));lower(resource.RLIMIT_FSIZE,(16777216,16777216));lower(resource.RLIMIT_CORE,(0,0))
  libc=ctypes.CDLL(None,use_errno=True)
  if libc.prctl(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=parent:os._exit(125)
 with (d/'stdout').open('xb') as so,(d/'stderr').open('xb') as se:
  try:
   proc=subprocess.Popen(argv,cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=so,stderr=se,start_new_session=True,preexec_fn=limits)
   write_new(d/'STARTED.json',enc({'pid':proc.pid,'start_monotonic':start}))
   while proc.poll() is None:
    if time.monotonic()-start>wall:raise RuntimeError('PHASE_WALL')
    if os.fstat(so.fileno()).st_size>log_cap or os.fstat(se.fileno()).st_size>log_cap:raise RuntimeError('PHASE_LOG_BOUND')
    time.sleep(.05)
   reaped=proc.returncode is not None and not group_alive(proc.pid)
   if not reaped:raise RuntimeError('PHASE_DESCENDANTS_REMAIN')
  except BaseException as e:
   error=safe_error(e)
   if proc is not None:reaped=stop(proc)
  so.flush();se.flush();os.fsync(so.fileno());os.fsync(se.fileno())
  sizes=[os.fstat(so.fileno()).st_size,os.fstat(se.fileno()).st_size]
 after=resource.getrusage(resource.RUSAGE_CHILDREN)
 elapsed=time.monotonic()-start;CPU=(after.ru_utime+after.ru_stime)-(before.ru_utime+before.ru_stime)
 if elapsed>wall or CPU>cpu or max(sizes)>log_cap:error=error or 'PHASE_FINAL_RESOURCE_BOUND'
 receipt={'label':label,'exit_code':None if proc is None else proc.returncode,'reaped_group':reaped,'error':error,'CPU_seconds_children':CPU,'wall_seconds':elapsed,'stdout_bytes':sizes[0],'stderr_bytes':sizes[1]}
 write_new(d/'RETURN.json',enc(receipt))
 if error or not reaped or proc.returncode!=0:raise RuntimeError('PHASE_FAILED_'+label.upper())
 return receipt,d

def parse_dependencies(path,root):
 b=Path(path).read_bytes()
 if len(b)>1048576:raise RuntimeError('DEPENDENCY_LIST_BOUND')
 text=b.decode('utf-8').replace('\\\n',' ')
 if ':' not in text:raise RuntimeError('DEPENDENCY_SYNTAX')
 tokens=shlex.split(text.split(':',1)[1]);found={}
 for token in tokens:
  p=Path(token);p=p if p.is_absolute() else root/p;p=p.resolve(strict=True)
  if not (str(p).startswith(str(root.resolve())+'/') or str(p).startswith('/usr/include/') or str(p).startswith('/usr/lib/gcc/') or str(p).startswith('/usr/libexec/gcc/')):raise RuntimeError('DEPENDENCY_PATH_SCOPE')
  found[str(p)]=p
 if len(found)>4096:raise RuntimeError('DEPENDENCY_COUNT')
 result=[pin(p,4194304) for p in sorted(found.values())]
 if sum(x['bytes'] for x in result)>67108864:raise RuntimeError('DEPENDENCY_TOTAL')
 return result

def managed_guard(p,out):
 unit=p['managed_unit']['name']
 props=['Id','LoadState','ActiveState','ControlGroup','MemoryMax','CPUQuotaPerSecUSec','RuntimeMaxUSec','TimeoutStopUSec','KillMode','EnvironmentFiles']
 argv=['/usr/bin/systemctl','--user','show','--all',unit]+['--property='+k for k in props]
 r=subprocess.run(argv,capture_output=True,timeout=5,check=False)
 write_new(out/'MANAGED_METADATA.original.json',enc({'argv':argv,'returncode':r.returncode,'stdout_hex':r.stdout.hex(),'stderr_hex':r.stderr.hex(),'raw_metadata_before_acceptance':True}))
 if r.returncode!=0:raise RuntimeError('MANAGED_METADATA_COMMAND_FAILED')
 if len(r.stdout)>8192 or len(r.stderr)>8192:raise RuntimeError('MANAGED_METADATA_BOUND')
 got=dict(line.split('=',1) for line in r.stdout.decode().splitlines() if '=' in line)
 cg=Path('/proc/self/cgroup').read_text();line=next((s[3:] for s in cg.splitlines() if s.startswith('0::')),None)
 if not line or line!=got.get('ControlGroup'):raise RuntimeError('MANAGED_MEMBERSHIP')
 base=Path('/sys/fs/cgroup')/line.lstrip('/');mem=(base/'memory.max').read_text().strip();quota=(base/'cpu.max').read_text().strip().split()
 if mem=='max' or int(mem)>1073741824 or quota[0]=='max' or int(quota[0])>int(quota[1]):raise RuntimeError('MANAGED_RESOURCE_BOUND')
 if got.get('KillMode')!='control-group' or got.get('RuntimeMaxUSec')!='3min 10s' or got.get('TimeoutStopUSec')!='10s':raise RuntimeError('MANAGED_TERMINATION')
 if got.get('Id')!=unit or got.get('LoadState')!='loaded' or got.get('ActiveState')!='active':raise RuntimeError('MANAGED_LIVE_UNIT_IDENTITY')
 # systemctl's formatter can omit a genuinely empty array even with --all.
 # Resolve this same live unit and require the D-Bus property's actual type
 # and zero entries. Missing/unsupported/nonempty responses remain refusals.
 bus='/usr/bin/busctl'
 query=[bus,'--user','call','org.freedesktop.systemd1','/org/freedesktop/systemd1','org.freedesktop.systemd1.Manager','GetUnit','s',unit]
 lookup=subprocess.run(query,capture_output=True,timeout=5,check=False)
 write_new(out/'MANAGED_DBUS_UNIT.original.json',enc({'argv':query,'returncode':lookup.returncode,'stdout_hex':lookup.stdout.hex(),'stderr_hex':lookup.stderr.hex(),'raw_metadata_before_acceptance':True}))
 if lookup.returncode!=0 or lookup.stderr or len(lookup.stdout)>8192 or len(lookup.stderr)>8192:raise RuntimeError('MANAGED_DBUS_UNIT_LOOKUP')
 fields=shlex.split(lookup.stdout.decode('ascii'))
 if len(fields)!=2 or fields[0]!='o' or not fields[1].startswith('/org/freedesktop/systemd1/unit/'):raise RuntimeError('MANAGED_DBUS_OBJECT_IDENTITY')
 query=[bus,'--user','get-property','org.freedesktop.systemd1',fields[1],'org.freedesktop.systemd1.Service','EnvironmentFiles']
 typed=subprocess.run(query,capture_output=True,timeout=5,check=False)
 write_new(out/'MANAGED_DBUS_ENVIRONMENT_FILES.original.json',enc({'argv':query,'returncode':typed.returncode,'stdout_hex':typed.stdout.hex(),'stderr_hex':typed.stderr.hex(),'raw_metadata_before_acceptance':True}))
 if typed.returncode!=0 or typed.stderr or len(typed.stdout)>8192 or len(typed.stderr)>8192:raise RuntimeError('MANAGED_DBUS_ENVIRONMENT_QUERY')
 if typed.stdout.split()!=[b'a(sb)',b'0']:raise RuntimeError('MANAGED_ENVIRONMENT_FILES_NOT_TYPED_EMPTY')
 if Path('/proc/self/cgroup').read_text()!=cg:raise RuntimeError('MANAGED_MEMBERSHIP_CHANGED')
 return {'properties':got,'self_cgroup':line,'memory_max':mem,'cpu_max':quota,'environment_files_dbus':{'unit_name':unit,'signature':'a(sb)','entries':0},'financial_values':False}

def check_private(items):
 result=[]
 for item in items:
  fd=os.open(item['path'],os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
  try:
   before=os.fstat(fd)
   if stuple(before)!=item['stat'] or not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid() or before.st_nlink!=1:raise RuntimeError('PRIVATE_SNAPSHOT_METADATA')
   if before.st_size!=item['bytes'] or before.st_size>item['maximum_bytes']:raise RuntimeError('PRIVATE_SNAPSHOT_SIZE')
   h=hashlib.sha256();n=0
   while True:
    part=os.read(fd,65536)
    if not part:break
    n+=len(part);h.update(part)
    if n>item['bytes']:raise RuntimeError('PRIVATE_SNAPSHOT_GROWTH')
   after=os.fstat(fd);named=os.stat(item['path'],follow_symlinks=False)
   if stuple(before)!=stuple(after) or stuple(after)!=stuple(named) or n!=item['bytes'] or h.hexdigest()!=item['sha256']:raise RuntimeError('PRIVATE_SNAPSHOT_CHANGED')
   result.append({'path':item['path'],'bytes':n,'sha256':h.hexdigest(),'stat':stuple(after)})
  finally:os.close(fd)
 return result

def frozen_environment(p):
 item=next(x for x in p['private_snapshot_pins'] if Path(x['path']).name=='CONTEXT.private.txt')
 fd=os.open(item['path'],os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  a=os.fstat(fd)
  if stuple(a)!=item['stat'] or a.st_size>16384:raise RuntimeError('CONTEXT_METADATA')
  data=b''
  while len(data)<a.st_size:
   part=os.read(fd,a.st_size-len(data))
   if not part:raise RuntimeError('CONTEXT_TRUNCATED')
   data+=part
  if stuple(os.fstat(fd))!=stuple(a) or stuple(os.stat(item['path'],follow_symlinks=False))!=stuple(a):raise RuntimeError('CONTEXT_CHANGED')
 finally:os.close(fd)
 if len(data)!=item['bytes'] or hashlib.sha256(data).hexdigest()!=item['sha256']:raise RuntimeError('CONTEXT_IDENTITY')
 lines=data.decode('ascii').splitlines()
 if len(lines)!=len(KEYS)+1 or lines[0]!='HCTX1' or not data.endswith(b'\n'):raise RuntimeError('CONTEXT_FORMAT')
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C','LANG':'C','TZ':'UTC'}
 for key,line in zip(KEYS,lines[1:]):
  fields=line.split('|')
  if len(fields)!=3 or fields[0]!=key or fields[1] not in ('0','1'):raise RuntimeError('CONTEXT_KEYS')
  if fields[1]=='0':
   if fields[2]!='':raise RuntimeError('CONTEXT_UNSET_VALUE')
  else:
   raw=bytes.fromhex(fields[2])
   if raw.hex()!=fields[2] or b'\0' in raw:raise RuntimeError('CONTEXT_VALUE_ENCODING')
   env[key]=raw.decode('utf-8')
 return env

def run(p,root,out):
 summary={'schema':'hepta.catchup.fixed-snapshot-b05-owner.v1','status':'STARTED','phases':[],'snapshot_attempts':0,'build_driver_calls':0,'diagnostic_calls':0,'broker_calls':0,'production_writes':0,'model_calls':0}
 start=time.monotonic();cpu=time.process_time();child0=resource.getrusage(resource.RUSAGE_CHILDREN)
 try:
  summary['managed_guard']=managed_guard(p,out)
  launch_bytes=(root/'launch_once/BEFORE_UNIT.json').read_bytes()
  if len(launch_bytes)>16384:raise RuntimeError('LAUNCH_METADATA_SIZE')
  launch=json.loads(launch_bytes)
  if launch.get('event_key')!=p['event_key'] or launch.get('protocol_sha256')!=p['_protocol_sha256'] or launch.get('live_financial_or_environment_file_reads')!=0:raise RuntimeError('LAUNCH_METADATA_IDENTITY')
  summary['source_before']=check_items(p['source_pins'],root)
  summary['runtime_before']=check_items(p['runtime_pins'])
  summary['frozen_receipts_before']=check_items(p['retained_receipt_pins'],root)
  summary['private_snapshot_before']=check_private(p['private_snapshot_pins'])
  env=frozen_environment(p)
  summary['context_binding']={'source':'R5_PINNED_CONTEXT_PRIVATE_BYTES','whitelist_keys':len(KEYS),'live_EnvironmentFile_reads':0,'live_financial_reads':0,'historical_service_process_environment_proven':False}
  build=out/'build';build.mkdir(mode=0o700);(build/'tmp').mkdir(mode=0o700)
  buildenv={'PATH':'/usr/bin:/bin','LC_ALL':'C','LANG':'C','TZ':'UTC','TMPDIR':str(build/'tmp')}
  flags=['-std=c++17','-O1','-fno-fast-math','-ffp-contract=off','-ffunction-sections','-fdata-sections','-I'+str(root/'source')]
  build_start=time.monotonic();build_cpu0=resource.getrusage(resource.RUSAGE_CHILDREN)
  summary['build_driver_calls']+=1
  rec,d=phase([p['compiler'],*flags,'-M',str(root/'source/dependency_union.cpp')],root,out,'dependency_projection',buildenv,30,45,1073741824)
  summary['phases'].append(rec);dependencies=parse_dependencies(d/'stdout',root);write_new(out/'SYSTEM_HEADERS_BEFORE.private.json',enc(dependencies))
  objects=[];allowed={x['path'] for x in dependencies}
  for i,name in enumerate(p['translation_units']):
   remaining=45-(time.monotonic()-build_start)
   if remaining<=0:raise RuntimeError('BUILD_WALL')
   obj=build/(Path(name).stem+'.o');dep=build/(Path(name).stem+'.d');summary['build_driver_calls']+=1
   rec,d=phase([p['compiler'],*flags,'-MD','-MF',str(dep),'-c',str(root/'source'/name),'-o',str(obj)],root,out,'compile_'+str(i),buildenv,30,remaining,1073741824)
   summary['phases'].append(rec);observed=parse_dependencies(dep,root)
   if any(x['path'] not in allowed for x in observed):raise RuntimeError('UNBOUND_BUILD_HEADER')
   objects.append(str(obj))
  remaining=45-(time.monotonic()-build_start)
  if remaining<=0:raise RuntimeError('BUILD_WALL')
  exe=build/'detached_catchup';summary['build_driver_calls']+=1
  rec,d=phase([p['compiler'],*objects,'-Wl,--gc-sections','-pthread','-lcrypto','-lz','-o',str(exe)],root,out,'link',buildenv,30,remaining,1073741824);summary['phases'].append(rec)
  build_cpu1=resource.getrusage(resource.RUSAGE_CHILDREN)
  buildCPU=(build_cpu1.ru_utime+build_cpu1.ru_stime)-(build_cpu0.ru_utime+build_cpu0.ru_stime)
  if buildCPU>30 or time.monotonic()-build_start>45:raise RuntimeError('BUILD_FINAL_RESOURCE_BOUND')
  summary['build_CPU_seconds']=buildCPU
  summary['system_headers_after']=check_items(dependencies)
  summary['compiled_artifact']=pin(exe,16777216)
  snapshot=Path(p['retained_snapshot_root'])
  summary['diagnostic_calls']=1
  rec,d=phase([str(exe),str(snapshot)],root,out,'fixed_snapshot_b05_once',env,30,60,1073741824,16384);summary['phases'].append(rec)
  lines=(d/'stdout').read_bytes().splitlines()
  if len(lines)!=2:raise RuntimeError('DIAGNOSTIC_OUTPUT_COUNT')
  result=json.loads(lines[0]);aggregate=json.loads(lines[1])
  write_new(out/'DIAGNOSTIC_RESULT.json',enc(result));summary['diagnostic']=result
  write_new(out/'B05_AGGREGATE_RESULT.json',enc(aggregate));summary['aggregate']=aggregate
  baseline=json.loads((root/p['r5_business_baseline']['path']).read_bytes())
  if result!=baseline:raise RuntimeError('R5_BUSINESS_FIELDS_NOT_IDENTICAL')
  if aggregate.get('schema')!='hepta.catchup.b05-aggregate.v1' or aggregate.get('observed') is not True or aggregate.get('partition_checks_passed') is not True:raise RuntimeError('B05_AGGREGATE_INCOMPLETE')
  summary['r5_business_fields_identical']=True
  summary['private_snapshot_after']=check_private(p['private_snapshot_pins'])
  summary['source_after']=check_items(p['source_pins'],root)
  summary['runtime_after']=check_items(p['runtime_pins'])
  summary['frozen_receipts_after']=check_items(p['retained_receipt_pins'],root)
  summary['status']='COMPLETE_FIXED_SNAPSHOT_B05_AGGREGATE'
 except BaseException as e:
  summary['status']='FAILED_NO_RETRY';summary['error_type']=type(e).__name__;summary['error_code']=safe_error(e)
 child1=resource.getrusage(resource.RUSAGE_CHILDREN)
 summary['CPU_seconds_owner']=time.process_time()-cpu
 summary['CPU_seconds_children']=(child1.ru_utime+child1.ru_stime)-(child0.ru_utime+child0.ru_stime)
 summary['wall_seconds']=time.monotonic()-start
 summary['whole_unit_CPU_hard_limit']=None
 summary['financial_payload_transfer_authorized']=False
 summary['production_startup_authorization']=False
 if summary['wall_seconds']>180 or summary['CPU_seconds_owner']>10 or summary['CPU_seconds_owner']+summary['CPU_seconds_children']>100:summary['status']='FAILED_FINAL_RESOURCE_BOUND'
 files=[x for x in out.rglob('*') if x.is_file()];summary['output_files_before_owner']=len(files);summary['output_bytes_before_owner']=sum(x.stat().st_size for x in files)
 if len(files)+1>5000 or summary['output_bytes_before_owner']>16777216:summary['status']='FAILED_OUTPUT_BOUND'
 summary['CPU_seconds_owner']=time.process_time()-cpu;summary['wall_seconds']=time.monotonic()-start
 if summary['wall_seconds']>180 or summary['CPU_seconds_owner']>10 or summary['CPU_seconds_owner']+summary['CPU_seconds_children']>100:summary['status']='FAILED_FINAL_RESOURCE_BOUND'
 encoded=enc(summary)
 if summary['output_bytes_before_owner']+len(encoded)>16777216:summary['status']='FAILED_OUTPUT_BOUND';encoded=enc(summary)
 write_new(out/'OWNER_RESULT.json',encoded)
 print(json.dumps({'status':summary['status'],'diagnostic_calls':summary['diagnostic_calls'],'financial_payload_exported':False},sort_keys=True))
 return 0 if summary['status']=='COMPLETE_FIXED_SNAPSHOT_B05_AGGREGATE' else 1

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--protocol',required=True);ap.add_argument('--sha256',required=True);a=ap.parse_args();os.umask(0o077)
 # These inherited hard limits must also contain the child limits. The owner
 # itself has a separately checked 10 CPU-second acceptance bound; RLIMIT_CPU
 # does not aggregate the process tree.
 lower(resource.RLIMIT_AS,(1073741824,1073741824));lower(resource.RLIMIT_CPU,(100,101));lower(resource.RLIMIT_CORE,(0,0))
 protocol=Path(a.protocol);b=protocol.read_bytes()
 if len(b)>131072 or hashlib.sha256(b).hexdigest()!=a.sha256:raise RuntimeError('PROTOCOL_IDENTITY')
 p=json.loads(b)
 if not p.get('execution_authorized') or p.get('event_key')!='wsp4e1f-catchup-b05-frozen-snapshot-aggregate-20261221-v3':raise RuntimeError('NO_EXECUTION_RELEASE')
 root=Path(p['remote_root']);release=pin(root/p['root_release']['path'],16384)
 if release['sha256']!=p['root_release']['sha256'] or release['bytes']!=p['root_release']['bytes']:raise RuntimeError('RELEASE_IDENTITY')
 out=Path(p['remote_output']);out.mkdir(mode=0o700);syncdir(out.parent)
 write_new(out/'OWNER_INTENT.json',enc({'event_key':p['event_key'],'protocol_sha256':a.sha256,'attempt':1}))
 p['_protocol_path']=str(protocol);p['_protocol_sha256']=a.sha256
 return run(p,root,out)
if __name__=='__main__':raise SystemExit(main())
