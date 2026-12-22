"""One new X230 offline build from fixed prepared inputs; no live installation.

Reconstructed source has a new identity. It is not the lost 42b7 driver and
does not overwrite or resume any retired ROG build target.
"""
import hashlib,json,os,resource,shutil,signal,stat,subprocess,sys,time,traceback
from pathlib import Path
PREP=Path('/home/qian/HeptaWspRead49X230BuildPreparation0b80V2')
INPUTS=Path('/home/qian/HeptaWspRead49X230Inputs0b80V1')
INPUT_META=Path('/home/qian/HeptaWspRead49X230InputContinuation0b80V2')
INPUT_PREP=Path('/home/qian/HeptaWspRead49X230InputContinuationPreparation0b80V2')
SOURCE=INPUTS/'project'
VENDOR=INPUTS/'vendor_registry'
CARGO_HOME=INPUT_META/'cargo_home'
OUT=Path('/home/qian/HeptaWspRead49X230Build0b80V1')
TARGET=OUT/'target'
TC=Path('/home/qian/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin')
COMMIT='3c9ee04059f2e9b5f7258b9f1ed7fa6e80e8283d'
TREE='0239a5b8aacf88df4aad5a074962e19b7486b4a6'
METADATA_RESERVED=0
FILE_READS={'completed_files':0,'completed_bytes':0}

RESOURCE_CONTRACT={'H_CPU_quota_percent': 100, 'H_memory_max_bytes': 4294967296, 'H_wall_seconds': 1500, 'parent_CPU_initial_soft_hard': [30, 1200], 'parent_CPU_after_spawn_soft_hard': [30, 32], 'child_CPU_soft_hard': [1130, 1140], 'parent_AS_soft_bytes': 536870912, 'child_AS_bytes': 12884901888, 'cgroup_CPU_early_stop_seconds': 1130, 'complete_cgroup_CPU_seconds': 1200, 'early_wall_seconds': 1380, 'complete_wall_seconds': 1480, 'NOFILE_soft_hard': [1024, 1024], 'per_file_FSIZE_bytes': 536870912, 'MemAvailable_initial_floor_bytes': 4831838208, 'disk_free_initial_bytes': 3758096384, 'disk_free_periodic_floor_bytes': 1073741824, 'target_tmp_periodic_bytes': 2415919104, 'target_tmp_cleanup_inventory_bytes': 3221225472, 'target_scan_period_seconds': 5, 'target_scan_wall_seconds': 5, 'target_inventory_files': 20000, 'target_inventory_directories': 10000, 'combined_log_periodic_bytes': 4194304, 'metadata_total_prewrite_bytes': 33554432, 'metadata_file_bytes': 8388608, 'retained_binary_bytes': 134217728}

def need(ok,msg):
 if not ok:raise RuntimeError(msg)

def sha(b):return hashlib.sha256(b).hexdigest()

def save(name,value):
 global METADATA_RESERVED
 b=(json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
 need(len(b)<=8*1024**2 and METADATA_RESERVED+len(b)<=32*1024**2,'prewrite metadata budget')
 METADATA_RESERVED+=len(b)
 with (OUT/name).open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())

def file_pin(path,cap,require_single_link=True,dir_fd=None):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=dir_fd)
 try:
  s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and (s.st_nlink==1 or not require_single_link) and s.st_size<=cap,'regular file cap')
  h=hashlib.sha256();n=0
  while True:
   b=os.read(fd,1024*1024)
   if not b:break
   n+=len(b);need(n<=cap,'file growth');h.update(b)
  e=os.fstat(fd);need((s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(e.st_dev,e.st_ino,e.st_size,e.st_mtime_ns,e.st_ctime_ns),'file changed')
  FILE_READS['completed_files']+=1;FILE_READS['completed_bytes']+=n
  return {'bytes':n,'sha256':h.hexdigest()}
 finally:os.close(fd)

def cgroup_accounting():
 rows=[x.split(':',2) for x in kernel_bytes('/proc/self/cgroup',8192).decode().splitlines() if x.startswith('0::')]
 need(len(rows)==1,'cgroup v2');cg=Path('/sys/fs/cgroup')/rows[0][2].lstrip('/')
 cpu=kernel_bytes(cg/'cpu.max',8192).decode().split();mem=kernel_bytes(cg/'memory.max',8192).decode().strip()
 need(cpu[0]!='max' and int(cpu[0])<=int(cpu[1]),'actual one-core cgroup quota')
 need(mem!='max' and int(mem)==4*1024**3,'actual cgroup physical memory cap')
 def used():return int(dict(x.split() for x in kernel_bytes(cg/'cpu.stat',8192).decode().splitlines())['usage_usec'])
 return used,{'path':str(cg),'cpu.max':cpu,'memory.max':int(mem),'CPU_scope':'whole actual current H cgroup, including preparation/children'}

def child_limits():
 resource.setrlimit(resource.RLIMIT_CPU,(1130,1140))
 resource.setrlimit(resource.RLIMIT_AS,(12*1024**3,)*2)
 resource.setrlimit(resource.RLIMIT_FSIZE,(512*1024**2,)*2)

def stop(child):
 if child is not None and child.poll() is None:
  try:os.killpg(child.pid,signal.SIGTERM)
  except ProcessLookupError:pass
  try:child.wait(timeout=5)
  except subprocess.TimeoutExpired:
   try:os.killpg(child.pid,signal.SIGKILL)
   except ProcessLookupError:pass
   child.wait(timeout=5)

def observed_target_bytes():
 total=0;files=0;directories=0;started=time.monotonic()
 def visit(fd,depth):
  nonlocal total,files,directories
  need(depth<=64,'periodic target depth')
  with os.scandir(fd) as entries:
   for entry in entries:
    need(time.monotonic()-started<5,'periodic target scan wall cap')
    try:
     s=entry.stat(follow_symlinks=False)
     if stat.S_ISDIR(s.st_mode):
      directories+=1;need(directories<=10000 and depth<64,'periodic target directory cap')
      childfd=os.open(entry.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
      try:visit(childfd,depth+1)
      finally:os.close(childfd)
     else:
      files+=1;need(files<=20000,'periodic target file cap')
      need(stat.S_ISREG(s.st_mode) or stat.S_ISLNK(s.st_mode),'unexpected target special file')
      if stat.S_ISREG(s.st_mode):total+=s.st_size
      need(total<=3*1024**3,'periodic scan absolute inventory ceiling')
    except FileNotFoundError:pass
 for root in (TARGET,OUT/'tmp'):
  fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
  try:visit(fd,0)
  finally:os.close(fd)
 need(time.monotonic()-started<5,'periodic target scan completion wall cap')
 return total

def original_build_group_observation(child):
 # cargo may have exited while descendants remain. Never infer quiescence
 # solely from Popen.poll(), a vanished unit, or the original PID's absence.
 if child is None:return {'status':'not_started','safe_to_attempt_cleanup':True,'atomic_snapshot':False}
 group=child.pid;started=time.monotonic();examined=0;read_bytes=0;matches=[];errors=[]
 with os.scandir('/proc') as entries:
  for entry in entries:
   if not entry.name.isdigit():continue
   examined+=1
   if examined>32768 or time.monotonic()-started>2 or read_bytes+8193>16*1024**2:
    errors.append({'code':'PROCESS_SCAN_BOUND'});break
   fd=None
   try:
    fd=os.open('/proc/'+entry.name+'/stat',os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    raw=os.read(fd,8193);read_bytes+=len(raw)
    need(len(raw)<=8192 and b')' in raw,'process stat bound')
    fields=raw.rsplit(b')',1)[1].split();need(len(fields)>19,'process stat format')
    pgid,sid=int(fields[2]),int(fields[3]);state=fields[0].decode('ascii')
    if (pgid==group or sid==group) and state not in ('Z','X'):
     need(len(matches)<32768,'matching process bound')
     matches.append({'pid':int(entry.name),'state':state,'pgrp':pgid,'session':sid,'start_ticks':fields[19].decode('ascii')})
   except (FileNotFoundError,ProcessLookupError):pass
   except (OSError,ValueError,RuntimeError,UnicodeError) as ex:
    errors.append({'code':'PROCESS_SCAN_UNKNOWN','type':type(ex).__name__});break
   finally:
    if fd is not None:os.close(fd)
 if time.monotonic()-started>2 or read_bytes>16*1024**2:errors.append({'code':'PROCESS_SCAN_BOUND'})
 return {'status':'unknown' if errors else 'live_descendants' if matches else 'none_observed','safe_to_attempt_cleanup':not errors and not matches,'original_SID_PGID':group,'matches':matches,'errors':errors,'proc_entries_examined':examined,'metadata_bytes_read':read_bytes,'wall_seconds':time.monotonic()-started,'atomic_snapshot':False,'no_additional_signal_sent':True}

def retire_own_temporary_target():
 need(TARGET==OUT/'target' and OUT.resolve()==OUT and shutil.rmtree.avoids_symlink_attacks,'owned cleanup boundary')
 rows=[];total=0;directories=0
 def inventory(fd,prefix,depth):
  nonlocal total,directories
  need(depth<=64,'cleanup depth bound')
  with os.scandir(fd) as entries:
   for entry in entries:
    name=prefix+'/'+entry.name;need(len(name.encode())<=4096,'cleanup relative path bound')
    observed=entry.stat(follow_symlinks=False)
    if stat.S_ISDIR(observed.st_mode):
     directories+=1;need(directories<=10000 and depth<64,'cleanup directory bound')
     childfd=os.open(entry.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
     try:inventory(childfd,name,depth+1)
     finally:os.close(childfd)
     continue
    need(len(rows)<20000,'cleanup file count bound')
    if stat.S_ISLNK(observed.st_mode):
     target=os.readlink(entry.name,dir_fd=fd);need(len(target.encode())<=4096,'cleanup symlink metadata bound')
     rows.append({'path':name,'kind':'symlink','target':target});continue
    need(stat.S_ISREG(observed.st_mode) and observed.st_size<=512*1024**2,'cleanup special or oversized entry')
    need(total+observed.st_size<=3*1024**3,'cleanup pre-read byte bound')
    value=file_pin(entry.name,512*1024**2,require_single_link=False,dir_fd=fd)
    need(value['bytes']==observed.st_size,'cleanup file changed between observations')
    total+=value['bytes'];need(total<=3*1024**3,'cleanup byte bound')
    rows.append({'path':name,'kind':'file',**value,'mode':stat.S_IMODE(observed.st_mode),'nlink':observed.st_nlink})
 for own_root in (TARGET,OUT/'tmp'):
  need(own_root.resolve()==own_root and stat.S_ISDIR(own_root.lstat().st_mode),'owned temporary directory')
  fd=os.open(own_root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
  try:inventory(fd,own_root.name,0)
  finally:os.close(fd)
 # Only now sort a bounded inventory. No unbounded rglob/list materialization.
 rows.sort(key=lambda row:row['path']);save('TEMPORARY_TARGET_MANIFEST.json',rows)
 identity=file_pin(OUT/'TEMPORARY_TARGET_MANIFEST.json',8*1024**2)
 # Only this event's newly created target and tmp. Old retired paths, source,
 # registry cache, logs, inputs and retained binary are outside deletion roots.
 for own_root in (TARGET,OUT/'tmp'):
  shutil.rmtree(own_root);need(not os.path.lexists(own_root),'temporary directory remains')
 receipt={'paths':[str(TARGET),str(OUT/'tmp')],'files':len(rows),'directories':directories,'bytes':total,'manifest':identity,'removed':True,'old_retired_target_untouched':True}
 save('TEMPORARY_TARGET_RETIREMENT.json',receipt)
 return receipt

def small_bytes(path,cap):
 path=Path(path);need(path.resolve()==path,'input metadata symlink')
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  first=os.fstat(fd);need(stat.S_ISREG(first.st_mode) and first.st_nlink==1 and first.st_size<=cap,'input metadata extent')
  with os.fdopen(fd,'rb',closefd=False) as f:body=f.read(cap+1)
  last=os.fstat(fd);need((first.st_dev,first.st_ino,first.st_size,first.st_mtime_ns,first.st_ctime_ns)==(last.st_dev,last.st_ino,last.st_size,last.st_mtime_ns,last.st_ctime_ns),'metadata changed')
  need(len(body)==first.st_size and len(body)<=cap,'metadata read cap');return body
 finally:os.close(fd)
def kernel_bytes(path,cap=65536):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  with os.fdopen(fd,'rb',closefd=False) as f:body=f.read(cap+1)
  need(len(body)<=cap,'bounded kernel metadata read');return body
 finally:os.close(fd)
def pinned_bytes(row,cap):
 b=small_bytes(row['path'],cap);need({'bytes':len(b),'sha256':sha(b)}=={k:row[k] for k in ('bytes','sha256')},'pinned metadata identity');return b
def json_pin(row,cap):return json.loads(pinned_bytes(row,cap))
def no_ancestor_configs():
 rows=[]
 for parent in (SOURCE,INPUTS,Path('/home/qian'),Path('/home'),Path('/')):
  for name in ('config','config.toml'):
   p=parent/'.cargo'/name;need(not os.path.lexists(p),'unreviewed ancestor Cargo config');rows.append({'path':str(p),'exists':False,'body_bytes_read':0})
 return rows
def exact_names(root,file_cap,dir_cap,byte_cap):
 need(root.resolve()==root,'inventory root symlink');names=set();dirs=1;total=0
 def visit(fd,prefix,depth):
  nonlocal dirs,total
  need(depth<=32,'input inventory depth')
  with os.scandir(fd) as entries:
   for entry in entries:
    name=prefix+entry.name;need(len(name.encode())<=4096,'input inventory path bound')
    s=entry.stat(follow_symlinks=False)
    if stat.S_ISDIR(s.st_mode):
     dirs+=1;need(dirs<=dir_cap and depth<32,'input inventory directory cap')
     child=os.open(entry.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
     try:visit(child,name+'/',depth+1)
     finally:os.close(child)
    else:
     need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and len(names)<file_cap,'input inventory regular/count')
     total+=s.st_size;need(total<=byte_cap,'input inventory byte cap');names.add(name)
 fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:visit(fd,'',0)
 finally:os.close(fd)
 return names,dirs,total
def input_snapshot(p):
 expected_paths={'source_manifest':INPUTS/'SOURCE_MANIFEST.original.json','vendor_manifest':INPUT_META/'COMPLETE_VENDOR_FILE_MANIFEST.json','vendor_packages':INPUT_META/'VENDOR_PACKAGE_MANIFEST.json','preparation_result':INPUT_META/'RESULT.json','cargo_config':CARGO_HOME/'config.toml','input_protocol':INPUT_PREP/'PROTOCOL.json','input_driver':INPUT_PREP/'prepare_continuation.py','input_status':INPUT_PREP/'STATUS_RAW.json','input_stream':INPUT_PREP/'STREAM_RAW.json','original_failed_input_result':INPUTS/'RESULT.json'}
 for key,path in expected_paths.items():need(p[key]['path']==str(path),'fixed input path '+key)
 prep=json_pin(p['preparation_result'],65536);protocol=json_pin(p['input_protocol'],65536)
 need(protocol['status']=='FROZEN' and protocol['input_continuation_authorized'] is True and protocol['build_authorized'] is False,'completed preparation protocol')
 need(prep['completed'] is True and prep['protocol_sha256']==p['input_protocol']['sha256'] and prep['counts']['cargo_calls']==0 and prep['counts']['network_attempts']==0,'preparation outcome binding')
 need(prep['counts']['final_vendor_files_verified']==14517 and prep['counts']['final_vendor_bytes_verified']==385885422,'preparation exact final extent')
 need(p['input_driver']['sha256']==protocol['driver_sha256'],'preparation driver link');pinned_bytes(p['input_driver'],65536)
 status_call=json_pin(p['input_status'],65536);status=json.loads(next(x['text'] for x in status_call['content'] if x['type']=='text'))
 need(status['job_id']=='1a29d02e1a6-d253-9189' and status['exit_code']==0 and status['output_durable'] is True and status['terminal_publication_confirmed'] is True,'completed preparation durable status')
 stream_call=json_pin(p['input_stream'],65536);stream=json.loads(next(x['text'] for x in stream_call['content'] if x['type']=='text'))
 terminal=json.loads(stream['stdout']['text']);need(terminal['completed'] is True and terminal['post_tree_fsync'] is True and terminal['result']=={k:p['preparation_result'][k] for k in ('bytes','sha256')},'completed preparation terminal/result binding')
 need(terminal['cpu_seconds']<60 and terminal['wall_seconds']<290,'preparation terminal resource gate')
 old=json_pin(p['original_failed_input_result'],65536);need(old['completed'] is False and old['counts']['cargo_calls']==0,'original input failure remains failed')
 manifest=json_pin(p['source_manifest'],1024**2);need(manifest['source_commit']==COMMIT and manifest['source_tree']==TREE,'fixed source origin')
 source_rows=manifest['selected_files'];need(len(source_rows)==1137 and len({x['path'] for x in source_rows})==1137,'source rows')
 source_bytes=0
 for row in source_rows:
  path=Path(row['path']);need(not path.is_absolute() and '..' not in path.parts and (SOURCE/path).resolve()==SOURCE/path,'source path')
  identity=file_pin(SOURCE/path,8*1024**2);need(identity=={k:row[k] for k in ('bytes','sha256')},'source exact bytes')
  need(stat.S_IMODE((SOURCE/path).stat().st_mode)==(0o700 if row['mode']=='100755' else 0o600),'source copied mode');source_bytes+=identity['bytes']
 names,source_dirs,source_inventory_bytes=exact_names(SOURCE,4096,12000,40*1024**2)
 need(names=={x['path'] for x in source_rows} and source_bytes==source_inventory_bytes==27382626,'source full filename/extent')
 vendors=json_pin(p['vendor_manifest'],8*1024**2);need(len(vendors)==14517 and len({x['path'] for x in vendors})==14517,'vendor manifest count')
 vendor_bytes=0
 for row in vendors:
  path=Path(row['path']);need(not path.is_absolute() and '..' not in path.parts and (VENDOR/path).resolve()==VENDOR/path,'vendor path')
  identity=file_pin(VENDOR/path,32*1024**2);need(identity=={k:row[k] for k in ('bytes','sha256')},'vendor exact bytes')
  need(stat.S_IMODE((VENDOR/path).stat().st_mode)==row['mode'],'vendor copied mode');vendor_bytes+=identity['bytes']
 names,vendor_dirs,vendor_inventory_bytes=exact_names(VENDOR,30360,12000,520*1024**2)
 need(names=={x['path'] for x in vendors} and vendor_bytes==vendor_inventory_bytes==385885422,'vendor full filename/extent')
 packages=json_pin(p['vendor_packages'],1024**2);need(len(packages)==360 and len({x['package'] for x in packages})==360,'complete vendor package list')
 for row in packages:
  cp=VENDOR/row['package']/'.cargo-checksum.json';need(file_pin(cp,4*1024**2)==row['checksum_file'],'package checksum manifest')
 config=pinned_bytes(p['cargo_config'],65536)
 expected=('[net]\noffline = true\n[source.crates-io]\nreplace-with = "wsp-pinned"\n[source.wsp-pinned]\ndirectory = "'+str(VENDOR)+'"\n').encode()
 need(config==expected and p['cargo_config']['sha256']==prep['cargo_config']['sha256'],'exact isolated offline Cargo config')
 need(p['vendor_manifest']['sha256']==prep['complete_vendor_manifest']['sha256'] and p['vendor_packages']['sha256']==prep['vendor_packages']['sha256'],'result/manifest links')
 need(file_pin(SOURCE/'Cargo.lock',1024**2)==p['cargo_lock'],'fixed Cargo.lock')
 return {'source_files':len(source_rows),'source_bytes':source_bytes,'source_directories':source_dirs,'vendor_files':len(vendors),'vendor_bytes':vendor_bytes,'vendor_directories':vendor_dirs,'packages':len(packages),'source_manifest_sha256':p['source_manifest']['sha256'],'vendor_manifest_sha256':p['vendor_manifest']['sha256'],'cargo_config_sha256':p['cargo_config']['sha256'],'ancestor_configs':no_ancestor_configs()}
def disk_and_memory_admission():
 mem={row.split(':',1)[0]:row.split(':',1)[1].strip() for row in kernel_bytes('/proc/meminfo').decode().splitlines() if ':' in row}
 available=int(mem['MemAvailable'].split()[0])*1024;need(available>=4608*1024**2,'current available RAM below frozen floor')
 disk=shutil.disk_usage(PREP);need(disk.free>=3584*1024**2,'post-input free disk below build floor')
 return {'MemAvailable_bytes':available,'disk_free_bytes':disk.free,'actual_free_memory_is_observation_not_reservation':True}
def signal_failure(signum,frame):raise RuntimeError('owned build interrupted by signal '+str(signum))

def main():
 start=time.monotonic();need(len(sys.argv)==3 and sys.argv[2]=='--reviewed-once','reviewed one-build invocation')
 raw=small_bytes(PREP/'PROTOCOL.json',65536);need(sha(raw)==sys.argv[1],'build protocol pin');p=json.loads(raw)
 need(p['schema']=='wsp.x230-fixed-runtime-build.v2' and p['status']=='FROZEN_FOR_ONE_REVIEWED_BUILD' and p['execution_authorized'] is True and p['cleanup_authorized'] is True,'build and cleanup authorization')
 need(p['resources']==RESOURCE_CONTRACT and p['source_commit']==COMMIT and p['source_tree']==TREE,'literal resource/source contract')
 need(file_pin(Path(__file__),65536)==p['driver'],'build driver identity')
 resource.setrlimit(resource.RLIMIT_CPU,(30,1200));resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,12*1024**3))
 resource.setrlimit(resource.RLIMIT_FSIZE,(512*1024**2,)*2);resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_NOFILE,(1024,1024))
 os.sched_setaffinity(0,{min(os.sched_getaffinity(0))});need(os.geteuid()==1000 and os.getpriority(os.PRIO_PROCESS,0)>=15,'fixed operator profile')
 OUT.mkdir(mode=0o700);TARGET.mkdir(mode=0o700);(OUT/'tmp').mkdir(mode=0o700)
 save('EXECUTION_CLAIM.json',{'protocol_sha256':sys.argv[1],'source_axis':'reconstructed reviewed source; not the lost 42b7 driver'})
 for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGXCPU):signal.signal(sig,signal_failure)
 child=None;before=None;used=None
 result={'schema':'hepta.wsp.x230-fixed-runtime-build.v2','complete':False,'source_commit':COMMIT,'source_tree':TREE,'protocol_sha256':sys.argv[1],'model_calls':0,'hia_native_calls':0,'MCP_calls':0,'live_installation':False,'new_compilation_profile':True,'historical_binary_identity_not_claimed':True,'fresh_target_no_completed_build_cache_reuse':True}
 try:
  used,limits=cgroup_accounting();result['actual_cgroup_limits']=limits
  result['initial_resource_observation']=disk_and_memory_admission()
  for name in ('cargo','rustc'):need(file_pin(TC/name,64*1024**2)==p['toolchain'][name],'Rust toolchain identity')
  for row in p['external_tool_pins']:need(file_pin(Path(row['path']),8*1024**2)=={k:row[k] for k in ('bytes','sha256')},'system tool identity')
  for link,target in p['tool_aliases'].items():need(str(Path(link).resolve())==target,'system alias identity')
  before=input_snapshot(p);save('INPUTS_BEFORE.json',before)
  env={'PATH':str(TC)+':/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8','CARGO_HOME':str(CARGO_HOME),'CARGO_TARGET_DIR':str(TARGET),'CARGO_BUILD_JOBS':'1','CARGO_INCREMENTAL':'0','CARGO_NET_OFFLINE':'true','TMPDIR':str(OUT/'tmp'),'RUSTC':str(TC/'rustc'),'HEPTA_HIA_BUILD_CONTRACT_PROFILE':'default','CARGO_PROFILE_RELEASE_OPT_LEVEL':'0','CARGO_PROFILE_RELEASE_LTO':'false','CARGO_PROFILE_RELEASE_CODEGEN_UNITS':'1','CARGO_PROFILE_RELEASE_DEBUG':'0','CARGO_PROFILE_RELEASE_STRIP':'symbols','CC':'/usr/bin/x86_64-linux-gnu-gcc-13','AR':'/usr/bin/x86_64-linux-gnu-ar','CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER':'/usr/bin/x86_64-linux-gnu-gcc-13'}
  command=[str(TC/'cargo'),'build','--locked','--offline','--all-features','--release','--bin','hepta-runtime']
  result.update(command=command,build_environment=env);so_path=OUT/'BUILD.stdout';se_path=OUT/'BUILD.stderr'
  with so_path.open('xb') as so,se_path.open('xb') as se:
   child=subprocess.Popen(command,cwd=SOURCE,env=env,stdout=so,stderr=se,preexec_fn=child_limits,start_new_session=True)
   resource.setrlimit(resource.RLIMIT_CPU,(30,32))
   next_disk=0.;max_disk=0;samples=[]
   while child.poll() is None:
    now=time.monotonic();cpu=used()/1e6
    if now>=next_disk:
     disk=observed_target_bytes();max_disk=max(max_disk,disk);next_disk=now+5
     free=shutil.disk_usage(OUT).free;samples.append({'wall_s':now-start,'cgroup_CPU_s':cpu,'target_tmp_bytes':disk,'disk_free_bytes':free})
     need(disk<=2304*1024**2 and free>=1024**3,'periodic target/free disk acceptance')
    need(cpu<1130,'cgroup early CPU stop');need(now-start<1380,'early wall stop')
    need(so_path.stat().st_size+se_path.stat().st_size<=4*1024**2,'periodic combined log gate');time.sleep(.1)
   result.update(build_exit_code=child.returncode,resource_samples=samples,target_tmp_peak_observed_bytes=max_disk)
   so.flush();se.flush();os.fsync(so.fileno());os.fsync(se.fileno())
  need(child.returncode==0,'locked offline build failed')
  result['completed_build_group_observation']=original_build_group_observation(child)
  need(result['completed_build_group_observation']['safe_to_attempt_cleanup'],
       'completed Cargo still has live or unknown descendants; no binary publication')
  need(observed_target_bytes()<=2304*1024**2 and shutil.disk_usage(OUT).free>=1024**3,'terminal target/free disk acceptance')
  need(so_path.stat().st_size+se_path.stat().st_size<=4*1024**2,'terminal combined log gate')
  binary=TARGET/'release/hepta-runtime';identity=file_pin(binary,128*1024**2,require_single_link=False);result['cargo_output_link_count']=binary.stat().st_nlink
  retained=OUT/'retained';retained.mkdir(mode=0o700)
  copied=0
  with binary.open('rb') as src,(retained/'hepta-runtime').open('xb') as dst:
   while True:
    block=src.read(1024**2)
    if not block:break
    need(copied+len(block)<=identity['bytes'],'retained binary prewrite extent');copied+=len(block)
    dst.write(block)
   need(copied==identity['bytes'],'retained binary exact copy length')
   dst.flush();os.fsync(dst.fileno())
  os.chmod(retained/'hepta-runtime',0o700);need(file_pin(retained/'hepta-runtime',128*1024**2)==identity,'single-link retained binary readback')
  fd=os.open(retained,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
  result['binary']={'executable':str(retained/'hepta-runtime'),**identity}
  after=input_snapshot(p);save('INPUTS_AFTER.json',after);need(after==before,'source/vendor/config changed during build')
  result.update(complete=True,all_fixed_inputs_unchanged=True,binary_executions=0)
 except BaseException as ex:result['failure']={'type':type(ex).__name__,'message':str(ex),'traceback':traceback.format_exc()}
 finally:
  try:
   stop(child);observation=original_build_group_observation(child);result['original_build_group_observation']=observation
   save('ORIGINAL_BUILD_GROUP_BEFORE_CLEANUP.json',observation)
   need(observation['safe_to_attempt_cleanup'],'owned descendants live/unknown; do not remove temporary output')
   result['temporary_target_retirement']=retire_own_temporary_target()
   if result.get('binary'):need(file_pin(Path(result['binary']['executable']),128*1024**2)=={k:result['binary'][k] for k in ('bytes','sha256')},'retained binary after cleanup')
  except BaseException as ex:result['complete']=False;result['cleanup_failure']={'type':type(ex).__name__,'message':str(ex)}
  a=resource.getrusage(resource.RUSAGE_SELF);b=resource.getrusage(resource.RUSAGE_CHILDREN)
  result.update(wall_seconds=time.monotonic()-start,self_CPU_seconds=a.ru_utime+a.ru_stime,waited_children_CPU_seconds=b.ru_utime+b.ru_stime,self_peak_RSS_KiB=a.ru_maxrss,waited_children_peak_RSS_KiB=b.ru_maxrss,waited_children_peak_RSS_scope='cumulative child peak, not an independent phase measurement',file_read_accounting=dict(FILE_READS))
  result['cgroup_CPU_seconds']=None if used is None else used()/1e6
  result['terminal_resource_pass']=bool(used is not None and result['wall_seconds']<1480 and result['cgroup_CPU_seconds']<=1200)
  save('RESULT.json',result)
  for directory in (OUT,OUT.parent):
   fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
  terminal={'schema':'hepta.wsp.x230-runtime-build-terminal.v2','post_result_and_directory_fsync':True,'wall_seconds':time.monotonic()-start,'cgroup_CPU_seconds':None if used is None else used()/1e6,'build_completed':result['complete'],'result':file_pin(OUT/'RESULT.json',8*1024**2),'retained_binary':result.get('binary'),'metadata_bytes_reserved':METADATA_RESERVED}
  terminal['resource_pass']=bool(used is not None and terminal['wall_seconds']<1480 and terminal['cgroup_CPU_seconds']<=1200)
  terminal['qualified']=bool(result['complete'] and result['terminal_resource_pass'] and terminal['resource_pass'])
  print(json.dumps(terminal,sort_keys=True),flush=True)
  post_flush_pass=bool(used is not None and time.monotonic()-start<1480 and used()/1e6<=1200)
 return 0 if terminal['qualified'] and post_flush_pass else 1
if __name__=='__main__':sys.exit(main())
