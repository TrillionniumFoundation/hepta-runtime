import hashlib,json,os,platform,stat,struct,sys,time,traceback
from pathlib import Path
def require(x,m):
 if not x:raise ValueError(m)

def wire(x):return(json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()

def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}

def stamp(s):return(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def read(p,limit=32<<20,tool=False):
 p=Path(p);require(p.is_absolute()and p.resolve(strict=True)==p,"canonical file")
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  s=os.fstat(fd);require(stat.S_ISREG(s.st_mode)and (s.st_nlink>=1 if tool else s.st_nlink==1)and not s.st_mode&0o022 and 0<=s.st_size<=limit,"bounded ordinary file: "+str(p));parts=[];left=s.st_size
  while left:
   b=os.read(fd,min(left,1<<20));require(b,"short read");parts.append(b);left-=len(b)
  require(not os.read(fd,1)and stamp(s)==stamp(os.fstat(fd))==stamp(p.lstat()),"file changed");return b"".join(parts),stamp(s)
 finally:os.close(fd)

def create(p,b):
 p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 with p.open("xb")as f:require(f.write(b)==len(b),"short write");f.flush();os.fsync(f.fileno())
 require(read(p)[0]==b,"create readback");return {"path":str(p),**pin(b)}

def inventory(root,skip_git=False):
 require(root.is_absolute()and root.resolve(strict=True)==root,"canonical root");names=set()
 def fail(e):raise e
 for d,dirs,files in os.walk(root,followlinks=False,onerror=fail):
  base=Path(d)
  for n in list(dirs):
   require(stat.S_ISDIR((base/n).lstat().st_mode),"directory symlink")
   if skip_git and base==root and n==".git":dirs.remove(n)
  for n in files:
   p=base/n;require(stat.S_ISREG(p.lstat().st_mode),"nonordinary member");names.add(p.relative_to(root).as_posix())
 return names

def fence(root,expected,source=False):
 require(inventory(root,source)==set(expected),"complete file set: "+str(root));physical={}
 for n,r in sorted(expected.items()):
  raw,s=read(root/n);require(pin(raw)=={"bytes":r["bytes"],"sha256":r["sha256"]},"exact file bytes: "+n)
  if source:require(("100755"if s[2]&0o111 else"100644")==r["mode"]and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==r["blob"],"source mode or blob: "+n)
  physical[n]=s
 return physical

ROOT=Path('/Users/qianqi/hia-runtime6f5b66-b0a7-mac-a79e-r1')
OUT=ROOT/'mac-product-build-r1'
RUNTIME=ROOT/'Runtime'
CORE=Path('/Users/qianqi/hia-core-b0a7-clean-mac-a79e-r1/Core')
TOOLCHAIN=Path('/Users/qianqi/.rustup/toolchains/1.95.0-aarch64-apple-darwin')
IDENTITIES={'runtime':{'commit':'6f5b66fe63ad880f38fa66ff71e668d1c72bef9b','tree':'09d55b18b602f98695144233efe35b9dfcebd6ab'},'core':{'commit':'b0a7ad3ff2c01f1f68e4b03461c470bca355343b','tree':'faeef7be357e82266abcccf92058d463ad46eb5e'}}
ROWS={'runtime':(RUNTIME,ROOT/'source-reconstruction-r1/RUNTIME_SOURCE_ROWS.json',3117775,'f7374cbb9a61395dc33a2c9f367547b3f7410d87632cdfd0388eee171835928a'),'core':(CORE,CORE.parent/'SOURCE_AFTER.json',1179363,'5b1e8119de6f66029c0a31cc867ac06cf2e6060dd7832359e3ee7cf4054e995d')}
TOOL_PINS={'cargo':(31232696,'c512bff73c86143b557463f021d0c3d5b0490d97d65040ba59ea2b3427784758'),'rustc':(412504,'b829b733131d4e1673eeebd1f34d06ae1e9ff4977b051313cf42e2a9e79ecf1c'),'rustdoc':(11710264,'59bc6a1caf617032284a2edc2aa03916396e70589c435a8b51e3957887f90ce5')}
ENVIRONMENT={'PATH':str(TOOLCHAIN/'bin')+':/opt/homebrew/bin:/usr/bin:/bin','RUSTC':str(TOOLCHAIN/'bin/rustc'),'RUSTDOC':str(TOOLCHAIN/'bin/rustdoc'),'CARGO_TARGET_DIR':str(OUT/'target'),'CARGO_BUILD_JOBS':'2','CARGO_INCREMENTAL':'0','CARGO_TERM_COLOR':'never','RUSTUP_AUTO_INSTALL':'0','HEPTA_HIA_BUILD_CONTRACT_PROFILE':'default','HEPTA_HIA_PENDING_VIEW_PROFILE':'reference','PYTHONDONTWRITEBYTECODE':'1','LANG':'C','LC_ALL':'C','TMPDIR':str(OUT/'tmp'),'GIT_CONFIG_GLOBAL':'/dev/null','GIT_CONFIG_NOSYSTEM':'1','GIT_NO_REPLACE_OBJECTS':'1','GIT_NO_LAZY_FETCH':'1','GIT_OPTIONAL_LOCKS':'0'}

def main():
 os.umask(0o077);require(sys.flags.isolated and sys.dont_write_bytecode,'isolated interpreter required')
 require(platform.system()=='Darwin' and platform.machine()=='arm64','actual ARM64 Mac required')
 require(all(os.environ.get(k)==v for k,v in ENVIRONMENT.items()),'explicit build environment differs')
 OUT.mkdir(mode=0o700,exist_ok=False);(OUT/'tmp').mkdir(mode=0o700)
 started=time.monotonic();primary=None;states={};tools={}
 report={'schema':'hepta.audit.runtime6f5b66-macos-product-build.v1','status':'STARTED','phase':'source-admission','source_pair':IDENTITIES,'environment':ENVIRONMENT,'build_budget_seconds':1800,'cargo_jobs':2,'commands':[],'evidence_errors':[],'mac_runtime_built':False,'mac_cli_executed':False,'jobctl_argument_refusal_checked':False,'mac_mcp_qualified':False,'mac_installed_or_recovered':False,'whole_release_qualified':False,'native_worker_release_qualified':False,'prior_qualification_inherited':False}
 def save_report():
  raw=wire(report);path=OUT/'REPORT.json';temp=OUT/'REPORT.next.json'
  create(temp,raw);os.replace(temp,path)
 def command(label,argv,timeout,expected_returncode=0):
  before=time.monotonic();record={'label':label,'argv':argv,'cwd':str(RUNTIME),'timeout_seconds':timeout,'expected_returncode':expected_returncode}
  report['commands'].append(record);save_report()
  try:
   result=run_bounded(argv,cwd=RUNTIME,timeout=timeout,stdout_limit=32000000,stderr_limit=32000000)
   require(type(result.raw_stdout)is bytes and type(result.raw_stderr)is bytes,'complete original capture bytes required')
   record.update(status='COMPLETED',returncode=result.returncode,elapsed_seconds=time.monotonic()-before,stdout=create(OUT/(label+'.stdout'),result.raw_stdout),stderr=create(OUT/(label+'.stderr'),result.raw_stderr))
   require(type(result.returncode)is int and result.returncode==expected_returncode,'command failed: '+label)
   return result.raw_stdout
  except BaseException as error:
   record.update(status='FAIL',error={'type':type(error).__name__,'message':str(error)},elapsed_seconds=time.monotonic()-before)
   capture=getattr(error,'capture',None)
   if capture is not None:
    record.update(returncode=capture.returncode,stdout_total_bytes=capture.stdout_total_bytes,stderr_total_bytes=capture.stderr_total_bytes,capture_error=getattr(error,'capture_error',None))
    for name in ('stdout','stderr'):
     record[name]=create(OUT/(label+'.'+name),getattr(capture,name))
   raise
  finally:save_report()
 try:
  report['driver']=create(OUT/'DRIVER.py',sys.orig_argv[-1].encode())
  report['platform']={'system':platform.system(),'machine':platform.machine(),'python':sys.version}
  for label,(path,rpath,size,sha)in ROWS.items():
   raw,identity=read(rpath);require(pin(raw)=={'bytes':size,'sha256':sha},'independent source rows differ')
   rows=json.loads(raw);physical=fence(path,rows,True);states[label]=(path,rows,physical,rpath,raw,identity)
   report[label+'_source_before']=create(OUT/(label.upper()+'_SOURCE_BEFORE.json'),wire(physical))
  for name,(size,sha)in TOOL_PINS.items():
   path=TOOLCHAIN/'bin'/name;raw,identity=read(path,tool=True);require(pin(raw)=={'bytes':size,'sha256':sha},'selected toolchain bytes differ')
   tools[name]=(path,pin(raw),identity)
  report['toolchain_before']={n:{'path':str(p),**v,'identity':s}for n,(p,v,s)in tools.items()}
  capture_path=CORE/'hepta/clang_capture.py';raw,_=read(capture_path)
  require(hashlib.sha256(raw).hexdigest()=='9e57d955ec8456ebee4b78148c8542faaf3142f9521b17e171749ca7349733a7','original bounded capture differs')
  require(not any(n=='hepta' or n.startswith('hepta.') for n in sys.modules),'no ambient Core imports')
  sys.path.insert(0,str(CORE));from hepta.clang_capture import run_bounded
  for label,(path,*_)in ROWS.items():
   head=command(label+'-git-identity',['/usr/bin/git','--no-replace-objects','-C',str(path),'rev-parse','HEAD','HEAD^{tree}'],15).decode().splitlines()
   require(head==[IDENTITIES[label]['commit'],IDENTITIES[label]['tree']],'actual Git identity differs')
  report['phase']='cargo-build';save_report()
  command('cargo-build',[str(TOOLCHAIN/'bin/cargo'),'build','--locked','--release','--bins','--all-features'],1800)
  report['binaries']={}
  for name in ('hepta-runtime','hepta-runtime-jobctl'):
   path=OUT/'target/release'/name;raw,identity=read(path,128<<20,tool=True)
   require(len(raw)>=32 and struct.unpack('<III',raw[:12])[:2]==(0xfeedfacf,0x0100000c),'actual ARM64 Mach-O required')
   require(stat.S_IMODE(path.stat().st_mode)&0o111,'executable product required')
   report['binaries'][name]={'path':str(path),**pin(raw),'identity':identity}
  report['mac_runtime_built']=True;report['phase']='cli-smoke';save_report()
  out=command('hepta-runtime-help',[report['binaries']['hepta-runtime']['path'],'--help'],20)
  require(out and len(out)<65536,'bounded real Runtime CLI help required')
  guard_out=command('jobctl-argument-refusal',[report['binaries']['hepta-runtime-jobctl']['path'],'--help'],20,1)
  guard_raw,_=read(OUT/'jobctl-argument-refusal.stderr')
  require(guard_out==b'' and guard_raw==b'jobctl: control requires exact no-argument sudo capability\n','exact original jobctl argument refusal required')
  report['jobctl_argument_refusal_checked']=True
  report['mac_cli_executed']=True
  try:remaining=os.waitpid(-1,os.WNOHANG)
  except ChildProcessError:report['direct_child_namespace_echild']=True
  else:raise ValueError('unexpected direct child after build: '+repr(remaining))
  report.update(status='PASS',phase='completed')
 except BaseException as error:
  primary=error;report.update(status='FAIL',error={'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()})
 finally:
  for label,(path,rows,before,rpath,raw,identity)in states.items():
   try:
    after=fence(path,rows,True);require(before==after and read(rpath)==(raw,identity),'source/rows changed')
    head=command(label+'-git-identity-after',['/usr/bin/git','--no-replace-objects','-C',str(path),'rev-parse','HEAD','HEAD^{tree}'],15).decode().splitlines()
    require(head==[IDENTITIES[label]['commit'],IDENTITIES[label]['tree']],'actual Git identity changed after build')
    report[label+'_source_after']=create(OUT/(label.upper()+'_SOURCE_AFTER.json'),wire(after));report[label+'_source_unchanged']=True
   except BaseException as error:
    report['status']='FAIL';report['evidence_errors'].append(label+': '+repr(error))
  try:
   for name,(path,expected,identity)in tools.items():
    raw,after=read(path,tool=True);require(pin(raw)==expected and after==identity,'selected toolchain changed')
   report['toolchain_unchanged']=True
   for row in report.get('binaries',{}).values():
    raw,after=read(Path(row['path']),128<<20,tool=True);require(pin(raw)=={k:row[k]for k in('bytes','sha256')}and after==row['identity'],'built binary changed during CLI')
  except BaseException as error:
   report['status']='FAIL';report['evidence_errors'].append('tools/products: '+repr(error))
  report['elapsed_seconds']=time.monotonic()-started;save_report()
 print(json.dumps({'status':report['status'],'report':str(OUT/'REPORT.json'),**pin((OUT/'REPORT.json').read_bytes())},sort_keys=True))
 return 0 if report['status']=='PASS'else 1

raise SystemExit(main())
