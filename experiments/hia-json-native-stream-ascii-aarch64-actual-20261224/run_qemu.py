"""Actual capped ARM64 guest test, exact generated module ELF, no physical claim."""
from pathlib import Path
import hashlib,json,os,resource,selectors,shutil,subprocess,sys
QEMU,EXE,FIXTURE,LINK,OUT=map(Path,sys.argv[1:6])
QEMU=QEMU.resolve();EXE=EXE.resolve();FIXTURE=FIXTURE.resolve()
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(QEMU)=='73cc2584f119f9e74c85c0a8549dbb6fd104ae3897a06a7500797f9e5b4d0943'
assert sha(FIXTURE)=='c96a650c97437a907ccd488081a57678c56c1a1c2d2727d265dc5d9c8620a776'
link=json.loads(LINK.read_bytes());assert sha(EXE)==link['linked_executable_sha256']
assert shutil.disk_usage(OUT.parent).free>=int(3.5*(1<<30))
caps=[(resource.RLIMIT_CPU,10,'Max cpu time'),(resource.RLIMIT_AS,256<<20,'Max address space'),
      (resource.RLIMIT_STACK,8<<20,'Max stack size'),(resource.RLIMIT_FSIZE,16<<20,'Max file size'),
      (resource.RLIMIT_NOFILE,32,'Max open files'),(resource.RLIMIT_CORE,0,'Max core file size')]
def setup():
 for k,n,_ in caps:resource.setrlimit(k,(n,n))
def check_host(pid):
 lines=Path(f'/proc/{pid}/limits').read_text().splitlines();result={}
 for _,n,name in caps:
  row=next(x for x in lines if x.startswith(name));tail=row[len(name):].split()
  assert tail[0]==tail[1]==str(n),(name,tail)
  result[name]=[int(tail[0]),int(tail[1])]
 return result
cmd=[str(QEMU),'-cpu','max',str(EXE),str(FIXTURE),str(link['linked_text_file_offset']),str(link['text_bytes']),str(link['tree_symbol_offset'])]
env={k:v for k,v in os.environ.items() if not k.startswith(('QEMU_','LD_'))}
p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,preexec_fn=setup)
try:
 selector=selectors.DefaultSelector();selector.register(p.stdout,selectors.EVENT_READ)
 assert selector.select(20),'guest readiness timeout'
 ready=p.stdout.readline();assert ready==b'READY exact guest caps\n',ready
 actual_caps=check_host(p.pid)
 stdout,stderr=p.communicate(b'Y',timeout=20)
 assert p.returncode==0 and not stderr,(p.returncode,stdout,stderr)
 expected=b'PASS rows=3358 native_calls=3358 refusals=30 early_no_write=3 full_loaded_text_equal=1\n'
 assert stdout==expected,stdout
finally:
 if p.poll() is None:p.kill();p.wait(timeout=5)
assert sha(EXE)==link['linked_executable_sha256']
report={'schema':'hepta.runtime.audit.json-raw-stream-ascii-context-aarch64-qemu.v1','qemu_sha256':sha(QEMU),'linked_sha256':sha(EXE),
 'actual_fixture_sha256':sha(FIXTURE),'actual_host_caps':actual_caps,'guest_original_caps_verified_before_calls':True,
 'actual_stdout':(ready+stdout).decode(),'actual_stderr_bytes':len(stderr),'actual_exit':p.returncode,
 'actual_rows':3358,'actual_native_calls':3358,'actual_refusals':30,'actual_early_no_write':3,'full_loaded_text_equal_before_after':True,
 'host_isa':'x86_64','guest_isa':'AArch64','actual_emulated_execution':True,'physical_execution':False,
 'installed_runtime_route':False,'production_activated':False,'static_link_observation':link}
OUT.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
