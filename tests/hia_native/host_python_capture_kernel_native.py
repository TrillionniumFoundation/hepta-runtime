#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual fixed-PATH-helper fork domain against unchanged subprocess.run.
Absolute-path posix_spawn fault observations remain separate qualification evidence.
"""
from pathlib import Path
import argparse,ctypes,fcntl,gzip,hashlib,importlib.util,json,os,resource,struct,subprocess,sys,time,types
PACK=lambda v:struct.pack("<"+"Q"*len(v),*v)
def driver(r):
 p=r/"tests/hia_native/host_observation_command_driver.py";raw=p.read_bytes();assert hashlib.sha256(raw).hexdigest()=="8634f0f8ad78aaa69018d9d7a15d0292a8b4932d8cff2a5456f908f97466e719"
 source=raw.decode().replace('getattr(self.lib,"host_observation_command_"+name)','getattr(self.lib,"host_python_capture_"+name)').replace('words[0]==WORD("HOBCRS01")','words[0]==WORD("HOPCRS01")').replace('words[11:]==(0,)*5','words[11]==WORD("HPCERR01") and words[15]==0')
 m=types.ModuleType("physical_kernel_capture_driver");m.__file__=str(p);exec(compile(source,str(p),"exec"),m.__dict__);base=m.Command
 class Command(base):
  @staticmethod
  def request(argv,env,timeout_ns,stdin=None):
   b=bytearray(base.request(argv,env,timeout_ns,stdin));struct.pack_into("<Q",b,0,m.WORD("HOPCRQ01"));struct.pack_into("<d",b,64,timeout_ns/1e9);return bytes(b)
 return Command
def fd_snapshot():
 rows=[]
 for fd in range(4096):
  try:s=os.fstat(fd);flags=fcntl.fcntl(fd,fcntl.F_GETFD)
  except OSError as e:assert e.errno==9;continue
  rows.append([fd,s.st_dev,s.st_ino,s.st_mode,flags])
 return rows
def worker(a):
 a.output.mkdir(parents=True,exist_ok=False)
 archive=gzip.open(a.output/"complete-physical-buffers.bin.gz","xb",compresslevel=1)
 receipt=(a.output/"report.json").open("x");records=(a.output/"complete-original-and-native.jsonl").open("x")
 Command=driver(a.runtime);c=Command(a.runtime,a.manifest,a.manifest_sha256,a.children,a.library,a.library_sha256)
 filt=ctypes.CDLL(str(a.filter_library));filt.capture_test_filter.argtypes=[ctypes.c_int];filt.capture_test_filter.restype=ctypes.c_int
 old_limit=resource.getrlimit(resource.RLIMIT_NOFILE);target=4095 if old_limit[0]==resource.RLIM_INFINITY else min(4095,old_limit[0]-1);assert target>256,("insufficient original FD domain",old_limit)
 base=os.open(a.fixture,os.O_RDONLY);high=fcntl.fcntl(base,fcntl.F_DUPFD_CLOEXEC,target);assert high==target;os.close(base);os.set_inheritable(high,True)
 resource.setrlimit(resource.RLIMIT_NOFILE,(64,old_limit[1]))
 stable=fd_snapshot();assert all(x[0]<64 or x[0]==high for x in stable);assert filt.capture_test_filter(a.worker)==0
 count=0;digest=hashlib.sha256();started=time.monotonic()
 def check(name,argv,cache=0,stdin=None,timeout=1.,closed_stdin=False):
  nonlocal count
  original_args=[os.fsdecode(x)for x in argv];env={b"PATH":os.fsencode(a.fixture.parent)+b":/usr/bin:/bin",b"LC_ALL":b"C"}
  wire=bytearray(c.request(argv,env,round(timeout*1e9),stdin));struct.pack_into("<Q",wire,72,cache);wire=bytes(wire);saved=None
  if closed_stdin:saved=os.dup(0);os.close(0)
  try:
   before=time.monotonic();got=c.run(wire);elapsed=time.monotonic()-before
   try:
    old=subprocess.run(original_args,env=env,input=stdin,capture_output=True,timeout=timeout)
    expected={"kind":"complete","returncode":old.returncode,"stdout":old.stdout.hex(),"stderr":old.stderr.hex()}
    assert got["words"][2:4]==(0,0)and os.waitstatus_to_exitcode(got["words"][4])==old.returncode
    assert got["stdout"]==old.stdout and got["stderr"]==old.stderr
    if name.startswith("high-fd-"):assert old.stdout==(b"open"if a.worker in(3,4,5)else b"closed")
    assert got["words"][12:15]==(0,0,0)
   except subprocess.TimeoutExpired as e:
    expected={"kind":"timeout","message":str(e),"stdout":(e.stdout or b"").hex(),"stderr":(e.stderr or b"").hex()}
    assert got["words"][2:4]==(2,0)and got["words"][12:15]==(0,0,0)
    assert got["stdout"]==(e.stdout or b"")and got["stderr"]==(e.stderr or b"")
   except OSError as e:
    expected={"kind":"oserror","errno":e.errno,"message":str(e),"filename":e.filename}
    assert got["words"][2:4]==(1,e.errno)and got["words"][13:15]==(29,int(e.filename is not None))and got["words"][12]in(28,29)
    assert got["stdout"]==got["stderr"]==b""
  finally:
   if saved is not None:os.dup2(saved,0);os.close(saved)
  raw=PACK([len(wire),len(got["frame"]),len(got["output"]),len(got["workspace"])])+wire+got["frame"]+got["output"]+got["workspace"];archive.write(raw);digest.update(raw)
  records.write(json.dumps({"name":name,"cache_selector":cache,"closed_stdin":closed_stdin,"expected":expected,"complete_frame":list(got["words"]),"elapsed_seconds":elapsed},sort_keys=True)+"\n");count+=1
  assert fd_snapshot()==stable,(a.worker,name,"parent descriptors changed")
 try:
  exe=os.fsencode(a.fixture.name);assert b"/"not in exe
  for cache in(0,1,2):
   check("high-fd-"+str(cache),[exe,b"fd",str(high).encode()],cache)
   check("ordinary-argv-"+str(cache),[exe,b"args",b"whole-raw-\xff",b"line\n"],cache)
   check("closed-stdin-"+str(cache),[exe,b"fd",b"0"],cache,closed_stdin=True)
   check("whole-stdin-"+str(cache),[exe,b"stdin"],cache,stdin=bytes(range(251))*1200)
   check("exec-failure-"+str(cache),[b"not-present-hia-capture-kernel-fallback"],cache)
  check("original-timeout",[exe,b"sleep",b"250"],timeout=.04)
  check("closed-streams-timeout",[exe,b"closed",b"250"],timeout=.04)
  result={"schema":"hepta.runtime.host-python-capture.kernel-fallback.worker.v1","passed":True,"kernel_filter_mode":a.worker,"original_RLIMIT_NOFILE":old_limit,"inherited_high_fd":high,"qualification_soft_limit":64,"cases":count,"actual_original_subprocess_run":True,"original_fork_selection_from_PATH_argv":True,"posix_spawn_selection_unchanged":True,"all_complete_raw_buffers_sha256":digest.hexdigest(),"parent_descriptors_and_inheritability_unchanged":True,"actual_high_FD_preserved_only_in_original_fallback_domains":True,"elapsed_seconds":time.monotonic()-started}
  receipt.write(json.dumps(result,sort_keys=True,indent=2)+"\n");receipt.flush();print(json.dumps(result),flush=True)
 finally:archive.close();records.close();receipt.close();os.close(high);c.close()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","manifest","children","library","output"):p.add_argument("--"+n,type=Path,required=True)
 for n in("manifest-sha256","library-sha256"):p.add_argument("--"+n,required=True)
 p.add_argument("--worker",type=int);p.add_argument("--fixture",type=Path);p.add_argument("--filter-library",type=Path);a=p.parse_args()
 if a.worker is not None:return worker(a)
 a.output.mkdir(parents=True,exist_ok=False);fixture=a.output/"original-static-command-fixture";flib=a.output/"process-local-filter.so";commands=[]
 for argv in[["gcc","-static","-O2","-Wall","-Wextra","-Werror",str(a.runtime/"tests/hia_native/host_observation_command_fixture.c"),"-o",str(fixture)],["gcc","-shared","-fPIC","-O2","-Wall","-Wextra","-Werror",str(a.runtime/"tests/hia_native/host_python_capture_kernel_filter.c"),"-o",str(flib)]]:
  q=subprocess.run(argv,capture_output=True);commands.append({"argv":argv,"returncode":q.returncode});assert q.returncode==0,q.stderr.decode()
 rows=[]
 for mode in range(6):
  argv=[sys.executable,"-B",str(Path(__file__).resolve()),"--runtime",str(a.runtime),"--manifest",str(a.manifest),"--manifest-sha256",a.manifest_sha256,"--children",str(a.children),"--library",str(a.library),"--library-sha256",a.library_sha256,"--output",str(a.output/("mode-"+str(mode))),"--worker",str(mode),"--fixture",str(fixture),"--filter-library",str(flib)]
  q=subprocess.run(argv,capture_output=True,timeout=120);(a.output/("mode-"+str(mode)+".stdout")).write_bytes(q.stdout);(a.output/("mode-"+str(mode)+".stderr")).write_bytes(q.stderr);assert q.returncode==0,{"mode":mode,"returncode":q.returncode,"stderr":q.stderr.decode()}
  row=json.loads((a.output/("mode-"+str(mode))/"report.json").read_bytes());assert row["passed"];rows.append(row);print(json.dumps(row),flush=True)
 result={"schema":"hepta.runtime.host-python-capture.kernel-fallback.v1","passed":True,"cases":sum(r["cases"]for r in rows),"actual_independent_process_local_filters":6,"all_original_subprocess_results_and_complete_native_buffers_compared":True,"filter_scope":"only fresh qualification workers and their actual children","host_policy_unchanged":True,"raw_production_library_used":True,"qualified_domain":"complete original hardware/network fixed PATH argv fork selection","absolute_path_posix_spawn_fault_domain_qualified":False,"original_static_fixture_source_sha256":hashlib.sha256((a.runtime/"tests/hia_native/host_observation_command_fixture.c").read_bytes()).hexdigest(),"fixture_sha256":hashlib.sha256(fixture.read_bytes()).hexdigest(),"filter_library_sha256":hashlib.sha256(flib.read_bytes()).hexdigest(),"commands":commands,"workers":rows,"whole_public_Host_qualified":False}
 (a.output/"report.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps({"passed":True,"cases":result["cases"]}),flush=True)
if __name__=="__main__":main()
