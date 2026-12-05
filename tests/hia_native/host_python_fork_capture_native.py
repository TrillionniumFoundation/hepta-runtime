#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual inherited raw environment vectors against unchanged subprocess.run."""
from pathlib import Path
import argparse,gzip,hashlib,json,os,struct,subprocess,sys,time
PACK=lambda xs:struct.pack("<"+"Q"*len(xs),*xs)
WORD=lambda s:int.from_bytes(s.encode(),"little")
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","manifest","children","library","output"):p.add_argument("--"+n,type=Path,required=True)
 for n in("manifest-sha256","library-sha256"):p.add_argument("--"+n,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);a.output=a.output.resolve();sys.path.insert(0,str(a.runtime/"tests/hia_native"))
 from host_python_capture_kernel_native import driver,fd_snapshot
 c=driver(a.runtime)(a.runtime,a.manifest,a.manifest_sha256,a.children,a.library,a.library_sha256)
 fixture=a.output/"hia-fork-path-fixture";q=subprocess.run(["gcc","-static","-O2","-Wall","-Wextra","-Werror",str(a.runtime/"tests/hia_native/host_observation_command_fixture.c"),"-o",str(fixture)],capture_output=True);assert q.returncode==0,q.stderr
 observer=a.output/"complete-original-subprocess-observer.py"
 observer.write_text('import json,os,subprocess,sys\nargs=[os.fsdecode(bytes.fromhex(x))for x in json.loads(sys.argv[1])]\ntry:\n p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8)\n result={"kind":"complete","returncode":p.returncode,"stdout":p.stdout.hex(),"stderr":p.stderr.hex()}\nexcept OSError as e:\n result={"kind":"oserror","errno":e.errno,"filename":e.filename,"message":str(e)}\nsys.stdout.write(json.dumps(result,sort_keys=True))\n')
 archive=gzip.open(a.output/"complete-actual-buffers.bin.gz","xb",compresslevel=1);records=(a.output/"observations.jsonl").open("x");digest=hashlib.sha256();stable=fd_snapshot();count=0;started=time.monotonic();os.chdir(a.output)
 def request(argv,env,timeout):
  vec=lambda xs:b"".join(PACK([len(x)])+x for x in xs)
  av,ev=vec(argv),vec(env);return PACK([WORD("HOPCRQ01"),1,len(argv),len(env),len(av),len(ev),0,0,struct.unpack("<Q",struct.pack("<d",timeout))[0],0,0,0,0,0,0,0])+av+ev
 def check(name,argv,env):
  nonlocal count
  outer=[b"/usr/bin/python3",b"-B",os.fsencode(observer),json.dumps([x.hex()for x in argv]).encode("ascii")]
  oldwire=request(outer,env,30);wire=request(argv,env,8);old=c.run(oldwire);assert old["words"][2:5]==(0,0,0) and old["stderr"]==b"",old["words"]
  expected=json.loads(old["stdout"]);got=c.run(wire);w=got["words"]
  if expected["kind"]=="complete":assert w[2:4]==(0,0) and os.waitstatus_to_exitcode(w[4])==expected["returncode"] and got["stdout"].hex()==expected["stdout"] and got["stderr"].hex()==expected["stderr"],(name,expected,w)
  else:assert w[2:4]==(1,expected["errno"]) and w[14]==int(expected["filename"]is not None) and got["stdout"]==got["stderr"]==b"",(name,expected,w)
  parts=[wire,oldwire,old["frame"],old["output"],old["workspace"],old["stdout"],got["frame"],got["output"],got["workspace"]]
  raw=PACK([len(x)for x in parts])+b"".join(parts);archive.write(raw);digest.update(raw)
  records.write(json.dumps({"name":name,"complete_original":expected,"complete_native_frame":w,"request":PIN(wire),"environment_hex":[x.hex()for x in env]},sort_keys=True)+"\n")
  assert fd_snapshot()==stable,(name,"descriptor ownership");count+=1
 try:
  good=b"PATH="+os.fsencode(a.output);missing=b"PATH=/not-present-hia-fork-path";exe=fixture.name.encode()
  paths=[[good,missing],[missing,good],[b"PATH=",missing],[missing,b"PATH="],[good,missing,b"PATH="],[missing,good,b"PATH="],[b"PATH",good],[b"PATH=\xff",good],[good,b"PATH=\xff"],[good,good],[b"PATH=",good],[b"PATH",good,b"PATH",missing]]
  for codec in(1,2):
   suffix=[b"LC_ALL=C.UTF-8",b"PYTHONUTF8=1"]if codec==1 else[b"LC_ALL=C",b"PYTHONUTF8=0",b"PYTHONCOERCECLOCALE=0"]
   for i,prefix in enumerate(paths):
    env=prefix+suffix+[b"MARKER=first-observed",b"MARKER=last",b"NOEQUAL",b"",b"=empty",b"RAW=\xff",b"TRAIL=a=b"]
    for args in [[exe,b"env",b"MARKER"],[exe,b"env",b"RAW"],[exe,b"args",b"full-\xff",b"a'b",b'a"b',b"",b"line\n"]]:check("raw-vector-%d-codec-%d"%(i,codec),args,env)
   check("missing-PATH-original-default-"+str(codec),[b"printf",b"all-original-default"],suffix+[b"PATH",b"OTHER=kept"])
  for n in(255,256,8192):check("full-missing-name-"+str(n),[b"a"*n], [good,b"LC_ALL=C.UTF-8",b"PYTHONUTF8=1"])
 finally:archive.close();records.close();c.close()
 report={"schema":"hepta.runtime.host-python-fork-capture.actual-env.v1","passed":True,"cases":count,"every_environment_byte_and_order_identical":True,"actual_unchanged_subprocess_run":True,"original_first_PATH_selection_and_default":True,"complete_raw_argv_and_both_streams":True,"all_parent_FDs_and_inheritability_unchanged":True,"complete_uncompressed_observations_sha256":digest.hexdigest(),"original_observer":PIN(observer.read_bytes()),"elapsed_seconds":time.monotonic()-started,"whole_Popen_constructor_failure_lifetime_qualified":False,"arbitrary_absolute_posix_spawn_fault_domain_qualified":False,"whole_public_Host_qualified":False}
 (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
if __name__=="__main__":main()
