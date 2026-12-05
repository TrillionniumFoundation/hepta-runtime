#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual original cmd/run and complete native fixed-child helper observations."""
from pathlib import Path
import argparse,ctypes,fcntl,gzip,hashlib,importlib.util,json,os,resource,shutil,struct,subprocess,sys,time
PACK=lambda xs:struct.pack("<"+"Q"*len(xs),*xs)
WORD=lambda s:int.from_bytes(s.encode(),"little")
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
VEC=lambda xs:b"".join(PACK([len(x)])+x for x in xs)
ROLES=["root","system_io","command","text","fields","lexeme","value","canonical","sha","namespace","errno"]
class Helper:
 def __init__(self,r,rows,library,library_sha256):
  sys.path.insert(0,str(r/"scripts"));from hia_native_loader import NativeModule
  self.modules={k:NativeModule(v["manifest"],manifest_sha256=v["sha256"])for k,v in rows.items()}
  assert PIN(library.read_bytes())["sha256"]==library_sha256
  self.lib=ctypes.CDLL(str(library));self.ctx=0
  for name,args,ret in [("create",[ctypes.c_void_p,ctypes.c_uint64],ctypes.c_int64),("invoke",[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint64),("output",[ctypes.c_void_p],ctypes.c_void_p),("release",[ctypes.c_void_p],ctypes.c_int64),("destroy",[ctypes.c_void_p],ctypes.c_int64)]:
   f=getattr(self.lib,"host_python_popen_"+name);f.argtypes=args;f.restype=ret;setattr(self,name,f)
  m=self.modules
  self.descriptor=PACK([WORD("HPPNVC01"),1]+[m[k]._address for k in ROLES]+[0,0,0]+[m[k]._address for k in["locale_data","locale_paths","locale_alias","locale_charset","startup_policy","codec"]]+[0,0]+[m[k]._address for k in["linux_result","mac_result","python_json","python_repr","python_exception","codec_registry","python_glob","locale_map_reader"]]+[m["constructor"]._address,0])
  buf=ctypes.create_string_buffer(self.descriptor);self.ctx=self.create(buf,len(self.descriptor));assert self.ctx>0 and buf.raw[:len(self.descriptor)]==self.descriptor
 @staticmethod
 def request(kind,codec,argv,env):
  av,ev=VEC(argv),VEC(env)
  return PACK([WORD("HPPMRQ01"),1,kind,codec,len(argv),len(env),len(av),len(ev),4300,2147483647,2147483647,0,0,0,0,0])+av+ev
 def run(self,wire):
  source=ctypes.create_string_buffer(wire,max(1,len(wire)));code=self.invoke(self.ctx,source,len(wire));assert source.raw[:len(wire)]==wire
  state=struct.unpack("<64Q",ctypes.string_at(self.ctx,512));ptr=self.output(self.ctx)
  assert 32<=code<0xffff0000 and ptr,("helper result",code,state)
  output=ctypes.string_at(ptr,state[16]);work=ctypes.string_at(state[13],state[14]);header=struct.unpack_from("<4Q",output)
  assert header==(WORD("HPPMRS01"),1,code-32,0)
  assert all(state[i]==0 for i in(20,21,34,35,50))
  fullstate=ctypes.string_at(self.ctx,16384)
  assert self.destroy(self.ctx)==-16 and self.invoke(self.ctx,source,len(wire))==0xfffffffc
  assert ctypes.string_at(ptr,state[16])==output and ctypes.string_at(state[13],state[14])==work
  assert self.release(self.ctx)==0 and not self.output(self.ctx)
  return output[32:code],output,work,fullstate
 def close(self):
  if self.ctx:assert self.destroy(self.ctx)==0;self.ctx=0
  for m in self.modules.values():m.close()
def fd_snapshot():
 rows=[]
 for fd in range(4096):
  try:s=os.fstat(fd);flags=fcntl.fcntl(fd,fcntl.F_GETFD)
  except OSError as e:assert e.errno==9;continue
  rows.append([fd,s.st_dev,s.st_ino,s.st_mode,flags])
 return rows
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","children","library","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--library-sha256",required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);a.output=a.output.resolve();r=a.runtime.resolve();started=time.monotonic()
 resource.setrlimit(resource.RLIMIT_CORE,(0,resource.getrlimit(resource.RLIMIT_CORE)[1]))
 sys.path.insert(0,str(r/"tests/hia_native"));from host_python_helper_command_policy_native import original_functions
 from host_python_capture_kernel_native import driver
 functions,sourceproof=original_functions(r,a.output)
 observer="import json,subprocess,sys\n"+(a.output/"complete-original-cmd.py").read_text()+(a.output/"complete-original-run.py").read_text()+"\nargs=json.loads(sys.argv[2]);result=(cmd if sys.argv[1]=='1' else run)(args);sys.stdout.write(json.dumps(result,sort_keys=True))\n"
 (a.output/"actual-original-observer.py").write_text(observer)
 old=(r/"tests/hia_native/host_observation_command_fixture.c").read_bytes();assert PIN(old)["sha256"]=="f79461dc3c8f26d9826b3665414da8f5a0d8f8efe4865d8feddf68daa666c2db"
 before="int main(int argc,char **argv){";after="static int original_main(int argc,char **argv){";assert old.decode().count(before)==1
 extra='\nstatic int copyfile(int dst,const char *name){int fd=open(name,O_RDONLY);if(fd<0)return 101;char buf[65536];for(;;){ssize_t n=read(fd,buf,sizeof buf);if(n<0&&errno==EINTR)continue;if(n<0){close(fd);return 102;}if(!n)break;if(all(dst,buf,(size_t)n)){close(fd);return 103;}}close(fd);return 0;}\nint main(int argc,char **argv){if(argc==5&&!strcmp(argv[1],"files")){int a=copyfile(1,argv[2]);if(a)return a;int b=copyfile(2,argv[3]);if(b)return b;return atoi(argv[4]);}return original_main(argc,argv);}\n'
 derived=old.decode().replace(before,after,1)+extra;assert derived[:-len(extra)].replace(after,before,1).encode()==old
 src=a.output/"actual-mechanical-fixture.c";src.write_text(derived);fixture=a.output/"hia-helper-fixture"
 command=["gcc","-static","-O2","-Wall","-Wextra","-Werror",str(src),"-o",str(fixture)];q=subprocess.run(command,capture_output=True);assert q.returncode==0,q.stderr.decode()
 (a.output/"fixture-proof.json").write_text(json.dumps({"complete_original":PIN(old),"derived":PIN(derived.encode()),"complete_original_inverse_exact":True,"mechanical_extension":"read complete fixed files and write unchanged bytes","command":command,"fixture":PIN(fixture.read_bytes())},sort_keys=True,indent=2)+"\n")
 rows=json.loads(a.children.read_bytes());helper=Helper(r,rows,a.library,a.library_sha256)
 capture=driver(r)(r,Path(rows["legacy_command"]["manifest"]),rows["legacy_command"]["sha256"],a.children,a.library,a.library_sha256)
 envbase=[b"LC_ALL=C.UTF-8",b"PYTHONUTF8=1",b"PYTHONCOERCECLOCALE=0",b"PYTHONINTMAXSTRDIGITS=4300"]
 sourceout=a.output/"stdout.raw";sourceerr=a.output/"stderr.raw";sourceout.write_bytes(b"");sourceerr.write_bytes(b"")
 inputfile=(a.output/"stdin.raw").open("w+b");inputfile.write(b"stdin first\r\nsecond\n");inputfile.flush();saved_stdin=os.dup(0);os.dup2(inputfile.fileno(),0)
 os.chdir(a.output);archive=gzip.open(a.output/"complete-actual-observations.bin.gz","xb",compresslevel=1);events=(a.output/"observations.jsonl").open("x");stable=fd_snapshot();count=0;groups={};digest=hashlib.sha256()
 def env_for(codec,paths=None,more=None):
  values=[b"LC_ALL=C.UTF-8",b"PYTHONUTF8=1",b"PYTHONCOERCECLOCALE=0"]if codec==1 else[b"LC_ALL=C",b"PYTHONUTF8=0",b"PYTHONCOERCECLOCALE=0"]
  return (paths if paths is not None else[b"PATH="+os.fsencode(a.output)+b":/usr/bin:/bin"])+values+[b"PYTHONINTMAXSTRDIGITS=4300"]+(more or[])
 def check(name,kind,codec,argv,env=None,outdata=None,errdata=None):
  nonlocal count
  if outdata is not None:sourceout.write_bytes(outdata)
  if errdata is not None:sourceerr.write_bytes(errdata)
  env=env_for(codec)if env is None else env;wire=helper.request(kind,codec,argv,env)
  origargv=[b"/usr/bin/python3",b"-B",os.fsencode(a.output/"actual-original-observer.py"),str(kind).encode(),json.dumps([x.decode("ascii")for x in argv]).encode("ascii")]
  av,ev=VEC(origargv),VEC(env);oldwire=PACK([WORD("HOPCRQ01"),1,len(origargv),len(env),len(av),len(ev),0,0,struct.unpack("<Q",struct.pack("<d",30.0))[0],0,0,0,0,0,0,0])+av+ev
  os.lseek(0,0,os.SEEK_SET);old=capture.run(oldwire);assert old["words"][2:5]==(0,0,0),(name,"original observer failed",old["words"],old["stderr"])
  assert old["stderr"]==b"",(name,"original observer stderr",old["stderr"])
  os.lseek(0,0,os.SEEK_SET);got,output,work,state=helper.run(wire);expected=old["stdout"]
  parts=[wire,oldwire,old["frame"],old["output"],old["workspace"],expected,got,output,work,state]
  record=PACK([len(x)for x in parts])+b"".join(parts);archive.write(record);digest.update(record)
  event={"case":count,"name":name,"kind":kind,"codec":codec,"request":PIN(wire),"expected":PIN(expected),"actual":PIN(got),"complete_equal":got==expected,"argv":[x.decode("ascii")for x in argv],"raw_environment_hex":[x.hex()for x in env]}
  events.write(json.dumps(event,sort_keys=True)+"\n");events.flush()
  if got!=expected:
   (a.output/"failed-original.json").write_bytes(expected);(a.output/"failed-native.json").write_bytes(got);(a.output/"failure.json").write_text(json.dumps(event,sort_keys=True,indent=2)+"\n")
  assert got==expected,(name,count,kind,codec,PIN(expected),PIN(got))
  assert fd_snapshot()==stable,(name,count,"parent descriptor lifetime")
  count+=1;groups[name]=groups.get(name,0)+1
  if count%100==0:print(json.dumps({"complete_actual_objects":count,"elapsed_seconds":time.monotonic()-started}),flush=True)
 try:
  exe=fixture.name.encode();files=[exe,b"files",os.fsencode(sourceout),os.fsencode(sourceerr),b"0"]
  payloads=[b"",b" \r\n\t",b"null",b"true",b"123",b"-0",b"1.5",b"1e-324",b"1e309",b"NaN",b"Infinity",b"-Infinity",b"001",b'{"z":0,"a":{"y":2,"a":1},"z":3}',b'"\\ud800"',b'{"\\ud800":2,"a":1}',b"[1,]",b"\0raw\0",b"\xff",b"good\r\n\xff",b"\xe0\xa0",b"\xf0\x90\x80",b"\xed\xa0\x80","一🙂\r\n".encode()]
  for kind in(1,2):
   for codec in(1,2):
    for raw in payloads:
     for stream in(0,1,2):check("real-decode-JSON-and-exception-order",kind,codec,files,outdata=raw if stream!=1 else b"{}",errdata=raw if stream!=0 else b"\r\n warning \t")
   for exitcode in range(256):check("all-real-exit-status",kind,1,files[:-1]+[str(exitcode).encode()],outdata=b"[]",errdata=b"\r\n")
   for signal in(2,3,6,9,13,15,25):check("real-signal-status",kind,1,[exe,b"signal",str(signal).encode()])
   check("actual-inherited-stdin",kind,1,[exe,b"stdin"])
   check("actual-retained-descendant-pipe",kind,1,[exe,b"desc"])
   for codec in(1,2):
    for bad in[b"absent-whole-hia-helper-command",b"denied-whole-hia-helper-command"]:
     if bad.startswith(b"denied"):(a.output/bad.decode()).write_bytes(fixture.read_bytes());(a.output/bad.decode()).chmod(0o644)
     check("real-exec-errors",kind,codec,[bad,b"args",b"unchanged"])
   for paths in [[b"PATH="+os.fsencode(a.output),b"PATH=/not-present-hia-last"],[b"PATH=/not-present-hia-first",b"PATH="+os.fsencode(a.output)],[b"PATH=",b"PATH=/not-present-hia-last"],[b"PATH=/not-present-hia-first",b"PATH="],[b"PATH="+os.fsencode(a.output),b"PATH=/not-present-hia-middle",b"PATH="],[b"PATH",b"PATH="+os.fsencode(a.output)], [b"PATH=\xff",b"PATH="+os.fsencode(a.output)]]:
    check("actual-duplicate-PATH-original-first",kind,1,[exe,b"env",b"MARKER"],env=env_for(1,paths,[b"MARKER=first-PATH-observed",b"MARKER=second",b"NOEQUAL",b"",b"=empty-name",b"RAW=\xff",b"TRAIL=a=b"]))
   check("actual-missing-PATH-default",kind,1,[b"printf",b"null"],env=env_for(1,[],[b"PATH",b"MARKER=kept"]))
   check("actual-complete-raw-env-order",kind,1,[exe,b"env",b"MARKER"],env=env_for(1,None,[b"MARKER=first",b"MARKER=last"]))
  for kind in(1,2):
   for mode in(b"sleep",b"closed"):check("actual-original-fixed-timeout",kind,1,[exe,mode,b"11000"])
  for n in(8*1024*1024-1,8*1024*1024,8*1024*1024+1,33*1024*1024+1):
   for kind in(1,2):check("actual-complete-wide-both-streams",kind,1,files,outdata=b"x"*n,errdata=b"y"*(n+2))
  for kind in(1,2):check("actual-complete-expanded-NUL",kind,1,files,outdata=b"\0"*(16*1024*1024+1),errdata=b"\r\n\0")
 finally:
  archive.close();events.close();os.dup2(saved_stdin,0);os.close(saved_stdin);inputfile.close();helper.close();capture.close()
 report={"schema":"hepta.runtime.host-python-helper.actual-original.v1","passed":True,"cases":count,"groups":groups,"whole_original_function_sources":sourceproof,"complete_original_raw_environment_vectors_identical":True,"both_original_and_native_children_actual":True,"original_timeout_values_seconds":[8,10],"actual_inherited_stdin_preserved":True,"original_argv_bytes_preserved":True,"complete_parent_descriptor_lifetime_unchanged":True,"complete_uncompressed_observations_sha256":digest.hexdigest(),"fixture_source":PIN(old),"library":PIN(a.library.read_bytes()),"elapsed_seconds":time.monotonic()-started,"Popen_constructor_fault_lifetime_qualified":False,"actual_arbitrary_startup_encodings_qualified":False,"whole_public_Host_qualified":False}
 (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
if __name__=="__main__":main()
