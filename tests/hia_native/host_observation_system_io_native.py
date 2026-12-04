#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay whole predecessor IO/audit controls and add actual lstat/getuid observations."""
from pathlib import Path
import argparse,ctypes,hashlib,json,os,socket,struct,subprocess,sys
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","manifest","prior-manifest","children","baseline-report","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(r/"scripts"))
 from hia_native_loader import NativeModule
 source=(r/"asm/host_observation_system_io.S").read_bytes()
 assert PIN(source)=={"bytes":59042,"sha256":"30f73eeb2d1420366984a0b1e4936d90258f9e977e818fe8395e07856d18d1f8"}
 aliases="\n.section .text\n"
 for prefix in ("host_observation_","jobs_audit_"):
  for name in ("create","invoke","output","release","destroy"):
   aliases+=".global "+prefix+name+"\n.set "+prefix+name+",host_observation_system_io_"+name+"\n"
 assembly=out/"retained-aliases.S";assembly.write_bytes(source+aliases.encode());assert assembly.read_bytes()[:-len(aliases)]==source
 obj=out/"retained-aliases.o";libpath=out/"retained-aliases.so"
 subprocess.run(["as","--64","-o",str(obj),str(assembly)],check=True)
 subprocess.run(["ld","-shared","-Bsymbolic","--no-undefined","--fatal-warnings","--build-id=none","-z","noexecstack","-o",str(libpath),str(obj)],check=True)
 (out/"BUILD.json").write_text(json.dumps({"test_only_effect_probes":False,"library_pin":PIN(libpath.read_bytes())},sort_keys=True)+"\n")
 def run(command,label):
  with (out/(label+".stdout")).open("xb") as so,(out/(label+".stderr")).open("xb") as se:
   result=subprocess.run(command,stdout=so,stderr=se)
  assert result.returncode==0,(label,result.returncode)
 original_io=r/"tests/hia_native/host_observation_io_native.py";before=original_io.read_bytes()
 run([sys.executable,"-I","-B",str(original_io),"--runtime",str(r),"--owner-manifest",str(a.prior_manifest),"--owner-sha256",PIN(a.prior_manifest.read_bytes())["sha256"],
  "--children",str(a.children),"--library",str(libpath),"--library-sha256",PIN(libpath.read_bytes())["sha256"],"--output",str(out/"prior-io")],"prior-io")
 assert original_io.read_bytes()==before
 baseline=json.loads(a.baseline_report.read_bytes());manifests=out/"original-five-manifests.json";manifests.write_text(json.dumps(baseline["modules"],sort_keys=True)+"\n")
 old=r/"tests/hia_native/jobs_audit_event/qualify_append.py"
 assert PIN(old.read_bytes())=={"bytes":19762,"sha256":"126ca18a99990b903697dd33b83ec843ffdefe569b90c2d5ef7a8061b31d0605"}
 retained=[]
 for profile in ("ordinary","deny-inotify","deny-fdatasync","deny-fsync","deny-audit-write"):
  run([sys.executable,"-B",str(old),"--library",str(libpath),"--manifests",str(manifests),"--reference",baseline["reference"]["path"],
   "--output",str(out/profile),"--kernel-profile",profile,"--trace-mode","strace"],profile)
  report=json.loads((out/profile/"qualification.json").read_bytes());assert report["passed"] and report["cases"]==33;retained.append(PIN((out/profile/"qualification.json").read_bytes()))
  print("RETAINED",profile,33,flush=True)
 rows=json.loads(a.children.read_bytes());modules=[NativeModule(a.manifest,manifest_sha256=PIN(a.manifest.read_bytes())["sha256"])]
 for role in ("canonical","sha","namespace","errno"):modules.append(NativeModule(rows[role]["manifest"],manifest_sha256=rows[role]["sha256"]))
 lib=ctypes.CDLL(str(libpath));sigs={"create":([ctypes.c_void_p]*5+[ctypes.c_uint64],ctypes.c_int64),"invoke":([ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint64),"output":([ctypes.c_void_p],ctypes.c_void_p),"release":([ctypes.c_void_p],ctypes.c_int64),"destroy":([ctypes.c_void_p],ctypes.c_int64)}
 for n,(args,res) in sigs.items():f=getattr(lib,"host_observation_"+n);f.argtypes=args;f.restype=res
 ctx=lib.host_observation_create(*(m._address for m in modules),0);assert ctx>0;initial=set(os.listdir("/proc/self/fd"))
 records=[];pack=lambda x:struct.pack("<"+"Q"*len(x),*x);word=lambda s:int.from_bytes(s.encode(),"little")
 def invoke(kind,path=b"",error=0,raw=None):
  wire=pack([word("HOBIRQ01"),1,kind,len(path),0,0,0,0])+path;src=ctypes.create_string_buffer(wire)
  code=lib.host_observation_invoke(ctx,src,len(wire));ptr=lib.host_observation_output(ctx);assert code<0xffff0000 and ptr
  frame=ctypes.string_at(ptr,code);words=struct.unpack("<8Q",frame[:64]);assert words==(word("HOBIRS01"),kind,int(error!=0),error,len(frame)-64,0,0,0)
  if raw is not None:assert frame[64:]==raw
  assert lib.host_observation_destroy(ctx)==-16
  assert lib.host_observation_invoke(ctx,src,len(wire))==0xfffffffc
  assert ctypes.string_at(ptr,code)==frame
  state=struct.unpack("<64Q",ctypes.string_at(ctx,512));assert state[20]==0 and state[21]==0 and state[34]==0
  work=ctypes.string_at(state[13],state[14]);result=ctypes.string_at(ptr,state[16])
  index=len(records);(out/(str(index)+".input")).write_bytes(wire);(out/(str(index)+".output")).write_bytes(result);(out/(str(index)+".workspace")).write_bytes(work)
  records.append({"kind":kind,"complete_frame":frame.hex(),"whole_output":PIN(result),"whole_workspace":PIN(work)})
  assert lib.host_observation_release(ctx)==0 and not lib.host_observation_output(ctx)
 fixture=out/"fixtures";fixture.mkdir()
 libc=ctypes.CDLL(None,use_errno=True);libc.syscall.restype=ctypes.c_long
 sock=None
 try:
  file=fixture/"file";file.write_bytes(b"data");link=fixture/"link";link.symlink_to("file");broken=fixture/"broken";broken.symlink_to("absent")
  fifo=fixture/"fifo";os.mkfifo(fifo);socketpath=fixture/"socket";sock=socket.socket(socket.AF_UNIX)
  # The local socket path is kept short for the unchanged kernel sockaddr_un domain.
  short=Path("/home/qq/ho48t/system-io-socket-"+str(os.getpid()));sock.bind(str(short))
  badname=os.fsencode(fixture)+b"/invalid-\xff";fd=os.open(badname,os.O_WRONLY|os.O_CREAT,0o600);os.close(fd)
  for path in (os.fsencode(fixture),os.fsencode(file),os.fsencode(link),os.fsencode(broken),os.fsencode(fifo),os.fsencode(short),badname):
   buf=ctypes.create_string_buffer(144);ctypes.set_errno(0);status=libc.syscall(262,-100,ctypes.c_char_p(path),ctypes.byref(buf),256);assert status==0
   invoke(6,path,raw=buf.raw)
  invoke(6,os.fsencode(fixture/"missing"),error=2,raw=b"")
  for _ in range(8):invoke(7,raw=pack([os.getuid()]))
  sock.close();sock=None;short.unlink()
  assert lib.host_observation_destroy(ctx)==0;ctx=0
  assert set(os.listdir("/proc/self/fd"))==initial
 finally:
  if sock:sock.close()
  if ctx:lib.host_observation_destroy(ctx)
  for m in modules:m.close()
 old_io=json.loads((out/"prior-io/report.json").read_bytes());assert old_io["status"]=="PASS" and old_io["actual_kernel_invocations"]==40 and old_io["malformed_inputs"]==77
 report={"status":"PASS","retained_io_actual":40,"retained_io_malformed":77,"retained_audit_cases_per_profile":33,"retained_audit_profiles":5,
  "new_actual_lstat_getuid_calls":len(records),"new_cases":records,"complete_old_qualifiers_unchanged":True,"retained_reports":retained,
  "system_owner_manifest":PIN(a.manifest.read_bytes()),"mechanical_source":PIN(source),"hardware_network_public_qualified":False}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items() if k!="new_cases"}),flush=True)
if __name__=="__main__":main()
