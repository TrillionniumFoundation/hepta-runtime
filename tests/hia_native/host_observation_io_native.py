#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Drive the actual native observation owner, owned descriptor registry and Linux syscalls."""
from pathlib import Path
import argparse,ctypes,errno,hashlib,json,os,stat,struct,sys,time
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","owner-manifest","children","library","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--owner-sha256",required=True);p.add_argument("--library-sha256",required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);a.output.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(r/"scripts"))
 from hia_native_loader import NativeModule
 assert hashlib.sha256(a.library.read_bytes()).hexdigest()==a.library_sha256
 rows=json.loads(a.children.read_bytes());modules=[NativeModule(a.owner_manifest,manifest_sha256=a.owner_sha256)]
 for role in ("canonical","sha","namespace","errno"):modules.append(NativeModule(rows[role]["manifest"],manifest_sha256=rows[role]["sha256"]))
 lib=ctypes.CDLL(str(a.library));word=lambda s:int.from_bytes(s.encode(),"little");pack=lambda x:struct.pack("<"+"Q"*len(x),*x)
 signatures={"create":([ctypes.c_void_p]*5+[ctypes.c_uint64],ctypes.c_int64),"invoke":([ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint64),"output":([ctypes.c_void_p],ctypes.c_void_p),"release":([ctypes.c_void_p],ctypes.c_int64),"destroy":([ctypes.c_void_p],ctypes.c_int64)}
 for name,(args,ret) in signatures.items():f=getattr(lib,"host_observation_"+name);f.argtypes=args;f.restype=ret
 create=lambda:lib.host_observation_create(*(m._address for m in modules),0)
 ctx=create();assert ctx>0;initial_fds=set(os.listdir("/proc/self/fd"));count=0;records=[];ih=hashlib.sha256();oh=hashlib.sha256();started=time.monotonic()
 inf=(a.output/"inputs.bin").open("xb");outf=(a.output/"results.bin").open("xb")
 def request(kind,path=b""):return pack([word("HOBIRQ01"),1,kind,len(path),0,0,0,0])+path
 def invoke(context,wire,*,expected_error=None,kind=None,expected_raw=None):
  nonlocal count
  source=ctypes.create_string_buffer(wire,max(1,len(wire)));code=lib.host_observation_invoke(context,source,len(wire));ptr=lib.host_observation_output(context)
  assert source.raw==(wire or b"\0")
  assert code<0xffff0000 and ptr,(count,code,ptr)
  result=ctypes.string_at(ptr,code);words=struct.unpack("<8Q",result[:64]);assert words[0]==word("HOBIRS01") and words[1]==kind and words[5:]==(0,0,0)
  assert code==64+words[4] and words[2]<=1
  if expected_error is not None:assert words[2]==1 and words[3]==expected_error and words[4]==0,(count,words,expected_error)
  else:assert words[2:4]==(0,0),(count,words)
  if expected_raw is not None:assert result[64:]==expected_raw,(count,len(result)-64,len(expected_raw))
  state=struct.unpack("<34Q",ctypes.string_at(context,272));assert state[20]==0 and state[21]==0 and state[8]==2
  workspace=ctypes.string_at(state[13],state[14]);output=ctypes.string_at(state[15],state[16])
  assert struct.unpack_from("<Q",workspace,8)[0]==99
  assert lib.host_observation_destroy(context)==-16
  assert lib.host_observation_invoke(context,source,len(wire))==0xfffffffc
  assert ctypes.string_at(ptr,code)==result
  assert lib.host_observation_release(context)==0
  assert not lib.host_observation_output(context)
  ib=struct.pack("<Q",len(wire))+wire;ob=struct.pack("<QQQ",code,len(output),len(workspace))+output+workspace
  inf.write(ib);outf.write(ob);ih.update(ib);oh.update(ob);count+=1
  records.append({"kind":kind,"input_sha256":hashlib.sha256(wire).hexdigest(),"code":code,"result_sha256":hashlib.sha256(result).hexdigest(),"workspace_bytes":len(workspace),"effect_sequence":state[18],"live_handles":state[20]})
  return result[64:]
 try:
  fixture=a.output/"fixtures";fixture.mkdir()
  for i,n in enumerate((0,1,63,64,65535,65536,65537,131073,(8<<20)-1,8<<20,(8<<20)+1,33<<20)):
   path=fixture/("file-"+str(i));raw=(bytes(range(256))*((n+255)//256))[:n];path.write_bytes(raw)
   invoke(ctx,request(1,os.fsencode(path)),kind=1,expected_raw=path.read_bytes())
  missing=fixture/"missing";invoke(ctx,request(1,os.fsencode(missing)),kind=1,expected_error=errno.ENOENT)
  invoke(ctx,request(1,os.fsencode(fixture)),kind=1,expected_error=errno.EISDIR)
  target=fixture/"file-5";link=fixture/"link";link.symlink_to(target.name)
  invoke(ctx,request(1,os.fsencode(link)),kind=1,expected_raw=target.read_bytes())
  broken=fixture/"broken";broken.symlink_to("missing")
  invoke(ctx,request(1,os.fsencode(broken)),kind=1,expected_error=errno.ENOENT)
  loop=fixture/"loop";loop.symlink_to("loop")
  invoke(ctx,request(1,os.fsencode(loop)),kind=1,expected_error=errno.ELOOP)
  for path in (fixture,target,link):
   got=invoke(ctx,request(2,os.fsencode(path)),kind=2);value=os.stat(path)
   assert len(got)==144
   assert struct.unpack_from("<Q",got,0)[0]==value.st_dev
   assert struct.unpack_from("<Q",got,8)[0]==value.st_ino
   assert struct.unpack_from("<Q",got,16)[0]==value.st_nlink
   assert struct.unpack_from("<I",got,24)[0]==value.st_mode
   assert struct.unpack_from("<q",got,48)[0]==value.st_size
  invoke(ctx,request(2,os.fsencode(missing)),kind=2,expected_error=errno.ENOENT)
  names=fixture/"directory";names.mkdir()
  for rawname in (b".hidden",b"ascii",b"white space",b"new\nline",b"invalid-\xff",b"invalid-\xe1\x80","汉😀".encode()):os.close(os.open(os.fsencode(names)+b"/"+rawname,os.O_CREAT|os.O_WRONLY,0o600))
  for i in range(4096):os.close(os.open(names/("name-"+str(i)),os.O_CREAT|os.O_WRONLY,0o600))
  got=invoke(ctx,request(3,os.fsencode(names)),kind=3);at=0;observed=[]
  while at<len(got):
   reclen=struct.unpack_from("<H",got,at+16)[0];assert reclen>=24 and reclen%8==0 and reclen<=len(got)-at
   zero=got.index(b"\0",at+19,at+reclen);name=got[at+19:zero];assert name
   observed.append(name);at+=reclen
  assert at==len(got) and set(observed)==set(os.listdir(os.fsencode(names)))|{b".",b".."} and len(observed)==len(set(observed))
  invoke(ctx,request(3,os.fsencode(target)),kind=3,expected_error=errno.ENOTDIR)
  invoke(ctx,request(3,os.fsencode(missing)),kind=3,expected_error=errno.ENOENT)
  for i in range(8):
   before=time.time_ns();got=invoke(ctx,request(4),kind=4);after=time.time_ns();sec,ns=struct.unpack("<2q",got);assert 0<=ns<1000000000 and before<=sec*1000000000+ns<=after
   got=invoke(ctx,request(5),kind=5);assert len(got)==390;fields=[got[n*65:(n+1)*65].split(b"\0",1)[0] for n in range(6)];uname=os.uname()
   assert fields[:5]==[os.fsencode(x) for x in uname]
  assert lib.host_observation_destroy(ctx)==0;ctx=0
  invalid=[]
  valid=request(1,os.fsencode(target))
  invalid += [valid[:n] for n in range(64)]
  for offset,value in ((0,0),(8,0),(8,2),(16,0),(16,6),(24,0),(32,1),(40,1),(48,1),(56,1)):
   wire=bytearray(valid);struct.pack_into("<Q",wire,offset,value);invalid.append(bytes(wire))
  invalid += [request(4,b"path"),request(5,b"path"),request(1,b"a\0b")]
  for wire in invalid:
   context=create();assert context>0;source=ctypes.create_string_buffer(wire,max(1,len(wire)))
   code=lib.host_observation_invoke(context,source,len(wire));assert code==0xffffffff and not lib.host_observation_output(context)
   state=struct.unpack("<34Q",ctypes.string_at(context,272));assert state[20]==0 and state[21]==1
   assert lib.host_observation_destroy(context)==0
  inf.close();outf.close();final_fds=set(os.listdir("/proc/self/fd"));assert final_fds==initial_fds,(initial_fds,final_fds)
  report={"status":"PASS","actual_kernel_invocations":count,"malformed_inputs":len(invalid),"full_input_output_workspace_recorded":True,
   "inputs_sha256":ih.hexdigest(),"results_sha256":oh.hexdigest(),"cases":records,"fd_count_before":len(initial_fds),"fd_count_after":len(final_fds),
   "library_sha256":a.library_sha256,"owner_manifest_sha256":a.owner_sha256,"elapsed_seconds":time.monotonic()-started,
   "linux_x86_64_only":True,"physical_file_directory_clock_uname":True,"hardware_network_public_qualified":False,"subprocess_commands_qualified":False}
  (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
 finally:
  if ctx:lib.host_observation_destroy(ctx)
  if not inf.closed:inf.close()
  if not outf.closed:outf.close()
  for module in modules:module.close()
if __name__=="__main__":main()
