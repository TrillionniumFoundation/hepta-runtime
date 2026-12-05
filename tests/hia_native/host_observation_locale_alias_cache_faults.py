#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Trace unchanged GNU FILE effects and inject matched actual partial/error boundaries."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,importlib.util,json,os,signal,struct,sys,time,traceback,zlib
PACK=lambda *x:struct.pack("<"+"Q"*len(x),*x)
WORD=lambda s:int.from_bytes(s.encode(),"little")
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
MASK=(1<<64)-1;MARK=0x484941414c494153
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
ASCII=bytes(sum(1<<(c&7)for c in b"\t\n\v\f\r "if c//8==i)for i in range(32))
class Registers(ctypes.Structure):
 _fields_=[(n,ctypes.c_ulonglong)for n in("r15","r14","r13","r12","rbp","rbx","r11","r10","r9","r8","rax","rcx","rdx","rsi","rdi","orig_rax","rip","cs","eflags","rsp","ss","fs_base","gs_base","ds","es","fs","gs")]
class Iovec(ctypes.Structure):
 _fields_=[("iov_base",ctypes.c_void_p),("iov_len",ctypes.c_size_t)]
def ptracer():
 lib=ctypes.CDLL(None,use_errno=True);lib.ptrace.restype=ctypes.c_long
 def call(req,pid,addr=0,data=0):
  value=lib.ptrace(ctypes.c_uint(req),ctypes.c_uint(pid),ctypes.c_void_p(addr),ctypes.c_void_p(data))
  if value==-1:raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
  return value
 return lib,call
def writeall(fd,raw):
 at=0
 while at<len(raw):at+=os.write(fd,raw[at:])
def request(path,name=b"",op=1):
 return PACK(WORD("HGLARQ01"),1,len(path),len(name),17,op,32,0)+path+name+ASCII
def scenarios():
 rows=[];normal=b"x first\nafter ok\nlast end\n";long=b"x "+b"v"*1100+b"\nafter ok\nlast end\n"
 def add(name,data=normal,query=b"x",**plan):rows.append(dict(name=name,data=data,query=query,plan=plan))
 add("whole-normal")
 for n in(1,2,7,17,398,399,400,4095):add("first-read-short-"+str(n),long,b"after",limits={"1":n})
 for e in(4,5,11,9,12,22):
  add("outer-read-error-"+str(e),errors={"1":e})
  add("outer-partial-error-"+str(e),long,b"after",limits={"1":17},errors={"2":e})
  add("inner-drain-error-"+str(e),long,b"after",limits={"1":399},errors={"2":e})
  add("inner-partial-error-"+str(e),long,b"after",limits={"1":399,"2":17},errors={"3":e})
 add("inner-two-errors",long,b"after",limits={"1":399},errors={"2":4,"3":5})
 add("inner-two-EAGAIN",long,b"after",limits={"1":399},errors={"2":11,"3":11})
 for n in(1,2,3):add("forced-eof-"+str(n),long,b"after",limits={"1":399,"2":17},zeros=[n])
 for block in(1,7,399,400,4096,8192,16384,0,-1):add("fstat-block-"+str(block),normal,b"after",block=block)
 for major in(1,4,135,136,143,144):add("fstat-char-major-"+str(major),normal,b"after",character_major=major)
 for e in(4,5,11,25):add("isatty-error-"+str(e),normal,b"after",character_major=1,ioctl_error=e)
 add("isatty-success",normal,b"after",character_major=1,ioctl_success=True)
 for e in(4,5):add("fstat-error-"+str(e),stat_error=e);add("open-error-"+str(e),open_error=e);add("close-error-"+str(e),close_error=e)
 add("nul-inner-retry",b"x v\0hidden\nnext miss\nlast end\n",b"last",limits={"1":11},errors={"2":4})
 return rows
def child(a,d,row):
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 native=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);real=FN(native._address)
 old=ctypes.CDLL(str(a.reference)).alias_query;old.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];old.restype=ctypes.c_uint64
 lib=ctypes.CDLL(str(a.library));apis={}
 for name,args,res in(("create",[ctypes.c_void_p,ctypes.c_uint64],ctypes.c_int64),("invoke",[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint64),("output",[ctypes.c_void_p],ctypes.c_void_p),("release",[ctypes.c_void_p],ctypes.c_int64),("destroy",[ctypes.c_void_p],ctypes.c_int64)):
  f=getattr(lib,"host_observation_gnu_alias_"+name);f.argtypes=args;f.restype=res;apis[name]=f
 fd=os.open(d/"whole-buffers.bin.gz",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);z=zlib.compressobj(1,zlib.DEFLATED,31);digest=hashlib.sha256();frames=[];errors=[]
 def root(ip,insize,op,outsize,wp,worksize):
  try:
   before=[ctypes.string_at(ptr,n)for ptr,n in((ip,insize),(op,outsize),(wp,worksize))]
   code=int(real(ip,insize,op,outsize,wp,worksize));after=[ctypes.string_at(ptr,n)for ptr,n in((ip,insize),(op,outsize),(wp,worksize))]
   copies=[ctypes.create_string_buffer(b"\x91"*32+raw+b"\x73"*32,len(raw)+64)for raw in before]
   again=int(real(*sum(([ctypes.addressof(b)+32,len(raw)]for b,raw in zip(copies,before)),[])))
   assert code==again and after==[b.raw[32:-32]for b in copies]and before[0]==after[0]
   assert all(b.raw[:32]==b"\x91"*32 and b.raw[-32:]==b"\x73"*32 for b in copies)
   wire=PACK(code,*map(len,before),*map(len,after))+b"".join(before+after);digest.update(wire);piece=z.compress(wire)
   if piece:writeall(fd,piece)
   frames.append(dict(code=code,input=insize,output=outsize,workspace=worksize,action=list(struct.unpack_from("<16Q",after[2],256))if code==0xfffffff0 else None));return code
  except BaseException as error:errors.append(repr(error));return 0xffffffff
 callback=FN(root);dummy=native._address
 desc=PACK(WORD("HGLAVC01"),1,ctypes.cast(callback,ctypes.c_void_p).value,*([dummy]*10),0,0,0,*([dummy]*6),0,0,dummy,dummy,*([dummy]*6))
 descbuf=ctypes.create_string_buffer(desc,256);ctx=apis["create"](descbuf,256);assert ctx>0
 path=os.fsencode(d/"files");raw=request(path,row["query"]);inp=ctypes.create_string_buffer(raw,len(raw));expected=ctypes.create_string_buffer(1048576)
 libc,ptrace=ptracer();libc.syscall.restype=ctypes.c_long
 def mark(phase):libc.syscall(ctypes.c_long(39),ctypes.c_ulonglong(MARK),ctypes.c_ulonglong(phase))
 ptrace(0,0);os.kill(os.getpid(),signal.SIGSTOP)
 mark(1);wanted=int(old(inp,len(raw),expected,len(expected)));mark(0)
 want=expected.raw[:wanted];(d/"original.bin").write_bytes(want)
 mark(2);got=int(apis["invoke"](ctx,inp,len(raw)));mark(0)
 actual=ctypes.string_at(apis["output"](ctx),got)if got<0xffff0000 else b"";(d/"native.bin").write_bytes(actual)
 assert not errors and got==wanted and actual==want,(errors,got,wanted,[(i,x,y)for i,(x,y)in enumerate(zip(actual,want))if x!=y][:40],frames[-4:])
 assert apis["release"](ctx)==0
 snapshot=request(path,op=2);wire=ctypes.create_string_buffer(snapshot,len(snapshot));needed=int(old(wire,len(snapshot),expected,len(expected)))
 code=int(apis["invoke"](ctx,wire,len(snapshot)));observed=ctypes.string_at(apis["output"](ctx),code)if code<0xffff0000 else b""
 (d/"original-snapshot.bin").write_bytes(expected.raw[:needed]);(d/"native-snapshot.bin").write_bytes(observed)
 assert code==needed and observed==expected.raw[:needed],(code,needed)
 assert apis["release"](ctx)==0 and apis["destroy"](ctx)==0
 tail=z.flush()
 if tail:writeall(fd,tail)
 os.close(fd)
 report=dict(status="PASS",result=PIN(actual),snapshot=PIN(observed),whole_native_buffer_calls=len(frames),frames=frames,corpus_sha256=digest.hexdigest())
 (d/"child.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");native.close()
def observe(a,out,row):
 d=out/row["name"];d.mkdir();(d/"files").mkdir();file=d/"files/locale.alias";file.write_bytes(row["data"]);path=os.fsencode(file)
 lib,ptrace=ptracer();lib.process_vm_readv.restype=ctypes.c_ssize_t;lib.process_vm_writev.restype=ctypes.c_ssize_t
 pid=os.fork()
 if pid==0:
  try:child(a,d,row)
  except BaseException:
   traceback.print_exc(file=(d/"failure.txt").open("w"));os._exit(90)
  os._exit(0)
 def readmem(addr,n):
  b=ctypes.create_string_buffer(n);l=Iovec(ctypes.addressof(b),n);r=Iovec(addr,n)
  got=lib.process_vm_readv(ctypes.c_int(pid),ctypes.byref(l),1,ctypes.byref(r),1,0);assert got>=0,(addr,n,ctypes.get_errno());return b.raw[:got]
 def writemem(addr,raw):
  raw=bytes(raw);b=ctypes.create_string_buffer(raw,len(raw));l=Iovec(ctypes.addressof(b),len(raw));r=Iovec(addr,len(raw))
  got=lib.process_vm_writev(ctypes.c_int(pid),ctypes.byref(l),1,ctypes.byref(r),1,0);assert got==len(raw),(got,len(raw),ctypes.get_errno())
 def cstring(addr):
  data=b""
  while len(data)<4096:
   part=readmem(addr+len(data),256)
   if b"\0"in part:return data+part.split(b"\0",1)[0]
   assert part;data+=part
  return data
 traces={1:[],2:[]};phase=0;fds=set();pending=None;readcount=0;stops=0;mutations={1:[],2:[]};reg=Registers();started=time.monotonic();plan=row["plan"]
 try:
  _,status=os.waitpid(pid,0);assert os.WIFSTOPPED(status),(row["name"],status)
  ptrace(0x4200,pid,0,1|(1<<20));ptrace(24,pid)
  while True:
   _,status=os.waitpid(pid,0)
   if os.WIFEXITED(status)or os.WIFSIGNALED(status):
    assert os.waitstatus_to_exitcode(status)==0,(row["name"],status,(d/"failure.txt").read_text()if(d/"failure.txt").exists()else"");break
   sig=os.WSTOPSIG(status);assert time.monotonic()-started<120,(row["name"],"observer deadline")
   if sig==(signal.SIGTRAP|0x80):
    info=ctypes.create_string_buffer(128);ptrace(0x420e,pid,128,ctypes.addressof(info));kind=info.raw[0];assert kind in(1,2)
    ptrace(12,pid,0,ctypes.addressof(reg));stops+=1
    if kind==1:
     assert pending is None
     nr=reg.orig_rax
     if nr==39 and reg.rdi==MARK:
      phase=int(reg.rsi);assert phase in(0,1,2);fds.clear();readcount=0
     elif phase:
      event=None
      if nr in(2,257):
       name=cstring(reg.rdi if nr==2 else reg.rsi)
       if name==path:event=dict(op="open",flags=int(reg.rsi if nr==2 else reg.rdx),inject=plan.get("open_error"))
      elif reg.rdi in fds:
       if nr==5:event=dict(op="fstat",address=int(reg.rsi),inject=plan.get("stat_error"))
       elif nr==0:
        readcount+=1;event=dict(op="read",address=int(reg.rsi),count=int(reg.rdx),read_index=readcount,inject=plan.get("errors",{}).get(str(readcount)))
        if readcount in plan.get("zeros",[]):event["zero"]=True
        limit=plan.get("limits",{}).get(str(readcount))
        if limit is not None and limit<reg.rdx:
         reg.rdx=limit;ptrace(13,pid,0,ctypes.addressof(reg));event["limit"]=limit;mutations[phase].append(dict(op="short-read",index=readcount,limit=limit))
       elif nr==16:event=dict(op="ioctl",request=int(reg.rsi),address=int(reg.rdx),inject=plan.get("ioctl_error"),zero=plan.get("ioctl_success",False))
       elif nr==3:event=dict(op="close",fd=int(reg.rdi),inject=plan.get("close_error"))
      if event is not None:
       event["phase"]=phase;pending=event
       if event.get("inject")or event.get("zero"):
        reg.orig_rax=MASK;ptrace(13,pid,0,ctypes.addressof(reg));mutations[phase].append(dict(op=event["op"],errno=event.get("inject",0),zero=event.get("zero",False),read_index=event.get("read_index")))
    elif pending is not None:
     ev=pending;pending=None;part=ev["phase"]
     if ev.get("inject")or ev.get("zero"):
      value=-ev["inject"]if ev.get("inject")else 0;reg.rax=value&MASK;ptrace(13,pid,0,ctypes.addressof(reg))
      if ev["op"]=="ioctl"and ev.get("zero"):writemem(ev["address"],b"\0"*44)
     result=ctypes.c_longlong(reg.rax).value;record={k:v for k,v in ev.items()if k not in("address","fd","phase","inject","zero")}
     if ev["op"]=="open":
      if result>=0:fds.add(result);record["result"]=0
      else:record["result"]=result
     else:record["result"]=result
     if ev["op"]=="fstat"and result==0:
      raw=bytearray(readmem(ev["address"],144));assert len(raw)==144
      if "block"in plan:struct.pack_into("<q",raw,56,plan["block"])
      if "character_major"in plan:
       struct.pack_into("<I",raw,24,(struct.unpack_from("<I",raw,24)[0]&4095)|8192);major=plan["character_major"];dev=((major&0xfff)<<8)|((major&~0xfff)<<32);struct.pack_into("<Q",raw,40,dev)
      writemem(ev["address"],raw);record.update(mode=struct.unpack_from("<I",raw,24)[0],rdev=struct.unpack_from("<Q",raw,40)[0],block=struct.unpack_from("<q",raw,56)[0])
     if ev["op"]=="read"and result>0:record["bytes"]=readmem(ev["address"],result).hex()
     if ev["op"]=="close":fds.discard(ev["fd"])
     traces[part].append(record)
    ptrace(24,pid)
   else:
    assert sig in(signal.SIGTRAP,signal.SIGSTOP),(row["name"],sig);ptrace(24,pid)
  assert pending is None and traces[1]==traces[2],(row["name"],traces)
  assert mutations[1]==mutations[2],(row["name"],mutations)
 finally:
  (d/"kernel-trace.json").write_text(json.dumps(dict(original=traces[1],native=traces[2],mutations=mutations,syscall_stops=stops,plan=plan),sort_keys=True,indent=2)+"\n")
  try:
   ended,status=os.waitpid(pid,os.WNOHANG)
   if ended==0:os.kill(pid,signal.SIGKILL);os.waitpid(pid,0)
  except ChildProcessError:pass
 child_report=json.loads((d/"child.json").read_bytes());corpus=gzip.decompress((d/"whole-buffers.bin.gz").read_bytes());assert PIN(corpus)["sha256"]==child_report["corpus_sha256"]
 return dict(name=row["name"],status="PASS",plan=plan,events=len(traces[1]),mutations=len(mutations[1]),native_calls=child_report["whole_native_buffer_calls"],result=child_report["result"],snapshot=child_report["snapshot"],corpus=PIN(corpus),trace=PIN((d/"kernel-trace.json").read_bytes()),elapsed_seconds=time.monotonic()-started)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","manifest","reference","library","output"):p.add_argument("--"+n,type=Path,required=True)
 for n in("manifest-sha256","reference-sha256","library-sha256"):p.add_argument("--"+n,required=True)
 p.add_argument("--smoke",action="store_true");a=p.parse_args()
 for path,pin in((a.library,a.library_sha256),(a.reference,a.reference_sha256)):assert PIN(path.read_bytes())["sha256"]==pin
 out=a.output.resolve();out.mkdir(parents=True,exist_ok=False);rows=[];started=time.monotonic();cases=scenarios()
 if a.smoke:cases=cases[:2]+[x for x in cases if x["name"]in("inner-drain-error-4","inner-partial-error-11","fstat-char-major-1")]
 for case in cases:
  rows.append(observe(a,out,case));print("PASS",case["name"],flush=True)
 report=dict(schema="hepta.runtime.gnu-alias.actual-FILE-faults.v1",status="PASS",smoke_only=a.smoke,cases=rows,actual_scenarios=len(rows),whole_original_and_native_effect_traces_equal=True,full_result_and_map_cursor_equal=True,complete_three_buffer_replays=sum(r["native_calls"]for r in rows),matched_injections=sum(r["mutations"]for r in rows),reference=PIN(a.reference.read_bytes()),library=PIN(a.library.read_bytes()),manifest_sha256=a.manifest_sha256,full_resolver_closed=False,elapsed_seconds=time.monotonic()-started)
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in("status","smoke_only","actual_scenarios","complete_three_buffer_replays","matched_injections","elapsed_seconds")}),flush=True)
if __name__=="__main__":main()
