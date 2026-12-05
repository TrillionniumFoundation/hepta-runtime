#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Inject one actual mapping syscall error and verify retained cleanup ownership."""
from pathlib import Path
import argparse,ctypes,hashlib,json,os,signal,struct,sys,time,traceback
PACK=lambda *x:struct.pack("<"+"Q"*len(x),*x)
WORD=lambda x:int.from_bytes(x.encode(),"little")
U64=lambda p,n:ctypes.c_uint64.from_address(p+n).value
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
MASK=(1<<64)-1;MARK=0x4849414c4f43414c
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
class Registers(ctypes.Structure):
 _fields_=[(n,ctypes.c_ulonglong)for n in("r15","r14","r13","r12","rbp","rbx","r11","r10","r9","r8","rax","rcx","rdx","rsi","rdi","orig_rax","rip","cs","eflags","rsp","ss","fs_base","gs_base","ds","es","fs","gs")]
def ptracer():
 lib=ctypes.CDLL(None,use_errno=True);lib.ptrace.restype=ctypes.c_long
 def ptrace(req,pid,addr=0,data=0):
  v=lib.ptrace(ctypes.c_uint(req),ctypes.c_uint(pid),ctypes.c_void_p(addr),ctypes.c_void_p(data))
  if v==-1:raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
  return v
 return lib,ptrace
def child(a,dest,mode):
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 mod=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);lib=ctypes.CDLL(str(a.library));libc,ptrace=ptracer();libc.syscall.restype=ctypes.c_long
 functions={}
 for name,args,res in(("create",[ctypes.c_void_p,ctypes.c_uint64],ctypes.c_int64),("invoke",[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint64),("release",[ctypes.c_void_p],ctypes.c_int64),("destroy",[ctypes.c_void_p],ctypes.c_int64)):
  f=getattr(lib,"host_observation_locale_mapping_"+name);f.argtypes=args;f.restype=res;functions[name]=f
 values={};state={};failures=[];events=[]
 def mark(nr,target,error):libc.syscall(ctypes.c_long(39),ctypes.c_ulonglong(MARK),ctypes.c_ulonglong(nr),ctypes.c_ulonglong(target),ctypes.c_ulonglong(error))
 def root(ip,insize,op,outsize,wp,worksize):
  try:
   if state["waiting"]:
    ack=[U64(wp+256,i)for i in range(0,128,8)];assert ack[8]==state["seq"];state["waiting"]=False;state["actions"][state["i"]][1](ack);events.append(ack);state["i"]+=1
   if state["i"]==len(state["actions"]):ctypes.memmove(op,PACK(WORD("HOBLRS01"),1,0,0),32);return 32
   opcode,args,writes=state["actions"][state["i"]][0]()
   for offset,data in writes:assert offset+len(data)<=worksize;ctypes.memmove(wp+offset,data,len(data))
   seq=U64(wp,16)+1;ctypes.c_uint64.from_address(wp+16).value=seq;state["seq"]=seq;state["waiting"]=True;ctypes.memmove(wp+256,PACK(WORD("HJAUA001"),seq,opcode,*args,*([0]*8)),128);return 0xfffffff0
  except BaseException as e:failures.append(repr(e));return 0xffffffff
 cb=FN(root);pointer=ctypes.cast(cb,ctypes.c_void_p).value;d=PACK(WORD("HLOMVC01"),1,pointer,*([mod._address]*10),0,0,0,*([mod._address]*6),0,0,mod._address,mod._address,*([mod._address]*6));assert len(d)==256;raw=ctypes.create_string_buffer(d,256);ctx=functions["create"](raw,256);assert ctx>0;values["ctx"]=ctx
 path=dest/"mapped-file";path.write_bytes(b"locale"*1000);name=os.fsencode(path)
 def expect_zero(ack):assert ack[9]==ack[10]==0,ack
 def save_fd(ack):assert ack[10]==0 and ack[9]>0;values["fd"]=ack[9]
 def save_map(ack):assert ack[10]==0 and ack[9]>0;values["map"]=ack[9]
 open_action=(lambda:(4,[4096,len(name),os.O_RDONLY|os.O_CLOEXEC,0,0],[(4096,name+b"\0")]),save_fd)
 map_action=(lambda:(43,[1,values["fd"],6000,0,0],[]),save_map)
 close_action=(lambda:(11,[values["fd"],0,0,0,0],[]),expect_zero)
 def run(actions,bad=False):
  state.clear();state.update(actions=actions,i=0,waiting=False);b=ctypes.create_string_buffer(b"fault");code=functions["invoke"](ctx,b,5);assert not failures,failures
  if bad:assert code>=0xffff0000 and state["i"]<len(actions);return code
  assert code==32 and state["i"]==len(actions);assert functions["release"](ctx)==0;return code
 preload=mode in("explicit-data","explicit-cell","destroy-data","destroy-cell")
 if preload:
  run([open_action,map_action,close_action]);record=U64(ctx,13200);address=U64(record,16);assert U64(record,24)==6000
 count_before=len(os.listdir("/proc/self/fd"))
 ptrace(0,0);os.kill(os.getpid(),signal.SIGSTOP)
 details={}
 if mode.startswith("explicit-"):
  target=address if mode=="explicit-data"else record
  def prepare():mark(11,target,4);return 43,[2,values["map"],0,0,0],[]
  def complete(ack):
   assert ack[10]==(4 if mode=="explicit-data"else 0)and ack[9]==0
   assert U64(ctx,13200)==record
   assert U64(record,24)==(6000 if mode=="explicit-data"else 0)
   if mode=="explicit-data":assert ctypes.string_at(address,6)==b"locale"
  run([(prepare,complete)])
  if mode=="explicit-data":run([(lambda:(43,[2,values["map"],0,0,0],[]),expect_zero)])
  details["retained_cell_before_destroy"]=bool(U64(ctx,13200));assert functions["destroy"](ctx)==0
 elif mode.startswith("destroy-"):
  mark(11,address if mode=="destroy-data"else record,4);result=functions["destroy"](ctx);assert result==-4
  assert U64(ctx,13200)==record and U64(ctx,168)==1 and U64(ctx,64)==0
  assert U64(record,24)==(6000 if mode=="destroy-data"else 0)
  if mode=="destroy-data":assert ctypes.string_at(address,6)==b"locale"
  details["first_destroy"]=result;assert functions["destroy"](ctx)==0
 elif mode=="failed-map-cell":
  def prepare():mark(11,0,4);return 43,[1,values["fd"],0,0,0],[]
  def complete(ack):assert ack[9]==0 and ack[10]==22;assert U64(ctx,13200)>0 and U64(U64(ctx,13200),24)==0
  run([open_action,(prepare,complete),close_action]);assert functions["destroy"](ctx)==0
 elif mode in("file-ENOSYS","file-EINTR"):
  error=38 if mode=="file-ENOSYS"else 4
  def prepare():mark(9,2,error);return 43,[1,values["fd"],6000,0,0],[]
  def complete(ack):assert ack[9]==0 and ack[10]==error;assert U64(ctx,13200)==0
  run([open_action,(prepare,complete),close_action]);assert functions["destroy"](ctx)==0
 elif mode=="record-ENOMEM":
  def prepare():mark(9,0x22,12);return 43,[1,values["fd"],6000,0,0],[]
  code=run([open_action,(prepare,save_map),close_action],bad=True);assert code==0xfffffffc and U64(ctx,13200)==0;assert functions["destroy"](ctx)==0;details["raw_code"]=code
 else:raise AssertionError(mode)
 count_after=len(os.listdir("/proc/self/fd"));assert count_after==count_before,(count_before,count_after)
 report=dict(status="PASS",mode=mode,events=events,details=details,fd_before=count_before,fd_after=count_after,retained_resources_released_after_single_injected_failure=True);(dest/"child.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");mod.close()
def observe(a,out,mode):
 dest=out/mode;dest.mkdir();lib,ptrace=ptracer();pid=os.fork()
 if pid==0:
  try:child(a,dest,mode)
  except BaseException:traceback.print_exc(file=(dest/"failure.txt").open("w"));os._exit(90)
  os._exit(0)
 rows=[];reg=Registers();armed=None;pending=None;injected=0;stops=0;started=time.monotonic()
 try:
  _,status=os.waitpid(pid,0);assert os.WIFSTOPPED(status),(mode,status)
  ptrace(0x4200,pid,0,1|(1<<20));ptrace(24,pid)
  while True:
   _,status=os.waitpid(pid,0)
   if os.WIFEXITED(status)or os.WIFSIGNALED(status):
    assert os.waitstatus_to_exitcode(status)==0,(mode,status,(dest/"failure.txt").read_text()if(dest/"failure.txt").exists()else"");break
   sig=os.WSTOPSIG(status);assert time.monotonic()-started<120
   if sig==(signal.SIGTRAP|0x80):
    info=ctypes.create_string_buffer(128);ptrace(0x420e,pid,128,ctypes.addressof(info));kind=info.raw[0];assert kind in(1,2);ptrace(12,pid,0,ctypes.addressof(reg));stops+=1
    if kind==1:
     if reg.orig_rax==39 and reg.rdi==MARK:
      assert armed is None and injected==0;armed=(reg.rsi,reg.rdx,reg.r10);rows.append(dict(kind="armed",syscall=armed[0],target=armed[1],errno=armed[2]))
     elif armed is not None:
      nr,target,error=armed
      matched=reg.orig_rax==nr and ((nr==9 and reg.r10==target)or(nr==11 and (reg.rdi==target if target else reg.rsi==8192)))
      if matched:
       rows.append(dict(kind="inject-entry",syscall=nr,arguments=[reg.rdi,reg.rsi,reg.rdx,reg.r10,reg.r8,reg.r9]));pending=error;reg.orig_rax=MASK;ptrace(13,pid,0,ctypes.addressof(reg))
    elif pending is not None:
     reg.rax=(-pending)&MASK;ptrace(13,pid,0,ctypes.addressof(reg));rows.append(dict(kind="inject-exit",result=-pending));pending=None;armed=None;injected+=1
    ptrace(24,pid)
   else:
    assert sig in(signal.SIGTRAP,signal.SIGSTOP),(mode,sig);ptrace(24,pid)
  assert injected==1 and pending is None and armed is None
 finally:
  (dest/"kernel-trace.json").write_text(json.dumps(dict(events=rows,syscall_stops=stops,injections=injected),sort_keys=True,indent=2)+"\n")
  try:
   ended,status=os.waitpid(pid,os.WNOHANG)
   if ended==0:os.kill(pid,signal.SIGKILL);os.waitpid(pid,0)
  except ChildProcessError:pass
 result=json.loads((dest/"child.json").read_bytes());result.update(syscall_stops=stops,injections=injected,trace=PIN((dest/"kernel-trace.json").read_bytes()),elapsed_seconds=time.monotonic()-started);return result
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","manifest","library","output"):p.add_argument("--"+n,type=Path,required=True)
 for n in("manifest-sha256","library-sha256"):p.add_argument("--"+n,required=True)
 a=p.parse_args();assert PIN(a.library.read_bytes())["sha256"]==a.library_sha256;out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);started=time.monotonic();rows=[]
 for mode in("explicit-data","explicit-cell","destroy-data","destroy-cell","failed-map-cell","file-ENOSYS","file-EINTR","record-ENOMEM"):
  rows.append(observe(a,out,mode));print("PASS",mode,flush=True)
 report=dict(status="PASS",actual_kernel_fault_cases=len(rows),single_syscall_injections=sum(r["injections"]for r in rows),library=PIN(a.library.read_bytes()),manifest_sha256=a.manifest_sha256,cases=rows,qualification_parent_is_callback_fixture=True,full_GNU_file_load_policy_qualified=False,elapsed_seconds=time.monotonic()-started);(out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in("status","actual_kernel_fault_cases","single_syscall_injections","elapsed_seconds")}),flush=True)
if __name__=="__main__":main()
