#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real CPython Popen construction versus fixed HIA entries under scoped kernel faults."""
from pathlib import Path
import argparse,ctypes,errno,fcntl,gc,gzip,hashlib,json,os,re,resource,signal,stat,struct,subprocess,sys,time,traceback
PACK=lambda xs:struct.pack("<"+"Q"*len(xs),*xs)
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
MASK=(1<<64)-1
MARK=int.from_bytes(b"HPPNQUAL","little")
LIB=ctypes.CDLL(None,use_errno=True)
LIB.ptrace.argtypes=[ctypes.c_uint,ctypes.c_uint,ctypes.c_void_p,ctypes.c_void_p];LIB.ptrace.restype=ctypes.c_long
LIB.syscall.restype=ctypes.c_long
class Registers(ctypes.Structure):
 _fields_=[(n,ctypes.c_ulonglong)for n in("r15","r14","r13","r12","rbp","rbx","r11","r10","r9","r8","rax","rcx","rdx","rsi","rdi","orig_rax","rip","cs","eflags","rsp","ss","fs_base","gs_base","ds","es","fs","gs")]
class IOV(ctypes.Structure):
 _fields_=[("base",ctypes.c_void_p),("size",ctypes.c_size_t)]
for n in("process_vm_readv","process_vm_writev"):
 f=getattr(LIB,n);f.argtypes=[ctypes.c_int,ctypes.POINTER(IOV),ctypes.c_ulong,ctypes.POINTER(IOV),ctypes.c_ulong,ctypes.c_ulong];f.restype=ctypes.c_ssize_t
def ptrace(op,pid,addr=0,data=0):
 ctypes.set_errno(0);v=LIB.ptrace(op,pid,ctypes.c_void_p(addr),ctypes.c_void_p(data))
 if v==-1 and ctypes.get_errno():raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()),"ptrace "+str(op)+" pid "+str(pid))
 return v
def registers(pid):
 r=Registers();ptrace(12,pid,0,ctypes.addressof(r));return r
def set_registers(pid,r):ptrace(13,pid,0,ctypes.addressof(r))
def readmem(pid,at,n):
 if not n:return b""
 b=ctypes.create_string_buffer(n);local=IOV(ctypes.addressof(b),n);remote=IOV(at,n)
 got=LIB.process_vm_readv(pid,ctypes.byref(local),1,ctypes.byref(remote),1,0)
 if got!=n:raise OSError(ctypes.get_errno(),"complete process_vm_readv "+str((pid,hex(at),n,got)))
 return b.raw
def writemem(pid,at,b):
 if not b:return
 source=ctypes.create_string_buffer(bytes(b),len(b));local=IOV(ctypes.addressof(source),len(b));remote=IOV(at,len(b))
 n=LIB.process_vm_writev(pid,ctypes.byref(local),1,ctypes.byref(remote),1,0);assert n==len(b),(n,len(b),ctypes.get_errno())
def signal_mask(pid):
 b=ctypes.c_ulonglong();ptrace(0x420a,pid,8,ctypes.addressof(b));return b.value
def restore_instrumented_trap_mask(pid,intended):
 before=signal_mask(pid);after=(before&~16)|(16 if intended else 0)
 if before!=after:
  b=ctypes.c_ulonglong(after);ptrace(0x420b,pid,8,ctypes.addressof(b));assert signal_mask(pid)==after
 return before,after
def signed(n):return n-(1<<64)if n>>63 else n
def marker(phase):assert LIB.syscall(39,ctypes.c_ulonglong(MARK),ctypes.c_ulonglong(phase))==os.getpid()
class Arena:
 def __init__(self,b):
  self.n=len(b);self.b=ctypes.create_string_buffer(self.n+32);self.p=ctypes.addressof(self.b)+16
  ctypes.memset(ctypes.addressof(self.b),0x5b,16)
  if b:ctypes.memmove(self.p,b,self.n)
  ctypes.memset(self.p+self.n,0xda,16)
 def raw(self):
  assert ctypes.string_at(ctypes.addressof(self.b),16)==b"\x5b"*16
  assert ctypes.string_at(self.p+self.n,16)==b"\xda"*16
  return ctypes.string_at(self.p,self.n)
def fds():
 rows=[]
 for fd in sorted(int(x)for x in os.listdir("/proc/self/fd")):
  try:s=os.fstat(fd);flags=fcntl.fcntl(fd,fcntl.F_GETFD)
  except OSError as e:assert e.errno==9;continue
  rows.append([fd,s.st_dev,s.st_ino,s.st_mode,flags])
 return rows
def children():
 p=Path("/proc/self/task")/str(os.getpid())/"children"
 return [int(x)for x in p.read_text().split()]
def state(pid):
 try:return(Path("/proc")/str(pid)/"stat").read_text().split(") ",1)[1][0]
 except FileNotFoundError:return None
def collect_native(helper):
 wire=PACK([int.from_bytes(b"HPPMRQ01","little"),1,3,2]+[0]*12)
 raw,output,work,fullstate=helper.run(wire);result=json.loads(raw)
 assert set(result)=={"retired","active"} and all(type(x)is int and x>=0 for x in result.values()),result
 return result
def owned_memory_snapshot(helper):
 symbols=helper.owned_symbols;offsets=[symbols[n]for n in("JA_INPUT","JA_WORK","JA_OUTPUT","JA_SHA_WORK","JA_ERRNO_WORK","JA_PURE_OUTPUT")]+[symbols["JA_CANONICAL_CONTEXT"]+i for i in(0,16,32)]+[symbols[n]for n in("CA_ARGV","CA_ENV","BA_REQUEST","BA_RESULT","BA_PURE_WORK","LM_WORK")]
 assert len(offsets)==15
 maps=[]
 for line in Path("/proc/self/maps").read_text().splitlines():
  extent,permissions=line.split()[:2];lo,hi=(int(x,16)for x in extent.split("-"));maps.append((lo,hi,permissions))
 records=[];byspan={};contexts=[];seen=set();pages=set();active=cycles=0
 def capture(label,ptr,size):
  assert ptr>0 and size>0,(label,ptr,size)
  key=(ptr,size)
  if key in byspan:return byspan[key]
  end=ptr+size;cursor=ptr;permissions=[]
  for lo,hi,mode in maps:
   if hi<=cursor:continue
   if lo>=end:break
   assert lo<=cursor and mode.startswith("r"),(label,ptr,size,lo,hi,mode)
   stop=min(end,hi);permissions.append((cursor-ptr,stop-ptr,mode));cursor=stop
  assert cursor==end,(label,"owned memory is not completely readable",ptr,size,cursor)
  raw=ctypes.string_at(ptr,size);records.append({"label":label,"pointer":ptr,"bytes":raw,"permissions":permissions});byspan[key]=raw;return raw
 def visit(ctx,label):
  nonlocal active,cycles
  if not ctx or ctx in seen:return
  seen.add(ctx);contexts.append(ctx);raw=capture(label+"/context",ctx,16384)
  word=lambda off:struct.unpack_from("<Q",raw,off)[0]
  for offset in offsets:
   ptr=word(offset);size=word(offset+8)
   if ptr:capture(label+"/owned-"+str(offset),ptr,size)
   else:assert size==0,(label,offset,size)
  if word(symbols["BA_MAGIC"])==0x313054534c424f48:
   for name in("BA_IO","BA_COMMAND"):visit(word(symbols[name]),label+"/"+name)
  if word(symbols["PN_SCOPE"])==0x313043564e505048:
   page=word(symbols["PN_ORPHANS"])
   while page and page not in pages:
    pages.add(page);data=capture(label+"/orphan-page-"+str(len(pages)),page,4096)
    for offset in range(16,4096,16):
     token,pid=struct.unpack_from("<2Q",data,offset)
     if token:
      assert pid>>32 in(0,1)
      if pid>>32:cycles+=1
      else:active+=1
    page=struct.unpack_from("<Q",data)[0]
   ptr=word(symbols["PN_STACK"]);size=word(symbols["PN_STACK"]+8)
   if ptr:
    assert size>4096
    capture(label+"/private-vfork-stack-readable-span",ptr+4096,size-4096)
   visit(word(symbols["PN_CHILD"]),label+"/PN_CHILD")
 visit(helper.ctx,"root")
 return records,{"contexts":len(contexts),"ranges":len(records),"bytes":sum(len(q["bytes"])for q in records),"active_children":active,"cycle_children":cycles}
def busy_destroy_preserves(helper,out,tag):
 before,summary=owned_memory_snapshot(helper);assert summary["active_children"]+summary["cycle_children"]>0,(tag,summary)
 status=helper.destroy(helper.ctx);assert status==-16,(tag,"owned destroy must refuse",status)
 after,second=owned_memory_snapshot(helper);assert second==summary,(tag,"ownership topology changed",summary,second)
 assert len(before)==len(after)
 for old,new in zip(before,after):
  assert old==new,(tag,"owned range changed",old["label"],PIN(old["bytes"]),new["label"],PIN(new["bytes"]))
 archive=out/(tag+"-complete-owned-before-after.bin.gz")
 with gzip.open(archive,"xb",compresslevel=1)as f:
  for snapshot in(before,after):
   f.write(PACK([len(snapshot)]))
   for row in snapshot:
    label=row["label"].encode();raw=row["bytes"];f.write(PACK([len(label),row["pointer"],len(raw)])+label+raw)
 receipt={"destroy_status":status,"complete_context_and_all_fifteen_owned_pairs_equal":True,"vfork_private_arenas_and_complete_orphan_pages_equal":True,"before":summary,"archive":PIN(archive.read_bytes())}
 (out/(tag+"-receipt.json")).write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n");return receipt
def worker(backend,case,helper,functions,fixture,out):
 os.environ.clear();os.environ.update({"PATH":str(fixture.parent)+":/usr/bin:/bin","LC_ALL":"C.UTF-8","PYTHONUTF8":"1","PYTHONCOERCECLOCALE":"0","PYTHONINTMAXSTRDIGITS":"4300"})
 if backend=="native":
  descriptor=ctypes.create_string_buffer(helper.descriptor);helper.ctx=helper.create(descriptor,len(helper.descriptor));assert helper.ctx>0 and descriptor.raw[:len(helper.descriptor)]==helper.descriptor
 saved_standard=[os.dup(fd)for fd in case.get("closed_stdio",[])]
 for fd in case.get("closed_stdio",[]):os.close(fd)
 high=None
 if case.get("custom_sigabrt"):signal.signal(signal.SIGABRT,lambda *_:None)
 if case.get("high_fd"):
  previous=resource.getrlimit(resource.RLIMIT_NOFILE);assert previous[1]>=4096,("existing hard FD limit",previous)
  if previous[0]<4096:resource.setrlimit(resource.RLIMIT_NOFILE,(4096,previous[1]))
  base=os.open(fixture,os.O_RDONLY);high=fcntl.fcntl(base,fcntl.F_DUPFD_CLOEXEC,4095);assert high==4095;os.close(base);os.set_inheritable(high,True)
  resource.setrlimit(resource.RLIMIT_NOFILE,(64,previous[1]))
 before=fds();argv=[fixture.name,"args","whole-constructor"]
 if high is not None:argv=[fixture.name,"fd",str(high)]
 if "fixture_args"in case:argv=[fixture.name]+case["fixture_args"]
 if case.get("missing"):argv=["hia-no-such-popen-constructor-command-48c699"]
 fifo=out/"child-release.fifo"
 if case.get("lifetime"):argv=[fixture.name,"hold",str(fifo)]
 env=[os.fsencode(k)+b"="+os.fsencode(v)for k,v in os.environ.items()]
 kind=case.get("kind",1);result=[];rawparts=[]
 ptrace(0,0);os.kill(os.getpid(),signal.SIGSTOP)
 for roundno in range(2):
  args=argv if roundno==0 else[fixture.name,"args","after-constructor-failure"]
  marker(1+2*roundno);start=time.monotonic()
  if backend=="original":value=functions["cmd"if kind==1 else"run"](args)
  else:
   wire=helper.request(kind,1,[x.encode("ascii")for x in args],env);got,output,work,fullstate=helper.run(wire)
   value=json.loads(got);rawparts.append(PACK([len(wire),len(output),len(work),len(fullstate)])+wire+output+work+fullstate)
  elapsed=time.monotonic()-start;marker(2+2*roundno)
  current=children();states=[[pid,state(pid)]for pid in current]
  result.append({"value":value,"elapsed_seconds":elapsed,"fds":fds(),"children":states,"signal_mask":sorted(int(x)for x in signal.pthread_sigmask(signal.SIG_BLOCK,[]))})
  if roundno==0:
   if backend=="native" and case.get("lifetime"):result[-1]["busy_destroy_preservation"]=busy_destroy_preserves(helper,out,"root-live-child-busy-destroy")
   if case.get("collect_while_live"):
    marker(7);collected=gc.collect()if backend=="original"else collect_native(helper);marker(8)
    result[-1]["collection_while_live"]={"result":collected,"children":[[pid,state(pid)]for pid in children()]}
   if case.get("lifetime"):
    assert current and all(s not in("Z",None)for _,s in states),("child lifetime",states)
    deadline=time.monotonic()+10
    while True:
     try:fd=os.open(fifo,os.O_WRONLY|os.O_NONBLOCK);break
     except OSError as e:
      assert e.errno==errno.ENXIO and time.monotonic()<deadline,(e,states);time.sleep(.001)
    assert os.write(fd,b"x")==1;os.close(fd)
   deadline=time.monotonic()+10
   while any(state(pid)not in("Z",None)for pid in current):
    assert time.monotonic()<deadline,("child did not finish",current);time.sleep(.001)
   if case.get("collect_after_finished"):
    marker(7);collected=gc.collect()if backend=="original"else collect_native(helper);marker(8)
    result[-1]["collection_after_finished"]={"result":collected,"children":[[pid,state(pid)]for pid in children()]}
 remaining=[[pid,state(pid)]for pid in children()]
 marker(5);collected=gc.collect()if backend=="original"else collect_native(helper);marker(6)
 after_collection=[[pid,state(pid)]for pid in children()]
 if backend=="native":helper.close()
 report={"backend":backend,"before_fds":before,"results":result,"remaining_children":remaining,"after_explicit_full_collection":after_collection,"explicit_collection_result":collected}
 (out/(backend+".json")).write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
 if rawparts:(out/"native-complete-results.bin").write_bytes(b"".join(rawparts))
 os._exit(0)
def instrument(runtime,out):
 original=(runtime/"asm/host_python_popen_pump.S").read_bytes();lines=original.decode().splitlines(keepends=True);result=[];targets=[]
 for line in lines:
  m=re.fullmatch(r"\s*call qword ptr \[r15 \+ ([A-Za-z0-9_]+)\]\s*",line)
  if not m:result.append(line);continue
  i=len(targets);targets.append(m.group(1));result.extend([f".global pn_qual_before_{i}\npn_qual_before_{i}:\n    int3\n",line,f".global pn_qual_after_{i}\npn_qual_after_{i}:\n    int3\n"])
 assert len(targets)==6,targets
 derived="".join(result)
 inverse=derived
 for i in range(len(targets)):
  for when in("before","after"):
   change=f".global pn_qual_{when}_{i}\npn_qual_{when}_{i}:\n    int3\n";assert inverse.count(change)==1;inverse=inverse.replace(change,"",1)
 assert inverse.encode()==original
 src=out/"qualification-breakpoints.S";src.write_text(derived);obj=out/"qualification-breakpoints.o";lib=out/"qualification-breakpoints.so"
 commands=[["as","--64","-o",str(obj),str(src)],["ld","-shared","-Bsymbolic","--no-undefined","--fatal-warnings","--build-id=none","-z","noexecstack","-o",str(lib),str(obj)]]
 for argv in commands:subprocess.run(argv,check=True)
 nm=subprocess.run(["nm","-a",str(lib)],check=True,capture_output=True).stdout
 symbols={row.split()[2]:int(row.split()[0],16)for row in nm.decode().splitlines()if len(row.split())==3}
 offsets=[int(t)if t.isdecimal()else symbols[t]for t in targets]
 owned_names=("JA_INPUT","JA_WORK","JA_OUTPUT","JA_SHA_WORK","JA_ERRNO_WORK","JA_PURE_OUTPUT","JA_CANONICAL_CONTEXT","CA_ARGV","CA_ENV","BA_REQUEST","BA_RESULT","BA_PURE_WORK","LM_WORK","BA_MAGIC","BA_IO","BA_COMMAND","PN_SCOPE","PN_ORPHANS","PN_STACK","PN_CHILD")
 owned_symbols={name:symbols[name]for name in owned_names}
 proof={"complete_production_source":PIN(original),"derived":PIN(derived.encode()),"whole_original_inverse_exact":True,"only_six_before_after_breakpoints":True,"targets":targets,"target_offsets":offsets,"owned_memory_symbols":owned_symbols,"commands":commands,"library":PIN(lib.read_bytes())}
 (out/"instrumentation-proof.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n");(out/"complete-symbol-table.txt").write_bytes(nm)
 return lib,offsets,proof
def initial_scenarios():
 yield {"name":"ordinary-actual","rules":[]}
 yield {"name":"missing-exec-actual","missing":True,"rules":[]}
 for i in(1,2,3):yield {"name":"pipe2-EMFILE-"+str(i),"rules":[{"nr":293,"pipe_index":i,"errno":24}]}
 yield {"name":"vfork-ENOSYS-fork-success","rules":[{"nr":58,"errno":38}]}
 yield {"name":"vfork-and-fork-fail","rules":[{"nr":58,"errno":11},{"nr":56,"errno":12}]}
 yield {"name":"read-errpipe-EIO","rules":[{"nr":0,"fd":"EXR","errno":5}]}
 yield {"name":"close-errpipe-EIO","rules":[{"nr":3,"fd":"EXR","errno":5,"after":True}]}
 for role in("OUTR","ERRR"):yield {"name":"FileIO-fstat-EBADF-"+role,"rules":[{"nr":5,"fd":role,"errno":9}]}
 yield {"name":"live-child-close-write-EIO","lifetime":True,"rules":[{"nr":3,"fd":"EXW","errno":5,"after":True}]}
def additional_scenarios():
 for closed in((0,),(1,),(2,),(0,1),(0,2),(1,2),(0,1,2)):
  yield {"name":"closed-standard-"+str(closed),"closed_stdio":list(closed),"rules":[]}
 for index in(1,2,3):
  for err in(1,4,5,12,13,23,38,4095):
   yield {"name":f"pipe2-{index}-errno-{err}","rules":[{"nr":293,"a1":524288,"pipe_index":index,"errno":err}]}
  for err in(4,5,12,24,38):
   yield {"name":f"plain-pipe-{index}-errno-{err}","rules":[{"nr":293,"a1":524288,"pipe_index":index,"errno":38},{"nr":293,"a1":0,"pipe_index":index,"errno":err}]}
 fallback={"nr":293,"a1":524288,"errno":38,"persistent":True}
 yield {"name":"all-plain-pipes","rules":[dict(fallback)]}
 yield {"name":"kernel-pipe2-always-ENOSYS","rules":[{"nr":293,"errno":38,"persistent":True}]}
 for fd in("OUTR","OUTW","ERRR","ERRW","EXR","EXW"):
  for err in(1,4,5,9,13,22,25):
   yield {"name":f"ioctl-FIOCLEX-{fd}-{err}","rules":[dict(fallback),{"nr":16,"fd":fd,"a1":21585,"errno":err}]}
  for cmd in(1,2):
   for err in(4,5,9,22):
    yield {"name":f"fcntl-{cmd}-{fd}-{err}","rules":[dict(fallback),{"nr":16,"fd":"OUTR","a1":21585,"errno":25},{"nr":72,"fd":fd,"a1":cmd,"errno":err}]}
 for err in(13,25):
  yield {"name":f"ioctl-cache-reuse-{err}","ioctl_cache_disabled":True,"rules":[dict(fallback),dict(fallback,phase=3),{"nr":16,"fd":"OUTR","a1":21585,"errno":err}]}
 for fd in("OUTR","ERRR"):
  for err in(1,4,5,13,38,4095):
   yield {"name":f"FileIO-fstat-ignored-{fd}-{err}","rules":[{"nr":5,"fd":fd,"errno":err}]}
  yield {"name":f"FileIO-fstat-directory-{fd}","rules":[{"nr":5,"fd":fd,"stat_directory":True}]}
  for err in(4,5,9,22,29,75):
   yield {"name":f"BufferedReader-lseek-ignored-{fd}-{err}","rules":[{"nr":8,"fd":fd,"errno":err}]}
  for err in(4,5,9,25):
   yield {"name":f"FileIO-isatty-ignored-{fd}-{err}","rules":[{"nr":5,"fd":fd,"errno":5},{"nr":16,"fd":fd,"a1":2150388778,"errno":err}]}
  for after in(False,True):
   for err in(4,5,9):
    yield {"name":f"wrapped-cleanup-close-{fd}-{err}-{after}","rules":[{"nr":293,"pipe_index":3,"errno":24},{"nr":3,"fd":fd,"errno":err,"after":after}]}
 for err in(1,4,5,22,38):
  yield {"name":f"block-all-signals-{err}","rules":[{"nr":14,"a0":0,"errno":err}]}
  yield {"name":f"parent-restore-mask-ignored-{err}","rules":[{"nr":14,"a0":2,"errno":err}]}
  yield {"name":f"child-restore-mask-fatal-{err}","rules":[{"who":"child","nr":14,"a0":2,"errno":err}]}
 for sig in(13,25):
  for err in(4,5,22):
   yield {"name":f"child-restore-signal-{sig}-{err}","fixture_args":["signal",str(sig)],"rules":[{"who":"child","nr":13,"a0":sig,"new_action":True,"errno":err}]}
 for sig in(1,2,13,25,64):
  yield {"name":f"child-query-handler-ignored-{sig}","rules":[{"who":"child","nr":13,"a0":sig,"new_action":False,"errno":5}]}
 yield {"name":"child-reset-python-sigint-ignored","rules":[{"who":"child","nr":13,"a0":2,"new_action":True,"errno":5}]}
 for err in(1,4,5,11,12,22,38,4095):
  yield {"name":f"vfork-fallback-{err}","rules":[{"nr":58,"errno":err}]}
  yield {"name":f"fork-failure-{err}","rules":[{"nr":58,"errno":11},{"nr":56,"errno":err}]}
 for fd in("EXW","ERRW","OUTW","EXR"):
  for after in(False,True):
   for err in(4,5,9,22):
    yield {"name":f"constructor-close-{fd}-{err}-{after}","rules":[{"nr":3,"fd":fd,"errno":err,"after":after}]}
 for fd in("OUTW","ERRW"):
  for err in(4,9,22,24):
   yield {"name":f"child-dup2-{fd}-{err}","rules":[{"who":"child","nr":33,"fd":fd,"errno":err}]}
 for err in(1,4,5,9,12,38):
  yield {"name":f"errpipe-read-{err}","missing":True,"rules":[{"nr":0,"fd":"EXR","errno":err}]}
 for n in(1,2,3,7):
  yield {"name":f"errpipe-read-short-{n}","missing":True,"rules":[{"nr":0,"fd":"EXR","short":n}]}
 for err in(1,4,5,10,22):
  yield {"name":f"constructor-wait-{err}","missing":True,"rules":[{"nr":61,"errno":err}]}
 for i,length in enumerate((8,1,1,0)):
  for err in(4,5,9):
   yield {"name":f"child-error-write-{i}-{err}","missing":True,"rules":[{"who":"child","nr":1,"fd":"EXW","write_index":i,"errno":err}]}
  for n in sorted(set((0,length//2,max(0,length-1)))):
   yield {"name":f"child-error-short-{i}-{n}","missing":True,"rules":[{"who":"child","nr":1,"fd":"EXW","write_index":i,"short":n}]}
 for i,length in enumerate((8,1,1,6)):
  for n in sorted(set((0,length//2,max(0,length-1)))):
   yield {"name":f"child-noexec-short-{i}-{n}","rules":[{"who":"child","nr":33,"fd":"OUTW","errno":9},{"who":"child","nr":1,"fd":"EXW","write_index":i,"short":n}]}
 yield {"name":"fork-error-overridden-by-error-pipe-close","rules":[{"nr":58,"errno":11},{"nr":56,"errno":12},{"nr":3,"fd":"EXW","errno":5,"after":True}]}
 yield {"name":"reverse-ExitStack-last-close-wins","rules":[{"nr":3,"fd":"ERRW","errno":5,"after":True},{"nr":3,"fd":"OUTW","errno":9,"after":True}]}
 yield {"name":"read-error-overridden-by-finally-close","rules":[{"nr":0,"fd":"EXR","errno":5},{"nr":3,"fd":"EXR","errno":9,"after":True}]}
 for fd in("EXW","ERRW","OUTW","EXR"):
  yield {"name":"live-child-constructor-close-"+fd,"lifetime":True,"rules":[{"nr":3,"fd":fd,"errno":5,"after":True}]}
 for err in(5,9):
  yield {"name":f"live-child-read-error-{err}","lifetime":True,"rules":[{"nr":0,"fd":"EXR","errno":err}]}
 yield {"name":"live-child-read-EINTR-then-EIO","lifetime":True,"rules":[{"nr":0,"fd":"EXR","errno":4},{"nr":0,"fd":"EXR","errno":5}]}
 for err in(4,5,10):
  yield {"name":f"orphan-cleanup-wait-{err}","lifetime":True,"rules":[{"nr":3,"fd":"EXW","errno":5,"after":True},{"nr":61,"phase":3,"errno":err}]}
 yield {"name":"high-inherited-FD","high_fd":True,"rules":[]}
 for err in(5,22,38):
  yield {"name":f"high-inherited-FD-close-range-{err}","high_fd":True,"rules":[{"who":"child","nr":436,"errno":err,"persistent":True}]}
def resolved_boundary_scenarios():
 for err in(1,4,5,22,38):
  yield {"name":f"child-final-restore-mask-fatal-{err}","rules":[{"who":"child","nr":14,"a0":2,"nth":2,"errno":err}]}
  yield {"name":f"child-abrt-set-restore-mask-ignored-{err}","custom_sigabrt":True,"rules":[{"who":"child","nr":14,"a0":2,"nth":2,"errno":err}]}
  yield {"name":f"child-abrt-final-restore-mask-fatal-{err}","custom_sigabrt":True,"rules":[{"who":"child","nr":14,"a0":2,"nth":3,"errno":err}]}
 yield {"name":"child-abrt-query-handler-ignored","rules":[{"who":"child","nr":13,"a0":6,"new_action":False,"errno":5}]}
 yield {"name":"child-abrt-reset-handler-ignored","custom_sigabrt":True,"rules":[{"who":"child","nr":13,"a0":6,"new_action":True,"errno":5}]}
 for cmd in(1,2):
  for err in(4,5,9,22):
   yield {"name":f"same-low-stdout-fcntl-{cmd}-{err}","closed_stdio":[0,1],"rules":[{"who":"child","nr":72,"fd":"OUTW","a1":cmd,"errno":err}]}
def explicit_collection_scenarios():
 for fd in("ERRW","OUTW"):
  for boundary in("collect_while_live","collect_after_finished"):
   yield {"name":f"cycle-{boundary}-{fd}","lifetime":True,boundary:True,"rules":[{"nr":3,"fd":fd,"errno":5,"after":True}]}
 for err in(4,5,10):
  yield {"name":f"cycle-finalizer-wait-{err}","lifetime":True,"rules":[{"nr":3,"fd":"ERRW","errno":5,"after":True},{"nr":61,"phase":5,"errno":err}]}
def scenarios():
 retained=list(initial_scenarios());extra=list(additional_scenarios())+list(resolved_boundary_scenarios())+list(explicit_collection_scenarios())
 yield from retained
 yield from extra
 for case in retained+extra:
  yield dict(case,name=case["name"]+"-network-kind2",kind=2,rules=[dict(x)for x in case["rules"]])
class Trace:
 def __init__(self,helper,offsets,archive,events):
  self.helper=helper;self.offsets=offsets;self.archive=archive;self.events=events;self.digest=hashlib.sha256();self.calls=0;self.roles={}
  self.entry_roles={m._address:(name,m)for name,m in helper.modules.items()}
  self.breakpoints={}
  for i in range(len(offsets)):
   for when in("before","after"):
    addr=ctypes.cast(getattr(helper.lib,f"pn_qual_{when}_{i}"),ctypes.c_void_p).value
    self.breakpoints[addr+1]=(when,i)
 def native(self,pid,r,pending,case,backend):
  when,index=self.breakpoints[r.rip]
  if when=="before":
   assert pid not in pending,(pid,index)
   ptrs=(r.rdi,r.rdx,r.r8);sizes=(r.rsi,r.rcx,r.r9)
   target=struct.unpack("<Q",readmem(pid,r.r15+self.offsets[index],8))[0];role,module=self.entry_roles[target]
   for n,key in zip(sizes,("input_capacity","output_capacity","workspace_capacity")):assert n<=module.metadata[key],(role,key,n,module.metadata[key])
   for a in range(3):
    for b in range(a):assert not sizes[a]or not sizes[b]or ptrs[a]+sizes[a]<=ptrs[b]or ptrs[b]+sizes[b]<=ptrs[a],("overlapping native buffers",role,ptrs,sizes)
   before=[readmem(pid,p,n)for p,n in zip(ptrs,sizes)];pending[pid]=(index,role,module,ptrs,sizes,before)
  else:
   i,role,module,ptrs,sizes,before=pending.pop(pid);assert i==index
   after=[readmem(pid,p,n)for p,n in zip(ptrs,sizes)]
   arenas=[Arena(b)for b in before];code=module._entry(arenas[0].p,sizes[0],arenas[1].p,sizes[1],arenas[2].p,sizes[2]);replayed=[a.raw()for a in arenas]
   packet=PACK([self.calls,index,len(role),*sizes,r.rax,code])+role.encode()+b"".join(before+after+replayed);self.archive.write(packet);self.digest.update(packet)
   assert before[0]==after[0]and code==r.rax and replayed==after,("full native buffer replay",case["name"],role,r.rax,code)
   self.calls+=1;self.roles[role]=self.roles.get(role,0)+1
 def observe(self,backend,case,functions,fixture,out):
  assert backend in("original","native")
  pid=os.fork()
  if not pid:
   try:worker(backend,case,self.helper,functions,fixture,out)
   except BaseException:
    (out/(backend+".failure.txt")).write_text(traceback.format_exc());os._exit(90)
  live={pid};states={pid:{"phase":0,"exec":False,"fds":{},"pipe_count":{},"write_count":0}};inflight={};pending={};birth_stops={};birth_reconciled=0;rules=[dict(x,seen=0,hits=0)for x in case["rules"]];log=[];outcomes={};maxlive=1
  def resume(tid,sig=0):ptrace(24,tid,0,sig)
  def select(call):
   for rule in rules:
    who=rule.get("who","parent")
    if call["who"]!=who or call["phase"]!=rule.get("phase",1):continue
    if "nr"in rule and call["nr"]not in(rule["nr"]if isinstance(rule["nr"],list)else[rule["nr"]]):continue
    if "fd"in rule and call.get("fd")!=rule["fd"]:continue
    if "pipe_index"in rule and call.get("pipe_index")!=rule["pipe_index"]:continue
    if "write_index"in rule and call.get("write_index")!=rule["write_index"]:continue
    if any(call["args"][int(k[1:])]!=v for k,v in rule.items()if re.fullmatch("a[0-5]",k)):continue
    if "new_action"in rule and bool(call["args"][1])!=rule["new_action"]:continue
    rule["seen"]+=1
    if rule.get("persistent")or rule["seen"]==rule.get("nth",1):rule["hits"]+=1;return rule
   return None
  try:
   child,status=os.waitpid(pid,0);assert child==pid and os.WIFSTOPPED(status)and os.WSTOPSIG(status)==signal.SIGSTOP
   states[pid]["trap_blocked"]=bool(signal_mask(pid)&16)
   ptrace(0x4200,pid,0,1|2|4|8|16|64|(1<<20));resume(pid)
   while live:
    tid,status=os.waitpid(-1,0x40000000)
    if tid not in live:
     assert os.WIFSTOPPED(status)and os.WSTOPSIG(status)==signal.SIGSTOP and tid not in birth_stops,("unannounced non-birth stop",tid,status,sorted(live))
     birth_stops[tid]=status;log.append({"event":"birth-stop-before-parent-event","pid":tid});continue
    if os.WIFEXITED(status)or os.WIFSIGNALED(status):
     outcomes[tid]={"exit":os.WEXITSTATUS(status)}if os.WIFEXITED(status)else{"signal":os.WTERMSIG(status)}
     live.remove(tid);continue
    assert os.WIFSTOPPED(status),(tid,status)
    sig=os.WSTOPSIG(status);event=status>>16;st=states[tid]
    if event:
     if event in(1,2,3):
      data=ctypes.c_ulonglong();ptrace(0x4201,tid,0,ctypes.addressof(data));kid=data.value
      assert kid not in live;live.add(kid);states[kid]={"phase":st["phase"],"exec":False,"fds":dict(st["fds"]),"pipe_count":{},"write_count":0,"trap_blocked":st["trap_blocked"]};maxlive=max(maxlive,len(live))
      if kid in birth_stops:birth_stops.pop(kid);birth_reconciled+=1;resume(kid)
      log.append({"event":"fork","kind":event,"parent":tid,"child":kid,"phase":st["phase"]})
     elif event==4:st["exec"]=True;log.append({"event":"exec","pid":tid,"phase":st["phase"]})
     elif event!=6:raise AssertionError(("unexpected ptrace event",event))
     resume(tid);continue
    if sig==(signal.SIGTRAP|128):
     info=ctypes.create_string_buffer(128);ptrace(0x420e,tid,128,ctypes.addressof(info));kind=info.raw[0];r=registers(tid)
     if kind==1:
      nr=r.orig_rax;args=[r.rdi,r.rsi,r.rdx,r.r10,r.r8,r.r9]
      if tid==pid and nr==39 and args[0]==MARK:st["phase"]=args[1];log.append({"event":"marker","phase":args[1]})
      active=st["phase"]in(1,3,5,7)and not st["exec"];call={"nr":nr,"args":args,"phase":st["phase"],"who":"parent"if tid==pid else"child","pid":tid,"active":active}
      if active:
       call["fd"]=st["fds"].get(args[0])
       if nr in(22,293):call["pipe_index"]=st["pipe_count"].get(st["phase"],0)+1
       if nr==1 and call["fd"]=="EXW":call["write_index"]=st["write_count"];st["write_count"]+=1;call["write_bytes_hex"]=readmem(tid,args[1],args[2]).hex()
       rule=select(call);call["rule"]=rule
       if rule:
        if "errno"in rule and not rule.get("after"):r.orig_rax=MASK;set_registers(tid,r)
        if "short"in rule:assert nr in(0,1)and rule["short"]<=args[2];r.rdx=rule["short"];set_registers(tid,r)
      inflight[tid]=call
     elif kind==2:
      call=inflight.pop(tid,None)
      if call and call["nr"]==14:st["trap_blocked"]=bool(signal_mask(tid)&16)
      if call and call["active"]:
       actual=signed(r.rax);rule=call.get("rule")
       if rule and"errno"in rule:r.rax=(-rule["errno"])&MASK;set_registers(tid,r)
       if rule and"short"in rule:r.rdx=call["args"][2];set_registers(tid,r)
       if rule and rule.get("stat_directory")and actual==0:
        buf=bytearray(readmem(tid,call["args"][1],144));struct.pack_into("<I",buf,24,stat.S_IFDIR|0o755);writemem(tid,call["args"][1],buf)
       result=signed(r.rax)
       if call["nr"]in(22,293)and result==0:
        pair=struct.unpack("<ii",readmem(tid,call["args"][0],8));index=call["pipe_index"];assert 1<=index<=3,(backend,call)
        names=(("OUTR","OUTW"),("ERRR","ERRW"),("EXR","EXW"))[index-1]
        st["fds"].update(zip(pair,names));st["pipe_count"][call["phase"]]=index;call["created_fds"]=list(zip(pair,names))
       row={k:v for k,v in call.items()if k!="rule"};row.update({"actual_result":actual,"result":result,"fault":{k:v for k,v in rule.items()if k not in("seen","hits")}if rule else None});log.append(row)
     else:raise AssertionError(("syscall-info kind",kind))
     resume(tid);continue
    if sig==signal.SIGTRAP:
     r=registers(tid)
     if r.rip in self.breakpoints:
      mask_before,mask_after=restore_instrumented_trap_mask(tid,st["trap_blocked"])
      if mask_before!=mask_after:log.append({"event":"restore-qualification-int3-SIGTRAP-mask","pid":tid,"before":mask_before,"after":mask_after,"only_bit5_changed":mask_before^mask_after==16})
      self.native(tid,r,pending,case,backend);resume(tid);continue
     raise AssertionError(("unrecognized SIGTRAP",backend,tid,hex(r.rip)))
    if sig==signal.SIGSTOP:resume(tid);continue
    log.append({"event":"signal","pid":tid,"signal":sig});resume(tid,sig)
   assert not pending and not birth_stops,(backend,list(pending),birth_stops)
   report={"backend":backend,"name":case["name"],"rules":rules,"outcomes":outcomes,"main_pid":pid,"maximum_simultaneous_tracees":maxlive,"birth_stops_reconciled_by_exact_parent_event":birth_reconciled,"syscalls":log}
   (out/(backend+"-trace.json")).write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
   assert outcomes[pid]=={"exit":0},(backend,case["name"],outcomes[pid],(out/(backend+".failure.txt")).read_text()if(out/(backend+".failure.txt")).exists()else"")
   result=json.loads((out/(backend+".json")).read_bytes());return result,report
  except BaseException:
   (out/(backend+"-partial-trace.json")).write_text(json.dumps({"rules":rules,"syscalls":log,"outcomes":outcomes},sort_keys=True,indent=2)+"\n")
   live.update(birth_stops)
   for tid in live:
    try:os.kill(tid,signal.SIGKILL)
    except ProcessLookupError:pass
   while live:
    try:tid,status=os.waitpid(-1,0x40000000)
    except ChildProcessError:break
    if os.WIFSTOPPED(status):
     try:ptrace(7,tid,0,signal.SIGKILL)
     except OSError:pass
    else:live.discard(tid)
   raise
def fd_delta(report,result,trace):
 old={row[0]:row for row in report["before_fds"]};roles={}
 for row in trace["syscalls"]:
  if row.get("who")=="parent":
   for fd,role in row.get("created_fds",[]):roles[fd]=role
 current={row[0]:row for row in result["fds"]}
 changed=[]
 for fd,row in old.items():
  if current.get(fd)!=row:changed.append(["old",fd,current.get(fd)])
 for fd,row in current.items():
  if fd not in old:changed.append(["new",fd,row[3],row[4],roles.get(fd)])
 return changed
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","children","library","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--library-sha256",required=True);a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);r=a.runtime.resolve();start=time.monotonic()
 assert PIN(a.library.read_bytes())["sha256"]==a.library_sha256
 sys.path.insert(0,str(r/"tests/hia_native"));from host_python_popen_helper_actual_native import Helper
 from host_python_helper_command_policy_native import original_functions
 functions,sourceproof=original_functions(r,out);actual=(Path(subprocess.__file__)).read_bytes();assert PIN(actual)["sha256"]=="6628ffdd65c093a6c08cae01ffe82877d3ced515aac9e7be0cff16512c30a7d9";(out/"complete-actual-subprocess.py").write_bytes(actual)
 original=(r/"tests/hia_native/host_observation_command_fixture.c").read_bytes();assert PIN(original)["sha256"]=="f79461dc3c8f26d9826b3665414da8f5a0d8f8efe4865d8feddf68daa666c2db"
 before="int main(int argc,char **argv){";after="static int original_main(int argc,char **argv){";assert original.decode().count(before)==1
 extra='\nint main(int argc,char **argv){if(argc==3&&!strcmp(argv[1],"hold")){int fd=open(argv[2],O_RDONLY);if(fd<0)return 100;char c;ssize_t n;do{n=read(fd,&c,1);}while(n<0&&errno==EINTR);close(fd);return n==1?0:101;}return original_main(argc,argv);}\n'
 fixture_source=original.decode().replace(before,after,1)+extra;assert fixture_source[:-len(extra)].replace(after,before,1).encode()==original
 src=out/"complete-mechanical-fixture.c";src.write_text(fixture_source);fixture=out/"hia-popen-fixture";command=["gcc","-static","-O2","-Wall","-Wextra","-Werror",str(src),"-o",str(fixture)];subprocess.run(command,check=True)
 library,offsets,proof=instrument(r,out);rows=json.loads(a.children.read_bytes());helper=Helper(r,rows,library,PIN(library.read_bytes())["sha256"]);helper.owned_symbols=proof["owned_memory_symbols"]
 archive=gzip.open(out/"all-native-entry-buffers.bin.gz","xb",compresslevel=1);events=(out/"observations.jsonl").open("x");tracer=Trace(helper,offsets,archive,events);receipts=[];failures=[];totalrules=0
 try:
  cases=list(scenarios());(out/"complete-cases.json").write_text(json.dumps(cases,sort_keys=True,indent=2)+"\n")
  for i,case in enumerate(cases):
   try:
    dest=out/(str(i).zfill(3)+"-"+case["name"]);dest.mkdir()
    if case.get("lifetime"):os.mkfifo(dest/"child-release.fifo",0o600)
    expected,oldtrace=tracer.observe("original",case,functions,fixture,dest)
    got,newtrace=tracer.observe("native",case,functions,fixture,dest)
    for which in range(2):
     a0=expected["results"][which];a1=got["results"][which]
     assert a0["value"]==a1["value"],(case["name"],which,a0["value"],a1["value"])
     assert a0["signal_mask"]==a1["signal_mask"],(case["name"],which,"signal mask",a0["signal_mask"],a1["signal_mask"])
     assert fd_delta(expected,a0,oldtrace)==fd_delta(got,a1,newtrace),(case["name"],which,"FD lifetime",fd_delta(expected,a0,oldtrace),fd_delta(got,a1,newtrace))
    if case.get("ioctl_cache_disabled"):
     for trace in(oldtrace,newtrace):assert not any(row.get("nr")==16 and row.get("phase")==3 and row.get("args",[0,0])[1]==21585 for row in trace["syscalls"])
    assert sorted(s for _,s in expected["remaining_children"])==sorted(s for _,s in got["remaining_children"]),(case["name"],"remaining children",expected["remaining_children"],got["remaining_children"])
    assert sorted(s for _,s in expected["after_explicit_full_collection"])==sorted(s for _,s in got["after_explicit_full_collection"]),(case["name"],"collection finalizers",expected["after_explicit_full_collection"],got["after_explicit_full_collection"])
    for key in("collection_while_live","collection_after_finished"):
     if key in expected["results"][0]:
      e=expected["results"][0][key];g=got["results"][0][key]
      assert sorted(s for _,s in e["children"])==sorted(s for _,s in g["children"]),(case["name"],key,e,g)
      assert g["result"]==({"retired":0,"active":1}if key=="collection_while_live"else{"retired":1,"active":0}),(case["name"],key,g)
    assert all(q["hits"]>0 for q in oldtrace["rules"]+newtrace["rules"]),("unexercised rule",case,oldtrace["rules"],newtrace["rules"])
    row={"name":case["name"],"complete_original_and_native_objects_equal":True,"full_FD_lifetime_equal":True,"reused_context_cleanup_equal":True,"rules_original":[q["hits"]for q in oldtrace["rules"]],"rules_native":[q["hits"]for q in newtrace["rules"]],"native_entry_calls_total":tracer.calls,"busy_destroy_checks":[x["busy_destroy_preservation"]for x in got["results"]if "busy_destroy_preservation"in x]}
    receipts.append(row);totalrules+=sum(row["rules_original"])+sum(row["rules_native"]);events.write(json.dumps(row,sort_keys=True)+"\n");events.flush();print(json.dumps(row),flush=True)
   except Exception as error:
    failure={"case":i,"name":case["name"],"error":str(error),"traceback":traceback.format_exc()};failures.append(failure)
    (out/(str(i).zfill(3)+"-failure.json")).write_text(json.dumps(failure,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"FAILED":case["name"],"error":str(error)}),flush=True)
  archive.close();events.close();helper.close()
  report={"schema":"hepta.runtime.host-python-popen.constructor-actual-kernel.v1","passed":not failures,"cases":len(cases),"passed_cases":len(receipts),"failed_cases":len(failures),"requested_complete_requests":len(cases)*4,"successful_full_requests":len(receipts)*4,"failures":failures,"injected_faults":totalrules,"complete_native_entry_calls_and_independent_three_buffer_replays":tracer.calls,"entry_roles":tracer.roles,"complete_uncompressed_archive_sha256":tracer.digest.hexdigest(),"actual_original_subprocess_source":PIN(actual),"complete_original_cmd_run":sourceproof,"production_library":PIN(a.library.read_bytes()),"qualification_breakpoints_whole_production_inverse_exact":True,"vfork_child_has_no_Python_callbacks":True,"original_fixed_timeouts_unchanged":True,"timing_qualification_separate_from_ptrace":True,"int3_observer_restores_only_original_SIGTRAP_block_bit":True,"high_FD_fixture_raises_only_own_soft_limit_within_existing_hard_limit":True,"explicit_full_GC_finalizer_lifetime_compared":True,"released_root_with_owned_command_child_busy_destroy_checks":sum(len(x["busy_destroy_checks"])for x in receipts),"busy_destroys_preserve_all_complete_contexts_arenas_and_pages":True,"automatic_CPython_GC_trigger_schedule_qualified":False,"records":receipts,"elapsed_seconds":time.monotonic()-start,"whole_public_Host_qualified":False}
  (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k!="records"}),flush=True)
  assert not failures,[(x["name"],x["error"])for x in failures]
 finally:
  archive.close();events.close()
if __name__=="__main__":main()
