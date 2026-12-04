#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Replay actual unchanged CPython/glibc glob syscall observations against the native HIA policy."""
from pathlib import Path
import argparse,ctypes,copy,gzip,hashlib,inspect,json,os,signal,stat,struct,sys,time
PACK=lambda xs:struct.pack("<"+"Q"*len(xs),*xs)
WORD=lambda s:int.from_bytes(s.encode(),"little")
READ=lambda b,i:struct.unpack_from("<Q",b,i)[0]
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
MASK=(1<<64)-1
PATTERNS=("*","hwmon*","temp*_input","power*_average","power*_input","fan*_input","freq*_input","card[0-9]*/device")
class Registers(ctypes.Structure):
 _fields_=[(n,ctypes.c_ulonglong)for n in ("r15","r14","r13","r12","rbp","rbx","r11","r10","r9","r8","rax","rcx","rdx","rsi","rdi","orig_rax","rip","cs","eflags","rsp","ss","fs_base","gs_base","ds","es","fs","gs")]
def statbuf(mode=stat.S_IFDIR|0o755,block=4096):
 raw=bytearray(144);struct.pack_into("<QQQIIIIQQQ",raw,0,1,1001,1,mode,os.getuid(),os.getgid(),0,0,0,block&MASK)
 return bytes(raw)
def dent(name,kind,ino=1):
 assert name and b"\0"not in name and b"/"not in name
 n=(19+len(name)+1+7)&~7
 return struct.pack("<QqHB",ino,ino,n,kind)+name+b"\0"*(n-19-len(name))
def cases(root):
 entries=[(b".",4),(b"..",4),(b".hidden",0),(b"hwmon",8),(b"hwmon9",10),(b"temp_input",8),(b"temp9_input",0),(b"power_input",8),(b"power8_average",8),(b"fan_input",8),(b"freq77_input",8),(b"\xff",8),(b"\xee\x80\x80",8),(b"\xf0\x90\x80\x80",8),(b"\xed\xa0\x80",8),(b"card0",0),(b"card1",0),(b"card2",10),(b"card3",4),(b"card4",8),(b"card5",15),(b"noise",0),(b"card6",0),(b"card0",4)]
 chunks=[b"".join(dent(n,k,i+1)for i,(n,k)in enumerate(entries[:12])),b"".join(dent(n,k,i+13)for i,(n,k)in enumerate(entries[12:]))]
 maps={
  (b".hidden",256):(0,stat.S_IFDIR|0o700),(b"temp9_input",256):(0,stat.S_IFREG|0o600),
  (b"card0",256):(0,stat.S_IFLNK|0o777),(b"card0",0):(0,stat.S_IFDIR|0o755),(b"card0/device",256):(0,stat.S_IFREG|0o600),
  (b"card1",256):(0,stat.S_IFLNK|0o777),(b"card1",0):(2,0),
  (b"card2",0):(0,stat.S_IFDIR|0o755),(b"card2/device",256):(0,stat.S_IFLNK|0o777),
  (b"card3/device",256):(2,0),(b"noise",256):(0,stat.S_IFDIR|0o755),
  (b"card6",256):(0,stat.S_IFDIR|0o755),(b"card6/device",256):(0,stat.S_IFDIR|0o755)}
 result=[]
 def add(name,mode=0,**kw):
  row={"name":name,"mode":mode,"open_error":0,"fstat_error":0,"fstat_mode":stat.S_IFDIR|0o755,"block":4096,"chunks":[{"data":x.hex()}for x in chunks]+[{"data":""}],"close_error":0,"stats":[{"path":n.hex(),"flags":f,"error":e,"mode":m}for (n,f),(e,m)in maps.items()]}
  row.update(kw);row["path"]=os.fsencode(root/("virtual-"+str(len(result)))).hex();result.append(row)
 for mode in range(8):add("complete-pattern-"+str(mode),mode)
 for block in (0,32767,32768,32769,65536,1048576,1048577,-1):
  for mode in (0,7):add("block-"+str(block)+"-mode-"+str(mode),mode,block=block)
 for error in (2,4,5,13,75):
  for index in (0,1):
   for mode in (0,1,2,7):add("prefix-error-%d-after-%d-mode-%d"%(error,index,mode),mode,chunks=[{"data":x.hex()}for x in chunks[:index]]+[{"error":error},{"data":chunks[-1].hex()}])
 for error in (2,4,5,13,20,24,36):
  for mode in (0,7):add("open-error-%d-mode-%d"%(error,mode),mode,open_error=error)
 for error in (2,4,5,9,13):
  for mode in (0,7):add("fstat-error-%d-mode-%d"%(error,mode),mode,fstat_error=error)
 for modebits in (0,stat.S_IFREG|0o644,stat.S_IFLNK|0o777,stat.S_IFIFO|0o600):
  for mode in (0,7):add("nondirectory-%d-mode-%d"%(modebits,mode),mode,fstat_mode=modebits)
 for error in (2,4,5,9,13):
  for mode in (0,7):add("close-error-%d-mode-%d"%(error,mode),mode,close_error=error)
 for error in (2,4,5,13,20,36,40):
  changed=copy.deepcopy([{"path":n.hex(),"flags":f,"error":e,"mode":m}for (n,f),(e,m)in maps.items()])
  for row in changed:
   if bytes.fromhex(row["path"])in (b"card0",b"card2",b"card6/device"):row["error"]=error
  add("direntry-stat-errors-"+str(error),7,stats=changed)
 for terminal in ({"error":0,"mode":stat.S_IFDIR|0o755},{"error":0,"mode":stat.S_IFLNK|0o777},{"error":4,"mode":0},{"error":20,"mode":0}):
  changed=copy.deepcopy([{"path":n.hex(),"flags":f,"error":e,"mode":m}for (n,f),(e,m)in maps.items()])
  for row in changed:
   if bytes.fromhex(row["path"])==b"card0"and row["flags"]==256:row["sequence"]=[{"error":2,"mode":0},terminal]
  add("unknown-missing-then-"+str(terminal["error"])+"-"+str(terminal["mode"]),7,stats=changed)
 for mode in range(8):add("empty-"+str(mode),mode,chunks=[{"data":""}])
 wide=[(b"hwmon"+str(i).encode()+b"\xff"*(i%9),8)for i in range(1600)]
 for index in range(0,len(wide),200):
  row=wide[index:index+200];data=b"".join(dent(n,k,i+1)for i,(n,k)in enumerate(row))
  add("large-sort-"+str(index),1,chunks=[{"data":data.hex()},{"error":4}])
 return result
ORIGINAL=r"""
import glob,os,json,sys,inspect,hashlib
from pathlib import Path
cases=json.loads(Path(sys.argv[1]).read_bytes());assert sys.getfilesystemencoding()==sys.argv[3]
rows=[]
for q in cases:
 pattern=("*","hwmon*","temp*_input","power*_average","power*_input","fan*_input","freq*_input","card[0-9]*/device")[q["mode"]]
 found=sorted(glob.glob(os.fsdecode(bytes.fromhex(q["path"]))+"/"+pattern))
 values=[]
 for name in found:
  value=(os.path.basename(os.path.dirname(name))+"/device" if q["mode"]==7 else os.path.basename(name))
  values.append([os.fsencode(value).hex(),value.encode("utf-8","surrogatepass").hex()])
 rows.append({"name":q["name"],"names":values})
Path(sys.argv[2]).write_text(json.dumps({"python":sys.version,"filesystem_encoding":sys.getfilesystemencoding(),"glob_sha256":hashlib.sha256(inspect.getsource(glob).encode()).hexdigest(),"rows":rows},sort_keys=True,indent=2)+"\n")
"""
def original(out,rows,profile):
 lib=ctypes.CDLL(None,use_errno=True);lib.ptrace.restype=ctypes.c_long
 def ptrace(req,pid,addr=0,data=0):
  result=lib.ptrace(ctypes.c_uint(req),ctypes.c_uint(pid),ctypes.c_void_p(addr),ctypes.c_void_p(data))
  if result==-1:raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
  return result
 dest=out/("original-"+str(profile));dest.mkdir()
 script=out/"complete-original-glob.py";script.write_text(ORIGINAL)if not script.exists() else None
 env=dict(os.environ);env.update(LC_ALL="C",PYTHONUTF8=str(int(profile==1)),PYTHONCOERCECLOCALE="0",PYTHONIOENCODING="utf-8")
 argv=[sys.executable,"-B",str(script),str(out/"cases.json"),str(dest/"result.json"),"utf-8"if profile==1 else"ascii"]
 pid=os.fork()
 if pid==0:
  try:
   for fd,label in ((1,"stdout"),(2,"stderr")):
    f=os.open(dest/label,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.dup2(f,fd);os.close(f)
   ptrace(0,0);os.kill(os.getpid(),signal.SIGSTOP);os.execve(sys.executable,argv,env)
  finally:os._exit(120)
 traces=[[]for _ in rows];state=[{"chunk":0}for _ in rows];by_path={bytes.fromhex(r["path"]):i for i,r in enumerate(rows)}
 by_fd={400000+i:i for i in range(len(rows))};reg=Registers();enter=True;pending=None;mem=None;began=time.monotonic();stops=0
 try:
  _,status=os.waitpid(pid,0);assert os.WIFSTOPPED(status)
  ptrace(0x4200,pid,0,1|(1<<20));ptrace(24,pid)
  while True:
   _,status=os.waitpid(pid,0)
   if os.WIFEXITED(status)or os.WIFSIGNALED(status):
    assert os.waitstatus_to_exitcode(status)==0,(profile,status,(dest/"stderr").read_text());break
   assert time.monotonic()-began<120,"original syscall observer exceeded 120 seconds"
   sig=os.WSTOPSIG(status)
   if sig==(signal.SIGTRAP|0x80):
    if mem is None:mem=os.open("/proc/"+str(pid)+"/mem",os.O_RDWR|os.O_CLOEXEC)
    info=ctypes.create_string_buffer(128);ptrace(0x420e,pid,128,ctypes.addressof(info));kind=info.raw[0];assert kind in (1,2),kind
    ptrace(12,pid,0,ctypes.addressof(reg));stops+=1
    if kind==1:
     nr=reg.orig_rax;event=None;data=b"";address=0;ret=0;index=None
     def pathname(address):
      if not address:return b""
      raw=os.pread(mem,4096,address);return raw.split(b"\0",1)[0]
     if nr==257:
      path=pathname(reg.rsi)
      if path in by_path:
       index=by_path[path];q=rows[index];err=q["open_error"];ret=-err if err else 400000+index
       event={"op":4,"path":path.hex(),"flags":reg.rdx,"error":err}
     elif nr==5 and reg.rdi in by_fd:
      index=by_fd[reg.rdi];q=rows[index];err=q["fstat_error"];ret=-err if err else 0;address=reg.rsi
      data=b""if err else statbuf(q["fstat_mode"],q["block"]);event={"op":5,"error":err}
     elif nr==217 and reg.rdi in by_fd:
      index=by_fd[reg.rdi];q=rows[index];pos=state[index]["chunk"];state[index]["chunk"]+=1
      item=q["chunks"][pos]if pos<len(q["chunks"])else{"data":""};err=item.get("error",0)
      data=b""if err else bytes.fromhex(item["data"]);assert len(data)<=reg.rdx
      address=reg.rsi;ret=-err if err else len(data);event={"op":17,"capacity":reg.rdx,"error":err}
     elif nr==3 and reg.rdi in by_fd:
      index=by_fd[reg.rdi];err=rows[index]["close_error"];ret=-err if err else 0;event={"op":11,"error":err}
     elif nr in (4,6,262):
      path=pathname(reg.rsi if nr==262 else reg.rdi)
      match=next((i for root,i in by_path.items()if path.startswith(root+b"/")),None)
      if match is not None:
       index=match;q=rows[index];root=bytes.fromhex(q["path"]);relative=path[len(root)+1:];flags=reg.r10 if nr==262 else(256 if nr==6 else 0)
       item=next((x for x in q["stats"]if bytes.fromhex(x["path"])==relative and x["flags"]==flags),{"error":2,"mode":0})
       if "sequence"in item:
        key=(relative,flags);counts=state[index].setdefault("stats",{});at=counts.get(key,0);counts[key]=at+1;item=item["sequence"][min(at,len(item["sequence"])-1)]
       err=item["error"];ret=-err if err else 0;address=reg.rdx if nr==262 else reg.rsi;data=b""if err else statbuf(item["mode"])
       event={"op":3,"path":path.hex(),"flags":flags,"error":err}
     if event is not None:
      event.update(syscall=nr,result=ret,data=data.hex());traces[index].append(event)
      pending=(ret,address,data);reg.orig_rax=MASK;ptrace(13,pid,0,ctypes.addressof(reg))
    elif pending is not None:
     ret,address,data=pending
     if data:assert os.pwrite(mem,data,address)==len(data)
     reg.rax=ret&MASK;ptrace(13,pid,0,ctypes.addressof(reg));pending=None
    ptrace(24,pid)
   else:
    assert sig in (signal.SIGTRAP,signal.SIGSTOP),(sig,status)
    if sig==signal.SIGTRAP and mem is not None:os.close(mem);mem=None
    ptrace(24,pid)
 finally:
  if mem is not None:os.close(mem)
  try:
   remaining,st=os.waitpid(pid,os.WNOHANG)
   if remaining==0:os.kill(pid,signal.SIGKILL);os.waitpid(pid,0)
  except ChildProcessError:pass
 (dest/"actual-syscall-traces.json").write_text(json.dumps(traces,sort_keys=True,indent=2)+"\n")
 result=json.loads((dest/"result.json").read_bytes());assert len(result["rows"])==len(rows)
 return result,traces,{"syscall_stops":stops,"elapsed_seconds":time.monotonic()-began,"complete_trace":PIN((dest/"actual-syscall-traces.json").read_bytes())}
class Arena:
 def __init__(self,data):
  self.n=len(data);self.b=ctypes.create_string_buffer(self.n+64);self.p=ctypes.addressof(self.b)+32
  ctypes.memset(self.p-32,0x5a,32);ctypes.memset(self.p+self.n,0xa6,32)
  if data:ctypes.memmove(self.p,data,self.n)
 def raw(self):
  assert ctypes.string_at(self.p-32,32)==b"\x5a"*32 and ctypes.string_at(self.p+self.n,32)==b"\xa6"*32
  return ctypes.string_at(self.p,self.n)
def parse(raw):
 assert READ(raw,0)==WORD("HOBLRS01")and READ(raw,8)==1 and READ(raw,16)==len(raw)-32 and READ(raw,24)==0
 assert READ(raw,32)==WORD("HPGLRS01")and READ(raw,40)==1 and READ(raw,72)==len(raw)-96 and raw[80:96]==b"\0"*16
 at=96;rows=[]
 for _ in range(READ(raw,64)):
  n=READ(raw,at);d=READ(raw,at+8);at+=16;rows.append([raw[at:at+n].hex(),raw[at+n:at+n+d].hex()]);at+=n+d
 assert at==len(raw);return rows
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ("runtime","manifest","codec-manifest","output"):p.add_argument("--"+name,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True);p.add_argument("--codec-sha256",required=True);a=p.parse_args()
 out=a.output;out.mkdir(parents=True,exist_ok=False);started=time.monotonic();rows=cases(out);(out/"cases.json").write_text(json.dumps(rows,sort_keys=True,indent=2)+"\n")
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 modules=[NativeModule(a.manifest,manifest_sha256=a.manifest_sha256),NativeModule(a.codec_manifest,manifest_sha256=a.codec_sha256)]
 originals={};traces={};observers={}
 for profile in (1,2):
  originals[profile],traces[profile],observers[profile]=original(out,rows,profile)
  print(json.dumps({"original_profile":profile,"cases":len(rows),**observers[profile]}),flush=True)
 archive=gzip.open(out/"complete-HIA-calls.bin.gz","xb",compresslevel=1);digest=hashlib.sha256();native_calls=0;codec_calls=0;growth=0;records=[]
 def call(role,wire,output,work):
  nonlocal native_calls,codec_calls
  s=Arena(wire);o=Arena(output);w=Arena(work);code=modules[role]._entry(s.p,s.n,o.p,o.n,w.p,w.n)
  assert s.raw()==wire
  after_o=o.raw();after_w=w.raw()
  frame=PACK([role,len(wire),len(output),len(work),code])+wire+output+work+after_o+after_w;archive.write(frame);digest.update(frame)
  if role==0:native_calls+=1
  else:codec_calls+=1
  return code,after_o,after_w
 try:
  for profile in (1,2):
   for index,row in enumerate(rows):
    path=bytes.fromhex(row["path"]);wire=PACK([WORD("HPGLRQ01"),1,row["mode"],profile,len(path),0,0,0])+path
    work=bytearray(b"\xa5"*8192);struct.pack_into("<Q",work,0,0);struct.pack_into("<Q",work,16,0);work=bytes(work);output=b"\xc7"*64;observed=traces[profile][index];cursor=0;seq=0;steps=0
    while True:
     code,output,work=call(0,wire,output,work);steps+=1;assert steps<10000
     if code==0xffffffef:
      need=READ(work,208);assert len(work)<need<=16*1024*1024;work+=b"\xa5"*(need-len(work));growth+=1;continue
     if code==0xffffffee:
      need=READ(work,216);assert len(output)<need<=16*1024*1024;output+=b"\xc7"*(need-len(output));growth+=1;continue
     if code==0xfffffff0:
      fields=struct.unpack_from("<16Q",work,256);assert fields[0]==WORD("HJAUA001")and fields[1]==seq+1 and fields[8:]==(0,)*8;seq+=1
      op=fields[2];aa,bb,cc,dd,ee=fields[3:8];nextwork=bytearray(work)
      if op==37:
       assert aa==12;request=work[bb:bb+cc];assert len(request)==cc
       ccode,cout,cwork=call(1,request,b"\xc3"*ee,b"\xa7"*8192);assert 64<=ccode<=ee,(row["name"],ccode)
       nextwork[dd:dd+ccode]=cout[:ccode];result=ccode;error=0
      else:
       assert cursor<len(observed),(profile,row["name"],"extra native effect",op)
       expected=observed[cursor];cursor+=1;assert expected["op"]==op,(profile,row["name"],cursor,fields,expected)
       result=expected["result"];error=expected["error"];data=bytes.fromhex(expected["data"])
       if op==4:
        assert work[aa:aa+bb].hex()==expected["path"]and cc==expected["flags"]and dd==ee==0,(row["name"],"open",fields,expected)
        result=0 if error else 1
       elif op==5:
        assert aa==1 and cc==dd==ee==0
        if data:nextwork[bb:bb+len(data)]=data
       elif op==17:
        assert aa==1 and cc==expected["capacity"]and dd==ee==0,(row["name"],"getdents",fields,expected)
        if data:nextwork[bb:bb+len(data)]=data
       elif op==11:assert aa==1 and bb==cc==dd==ee==0
       elif op==3:
        assert work[aa:aa+bb].hex()==expected["path"]and dd==expected["flags"]and ee==0,(row["name"],"stat",fields,expected)
        if data:nextwork[cc:cc+len(data)]=data
       else:raise AssertionError(("unknown effect",op))
       if error:result=0
      struct.pack_into("<3Q",nextwork,320,seq,result,error);work=bytes(nextwork);continue
     assert code<0xffff0000,(profile,row["name"],code,work[:512].hex())
     assert cursor==len(observed),(profile,row["name"],cursor,len(observed))
     actual=output[:code];expected=originals[profile]["rows"][index]["names"];assert parse(actual)==expected,(profile,row["name"],parse(actual),expected)
     assert output[code:]==b"\xc7"*(len(output)-code)
     records.append({"name":row["name"],"profile":profile,"native_calls":steps,"original_syscalls":len(observed),"matched_names":len(expected),"result":PIN(actual)})
     break
 finally:archive.close()
 replay=0
 with gzip.open(out/"complete-HIA-calls.bin.gz","rb")as src:
  while header:=src.read(40):
   assert len(header)==40;role,ni,no,nw,want=struct.unpack("<5Q",header)
   block=src.read(ni+2*no+2*nw);assert len(block)==ni+2*no+2*nw
   at=0;wire=block[:ni];at+=ni;ob=block[at:at+no];at+=no;wb=block[at:at+nw];at+=nw;oa=block[at:at+no];at+=no;wa=block[at:]
   s=Arena(wire);o=Arena(ob);w=Arena(wb);code=modules[role]._entry(s.p,s.n,o.p,o.n,w.p,w.n)
   assert code==want and s.raw()==wire and o.raw()==oa and w.raw()==wa,("independent full replay",replay,role,code,want);replay+=1
 assert replay==native_calls+codec_calls
 libc=[]
 for line in Path("/proc/self/maps").read_text().splitlines():
  path=line.split()[-1]
  if path.endswith("/libc.so.6")and path not in libc:libc.append(path)
 report={"schema":"hepta.runtime.host-python-glob.original-syscalls.v1","passed":True,"cases":len(records),"native_root_calls":native_calls,"actual_native_codec_calls":codec_calls,"growth_controls":growth,"independent_complete_three_buffer_replays":replay,"original_CPythonglob_and_glibc_unchanged":True,"original_interposition":"ptrace modifies only this qualification child syscall observations; actual original opendir/readdir/DirEntry/glob execute unchanged","prefix_on_EINTR_and_other_errors_exact":True,"glibc_blocksize_clamping_exact":True,"DirEntry_unknown_lstat_and_follow_exact":True,"all_original_open_stat_read_close_order_and_arguments_exact":True,"no_effect_replayed_on_growth":True,"all_guard_regions_and_entire_inputs_unchanged":True,"originals":{k:{f:v[f]for f in ("python","filesystem_encoding","glob_sha256")}for k,v in originals.items()},"observers":observers,"python":PIN(Path(sys.executable).read_bytes()),"libc":{q:PIN(Path(q).read_bytes())for q in libc},"module_manifests":[PIN(a.manifest.read_bytes()),PIN(a.codec_manifest.read_bytes())],"complete_calls":PIN((out/"complete-HIA-calls.bin.gz").read_bytes()),"complete_calls_uncompressed_sha256":digest.hexdigest(),"records":records,"elapsed_seconds":time.monotonic()-started,"whole_hardware_network_public_qualified":False}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in ("passed","cases","native_root_calls","actual_native_codec_calls","growth_controls","independent_complete_three_buffer_replays","elapsed_seconds")}),flush=True)
 for m in modules:m.close()
if __name__=="__main__":main()
