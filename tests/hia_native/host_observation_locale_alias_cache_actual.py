#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Whole original GNU alias cache versus actual HIA policy and kernel FILE effects."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,os,platform,struct,subprocess,sys,time,zlib
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda s:int.from_bytes(s.encode(),"little")
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
ASCII=bytes(sum(1<<(c&7)for c in b"\t\n\v\f\r "if c//8==i)for i in range(32))
def request(path,name=b"",error=17,bitmap=ASCII,op=1):
 return PACK(WORD("HGLARQ01"),1,len(path),len(name),error,op,32,0)+path+name+bitmap
def writeall(fd,raw):
 at=0
 while at<len(raw):at+=os.write(fd,raw[at:])
FILTER=r"""
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
int install_alias_fault(unsigned mode){
 struct sock_filter f[32];unsigned n=0;
 #define ST(c,k) (f[n++]=(struct sock_filter)BPF_STMT(c,k))
 #define JP(c,k,t,j) (f[n++]=(struct sock_filter)BPF_JUMP(c,k,t,j))
 ST(BPF_LD|BPF_W|BPF_ABS,4);JP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_X86_64,1,0);ST(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS);
 ST(BPF_LD|BPF_W|BPF_ABS,0);
 unsigned number=0,error=0;
 if(mode==1){number=SYS_openat;error=EINTR;}
 if(mode==2){number=SYS_fstat;error=EIO;}
 if(mode==3){number=SYS_read;error=EINTR;}
 if(mode==4){number=SYS_read;error=EAGAIN;}
 if(mode==5){number=SYS_read;error=EIO;}
 if(mode==6){number=SYS_close;error=EINTR;}
 if(mode==7){number=SYS_ioctl;error=EIO;}
 if(mode==8){number=SYS_fstat;error=EINTR;}
 if(mode){JP(BPF_JMP|BPF_JEQ|BPF_K,number,0,1);ST(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|error);}
 ST(BPF_RET|BPF_K,SECCOMP_RET_ALLOW);
 struct sock_fprog p={.len=n,.filter=f};
 if(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))return -errno;
 if(syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&p))return -errno;return 0;
}
"""
def make_cases(root,smoke):
 cases=[]
 def make(label,contents,queries,path_indices=None,bitmap=ASCII,fault=0,actions=None):
  d=root/label;d.mkdir();dirs=[]
  for i,data in enumerate(contents):
   sub=d/str(i);sub.mkdir();dirs.append(os.fsencode(sub))
   if isinstance(data,bytes):(sub/"locale.alias").write_bytes(data)
   elif data=="directory":(sub/"locale.alias").mkdir()
   elif data=="null":(sub/"locale.alias").symlink_to("/dev/null")
   elif data=="symlink":(sub/"locale.alias").symlink_to("../0/locale.alias")
  path=b":".join(dirs if path_indices is None else [dirs[i]if isinstance(i,int)else i for i in path_indices])
  ops=[("query",q,17,bitmap)for q in queries]
  if actions:ops=actions(dirs)+ops
  cases.append((label,path,ops,fault))
 make("basic",[b"one first\ntwo second\n"],[b"ONE",b"two",b"missing",b"one",b""])
 make("missing-empty-next",[None,b"",b"x y\n"],[b"x",b"missing",b"X"])
 make("comments",[b"# x y\n\t # ignored yes\n\n \t\r\nname value trailing stuff\n"],[b"name",b"ignored",b"x"])
 make("cache-file-replaced",[b"x original\ny kept\n"],[b"y",b"z",b"x"],actions=lambda ds:[("query",b"x",73,ASCII),("write",ds[0]+b"/locale.alias",b"x replaced\nz added\n")])
 make("exhaustion-never-reopen",[None],[b"x",b"missing"],actions=lambda ds:[("query",b"x",51,ASCII),("write",ds[0]+b"/locale.alias",b"x later\n")])
 make("lazy-next-file",[b"first one\n",b"second before\n"],[b"first",b"second",b"missing"],actions=lambda ds:[("query",b"first",19,ASCII),("write",ds[1]+b"/locale.alias",b"second after\n")])
 make("duplicate-bsearch",[b"x a\nx b\nX c\nx d\n"],[b"x",b"X",b"missing"])
 make("duplicate-across-files",[b"x first\n",b"x second\ny other\n"],[b"x",b"y",b"x",b"missing",b"x"])
 make("nul-visible-and-drain",[b"a v\0hidden\nnext one\nthird three\n"],[b"a",b"next",b"third"])
 make("null-character-device",["null"],[b"x",b"",b"x"])
 if smoke:return cases
 for n in(0,1,2,396,397,398,399,400,401,797,798,799,800,801,8191,8192,8193):
  make("line-boundary-"+str(n),[b"head "+b"v"*n+b"\nafter ok\n"],[b"head",b"after",b"missing"])
  make("name-boundary-"+str(n),[b"k"*n+b" value\nafter ok\n"],[b"k"*n,b"after",b"missing"])
 for n in(0,1,395,396,397,398,399,400,798,8192):
  make("no-final-newline-"+str(n),[b"x "+b"v"*n],[b"x",b"missing"])
 for n in(0,1,2,396,397,398,399,400,401,797,798,799):
  make("nul-position-"+str(n),[b"x "+b"v"*n+b"\0bad\nafter ok\nlast end\n"],[b"x",b"after",b"last",b"missing"])
 for count in(1,2,3,4,5,6,7,8,9,15,16,17,99,100,101,199,200,201,511):
  raw=b"".join(b"dup "+str(i).encode()+b"\n" for i in range(count))
  make("stable-sort-"+str(count),[raw],[b"dup",b"DUP",b"missing",b"dup"])
 for count in(99,100,101,199,200,201,999,2000):
  raw=b"".join(("k%05d v%05d\n"%(i,i)).encode()for i in reversed(range(count)))
  make("map-growth-"+str(count),[raw],[b"k00000",("k%05d"%(count//2)).encode(),("k%05d"%(count-1)).encode(),b"missing"])
 for c in range(1,256):
  if c in b"\t\n\v\f\r ":continue
  name=b"a"+bytes([c])+b"z"
  make("name-byte-%03d"%c,[name+b" value\n"],[name,name.upper(),b"missing"])
 for extra in(1,2,7,28,31,33,65,127,128,160,255):
  bits=bytearray(ASCII);bits[extra//8]|=1<<(extra&7)
  make("current-ctype-%03d"%extra,[b"x"+bytes([extra])+b"value\ny other\n"],[b"x",b"y",b"missing"],bitmap=bytes(bits))
 for bitmap,label in((bytes(32),"empty"),(bytes([254])+b"\xff"*31,"all-nonzero")):
  make("current-ctype-"+label,[b"x value\ny other\n"],[b"x",b"y",b"missing"],bitmap=bitmap)
 make("colon-paths",[None,b"x first\n",b"y second\n"],[b"x",b"y",b"missing"],path_indices=[b"",b"",0,b"",1,b"",2,b"",b""])
 make("all-colons",[],[b"x",b"",b"x"],path_indices=[b"",b"",b""])
 make("empty-path",[],[b"x",b"",b"x"])
 make("directory-file",["directory",b"x next\n"],[b"x",b"missing"])
 make("symlink-file",[b"x v\n","symlink"],[b"x",b"missing"])
 for n in(1048577,16777217):
  make("wide-file-"+str(n),[b"#"+b"z"*n+b"\nlast done\n"],[b"last",b"missing",b"last"])
 d=root/"wide-path";d.mkdir();path=os.fsencode(d)+b"/"+b"n"*1048577;cases.append(("wide-path",path,[("query",b"x",17,ASCII),("query",b"x",61,ASCII)],0))
 for mode in range(1,9):
  make("kernel-fault-"+str(mode),["null"if mode==7 else b"x value\nafter ok\n"],[b"x",b"after",b"missing"],fault=mode)
 return cases

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","manifest","reference","library","output"):p.add_argument("--"+n,type=Path,required=True)
 for n in("manifest-sha256","reference-sha256","library-sha256"):p.add_argument("--"+n,required=True)
 p.add_argument("--smoke",action="store_true");a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
 assert platform.machine()=="x86_64"and sys.platform=="linux"
 for path,pin in((a.reference,a.reference_sha256),(a.library,a.library_sha256)):assert PIN(path.read_bytes())["sha256"]==pin
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 native=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);real=FN(native._address)
 ref_lib=ctypes.CDLL(str(a.reference));original=ref_lib.alias_query;original.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];original.restype=ctypes.c_uint64
 lib=ctypes.CDLL(str(a.library));apis={}
 for suffix,args,result in(("create",[ctypes.c_void_p,ctypes.c_uint64],ctypes.c_int64),("invoke",[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint64),("output",[ctypes.c_void_p],ctypes.c_void_p),("release",[ctypes.c_void_p],ctypes.c_int64),("destroy",[ctypes.c_void_p],ctypes.c_int64)):
  f=getattr(lib,"host_observation_gnu_alias_"+suffix);f.argtypes=args;f.restype=result;apis[suffix]=f
 (out/"fault_filter.c").write_text(FILTER)
 subprocess.run(["cc","-O2","-std=gnu11","-shared","-fPIC","-Wall","-Wextra","-Werror","-Wno-misleading-indentation",str(out/"fault_filter.c"),"-o",str(out/"fault_filter.so")],check=True)
 filters=ctypes.CDLL(str(out/"fault_filter.so"));install=filters.install_alias_fault;install.argtypes=[ctypes.c_uint];install.restype=ctypes.c_int
 root=out/"files";root.mkdir();cases=make_cases(root,a.smoke);rows=[];started=time.monotonic()
 libcpaths=sorted(set(line.split()[-1]for line in Path("/proc/self/maps").read_text().splitlines()if "libc.so.6"in line))
 libcidentity=[dict(path=x,identity=PIN(Path(x).read_bytes()))for x in libcpaths]
 for index,(label,path,ops,fault)in enumerate(cases):
  d=out/("%04d"%index);d.mkdir()
  rf=os.open(d/"result.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
  cf=os.open(d/"whole-buffers.bin.gz",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
  of=os.open(d/"whole-input-result-pairs.bin",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
  pid=os.fork()
  if pid==0:
   compressor=zlib.compressobj(1,zlib.DEFLATED,31);digest=hashlib.sha256();frames=[];errors=[];comparisons=[];effects={}
   try:
    def observed(ip,insize,op,outsize,wp,worksize):
     try:
      before=[ctypes.string_at(ptr,n)for ptr,n in((ip,insize),(op,outsize),(wp,worksize))]
      code=int(real(ip,insize,op,outsize,wp,worksize))
      after=[ctypes.string_at(ptr,n)for ptr,n in((ip,insize),(op,outsize),(wp,worksize))]
      copies=[ctypes.create_string_buffer(b"\xb7"*32+raw+b"\xd3"*32,len(raw)+64)for raw in before]
      again=int(real(*sum(([ctypes.addressof(v)+32,len(raw)]for v,raw in zip(copies,before)),[])))
      assert code==again and after==[v.raw[32:-32]for v in copies]and before[0]==after[0]
      assert all(v.raw[:32]==b"\xb7"*32 and v.raw[-32:]==b"\xd3"*32 for v in copies)
      record=PACK(code,*map(len,before),*map(len,after))+b"".join(before+after);digest.update(record);packed=compressor.compress(record)
      if packed:writeall(cf,packed)
      action=list(struct.unpack_from("<16Q",after[2],256))if code==0xfffffff0 else None
      if action:effects[str(action[2])]=effects.get(str(action[2]),0)+1
      frames.append(dict(code=code,input=insize,output=outsize,workspace=worksize,action=action));return code
     except BaseException as e:errors.append(repr(e));return 0xffffffff
    callback=FN(observed);dummy=native._address
    desc=PACK(WORD("HGLAVC01"),1,ctypes.cast(callback,ctypes.c_void_p).value,*([dummy]*10),0,0,0,*([dummy]*6),0,0,dummy,dummy,*([dummy]*6))
    assert len(desc)==256;db=ctypes.create_string_buffer(desc,256);ctx=apis["create"](db,256);assert ctx>0,ctx
    capacity=max(8388608,len(path)+8388608);expected=ctypes.create_string_buffer(capacity)
    assert install(fault)==0
    def compare(raw,kind):
     wire=ctypes.create_string_buffer(raw,len(raw));before=len(frames);wanted=int(original(wire,len(raw),expected,capacity));assert wanted<capacity,(kind,wanted)
     got=int(apis["invoke"](ctx,wire,len(raw)));assert not errors,(kind,errors)
     actual=ctypes.string_at(apis["output"](ctx),got)if got<0xffff0000 else b""
     want=expected.raw[:wanted]
     writeall(of,PACK(len(raw),wanted,len(actual),got)+raw+want+actual)
     assert got==wanted and actual==want,(kind,got,wanted,[(i,x,y)for i,(x,y)in enumerate(zip(actual,want))if x!=y][:30],frames[-3:])
     assert wire.raw==raw and apis["destroy"](ctx)==-16
     assert apis["release"](ctx)==0 and not apis["output"](ctx)
     comparisons.append(dict(kind=kind,input=PIN(raw),result=PIN(actual),native_calls=len(frames)-before,query=None if kind=="snapshot"else dict(present=struct.unpack_from("<Q",actual,40)[0],errno=struct.unpack_from("<Q",actual,56)[0])))
    for operation in ops:
     if operation[0]=="write":
      fd=os.open(operation[1],os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600);writeall(fd,operation[2]);os.close(fd)
     elif operation[0]=="unlink":os.unlink(operation[1])
     elif operation[0]=="query":
      _,name,error,bitmap=operation
      compare(request(path,name,error,bitmap),"query")
      compare(request(path,op=2),"snapshot")
     else:raise AssertionError(operation[0])
    assert apis["destroy"](ctx)==0
    tail=compressor.flush()
    if tail:writeall(cf,tail)
    report=dict(status="PASS",label=label,fault=fault,comparisons=comparisons,frames=frames,effects=effects,corpus_sha256=digest.hexdigest(),native_calls=len(frames),whole_original_cache_and_cursor=True)
    writeall(rf,(json.dumps(report,sort_keys=True)+"\n").encode());os._exit(0)
   except BaseException as e:
    try:
     tail=compressor.flush()
     if tail:writeall(cf,tail)
     writeall(rf,(json.dumps(dict(status="FAIL",label=label,error=repr(e),comparisons=comparisons,last_frames=frames[-8:],whole_corpus_prefix_sha256=digest.hexdigest()),sort_keys=True)+"\n").encode())
    finally:os._exit(1)
  os.close(rf);os.close(cf);os.close(of);waited,status=os.waitpid(pid,0);assert waited==pid
  raw=(d/"result.json").read_bytes();record=json.loads(raw)if raw else dict(status="NO_REPORT",wait_status=status)
  assert os.WIFEXITED(status)and os.WEXITSTATUS(status)==0 and record["status"]=="PASS",(label,status,record)
  complete=gzip.decompress((d/"whole-buffers.bin.gz").read_bytes());assert PIN(complete)["sha256"]==record["corpus_sha256"]
  rows.append(dict(label=label,fault=fault,report=PIN(raw),corpus=PIN(complete),pairs=PIN((d/"whole-input-result-pairs.bin").read_bytes()),native_calls=record["native_calls"],queries=sum(r["kind"]=="query"for r in record["comparisons"]),comparisons=len(record["comparisons"]),effects=record["effects"]))
  if (index+1)%50==0:print(json.dumps(dict(progress=index+1,total=len(cases))),flush=True)
 report=dict(schema="hepta.runtime.gnu-locale-alias.actual.v1",status="PASS",smoke_only=a.smoke,actual_file_sessions=len(rows),queries=sum(r["queries"]for r in rows),complete_original_results_and_snapshots=sum(r["comparisons"]for r in rows),complete_three_buffer_replays=sum(r["native_calls"]for r in rows),whole_original_source_executed=True,real_FILE_and_kernel_effects=True,persistent_cache_cursor_and_filenames=True,allocation_success_domain=True,no_unrelated_pending_stdout_FILE_buffer=True,full_resolver_closed=False,manifest_sha256=a.manifest_sha256,reference=PIN(a.reference.read_bytes()),library=PIN(a.library.read_bytes()),libc=libcidentity,cases=rows,elapsed_seconds=time.monotonic()-started)
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in("status","smoke_only","actual_file_sessions","queries","complete_three_buffer_replays","elapsed_seconds")}),flush=True);native.close()
if __name__=="__main__":main()
