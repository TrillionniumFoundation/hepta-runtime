#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run actual HIA locale-load policy over the frozen carrier and real files/syscalls."""
from pathlib import Path
import argparse,ctypes,errno,gzip,hashlib,json,os,platform,struct,subprocess,sys,time,zlib
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda s:int.from_bytes(s.encode(),"little")
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
Q=lambda p,at=0:ctypes.c_uint64.from_address(p+at).value
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
EF=ctypes.CFUNCTYPE(ctypes.c_int64,*([ctypes.c_uint64]*6))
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
int install_local_locale_fault(unsigned mode,uint32_t file_size){
 struct sock_filter f[32];unsigned n=0;
 #define ST(c,k) (f[n++]=(struct sock_filter)BPF_STMT(c,k))
 #define JP(c,k,t,j) (f[n++]=(struct sock_filter)BPF_JUMP(c,k,t,j))
 ST(BPF_LD|BPF_W|BPF_ABS,4);JP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_X86_64,1,0);ST(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS);
 ST(BPF_LD|BPF_W|BPF_ABS,0);
 if(mode>=1&&mode<=5){
  unsigned error=mode==2?EINTR:(mode==3?EACCES:ENOSYS);
  JP(BPF_JMP|BPF_JEQ|BPF_K,SYS_mmap,0,5);ST(BPF_LD|BPF_W|BPF_ABS,32);JP(BPF_JMP|BPF_JEQ|BPF_K,1,0,3);
  ST(BPF_LD|BPF_W|BPF_ABS,40);JP(BPF_JMP|BPF_JEQ|BPF_K,2,0,1);ST(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|error);ST(BPF_LD|BPF_W|BPF_ABS,0);
 }
 if(mode==4||mode==5){JP(BPF_JMP|BPF_JEQ|BPF_K,SYS_read,0,1);ST(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|(mode==4?EINTR:EIO));}
 if(mode>=6&&mode<=8){
  unsigned number=mode==6?SYS_openat:(mode==7?SYS_fstat:SYS_close);
  JP(BPF_JMP|BPF_JEQ|BPF_K,number,0,1);ST(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EINTR);
 }
 if(mode==9){JP(BPF_JMP|BPF_JEQ|BPF_K,SYS_munmap,0,3);ST(BPF_LD|BPF_W|BPF_ABS,24);JP(BPF_JMP|BPF_JEQ|BPF_K,file_size,0,1);ST(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM);}
 ST(BPF_RET|BPF_K,SECCOMP_RET_ALLOW);
 struct sock_fprog p={.len=n,.filter=f};if(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))return -errno;
 if(syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&p))return -errno;return 0;
}
"""
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","manifest","reader-manifest","reference","library","output"):p.add_argument("--"+n,type=Path,required=True)
 for n in("manifest-sha256","reader-manifest-sha256","reference-sha256","library-sha256"):p.add_argument("--"+n,required=True)
 a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);assert platform.machine()=="x86_64"and sys.platform=="linux"
 for path,pin in((a.reference,a.reference_sha256),(a.library,a.library_sha256)):assert PIN(path.read_bytes())["sha256"]==pin
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 native=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);reader=NativeModule(a.reader_manifest,manifest_sha256=a.reader_manifest_sha256);root_fn=FN(native._address);reader_fn=FN(reader._address)
 original=ctypes.CDLL(str(a.reference)).original_lc_ctype_load;original.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,EF];original.restype=ctypes.c_uint64
 library=ctypes.CDLL(str(a.library));apis={}
 for suffix,args,result in(("create",[ctypes.c_void_p,ctypes.c_uint64],ctypes.c_int64),("invoke",[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint64),("output",[ctypes.c_void_p],ctypes.c_void_p),("release",[ctypes.c_void_p],ctypes.c_int64),("destroy",[ctypes.c_void_p],ctypes.c_int64)):
  f=getattr(library,"host_observation_locale_mapping_"+suffix);f.argtypes=args;f.restype=result;apis[suffix]=f
 (out/"fault_filter.c").write_text(FILTER);subprocess.run(["cc","-O2","-std=gnu11","-shared","-fPIC","-Wall","-Wextra","-Werror","-Wno-misleading-indentation","-o",str(out/"fault_filter.so"),str(out/"fault_filter.c")],check=True)
 filter_lib=ctypes.CDLL(str(out/"fault_filter.so"));install=filter_lib.install_local_locale_fault;install.argtypes=[ctypes.c_uint,ctypes.c_uint];install.restype=ctypes.c_int
 root=out/"files";root.mkdir();data=Path("/usr/lib/locale/C.utf8/LC_CTYPE").read_bytes();cases=[]
 def file(name,raw):
  path=root/name;path.write_bytes(raw);path.chmod(0o600);return os.fsencode(path)
 valid=file("valid",data);cases.append(("real-file",valid,0,len(data)))
 directory=root/"directory";directory.mkdir();(directory/"SYS_LC_CTYPE").write_bytes(data);cases.append(("directory-SYS",os.fsencode(directory),0,len(data)))
 missingdir=root/"missing-SYS";missingdir.mkdir();cases.append(("missing-SYS",os.fsencode(missingdir),0,0))
 seconddir=root/"directory-SYS-directory";seconddir.mkdir();(seconddir/"SYS_LC_CTYPE").mkdir();cases.append(("second-directory",os.fsencode(seconddir),0,0))
 cases.append(("missing-file",os.fsencode(root/"missing"),0,0))
 for size in(0,1,7,8,351,352,363,364):cases.append(("short-"+str(size),file("short-"+str(size),data[:size]),0,size))
 for count in(85,86,87,88,89,90):
  raw=bytearray(data);struct.pack_into("<I",raw,4,count);cases.append(("count-"+str(count),file("count-"+str(count),raw),0,len(raw)))
 bad=bytearray(data);bad[0]^=1;badpath=file("bad-magic",bad);cases.append(("bad-magic",badpath,0,len(bad)))
 for index in(13,17,30,51,71):
  raw=bytearray(data);at=8+index*4;struct.pack_into("<I",raw,at,struct.unpack_from("<I",raw,at)[0]+1);cases.append(("word-"+str(index),file("word-"+str(index),raw),0,len(raw)))
 for extra in(1048577,16777217):cases.append(("wide-"+str(extra),file("wide-"+str(extra),data+b"\0"*extra),0,len(data)+extra))
 (root/"relative-link").symlink_to("valid");(root/"absolute-link").symlink_to(os.fsdecode(valid));os.link(valid,os.fsencode(root/"hardlink"))
 for name in("relative-link","absolute-link","hardlink"):cases.append((name,os.fsencode(root/name),0,len(data)))
 rawname=os.fsencode(root)+b"/raw-\xff";fd=os.open(rawname,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.write(fd,data);os.close(fd);cases.append(("non-UTF8-filename",rawname,0,len(data)))
 cases.append(("long-component",os.fsencode(root)+b"/"+b"x"*256,0,0))
 for mode in range(1,10):cases.append(("kernel-fault-"+str(mode),badpath if mode==9 else valid,mode,len(data)))
 cases.append(("directory-fallback",os.fsencode(directory),1,len(data)))
 started=time.monotonic();rows=[]
 def writeall(fd,raw):
  at=0
  while at<len(raw):at+=os.write(fd,raw[at:])
 for index,(label,path,fault,size)in enumerate(cases):
  d=out/("%03d"%index);d.mkdir();reportfd=os.open(d/"result.json",os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);corpusfd=os.open(d/"whole-buffers.bin.gz",os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
  pid=os.fork()
  if pid==0:
   try:
    compressor=zlib.compressobj(1,zlib.DEFLATED,31);hash_=hashlib.sha256();frames=[];failures=[]
    def callback(real,role):
     def invoke(ip,insize,op,outsize,wp,worksize):
      try:
       before=[ctypes.string_at(ptr,n)for ptr,n in((ip,insize),(op,outsize),(wp,worksize))];code=int(real(ip,insize,op,outsize,wp,worksize));after=[ctypes.string_at(ptr,n)for ptr,n in((ip,insize),(op,outsize),(wp,worksize))]
       copies=[ctypes.create_string_buffer(b"\xb7"*32+raw+b"\xd3"*32,len(raw)+64)for raw in before];again=int(real(*sum(([ctypes.addressof(b)+32,len(raw)]for b,raw in zip(copies,before)),[])))
       assert code==again and after==[b.raw[32:-32]for b in copies]and before[0]==after[0];assert all(b.raw[:32]==b"\xb7"*32 and b.raw[-32:]==b"\xd3"*32 for b in copies)
       record=PACK(0 if role=="root"else 1,code,*map(len,before),*map(len,after))+b"".join(before+after);hash_.update(record);packed=compressor.compress(record)
       if packed:writeall(corpusfd,packed)
       frames.append(dict(role=role,code=code,input_bytes=insize,output_bytes=outsize,workspace_bytes=worksize,action=list(struct.unpack_from("<16Q",after[2],256))if role=="root"and code==0xfffffff0 else None));return code
      except BaseException as error:failures.append(repr(error));return 0xffffffff
     return FN(invoke)
    observed_root=callback(root_fn,"root");observed_reader=callback(reader_fn,"reader");dummy=reader._address
    descriptor=PACK(WORD("HLOMVC01"),1,ctypes.cast(observed_root,ctypes.c_void_p).value,*([dummy]*10),0,0,0,*([dummy]*6),0,0,dummy,dummy,*([dummy]*5),ctypes.cast(observed_reader,ctypes.c_void_p).value);assert len(descriptor)==256
    buf=ctypes.create_string_buffer(descriptor,256);ctx=apis["create"](buf,256);assert ctx>0
    assert install(fault,size)==0
    name=ctypes.create_string_buffer(path+b"\0");expected=ctypes.create_string_buffer(b"\xa5"*1048576,1048576);code=int(original(name,17,0,expected,1048576,EF()))
    inp=PACK(WORD("HLODRQ01"),1,len(path),17,0,0,0,0)+path;wire=ctypes.create_string_buffer(inp,len(inp));actual=int(apis["invoke"](ctx,wire,len(inp)));assert not failures,(label,failures)
    assert actual==code,(label,actual,code);result=ctypes.string_at(apis["output"](ctx),actual);assert result==expected.raw[:code],(label,[(i,x,y)for i,(x,y)in enumerate(zip(result,expected.raw))if x!=y][:20])
    assert wire.raw==inp and apis["destroy"](ctx)==-16 and apis["release"](ctx)==0 and not apis["output"](ctx)
    destruction=apis["destroy"](ctx)
    if fault==9:assert destruction<0
    else:assert destruction==0,(label,destruction)
    tail=compressor.flush()
    if tail:writeall(corpusfd,tail)
    record=dict(status="PASS",label=label,fault=fault,result_hex=result.hex(),result=PIN(result),frames=frames,complete_three_buffer_replays=len(frames),corpus_sha256=hash_.hexdigest(),destroy_return=destruction,actual_original_function=True,actual_syscalls=True,policy_callbacks_only_record_and_independently_replay=True,source_policy_is_native_HIA=True)
    writeall(reportfd,(json.dumps(record,sort_keys=True)+"\n").encode());os._exit(0)
   except BaseException as error:
    writeall(reportfd,(json.dumps(dict(status="FAIL",label=label,error=repr(error)))+"\n").encode());os._exit(1)
  os.close(reportfd);os.close(corpusfd);waited,status=os.waitpid(pid,0);assert waited==pid
  raw=(d/"result.json").read_bytes();record=json.loads(raw)if raw else dict(status="NO_REPORT",wait_status=status);assert os.WIFEXITED(status)and os.WEXITSTATUS(status)==0 and record["status"]=="PASS",(label,status,record)
  decoded=gzip.decompress((d/"whole-buffers.bin.gz").read_bytes());assert PIN(decoded)["sha256"]==record["corpus_sha256"];rows.append(dict(label=label,fault=fault,report=PIN(raw),corpus=PIN(decoded),native_calls=len(record["frames"]),result=record["result"]))
 report=dict(schema="hepta.runtime.host-locale-load.actual.v1",status="PASS",actual_original_file_cases=len(rows),kernel_fault_modes=list(range(1,10)),complete_three_buffer_replays=sum(row["native_calls"]for row in rows),whole_original_C_and_native_results_equal=True,original_mapping_and_read_syscall_policies_executed=True,full_findlocale_resolver_qualified=False,original_memory_allocation_success_domain_only=True,manifest_sha256=a.manifest_sha256,reader_manifest_sha256=a.reader_manifest_sha256,library=PIN(a.library.read_bytes()),reference=PIN(a.reference.read_bytes()),cases=rows,elapsed_seconds=time.monotonic()-started)
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in("status","actual_original_file_cases","complete_three_buffer_replays","elapsed_seconds")}),flush=True);native.close();reader.close()
if __name__=="__main__":main()
