# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe the actual ELF child's limits, parent-death behavior and seccomp."""
from pathlib import Path
import argparse,ctypes,errno,hashlib,json,mmap,os,resource,signal,struct,subprocess,time,traceback
SHA=lambda b:hashlib.sha256(b).hexdigest()
PRODUCT='c03e270f5fc6f51731e8142cf22f534cb22f3363ac768380cd17e68733a59909'
def terminal(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def wait_ready(pid,product,expected):
 deadline=time.monotonic()+2
 while time.monotonic()<deadline:
  try:
   actual={str(k):list(resource.prlimit(pid,k))for k in expected}
   syscall=Path('/proc')/str(pid)/'syscall';blocked=syscall.read_text()
   if actual=={str(k):list(v)for k,v in expected.items()}and blocked.startswith('0 ')and Path('/proc',str(pid),'exe').resolve()==product.resolve():return actual,blocked
  except (ProcessLookupError,FileNotFoundError):pass
  time.sleep(0.005)
 raise AssertionError(('worker did not reach bounded header read',pid,expected))
def bare_frame():
 data=bytearray(64);data[:7]=b'\x7fELF\x02\x01\x01';struct.pack_into('<HHI',data,16,3,62,1);struct.pack_into('<H',data,52,64)
 header=json.dumps({'input':{'path':'/admitted/limits.elf','max_file_bytes':1024,'max_entries':32},'sha256':'00'*32,'bytes':64},separators=(',',':')).encode()
 return struct.pack('<I',len(header))+header+data
def resource_cases(product,out):
 original={resource.RLIMIT_AS:(2147483648,2147483648),resource.RLIMIT_CPU:(20,20),resource.RLIMIT_NOFILE:(64,64),resource.RLIMIT_CORE:(0,0),resource.RLIMIT_FSIZE:(3288334336,3288334336)}
 tight={resource.RLIMIT_AS:(536870912,536870912),resource.RLIMIT_CPU:(7,7),resource.RLIMIT_NOFILE:(32,32),resource.RLIMIT_CORE:(0,0),resource.RLIMIT_FSIZE:(1048576,1048576)}
 rows=[]
 for label,inherited in [('original-limits',None),('tighter-inherited-limits',tight)]:
  folder=out/label;folder.mkdir(mode=0o700);expected=original if inherited is None else tight;parent=os.getpid()
  def prepare():
   if ctypes.CDLL(None).prctl(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=parent:os._exit(119)
   if inherited:
    for kind,pair in inherited.items():resource.setrlimit(kind,pair)
  child=subprocess.Popen([str(product)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,preexec_fn=prepare);terminal(folder/'pid.json',{'pid':child.pid,'parent':parent});result={}
  try:
   limits,blocked=wait_ready(child.pid,product,expected)
   for name in ['limits','status','maps']:(folder/(name+'.txt')).write_text(Path('/proc',str(child.pid),name).read_text())
   (folder/'syscall.txt').write_text(blocked);frame=bare_frame();(folder/'input.bin').write_bytes(frame);stdout,stderr=child.communicate(frame,timeout=30)
   (folder/'stdout').write_bytes(stdout);(folder/'stderr').write_bytes(stderr);assert child.returncode==0 and not stderr and set(json.loads(stdout))=={'report'}
   result={'label':label,'pid':child.pid,'returncode':child.returncode,'limits':limits,'stdout_bytes':len(stdout),'stdout_sha256':SHA(stdout),'actual_native_success':True};rows.append(result);terminal(folder/'receipt.json',result)
  finally:
   if child.poll()is None:child.kill();child.communicate()
  try:os.waitpid(child.pid,os.WNOHANG);raise AssertionError('child was not uniquely reaped')
  except ChildProcessError:pass
 return rows
def parent_death(product,out):
 folder=out/'original-parent-death';folder.mkdir(mode=0o700);in_r,in_w=os.pipe();notice_r,notice_w=os.pipe();ack_r,ack_w=os.pipe();supervisor=os.fork()
 if supervisor==0:
  os.close(in_w);os.close(notice_r);os.close(ack_w)
  with(folder/'stdout').open('wb')as so,(folder/'stderr').open('wb')as se:
   child=subprocess.Popen([str(product)],stdin=in_r,stdout=so,stderr=se,close_fds=True)
   os.write(notice_w,struct.pack('<Q',child.pid));os.close(notice_w)
   if os.read(ack_r,1)!=b'x':os._exit(122)
   os._exit(0)
 os.close(in_r);os.close(notice_w);os.close(ack_r);raw=b'';native=None;status=None;begin=time.monotonic()
 try:
  while len(raw)<8:
   part=os.read(notice_r,8-len(raw));assert part;raw+=part
  native=struct.unpack('<Q',raw)[0]
  expected={resource.RLIMIT_CPU:(20,20),resource.RLIMIT_AS:(2147483648,2147483648)};limits,blocked=wait_ready(native,product,expected);(folder/'before-parent-exit.status').write_text(Path('/proc',str(native),'status').read_text());(folder/'before-parent-exit.syscall').write_text(blocked)
  os.write(ack_w,b'x');_,parent_status=os.waitpid(supervisor,0);assert os.waitstatus_to_exitcode(parent_status)==0
  deadline=time.monotonic()+2
  while time.monotonic()<deadline:
   try:pid,observed=os.waitpid(native,os.WNOHANG)
   except ChildProcessError:pid=0
   if pid:status=os.waitstatus_to_exitcode(observed);break
   time.sleep(0.005)
  row={'supervisor_pid':supervisor,'native_pid':native,'native_status':status,'seconds':time.monotonic()-begin,'stdin_writer_retained_by_observer':True,'expected_signal':signal.SIGKILL,'limits':limits};terminal(folder/'receipt.json',row);assert status==-signal.SIGKILL,row;return row
 finally:
  for fd in [in_w,notice_r,ack_w]:os.close(fd)
  if native is not None and status is None:
   try:os.kill(native,signal.SIGKILL)
   except ProcessLookupError:pass
   try:os.waitpid(native,0)
   except ChildProcessError:pass
  try:os.waitpid(supervisor,0)
  except ChildProcessError:pass
def seccomp_cases(product,meta,policy,out):
 raw=product.read_bytes();mapping=mmap.mmap(-1,len(raw),flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,prot=mmap.PROT_READ|mmap.PROT_WRITE);mapping[:]=raw
 buffer=(ctypes.c_ubyte*len(raw)).from_buffer(mapping);address=ctypes.addressof(buffer);libc=ctypes.CDLL(None,use_errno=True);libc.syscall.restype=ctypes.c_long;libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
 assert libc.mprotect(address,len(raw),mmap.PROT_READ|mmap.PROT_EXEC)==0
 entry=ctypes.CFUNCTYPE(ctypes.c_long)(address+256+meta['symbols']['rea_elf_install_seccomp'])
 witness=mmap.mmap(-1,4096,flags=mmap.MAP_SHARED|mmap.MAP_ANONYMOUS,prot=mmap.PROT_READ|mmap.PROT_WRITE)
 compat=mmap.mmap(-1,4096,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,prot=mmap.PROT_READ|mmap.PROT_WRITE);compat[:8]=b'\xb8\x14\x00\x00\x00\xcd\x80\xc3';probe_buffer=(ctypes.c_ubyte*4096).from_buffer(compat);probe_address=ctypes.addressof(probe_buffer);assert libc.mprotect(probe_address,4096,mmap.PROT_READ|mmap.PROT_EXEC)==0;compat_call=ctypes.CFUNCTYPE(ctypes.c_long)(probe_address)
 refused=policy['denied'];assert len(refused)==28 and policy['filterInstructions']==63;rows=[]
 try:
  for label in ['all-original-denials','x32-abi-denial','compat-architecture-denial']:
   folder=out/label;folder.mkdir(mode=0o700);witness[:]=b'\x5a'*4096;(folder/'witness.before.bin').write_bytes(witness[:]);parent=os.getpid();pid=os.fork()
   if pid==0:
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    if libc.prctl(4,0,0,0,0)!=0 or libc.prctl(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=parent:os._exit(119)
    signal.signal(signal.SIGSYS,signal.SIG_DFL)
    rc=entry();struct.pack_into('<q',witness,0,rc)
    if rc:os._exit(118)
    if label=='x32-abi-denial':libc.syscall(ctypes.c_long(0x40000000|39),0,0,0,0,0,0);os._exit(117)
    if label=='compat-architecture-denial':compat_call();os._exit(116)
    for index,number in enumerate(refused):
     ctypes.set_errno(0);result=libc.syscall(ctypes.c_long(number),0,0,0,0,0,0);error=ctypes.get_errno()
     if number in [56,57,58]and result==0:os._exit(115)
     struct.pack_into('<Qqq',witness,32+index*24,number,result,error)
     if result!=-1 or error!=errno.EPERM:os._exit(114)
    witness[8:16]=b'HRESECC1';os._exit(0)
   _,status=os.waitpid(pid,0);code=os.waitstatus_to_exitcode(status);after=witness[:];(folder/'witness.after.bin').write_bytes(after)
   row={'label':label,'pid':pid,'exit_status':code,'native_install_return':struct.unpack_from('<q',after)[0],'whole_witness_sha256':SHA(after),'native_seccomp_offset':256+meta['symbols']['rea_elf_install_seccomp'],'product_sha256':SHA(raw)}
   if label=='all-original-denials':
    row['calls']=[dict(zip(['syscall','result','errno'],struct.unpack_from('<Qqq',after,32+index*24)))for index in range(28)]
    assert code==0 and after[8:16]==b'HRESECC1'and all(r['result']==-1 and r['errno']==errno.EPERM for r in row['calls']),row
   else:assert code==-signal.SIGSYS,row
   terminal(folder/'receipt.json',row);rows.append(row)
 finally:
  del entry,buffer,compat_call,probe_buffer;mapping.close();compat.close();witness.close()
 return rows
def main():
 ap=argparse.ArgumentParser(description=__doc__)
 for key in ['product','code','policy','output']:ap.add_argument('--'+key,type=Path,required=True)
 args=ap.parse_args();out=args.output;out.mkdir(mode=0o700,exist_ok=False);(out/'driver.py').write_bytes(Path(__file__).read_bytes());begin=time.monotonic();report={};raw=args.product.read_bytes();code=args.code.read_bytes();policy_raw=args.policy.read_bytes();assert SHA(raw)==PRODUCT;meta=json.loads(code);policy=json.loads(policy_raw);assert meta['product_sha256']==PRODUCT and SHA(policy_raw)==meta['syscall_policy_sha256'];assert ctypes.CDLL(None).prctl(36,1,0,0,0)==0
 try:
  limits=resource_cases(args.product,out);death=parent_death(args.product,out);seccomp=seccomp_cases(args.product,meta,policy,out)
  assert args.product.read_bytes()==raw and args.code.read_bytes()==code and args.policy.read_bytes()==policy_raw
  try:
   pending=os.waitpid(-1,os.WNOHANG);raise AssertionError(('unowned or live child',pending))
  except ChildProcessError:pass
  report={'status':'PASS','actual_resource_profiles':limits,'actual_parent_death':death,'seccomp_probes':seccomp,'original_denied_syscalls':28,'additional_abi_kills':2,'all_real_children_reaped':True,'seconds':time.monotonic()-begin,'public_parent_qualified':False,'complete_public_worker_qualification':False}
 except BaseException as e:
  report={'status':'FAILED','error':repr(e),'traceback':traceback.format_exc(),'seconds':time.monotonic()-begin};raise
 finally:terminal(out/'terminal.json',report);print(json.dumps(report),flush=True)
if __name__=='__main__':main()
