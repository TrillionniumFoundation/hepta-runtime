#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Complete original process identity behavior through the actual HIA syscall policy."""
from pathlib import Path
from hashlib import sha256
from unittest.mock import patch
import argparse,contextlib,ctypes,errno,importlib.util,io,json,struct,sys,time
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
MASK=(1<<64)-1
def text(raw):
 return io.TextIOWrapper(io.BytesIO(raw),encoding='utf-8').read()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--manifest',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 original=ROOT/'src/mcp/runtime/process_ops.py';assert sha256(original.read_bytes()).hexdigest()=='5a8c03b281221eda9d95eba4ee8f811d304cad4b9d198995082bc91743d2fec1'
 spec=importlib.util.spec_from_file_location('signal_original_io_fixture',original);old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
 basic=b'123 (name) '+b' '.join([b'S']+[str(i).encode() for i in range(1,20)])+b'\n'
 boot=b' a-b-c\r\n'
 rows=[('basic',basic,boot,65537,{}),('short-reads',basic,boot,1,{}),('stat-over-old-cap',b'123 ('+b'x'*70000+b') '+basic.split(b') ',1)[1],boot,65537,{}),
 ('stat-grow',b'123 ('+'界🙂'.encode()*400000+b') '+basic.split(b') ',1)[1],boot,1048576,{}),
 ('boot-grow',basic,(' \t'+('界🙂\r\n'*350000)+' \u0085\u2028').encode(),1048576,{}),
 ('both-grow',b'123 ('+b'x'*2200000+b') '+basic.split(b') ',1)[1],b'y'*2200000,1048576,{}),
 ('ticks-grow',b'123 (n) '+b' '.join([b'S']+[b'1']*18+[b'2'*2200000])+b'\n',boot,1048576,{}),
 ('stat-invalid-utf8',basic+b'\xff',boot,17,{}),('stat-missing-close',b'junk',boot,17,{}),
 ('stat-short-fields',b'123 (n) a b',boot,17,{}),('boot-invalid-utf8',basic,b'\xff',17,{}),
 ('unicode-whitespace',b'123 (a) b) '+('\u0085'.join(['S']+['1']*18+['99'])+'\n').encode(),'\u0085\u2003b\r\nc\u2028'.encode(),13,{}),
 ('expected-match',basic,boot,13,{'expected':'linux:a-b-c:19'}),
 ('expected-mismatch',basic,boot,13,{'expected':'wrong'}),
 ('pidfd-refusal',basic,boot,13,{'pidfd_errno':errno.ESRCH}),
 ('send-permission',basic,boot,13,{'send_errno':errno.EPERM}),
 ('send-access',basic,boot,13,{'send_errno':errno.EACCES}),
 ('send-unknown',basic,boot,13,{'send_errno':errno.ESRCH}),
 ('close-unknown',basic,boot,13,{'close_errno':errno.EIO}),
 ('interrupted-read',basic,boot,13,{'interrupt':True}),
 ('growth-refusal',b'123 ('+b'x'*2200000+b') '+basic.split(b') ',1)[1],boot,1048576,{'growth_fail':True})]
 results=[]
 with NativeModule(a.manifest,manifest_sha256=sha256(a.manifest.read_bytes()).hexdigest()) as module:
  for index,(name,stat,boot,chunk,options) in enumerate(rows):
   q={'pid':123,'signal':0}
   if 'expected' in options:q['expected_identity']=options['expected']
   original_attempts=[];original_closed=[]
   def read_text(path,*args,**kwargs):
    raw=stat if str(path)=='/proc/123/stat' else boot
    if options.get('growth_fail') and len(raw)>2097152:raise MemoryError('owned allocation refused')
    return text(raw)
   def pidfd(pid,flags=0):
    assert (pid,flags)==(123,0)
    if 'pidfd_errno' in options:raise OSError(options['pidfd_errno'],'fixture')
    return 17
   def send(fd,number,info=None,flags=0):
    assert (fd,number,info,flags)==(17,0,None,0);original_attempts.append((fd,number))
    if 'send_errno' in options:raise OSError(options['send_errno'],'fixture')
   def close(fd):
    assert fd==17;original_closed.append(fd)
    if 'close_errno' in options:raise OSError(options['close_errno'],'fixture')
   failure=None
   with patch.object(Path,'read_text',read_text),patch.object(old.os,'pidfd_open',pidfd),patch.object(old.signal,'pidfd_send_signal',send),patch.object(old.os,'geteuid',lambda:1000),patch.object(old.os,'close',close):
    try:want=old.send_signal(q)
    except Exception as error:want=None;failure=type(error).__name__
   expected=q.get('expected_identity');raw=b'' if expected is None else expected.encode()
   request=struct.pack('<8s7Q',b'HSIGQ001',1,123,0,int(expected is not None),len(raw),0,0)+raw
   streams={0:request,33:stat,34:boot};positions={0:0,33:0,34:0};opened=set();native_attempts=[];closed=[];written=bytearray();growth=[];trace=[];interrupted=False
   session=module.session(output_capacity=64,workspace_capacity=2097152)
   try:
    for step in range(16384):
     code,out,work=session.invoke_raw(b'')
     def set64(offset,value):ctypes.memmove(ctypes.addressof(session._workspace)+offset,struct.pack('<Q',value&MASK),8)
     if code==6:continue
     if code==7:
      needed=struct.unpack_from('<Q',out)[0];assert needed>len(work) and needed%4096==0
      growth.append({'from':len(work),'to':needed})
      if options.get('growth_fail'):set64(8,-errno.ENOMEM);continue
      grown=module.session(output_capacity=64,workspace_capacity=needed);ctypes.memmove(grown._workspace,work,len(work));session.close();session=grown;set64(8,0);continue
     assert code==1,(name,step,code)
     number,*args,mask=struct.unpack('<8Q',out);trace.append({'number':number,'args':args,'pointer_mask':mask})
     if number==60:status=args[0];break
     result=0
     if number==0:
      fd,offset,count=args[:3];assert mask==12 and fd in streams and count<=len(work)-offset
      if options.get('interrupt') and fd==33 and not interrupted:interrupted=True;set64(8,-errno.EINTR);continue
      start=positions[fd];part=streams[fd][start:start+min(count,chunk)];positions[fd]+=len(part)
      ctypes.memmove(ctypes.addressof(session._workspace)+offset,part,len(part));result=len(part)
     elif number==1:
      fd,offset,count=args[:3];assert fd==1 and mask==12 and count<=len(work)-offset
      n=min(count,chunk);written+=work[offset:offset+n];result=n
     elif number==257:
      assert args[0]==MASK-99 and args[2]==524288 and mask==12
      path=work[args[1]:].split(b'\0',1)[0];assert path in [b'/proc/123/stat',b'/proc/sys/kernel/random/boot_id']
      result=33 if path==b'/proc/123/stat' else 34;assert result not in opened;opened.add(result)
     elif number==3:
      fd=args[0];assert fd in opened or fd==17;closed.append(fd);opened.discard(fd)
      if fd==17 and 'close_errno' in options:result=-options['close_errno']
     elif number==434:
      assert args[:2]==[123,0]
      result=-options['pidfd_errno'] if 'pidfd_errno' in options else 17
     elif number==424:
      assert args[:4]==[17,0,0,0];native_attempts.append((17,0))
      result=-options['send_errno'] if 'send_errno' in options else 0
     elif number==107:result=1000
     else:raise AssertionError((name,number,args))
     set64(8,result)
    else:raise AssertionError((name,'policy did not terminate'))
   finally:session.close()
   assert native_attempts==original_attempts,(name,native_attempts,original_attempts)
   assert closed.count(17)==len(original_closed) and not opened,(name,closed,original_closed,opened)
   if failure is None:
    assert status==0 and json.loads(written)==want,(name,status,written[:200],want)
   else:assert status!=0 and written==b'',(name,status,written)
   if name in ['stat-grow','boot-grow','both-grow','ticks-grow']:assert growth,name
   folder=a.output/str(index).zfill(3);folder.mkdir();(folder/'stat.bin').write_bytes(stat);(folder/'boot.bin').write_bytes(boot);(folder/'request.bin').write_bytes(request);(folder/'native.stdout').write_bytes(written)
   (folder/'original.json').write_text(json.dumps({'result':want,'exception':failure},ensure_ascii=False)+'\n');(folder/'trace.json').write_text(json.dumps(trace,indent=2)+'\n')
   results.append({'name':name,'original_exception':failure,'attempts':len(native_attempts),'growth':growth,'stat_sha256':sha256(stat).hexdigest(),'boot_sha256':sha256(boot).hexdigest(),'complete_stdout_sha256':sha256(written).hexdigest(),'native_exit':status,'syscalls':len(trace),'passed':True})
 report={'schema':'hepta.runtime.host-linux-signal.whole-policy.v1','passed':True,'cases':results,'elapsed_seconds':time.monotonic()-started,'manifest_sha256':sha256(a.manifest.read_bytes()).hexdigest(),'real_kernel_effects':False,'actual_native_HIA_policy':True,'public_handler_qualified':False}
 (a.output/'report.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'passed':True,'cases':len(results),'growth_cases':sum(bool(x['growth']) for x in results),'elapsed_seconds':report['elapsed_seconds']}))
if __name__=='__main__':main()
