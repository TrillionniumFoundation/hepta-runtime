#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual CPython C poll/sleep EINTR traces compared with HIA policy continuations."""
from pathlib import Path
from hashlib import sha256
import argparse,ctypes,gzip,json,math,os,select,struct,subprocess,sys,time
PACK=lambda xs:struct.pack('<'+'Q'*len(xs),*xs)
WORD=lambda s:int.from_bytes(s.encode(),'little')
BITS=lambda f:struct.unpack('<Q',struct.pack('<d',f))[0]
FLOAT=lambda u:struct.unpack('<d',struct.pack('<Q',u))[0]
def corpus():
 rows=[];starts=[0,1,999999999,2**53+1,2**63-600*10**9]
 for start in starts:
  for ms in[1,2,3,50,3000]:
   end=start+ms*1000000
   for clocks,failures in[([start],0),([start,start],1),([start,end-1,end],2),([start,end+1],9),([start,start+1,end-1],2)]:
    rows.append({'name':'poll-'+str(len(rows)),'mode':1,'milliseconds':ms,'clocks':clocks,'failures':failures})
 for start in starts:
  for seconds in[1e-9,math.nextafter(1e-9,0),math.nextafter(1e-9,math.inf),.0005,.001,math.nextafter(.001,0),math.nextafter(.001,math.inf),.003,.05,3.0]:
   for failures in[0,1,3]:
    rows.append({'name':'sleep-'+str(len(rows)),'mode':2,'seconds_bits':BITS(seconds),'clocks':[start],'failures':failures})
 return rows
def oracle(a):
 library=ctypes.CDLL(str(a.library))
 library.hia_qual_begin.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.POINTER(ctypes.c_uint64),ctypes.c_size_t]
 library.hia_qual_begin.restype=None;library.hia_qual_end.argtypes=[];library.hia_qual_end.restype=ctypes.c_int
 library.hia_qual_records.argtypes=[ctypes.POINTER(ctypes.c_uint64),ctypes.c_size_t];library.hia_qual_records.restype=ctypes.c_size_t
 rows=[];fds=[]
 try:
  for _ in range(3):fds.extend(os.pipe())
  poll=select.poll()
  for fd in fds[::2]:poll.register(fd,select.POLLIN)
  for case in json.loads(a.cases.read_bytes()):
   values=(ctypes.c_uint64*len(case['clocks']))(*case['clocks'])
   library.hia_qual_begin(case['mode'],case['failures'],values,len(values))
   try:
    if case['mode']==1:result=poll.poll(case['milliseconds'])
    else:result=time.sleep(FLOAT(case['seconds_bits']))
   finally:fault=library.hia_qual_end()
   assert not fault,(case['name'],'unexpected clock observation')
   storage=(ctypes.c_uint64*8192)();count=library.hia_qual_records(storage,8192)
   assert count>0 and result in[None,[]]
   trace=[list(storage[i*8:(i+1)*8])for i in range(count)]
   rows.append({'input':case,'complete_actual_C_trace':trace,'result':result})
  a.output.write_text(json.dumps({'cases':rows,'python':sys.version,'python_executable':str(Path(sys.executable).resolve()),'python_executable_sha256':sha256(Path(sys.executable).resolve().read_bytes()).hexdigest(),'select_origin':select.__spec__.origin,'select_extension':getattr(select,'__file__',None),'select_extension_sha256':sha256(Path(select.__file__).read_bytes()).hexdigest()if getattr(select,'__file__',None)else None},sort_keys=True,indent=2)+'\n')
 finally:
  for fd in fds:os.close(fd)
def compare(a,case,trace,module,archive,digest):
 vec=lambda xs:b''.join(PACK([len(x)])+x for x in xs)
 argv=vec([b'/hia-policy-fixture']);env=vec([b'PATH=/usr/bin:/bin']);stdin=b'x'
 raw=PACK([WORD('HOBCTQ01'),1,1,1,len(argv),len(env),1,1,BITS(3.0),*([0]*7)])+argv+env+stdin
 sb=ctypes.create_string_buffer(raw+b'\xc7'*16,len(raw)+16);cap=262144
 wb=ctypes.create_string_buffer(cap+16);ctypes.memset(ctypes.addressof(wb)+cap,0x5a,16)
 ob=ctypes.create_string_buffer(144);ctypes.memset(ob,0xa5,144);calls=0
 def get(at):return struct.unpack_from('<Q',wb.raw,at)[0]
 def put(at,v):ctypes.memmove(ctypes.addressof(wb)+at,PACK([v]),8)
 def putbytes(at,b):ctypes.memmove(ctypes.addressof(wb)+at,b,len(b))
 def invoke():
  nonlocal calls
  before=wb.raw;beforeout=ob.raw;code=module._entry(sb,len(raw),ob,128,wb,cap);calls+=1
  assert sb.raw==raw+b'\xc7'*16 and wb.raw[cap:]==b'\x5a'*16 and ob.raw[128:]==b'\xa5'*16
  parts=[PACK([code]),sb.raw,before,beforeout,wb.raw,ob.raw]
  blob=PACK([len(parts)])+b''.join(PACK([len(x)])+x for x in parts);archive.write(blob);digest.update(blob)
  return code
 assert invoke()==0xfffffff0 and get(8)==2 and get(272)==24
 # Construct an explicit acknowledged continuation from a normally initialized
 # workspace. No production hook, branch, or compiler profile is substituted.
 put(96,7001);put(104,100);put(120,102);put(168,107)
 put(8,68 if case['mode']==1 else 86)
 if case['mode']==1:put(66264,case['milliseconds'])
 else:
  f=ctypes.pythonapi._PyTime_FromSecondsObject;f.argtypes=[ctypes.POINTER(ctypes.c_int64),ctypes.py_object,ctypes.c_int];f.restype=ctypes.c_int
  n=ctypes.c_int64();assert f(ctypes.byref(n),FLOAT(case['seconds_bits']),3)==0;put(66232,n.value);put(66216,case['seconds_bits'])
 putbytes(256,PACK([WORD('HJAUA001'),get(16),31,552,16,0,0,0]))
 action=31
 for index,row in enumerate(trace):
  if row[0]==31:
   assert action==31,(case['name'],index,'expected clock',action,row)
   putbytes(552,PACK([row[1]//10**9,row[1]%10**9]));result=error=0
  elif row[0]==32:
   assert action==32 and get(8)==62 and get(288)==row[2]==3 and get(296)==row[1]
   assert row[3:7]==[0]*4;result=0;error=row[7]
  elif row[0]==40:
   assert action==40 and get(8)==87 and get(288)==16 and [get(k)for k in[296,304,312]]==[0,0,0]
   at=get(280);assert row[1:3]==[1,1]and row[3:5]==[get(at),get(at+8)]and row[5:7]==[0,0],(case['name'],row,[get(at),get(at+8)])
   result=0;error=row[7]
  else:raise AssertionError((case['name'],'unexpected original C operation',row))
  putbytes(320,PACK([get(16),result,error,0,0,0,0,0]))
  assert invoke()==0xfffffff0
  action=get(272)
 if case['mode']==1:assert action==31 and get(8)==66
 else:assert action==33 and get(8)==81
 return calls
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--oracle',action='store_true')
 for n in['runtime','manifest','output','library','cases']:p.add_argument('--'+n,type=Path)
 a=p.parse_args()
 if a.oracle:return oracle(a)
 out=a.output;out.mkdir(parents=True,exist_ok=False);cases=out/'cases.json';cases.write_text(json.dumps(corpus(),sort_keys=True,indent=2)+'\n')
 fixture=a.runtime/'tests/hia_native/host_python_time_syscall_fixture.c';library=out/'mechanical-observer.so'
 subprocess.run(['cc','-O2','-fPIC','-shared','-Wall','-Wextra','-Werror','-o',str(library),str(fixture)],check=True)
 reference=out/'complete-original-C-traces.json';env=dict(os.environ);env['LD_PRELOAD']=str(library)
 with(out/'original.stdout').open('xb')as stdout,(out/'original.stderr').open('xb')as stderr:
  child=subprocess.run([sys.executable,'-B',str(Path(__file__).resolve()),'--oracle','--library',str(library),'--cases',str(cases),'--output',str(reference)],env=env,stdout=stdout,stderr=stderr)
 if child.returncode:raise AssertionError(('original oracle',child.returncode,(out/'original.stderr').read_text()))
 observed=json.loads(reference.read_bytes());assert len(observed['cases'])==len(corpus())
 sys.path.insert(0,str(a.runtime/'scripts'));from hia_native_loader import NativeModule
 module=NativeModule(a.manifest,manifest_sha256=sha256(a.manifest.read_bytes()).hexdigest())
 digest=sha256();archive=gzip.open(out/'complete-native-buffers.bin.gz','xb',compresslevel=1);calls=0;start=time.monotonic()
 try:
  for row in observed['cases']:
   try:calls+=compare(a,row['input'],row['complete_actual_C_trace'],module,archive,digest)
   except BaseException:
    (out/'failure.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n');raise
  report={'schema':'hepta.runtime.host-python-command.actual-C-EINTR.v1','passed':True,'cases':len(observed['cases']),'poll_cases':sum(row['input']['mode']==1 for row in observed['cases']),'sleep_cases':sum(row['input']['mode']==2 for row in observed['cases']),'actual_native_calls':calls,'actual_original_CPython_select_poll_and_time_sleep':True,'complete_raw_syscall_observations_compared':True,'positive_equal_and_expired_poll_deadline_edges':True,'repeated_EINTR_keeps_original_absolute_deadline':True,'full_native_buffers_and_guards_sha256':digest.hexdigest(),'manifest_sha256':module.manifest_sha256,'image_sha256':module.metadata['image_sha256'],'reference_sha256':sha256(reference.read_bytes()).hexdigest(),'qualification_only_interposer_source_sha256':sha256(fixture.read_bytes()).hexdigest(),'qualification_only_interposer_image_sha256':sha256(library.read_bytes()).hexdigest(),'production_source_or_binary_interposition':False,'elapsed_seconds':time.monotonic()-start}
  (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report),flush=True)
 finally:archive.close();module.close()
if __name__=='__main__':main()
