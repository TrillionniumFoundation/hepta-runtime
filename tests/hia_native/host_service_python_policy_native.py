#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete original service helper versus HIA under boundary clock observations."""
from pathlib import Path
from hashlib import sha256
from contextlib import ExitStack,redirect_stdout
from unittest.mock import patch
import argparse,ctypes,gzip,importlib.util,io,json,os,stat,struct,subprocess,sys,time,types
PACK=lambda xs:struct.pack('<'+'Q'*len(xs),*xs)
WORD=lambda s:int.from_bytes(s.encode(),'little')
BITS=lambda x:struct.unpack('<Q',struct.pack('<d',x))[0]
FLOAT=lambda x:struct.unpack('<d',struct.pack('<Q',x))[0]
CLOCK=ctypes.pythonapi.PyTime_AsSecondsDouble;CLOCK.argtypes=[ctypes.c_int64];CLOCK.restype=ctypes.c_double
ENV={'PATH':'/usr/bin:/bin','LC_ALL':'C.UTF-8','XDG_RUNTIME_DIR':'/foreign/runtime','HIA_TIME':'complete','DBUS_SESSION_BUS_ADDRESS':'unix:path=/foreign/bus'}
REAL_TIME=time.monotonic
class World:
 def __init__(self,c):self.c=c;self.clocks=list(c['clocks']);self.last=c['start'];self.trace=[]
 def clock(self):
  value=self.clocks.pop(0)if self.clocks else self.last
  assert self.last<=value<2**63
  self.last=value;self.trace.append(['clock',value]);return value
 def monotonic(self):return CLOCK(self.clock())
 def uid(self):self.trace.append(['uid',1000]);return 1000
 def lstat(self,path):
  assert path=='/run/user/1000';self.trace.append(['lstat',path])
  return types.SimpleNamespace(st_mode=stat.S_IFDIR|0o700,st_uid=1000)
 def command(self,argv,timeout,environ):
  self.trace.append(['command',argv,BITS(timeout),list(environ.items())])
  if self.c['outcome']=='timeout':return(2,0,b'',b'')
  out=b'LoadState=loaded\nDescription=complete boundary observation\n'if argv[0]=='systemctl'else b'complete launchd system observation\n'
  return(0,0,out,b'')
 def run(self,argv,**kw):
  assert kw['stdout']==subprocess.PIPE and kw['stderr']==subprocess.PIPE and kw['text']is True
  env=ENV if kw.get('env')is None else kw['env']
  kind,code,out,err=self.command(argv,kw['timeout'],env)
  if kind==2:raise subprocess.TimeoutExpired(argv,kw['timeout'])
  return types.SimpleNamespace(returncode=code,stdout=out.decode(),stderr=err.decode())
def original(module,c):
 world=World(c);stream=io.StringIO();request={'platform':c['platform'],'services':c['services']}
 with ExitStack()as stack:
  stack.enter_context(patch.dict(os.environ,ENV,clear=True))
  for target,value in[('time.monotonic',world.monotonic),('os.getuid',world.uid),('os.lstat',world.lstat),('subprocess.run',world.run),('sys.stdin',io.StringIO(json.dumps(request)))]:
   stack.enter_context(patch(target,value))
  with redirect_stdout(stream):module.main()
 return {'value':json.loads(stream.getvalue()),'trace':world.trace,'unused_clock_observations':world.clocks}
class Native:
 def __init__(self,root,pure,constants,archive,digest):
  self.root=root;self.pure=pure;self.k=constants;self.archive=archive;self.digest=digest;self.calls=0;self.growth=0;self.child_calls=0
 def record(self,parts):
  blob=PACK([len(parts)])+b''.join(PACK([len(b)])+b for b in parts);self.archive.write(blob);self.digest.update(blob)
 def run(self,c):
  world=World(c);vec=lambda xs:b''.join(PACK([len(x)])+x for x in xs)
  names=vec([s.encode()for s in c['services']]);env=vec([(k+'='+v).encode()for k,v in ENV.items()])
  raw=PACK([WORD('HSCORQ01'),1,0 if c['platform']=='linux'else 1,len(c['services']),len(names),len(ENV),len(env),*([0]*9)])+names+env
  sb=ctypes.create_string_buffer(raw+b'\xc7'*16,len(raw)+16);wcap=8192;ocap=32
  wb=ctypes.create_string_buffer(wcap+16);ob=ctypes.create_string_buffer(ocap+16)
  ctypes.memset(ctypes.addressof(wb)+wcap,0x5a,16);ctypes.memset(ob,0xa5,ocap+16)
  def get(at):return struct.unpack_from('<Q',wb.raw,at)[0]
  def putbytes(at,b):assert at+len(b)<=wcap;ctypes.memmove(ctypes.addressof(wb)+at,b,len(b))
  for step in range(10000):
   before=wb.raw;beforeout=ob.raw
   code=self.root._entry(sb,len(raw),ob,ocap,wb,wcap);self.calls+=1
   assert sb.raw==raw+b'\xc7'*16 and wb.raw[wcap:]==b'\x5a'*16 and ob.raw[ocap:]==b'\xa5'*16
   self.record([PACK([self.calls,code,wcap,ocap]),sb.raw,before,beforeout,wb.raw,ob.raw])
   if code in[0xffffffef,0xffffffee]:
    if code==0xffffffef:
     needed=get(208);assert wcap<needed<=2**24
     nxt=ctypes.create_string_buffer(needed+16);ctypes.memmove(nxt,wb,wcap);ctypes.memset(ctypes.addressof(nxt)+needed,0x5a,16);wb,wcap=nxt,needed
    else:
     needed=get(216);assert ocap<needed<=2**24
     nxt=ctypes.create_string_buffer(needed+16);ctypes.memset(nxt,0xa5,needed+16);ctypes.memmove(nxt,ob,ocap);ob,ocap=nxt,needed
    self.growth+=1;continue
   if code<0xffff0000:
    assert 32<=code<=ocap
    frame=ob.raw[:code];words=struct.unpack('<4Q',frame[:32]);assert words==(WORD('HOBLRS01'),1,code-32,0)
    return {'value':json.loads(frame[32:]),'trace':world.trace,'unused_clock_observations':world.clocks}
   assert code==0xfffffff0,(c['name'],code,get(8))
   op=get(272);a,b,d,e,f=[get(at)for at in[280,288,296,304,312]]
   value=error=0
   if op==31:
    assert(a,b,d,e,f)==(400,16,0,0,0)
    now=world.clock();putbytes(a,PACK([now//10**9,now%10**9]))
   elif op==36:
    assert(a,b,d,e,f)==(0,0,0,0,0);value=world.uid()
   elif op==37:
    request=wb.raw[b:b+d]
    if a==1:
     assert request[:8]==PACK([self.k['IO_REQUEST']])and struct.unpack_from('<Q',request,16)[0]==6
     size=struct.unpack_from('<Q',request,24)[0];world.lstat(request[64:64+size].decode())
     reply=bytearray(PACK([self.k['IO_RESPONSE'],6,0,0,144,0,0,0])+b'\0'*144)
     struct.pack_into('<Q',reply,88,(1000<<32)|stat.S_IFDIR|0o700)
    elif a==2:
     h=struct.unpack_from('<16Q',request);assert h[0]==WORD('HOBCTQ01')and h[1]==1 and h[6:8]==(0,0)and h[9:]==(0,)*7
     def values(at,count):
      result=[]
      for _ in range(count):
       n=struct.unpack_from('<Q',request,at)[0];at+=8;result.append(request[at:at+n].decode());at+=n
      return result,at
     argv,end=values(128,h[2]);assert end==128+h[4]
     environ,end=values(end,h[3]);assert end==len(request)
     env_pairs=dict(x.split('=',1)for x in environ)
     kind,exitcode,out,err=world.command(argv,FLOAT(h[8]),env_pairs)
     reply=PACK([self.k['COMMAND_REPLY'],1,kind,0,exitcode<<8,128,len(out),128+len(out),len(err),world.last,world.last,0,0,0,0,0])+out+err
    else:raise AssertionError((op,a))
    assert len(reply)<=f;putbytes(e,bytes(reply));value=len(reply)
   elif op in[38,39]:
    assert a==0;request=wb.raw[b:b+d];module=self.pure[op]
    src=ctypes.create_string_buffer(request+b'\xc7'*16,len(request)+16);out=ctypes.create_string_buffer(65536+16);work=ctypes.create_string_buffer(65536+16)
    ctypes.memset(out,0xa5,65536+16);ctypes.memset(ctypes.addressof(work)+65536,0x5a,16)
    n=module._entry(src,len(request),out,65536,work,65536);self.child_calls+=1
    assert 64<=n<=65536 and n<=f,(c['name'],'pure child',op,n)
    assert src.raw==request+b'\xc7'*16 and out.raw[65536:]==b'\xa5'*16 and work.raw[65536:]==b'\x5a'*16
    self.record([PACK([op,n]),src.raw,out.raw,work.raw]);putbytes(e,out.raw[:n]);value=n
   else:raise AssertionError((c['name'],op))
   putbytes(320,PACK([get(16),value,error,0,0,0,0,0]))
  raise AssertionError((c['name'],'step limit'))
def boundary(value,strict):
 lo,hi=0,2**63
 while lo<hi:
  mid=(lo+hi)//2
  if(CLOCK(mid)>value if strict else CLOCK(mid)>=value):hi=mid
  else:lo=mid+1
 return lo
def cases():
 starts=[0,1,999999999,1000000000,1000000001,2**31-1,2**32,2**43,2**52-1,2**52,2**52+1,2**53-1,2**53,2**53+1,2**54+1,2**60-1,2**60+1,2**32*10**9,2**33*10**9,2**63-600*10**9]
 count=0
 for start in starts:
  deadline=CLOCK(start)+15.
  for pivot in[deadline-3.,deadline]:
   equal,after=boundary(pivot,False),boundary(pivot,True)
   for point in sorted({max(start,equal-1),max(start,equal),max(start,after)}):
    for platform,n in[('linux',4),('macos',2)]:
     for selected in range(n):
      for outcome in['complete','timeout']:
       count+=1
       yield {'name':'boundary-'+str(count),'start':start,'platform':platform,'services':['alpha.service','beta.service'],'clocks':[start]+[start]*selected+[point]*(n-selected),'outcome':outcome}
 for platform in['linux','macos']:
  for start in[0,2**53+1,2**63-600*10**9]:
   for size in[0,1,64]:
    n=size*(2 if platform=='linux'else 1);count+=1
    yield {'name':'whole-shared-budget-'+str(count),'start':start,'platform':platform,'services':['service-'+str(i)for i in range(size)],'clocks':[start]+[start+i*250000000 for i in range(n)],'outcome':'timeout'}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','inputs','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 original_path=a.runtime/'src/mcp/runtime/service_inspect.py';original_raw=original_path.read_bytes()
 assert sha256(original_raw).hexdigest()=='39348053ba5db4e5b788a3b70399128fa9859d61306ec3b6a42b4e45917a95e1'
 spec=importlib.util.spec_from_file_location('complete_original_service_policy',original_path);old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
 sys.path.insert(0,str(a.runtime/'scripts'));from hia_native_loader import NativeModule
 inputs=json.loads(a.inputs.read_bytes());modules={name:NativeModule(inputs[name]['manifest'],manifest_sha256=inputs[name]['sha256'])for name in['root','linux_result','mac_result']}
 constants=json.loads((a.runtime/'native/host_service_collector_composition.json').read_bytes())['constants']
 archive=gzip.open(a.output/'complete-native-buffers.bin.gz','xb',compresslevel=1);records=gzip.open(a.output/'complete-original-and-native-policy.jsonl.gz','xb',compresslevel=1)
 digest=sha256();native=Native(modules['root'],{38:modules['linux_result'],39:modules['mac_result']},constants,archive,digest)
 count=0;started=REAL_TIME()
 try:
  for c in cases():
   expected=original(old,c);actual=native.run(c);row={'input':c,'original':expected,'native':actual};records.write(json.dumps(row,sort_keys=True,separators=(',',':')).encode()+b'\n')
   if expected!=actual:
    (a.output/'failure.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n')
    raise AssertionError({'case':c['name'],'business_equal':expected['value']==actual['value'],'trace_equal':expected['trace']==actual['trace'],'failure':str(a.output/'failure.json')})
   count+=1
  assert original_path.read_bytes()==original_raw
  result={'schema':'hepta.runtime.host-service.original-clock-policy.v1','passed':True,'cases':count,'native_root_calls':native.calls,'actual_native_service_result_child_calls':native.child_calls,'actual_growth':native.growth,'complete_original_service_helper_source_sha256':sha256(original_raw).hexdigest(),'complete_original_business_values_and_effect_order_compared':True,'all_full_buffers_and_guards_sha256':digest.hexdigest(),'root_manifest_sha256':modules['root'].manifest_sha256,'root_image_sha256':modules['root'].metadata['image_sha256'],'elapsed_seconds':REAL_TIME()-started,'mechanical_clock_uid_lstat_and_command_results_scripted_only_in_qualification':True,'normal_physical_44_domain_has_separate_full_gate':True,'arbitrary_locale_startup_and_public_Host_qualified':False}
  (a.output/'report.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result),flush=True)
 finally:
  archive.close();records.close()
  for m in modules.values():m.close()
if __name__=='__main__':main()
