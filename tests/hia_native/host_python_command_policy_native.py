#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Differential command policy: unchanged CPython methods, scripted mechanical observations."""
from pathlib import Path
from hashlib import sha256
from contextlib import ExitStack
from unittest.mock import patch
import argparse,ctypes,gzip,inspect,json,math,os,selectors,struct,subprocess,sys,threading,time
PACK=lambda xs:struct.pack('<'+'Q'*len(xs),*xs)
WORD=lambda s:int.from_bytes(s.encode(),'little')
BITS=lambda f:struct.unpack('<Q',struct.pack('<d',f))[0]
FLOAT=lambda u:struct.unpack('<d',struct.pack('<Q',u))[0]
CLOCK=ctypes.pythonapi.PyTime_AsSecondsDouble
CLOCK.argtypes=[ctypes.c_int64];CLOCK.restype=ctypes.c_double
SLEEP=ctypes.pythonapi._PyTime_FromSecondsObject
SLEEP.argtypes=[ctypes.POINTER(ctypes.c_int64),ctypes.py_object,ctypes.c_int];SLEEP.restype=ctypes.c_int
REAL_TIME=time.monotonic
class World:
 def __init__(self,c):
  self.c=c;self.plan=list(c['clocks']);self.now=c['start'];self.trace=[];self.waits=0
  self.reads={2:[bytes.fromhex(x)for x in c.get('stdout',[''])],3:[bytes.fromhex(x)for x in c.get('stderr',[''])]}
 def clock(self):
  value=self.plan.pop(0)if self.plan else self.now
  assert value>=self.now and value<2**63,(self.c['name'],'clock order',value,self.now)
  self.now=value;self.trace.append(['clock',value]);return value
 def pyclock(self):return CLOCK(self.clock())
 def close(self,role):self.trace.append(['close',role])
 def poll(self,rows,milliseconds):
  assert type(milliseconds)is int and 0<=milliseconds<=2147483647
  self.trace.append(['poll',rows,milliseconds]);return [(role,flags)for role,flags in rows]
 def read(self,role,size):
  assert role in[2,3] and size==32768
  value=self.reads[role].pop(0)if self.reads[role]else b''
  assert len(value)<=size
  self.trace.append(['read',role,size,value.hex()]);return value
 def write(self,role,value):
  assert role==1 and 0<len(value)<=4096
  self.trace.append(['write',role,bytes(value).hex()]);return len(value)
 def waitpid(self,pid,flags):
  assert pid==7001 and flags==os.WNOHANG
  self.waits+=1
  if self.c.get('echild'):
   self.trace.append(['wait',flags,0,10,0]);raise ChildProcessError(10,'scripted actual mechanical ECHILD')
  if self.waits<=self.c.get('busy_waits',0):
   self.trace.append(['wait',flags,0,0,0]);return(0,0)
  self.trace.append(['wait',flags,7001,0,self.c.get('wait_status',7<<8)])
  return(7001,self.c.get('wait_status',7<<8))
 def sleep(self,delay):
  duration=ctypes.c_int64();assert SLEEP(ctypes.byref(duration),delay,3)==0
  now=self.clock();self.sleep_absolute(now+duration.value,BITS(delay),duration.value)
 def sleep_absolute(self,deadline,bits,duration):
  assert deadline>=self.now and deadline<2**63 and duration>=0
  self.trace.append(['sleep',deadline,bits,duration]);self.now=deadline
class Pipe:
 def __init__(self,world,role):self.world=world;self.role=role;self.closed=False
 def fileno(self):return self.role
 def flush(self):pass
 def close(self):
  assert not self.closed
  self.closed=True;self.world.close(self.role)
class Poll:
 def __init__(self,world):self.world=world;self.rows={}
 def register(self,fd,events):self.rows[fd]=events
 def unregister(self,fd):del self.rows[fd]
 def modify(self,fd,events):self.rows[fd]=events
 def poll(self,milliseconds):
  # Only the raw CLOCK_MONOTONIC observation below is scripted. PollSelector.select
  # computes its own original float-to-millisecond ceiling without substitution.
  self.world.clock()
  return self.world.poll([[fd,event]for fd,event in self.rows.items()],milliseconds)
def original(c):
 world=World(c)
 class Selector(selectors.PollSelector):
  _selector_cls=staticmethod(lambda:Poll(world))
 p=subprocess.Popen.__new__(subprocess.Popen);p._child_created=False
 p.args=[b'/hia-policy-fixture'];p.pid=7001;p.returncode=None;p._waitpid_lock=threading.Lock()
 p._communication_started=False;p._input=None;p._input_offset=0;p.text_mode=False;p._sigint_wait_secs=.25
 p.stdin=Pipe(world,1)if c.get('stdin')is not None else None
 p.stdout=Pipe(world,2);p.stderr=Pipe(world,3)
 payload=None if c.get('stdin')is None else bytes.fromhex(c['stdin'])
 with ExitStack()as stack:
  for target,value in[('subprocess._time',world.pyclock),('subprocess.time.sleep',world.sleep),
   ('subprocess._PopenSelector',Selector),('subprocess.os.read',world.read),
   ('subprocess.os.write',world.write),('subprocess.os.waitpid',world.waitpid)]:
   stack.enter_context(patch(target,value))
  deadline=world.pyclock()+FLOAT(c['timeout_bits'])
  try:
   stdout,stderr=p._communicate(payload,deadline,FLOAT(c['timeout_bits']))
   result={'kind':'complete','code':p.returncode,'stdout':stdout.hex(),'stderr':stderr.hex()}
  except subprocess.TimeoutExpired as e:
   result={'kind':'timeout','stdout':(e.output or b'').hex(),'stderr':(e.stderr or b'').hex()}
 return {'result':result,'trace':world.trace,'deadline_bits':BITS(deadline),'unused_clock_observations':world.plan}
class Native:
 def __init__(self,module,archive,digest):
  self.module=module;self.archive=archive;self.digest=digest;self.calls=0;self.growth=0
 def save(self,parts):
  raw=PACK([len(parts)])+b''.join(PACK([len(b)])+b for b in parts)
  self.archive.write(raw);self.digest.update(raw)
 def execute(self,c):
  world=World(c);argv=[b'/hia-policy-fixture'];env=[b'PATH=/usr/bin:/bin']
  vec=lambda xs:b''.join(PACK([len(x)])+x for x in xs)
  av,ev=vec(argv),vec(env);data=b''if c.get('stdin')is None else bytes.fromhex(c['stdin'])
  wire=PACK([WORD('HOBCTQ01'),1,1,1,len(av),len(ev),int(c.get('stdin')is not None),len(data),c['timeout_bits'],*([0]*7)])+av+ev+data
  sb=ctypes.create_string_buffer(wire+b'\xc7'*16,len(wire)+16)
  cap=8192;wb=ctypes.create_string_buffer(cap+16);ctypes.memset(ctypes.addressof(wb)+cap,0x5a,16)
  ob=ctypes.create_string_buffer(144);ctypes.memset(ob,0xa5,144)
  def get(at):return struct.unpack_from('<Q',wb.raw,at)[0]
  def put(at,v):ctypes.memmove(ctypes.addressof(wb)+at,PACK([v]),8)
  def putbytes(at,b):ctypes.memmove(ctypes.addressof(wb)+at,b,len(b))
  token_role={100:2,102:3,107:1};pipe_index=0;deadline_bits=None
  for step in range(4000):
   before=wb.raw;before_out=ob.raw
   code=self.module._entry(sb,len(wire),ob,128,wb,cap);self.calls+=1
   after=wb.raw
   assert sb.raw==wire+b'\xc7'*16 and after[cap:]==b'\x5a'*16 and ob.raw[128:]==b'\xa5'*16
   self.save([PACK([self.calls,cap,code]),sb.raw,before,before_out,after,ob.raw])
   if code==0xffffffef:
    needed=get(208);assert cap<needed<=2**24
    replacement=ctypes.create_string_buffer(needed+16);ctypes.memmove(replacement,wb,cap);ctypes.memset(ctypes.addressof(replacement)+needed,0x5a,16)
    cap,wb=needed,replacement;self.growth+=1;continue
   if code==128:
    words=struct.unpack('<16Q',ob.raw[:128]);assert words[0]==WORD('HOBCRS01')and words[2:4]==(0,0)
    result={'kind':'complete','code':os.waitstatus_to_exitcode(words[4]),'stdout':wb.raw[words[5]:words[5]+words[6]].hex(),'stderr':wb.raw[words[7]:words[7]+words[8]].hex()}
    return {'result':result,'trace':world.trace,'deadline_bits':deadline_bits,'unused_clock_observations':world.plan}
   assert code==0xfffffff0,(c['name'],'return',code,'phase',get(8))
   phase=get(8);op=get(272);a,b,d,e,f=[get(at)for at in[280,288,296,304,312]]
   result=error=0
   if op==24:
    assert phase in[2,4,6,8]and(a,b,d,e,f)==(568,16,524288,0,0)
    putbytes(a,PACK([100+pipe_index*2,101+pipe_index*2]));pipe_index+=1
   elif op==25:result=7001
   elif op==26:assert b in[3,4]
   elif op==11:
    if phase>=60 and a in token_role:world.close(token_role[a])
   elif op==14 and phase==46:pass
   elif op==31:
    assert b==16 and d==e==f==0
    now=world.now if phase==95 else world.clock()
    putbytes(a,PACK([now//10**9,now%10**9]))
   elif op==32:
    assert(phase,b,f)==(62,3,0)
    rows=[];fields=[]
    for i in range(3):
     token=get(a+16*i);flags=get(a+16*i+8);fields.append(token)
     if token:rows.append([token_role[token],flags])
    ready=world.poll(rows,d);result=len(ready);events=dict(ready)
    putbytes(e,PACK([events.get(token_role.get(t),0)for t in fields]))
   elif op==14:
    value=world.read(token_role[a],d);putbytes(b,value);result=len(value)
   elif op==8:result=world.write(token_role[a],wb.raw[b:b+d])
   elif op==33:
    try:
     pid,status=world.waitpid(a,d);result=int(pid!=0);putbytes(b,struct.pack('<i',status))
    except ChildProcessError:error=10
   elif op==40:
    assert(phase,b,d,e,f)==(87,16,0,0,0)
    deadline=get(a)*10**9+get(a+8)
    world.sleep_absolute(deadline,get(66216),get(66232))
   elif op==34:
    assert phase==84 and(a,b,d,e,f)==(7001,9,0,0,0)and get(192)==2
    raw={1:b'',2:b''};at=get(232)
    while at<get(240):
     kind=get(at);n=get(at+8);raw[kind]+=wb.raw[at+16:at+16+n];at+=16+n
    outcome={'kind':'timeout','stdout':raw[1].hex(),'stderr':raw[2].hex()}
    return {'result':outcome,'trace':world.trace,'deadline_bits':deadline_bits,'unused_clock_observations':world.plan}
   else:raise AssertionError((c['name'],'unexpected action',phase,op,a,b,d,e,f))
   if phase>=49 and deadline_bits is None:deadline_bits=get(184)
   putbytes(320,PACK([get(16),result,error,0,0,0,0,0]))
  raise AssertionError((c['name'],'step limit'))
def boundary(value,strict):
 lo,hi=0,2**63
 while lo<hi:
  mid=(lo+hi)//2
  if (CLOCK(mid)>value if strict else CLOCK(mid)>=value):hi=mid
  else:lo=mid+1
 return lo
def cases():
 starts=[0,1,999999999,1000000000,1000000001,2**31-1,2**32,2**43,2**52-1,2**52,2**52+1,2**53-1,2**53,2**53+1,2**54+1,2**60-1,2**60+1,2**32*10**9,2**33*10**9,2**63-600*10**9]
 serial=0
 def make(name,start,timeout,clocks,**kw):
  nonlocal serial
  serial+=1
  return dict(name=str(serial)+'-'+name,start=start,timeout_bits=BITS(timeout),clocks=clocks,**kw)
 for start in starts:
  for timeout in[math.nextafter(.001,0),.001,math.nextafter(.001,math.inf),.05,3.,15.,300.]:
   target=CLOCK(start)+timeout;equal=boundary(target,False);after=boundary(target,True)
   for point in sorted({max(start,equal-1),max(start,equal),max(start,after)}):
    if point>=2**63:continue
    yield make('pre-poll-boundary',start,timeout,[start,point])
    yield make('post-poll-boundary',start,timeout,[start,start,start,point])
  for timeout in[.0001,.001,.003,.05,.2]:
   for busy in[0,1,2,6,12,1000]:
    yield make('original-wait-backoff',start,timeout,[start]*4,busy_waits=busy)
  for busy in[0,1]:
   timeout=.05;end=CLOCK(start)+timeout;equal=boundary(end,False)
   if equal>=2**63:continue
   yield make('wait-reset-equal-boundary',start,timeout,[start]*4+[equal,equal],busy_waits=busy)
   yield make('wait-reset-negative-boundary',start,timeout,[start]*4+[equal+10000,equal+20000],busy_waits=busy)
  for drift in[17,1000001,1000000000]:
   yield make('public-wait-and-internal-wait-independent-clocks',start,.05,[start]*4+[start+3,start+13,start+13+drift],busy_waits=2)
  yield make('actual-original-ECHILD',start,3.,[start]*4,echild=True)
 for start in[1_000_000_001,2**63-600*10**9]:
  for size in[0,1,4095,4096,4097,8193]:
   data=bytes((i*17)%256 for i in range(size))
   yield make('original-poll-order-and-quanta',start,3.,[start]*4,stdin=data.hex(),stdout=[b'A\0B'.hex(),''],stderr=[b'\xf0\x9f\x92\xa9\xff'.hex(),''],busy_waits=2)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','manifest','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(a.runtime/'scripts'))
 from hia_native_loader import NativeModule
 original_file=Path(subprocess.__file__);original_bytes=original_file.read_bytes()
 assert sha256(original_bytes).hexdigest()=='6628ffdd65c093a6c08cae01ffe82877d3ced515aac9e7be0cff16512c30a7d9'
 reference_names=['_communicate','_wait','_remaining_time','_check_timeout','_try_wait','_handle_exitstatus','wait','_save_input']
 reference={n:inspect.getsource(getattr(subprocess.Popen,n))for n in reference_names}
 reference['PollSelector.select']=inspect.getsource(selectors.PollSelector.select)
 (a.output/'complete-original-methods.json').write_text(json.dumps(reference,sort_keys=True,indent=2)+'\n')
 module=NativeModule(a.manifest,manifest_sha256=sha256(a.manifest.read_bytes()).hexdigest());source=module.source_path.read_bytes()
 started=REAL_TIME();digest=sha256();count=complete=expired=0;rows=[]
 archive=gzip.open(a.output/'complete-native-input-output-workspace.bin.gz','xb',compresslevel=1)
 case_archive=gzip.open(a.output/'complete-cases-and-policy-traces.jsonl.gz','xb',compresslevel=1)
 native=Native(module,archive,digest)
 try:
  for c in cases():
   old=original(c);new=native.execute(c);record={'input':c,'original':old,'native':new}
   case_archive.write(json.dumps(record,sort_keys=True,separators=(',',':')).encode()+b'\n')
   if old!=new:
    (a.output/'failure.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
    first=next((i for i,(x,y)in enumerate(zip(old['trace'],new['trace']))if x!=y),None)
    raise AssertionError({'case':c['name'],'original_result':old['result'],'native_result':new['result'],'first_trace_difference':first,'old_trace_length':len(old['trace']),'native_trace_length':len(new['trace']),'failure':str(a.output/'failure.json')})
   count+=1;complete+=old['result']['kind']=='complete';expired+=old['result']['kind']=='timeout'
  assert original_file.read_bytes()==original_bytes and module.source_path.read_bytes()==source
  report={'schema':'hepta.runtime.host-python-command.original-policy.v1','passed':True,'cases':count,'complete':complete,'timeouts':expired,'actual_native_calls':native.calls,'actual_growth':native.growth,'unchanged_actual_CPython_methods':reference_names,'actual_original_PollSelector_float_ceiling':True,'actual_CPython_clock_and_sleep_conversion':True,'full_policy_traces_compared':True,'complete_buffers_and_guards_sha256':digest.hexdigest(),'subprocess_source_sha256':sha256(original_bytes).hexdigest(),'module_source_sha256':sha256(source).hexdigest(),'manifest_sha256':module.manifest_sha256,'image_sha256':module.metadata['image_sha256'],'elapsed_seconds':REAL_TIME()-started,'mechanical_observations_scripted_only_in_qualification':True,'poll_C_EINTR_and_sleep_EINTR_separate_controls':True,'arbitrary_signal_handlers_qualified':False,'whole_public_Host_qualified':False}
  (a.output/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report),flush=True)
 finally:archive.close();case_archive.close();module.close()
if __name__=='__main__':main()
