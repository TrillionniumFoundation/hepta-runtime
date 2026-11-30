"""Actual HIA JS number continuation against complete locked original Rust."""
from pathlib import Path
import ctypes,hashlib,json,mmap,os,struct,sys,time,traceback
B=Path(sys.argv[1]).resolve();O=Path(sys.argv[2]).resolve();O.mkdir(mode=0o700,exist_ok=False);C=Path(sys.argv[3]).resolve()
sys.path.insert(0,str(C))
from hia_full_frame_delta import FrameDeltaWriter
SHA=lambda b:hashlib.sha256(b).hexdigest()
libc=ctypes.CDLL(None,use_errno=True)
libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
CF=ctypes.CFUNCTYPE(ctypes.c_uint32,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
maps=[];images=[];calls=0;numeric_calls=0;rows=[];failures=[]
GUARD=b'\x91'*64
rawlog=(O/'full-frames.delta').open('xb');log=FrameDeltaWriter(rawlog)
def image(folder,source):
 r=json.loads((folder/'compiler-observation.json').read_bytes());full=(folder/'compiler-output.full.bin').read_bytes()
 assert len(full)==1048576 and SHA(full)==r['output_sha256'] and r['source_sha256']==source and not r['forbidden_compiler_modules_loaded']
 raw=full[:r['return']];assert raw
 m=mmap.mmap(-1,len(raw),prot=mmap.PROT_READ|mmap.PROT_WRITE);m.write(raw);a=ctypes.addressof(ctypes.c_ubyte.from_buffer(m))
 assert libc.mprotect(a,len(raw),mmap.PROT_READ|mmap.PROT_EXEC)==0
 maps.append(m);images.append((a,raw));return CF(a)
def invoke(fn,wire,work,cap,tag):
 global calls,numeric_calls
 ib=ctypes.create_string_buffer(GUARD+wire+GUARD)
 ob=ctypes.create_string_buffer(GUARD+b'\xa5'*cap+GUARD)
 wb=ctypes.create_string_buffer(GUARD+work+GUARD)
 result=fn(ctypes.addressof(ib)+64,len(wire),ctypes.addressof(ob)+64,cap,ctypes.addressof(wb)+64,len(work))
 out=ob.raw[64:64+cap];after=wb.raw[64:64+len(work)]
 assert ib.raw[64:64+len(wire)]==wire
 for b,n in ((ib,len(wire)),(ob,cap),(wb,len(work))):
  assert b.raw[:64]==b.raw[64+n:128+n]==GUARD
 meta=json.dumps({'number':calls,'tag':tag,'result':result,'work_before_sha256':SHA(work)},sort_keys=True).encode()
 log.write(struct.pack('<5Q',len(meta),len(wire),len(out),len(after),0));log.write(meta);log.write(wire);log.write(out);log.write(after)
 calls+=1;numeric_calls+=int(tag.startswith('number:'))
 return result,out,after

class TimedNative:
 def __init__(self,fn,name):self.fn=fn;self.name=name;self.calls=0;self.nanoseconds=0
 def __call__(self,*args):
  started=time.perf_counter_ns()
  try:return self.fn(*args)
  finally:self.nanoseconds+=time.perf_counter_ns()-started;self.calls+=1
helper=TimedNative(image(C/'native-js-number-build-v1/build-1','a5aacbce6e941acdfc2b34ebafaca2e75889e4d18368e166458c43b358d7fdb4'),"js-number")
value=TimedNative(image(B/'value-image','eb7bf96e7944d8d69fa0ee441ecbf3fc2a79daaa233a3f9706f0fc324eb39f7d'),"original-number-child")
cases=[json.loads(x)for x in(C/'js-number-cases.jsonl').read_bytes().split(b'\n')if x]
reference=[json.loads(x)for x in(C/'js-number-reference.stdout').read_bytes().split(b'\n')if x]
assert len(cases)==len(reference)
def request(op,seq,payload):return struct.pack('<8s3Q',b'HRJSCQ01',op,seq,len(payload))+payload
def step(wire,state,label):
 r,o,after=invoke(helper,wire,state,256,'js:'+label)
 assert r==128 and o[128:]==b'\xa5'*128
 magic,status,seq,size,bits,reserved0,reserved1,reserved2=struct.unpack('<8s7Q',o[:64])
 assert magic==b'HRJSCR01'and status in(0,1,2)and size<=64 and(reserved0,reserved1,reserved2)==(0,0,0)
 assert o[64+size:128]==bytes(64-size)
 return status,seq,o[64:64+size],bits,after
def child(payload,label,parse):
 assert payload[:8]==b'HSJVAL01'
 assert struct.unpack_from('<Q',payload,8)[0]==(2 if parse else 3)
 assert struct.unpack_from('<Q',payload,16)[0]==len(payload)-24
 r,o,after=invoke(value,payload,bytes(8192),256,'number:'+label)
 assert 0<r<=32 and o[r:]==b'\xa5'*(256-r)
 if parse:assert r==16 and struct.unpack_from('<Q',o,0)[0]==5
 return o[:r]
def check(case,want):
 label=str(case['ordinal']);raw=case['number_json'].encode()
 assert set(want)=={'ok'}and isinstance(want['ok'],str),(label,want)
 status,seq,payload,bits,state=step(request(1,1,raw),bytes(512),label+':init')
 assert status==1 and seq==1 and bits==0
 parsed=child(payload,label+':parse',True)
 expected_bits=struct.unpack_from('<Q',parsed,8)[0]
 status,seq,payload,bits,state=step(request(2,2,parsed),state,label+':parse-ack')
 assert seq==2 and bits==expected_bits
 if status==2:
  formatted=child(payload,label+':format',False)
  status,seq,payload,bits,state=step(request(3,3,formatted),state,label+':format-ack')
  assert seq==3 and bits==expected_bits
 assert status==0 and payload==want['ok'].encode(),(label,raw,payload,want)
 rows.append({'ordinal':case['ordinal'],'label':case['label'],'number_json':case['number_json'],'canonical':payload.decode(),'bits':expected_bits,'passed':True})
 return state
def refuse(label,wire,state,cap=256,want=4294967295,atomic_state=True):
 r,o,after=invoke(helper,wire,state,cap,'constructor:'+label)
 assert r==want and o==b'\xa5'*cap,(label,r)
 if atomic_state:assert after==state,label
 controls.append({'label':label,'result':r})
start=time.monotonic();controls=[];result={}
try:
 for ordinal,(case,want)in enumerate(zip(cases,reference)):
  assert case['ordinal']==ordinal
  check(case,want)
  if ordinal%256==0:
   print(json.dumps({'completed':len(rows),'elapsed':time.monotonic()-start,'native':{f.name:{'calls':f.calls,'seconds':f.nanoseconds/1e9}for f in(helper,value)}}),flush=True)
 initial=request(1,1,b'1.5')
 for label,wire,state,cap in [('short-input',initial[:31],bytes(512),256),('short-output',initial,bytes(512),127),('short-work',initial,bytes(511),256)]:
  refuse(label,wire,state,cap,4294967294)
 for label,wire in [('bad-magic',b'BADMAGIC'+initial[8:]),('bad-op',request(0,1,b'1.5')),('sequence-zero',request(1,0,b'1.5')),('sequence-two',request(1,2,b'1.5')),('empty',request(1,1,b'')),('too-long',request(1,1,b'1'*33)),('length-mismatch',initial+b'0')]:
  refuse(label,wire,bytes(512))
 active=bytearray(512);active[0]=1;refuse('active-init',initial,bytes(active))
 status,seq,payload,bits,initialized=step(initial,bytes(512),'control-init');assert status==1
 parsed=child(payload,'control-parse',True)
 for label,wire in [('ack-before-init',request(2,2,parsed))]:refuse(label,wire,bytes(512))
 for label,wire in [('ack-sequence',request(2,1,parsed)),('ack-short',request(2,2,parsed[:15])),('ack-long',request(2,2,parsed+b'0')),('ack-integer-tag',request(2,2,struct.pack('<2Q',3,1))),('ack-infinite',request(2,2,struct.pack('<2Q',5,0x7ff0000000000000))),('ack-nan',request(2,2,struct.pack('<2Q',5,0x7ff8000000000000))),('format-before-parse',request(3,2,b'1.5')),('reinitialize-active',initial)]:
  refuse(label,wire,initialized)
 status,seq,payload,bits,format_state=step(request(2,2,parsed),initialized,'control-parse-ack');assert status==2
 for label,wire in [('format-bad-sequence',request(3,2,b'1.5')),('format-empty',request(3,3,b'')),('parse-twice',request(2,3,parsed))]:
  refuse(label,wire,format_state)
 for label,text in [('format-letters',b'x'),('format-no-digits',b'.'),('format-double-dot',b'1..2'),('format-empty-exp',b'1e+'),('format-huge-exp',b'1e401')]:
  refuse(label,request(3,3,text),format_state,atomic_state=False)
 for address,raw in images:assert ctypes.string_at(address,len(raw))==raw
 result={'state':'PASS','cases':len(cases),'observations':len(rows),'constructor_controls':len(controls),'calls':calls,'numeric_calls':numeric_calls,'elapsed':time.monotonic()-start,'native_timing':{f.name:{'calls':f.calls,'seconds':f.nanoseconds/1e9}for f in(helper,value)},'reference':'complete original Rust canonical_js_number','native_hia_qualified':True,'public_qualified':False,'whole_runtime_qualified':False}
except BaseException as error:
 result={'state':'FAIL','cases':len(cases),'observations':len(rows),'constructor_controls':len(controls),'calls':calls,'numeric_calls':numeric_calls,'elapsed':time.monotonic()-start,'traceback':traceback.format_exc(),'public_qualified':False,'whole_runtime_qualified':False};raise
finally:
 log.close();rawlog.close();result['frame_storage']=log.receipt()
 (O/'rows.json').write_text(json.dumps(rows,sort_keys=True,indent=2)+'\n')
 (O/'controls.json').write_text(json.dumps(controls,sort_keys=True,indent=2)+'\n')
 (O/'terminal.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
 print(json.dumps(result),flush=True)
