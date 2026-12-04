#!/usr/bin/env python3
"""Replay all original 64 mechanical controls with an explicitly selected boundary."""
import argparse as _argparse,hashlib as _hashlib,json as _json
from pathlib import Path as _Path
_EDITS=_json.loads("[[\"root=Path(\\\"/home/qq/hia-final-48c699-20261204\\\")\",\"root=ARGS.fixture_root\"],[\"out=root/\\\"hub-mechanical-audit/controls-01\\\";out.mkdir(mode=0o700)\",\"out=ARGS.output;out.mkdir(mode=0o700)\"],[\"lib=C.CDLL(str(root/\\\"hub-mechanical-audit/hub.so\\\"))\",\"lib=C.CDLL(str(ARGS.library))\"],[\"service_path=root/\\\"service-lease-audit/native-construction/hia-mcp-service-lease-v1\\\"\",\"service_path=ARGS.service\"],[\"(root/\\\"runtime-work/asm/public_hia_owner_hub.S\\\").read_bytes()\",\"ARGS.assembled_source.read_bytes()\"],[\"(root/\\\"hub-mechanical-audit/hub.flat\\\").read_bytes()\",\"ARGS.flat.read_bytes()\"]]")
_marker="# BEGIN COMPLETE RETAINED MECHANICAL CONTROLS\n"
_body=_Path(__file__).read_text().split(_marker,1)[1]
_inverse=_body
for _before,_after in reversed(_EDITS):
    if _inverse.count(_after)!=1:raise ValueError("Complete mechanical inverse anchor differs")
    _inverse=_inverse.replace(_after,_before,1)
if len(_inverse.encode())!=17425 or _hashlib.sha256(_inverse.encode()).hexdigest()!="2dadf39459db78c5eab4df4e4619be44a7bf6cd68e64c2748e05071f683451bd":
    raise ValueError("Complete original 64-case mechanical program differs")
_parser=_argparse.ArgumentParser(description=__doc__)
for _name in ("fixture-root","library","service","assembled-source","flat","output"):_parser.add_argument("--"+_name,type=_Path,required=True)
ARGS=_parser.parse_args()
# BEGIN COMPLETE RETAINED MECHANICAL CONTROLS
#!/usr/bin/env python3
"""Adversarial ABI fixture for the assembled hub; not a HIA/business oracle."""
from pathlib import Path
import ctypes as C,json,os,hashlib,struct,traceback,signal,fcntl
root=ARGS.fixture_root
out=ARGS.output;out.mkdir(mode=0o700)
lib=C.CDLL(str(ARGS.library))
PTR=C.c_void_p;U=C.c_uint64;I=C.c_int64
for name,types in {
 "runtime_hia_hub_create":[PTR,U],"runtime_hia_request_start":[PTR,PTR,PTR,U],
 "runtime_hia_request_poll":[PTR],"runtime_hia_request_drop":[PTR],
 "runtime_hia_request_reset":[PTR],"runtime_hia_hub_shutdown":[PTR],
 "runtime_hia_hub_destroy":[PTR]}.items():
 f=getattr(lib,name);f.argtypes=types;f.restype=I
STATE=192<<20;MAX=9*(1<<20)+64
pin=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
read=lambda p,n:C.string_at(p,n)
def put(p,off,v):C.c_uint64.from_address(p+off).value=v
def get(p,off):return C.c_uint64.from_address(p+off).value
CALL=C.CFUNCTYPE(U,PTR,U,PTR,U,PTR,U)
events=[];errors=[];calls=[];next_token=0;current=None;companion=[]
def terminal(code=64,extent=None):
 def event(s,n,o,c,w,z):
  actual=(64 if code==64 else 0) if extent is None else extent
  put(w,32792,actual)
  if code==64 and actual>=16:
   put(o,0,0x3145524958544946);put(o,8,get(w,32784))
  return code
 return event
@CALL
def policy(s,n,o,c,w,z):
 global next_token
 try:
  assert z==STATE and c>=4096 and c<=9441280
  op=get(w,32768)
  if current is not None:
   assert s==current["ptr"] and n==current["size"] and read(s,n)==current["raw"]
  if not calls or calls[-1].get("drive_end",False):
   if op==1:next_token+=1;put(w,32784,next_token)
   else:put(w,32784,get(w,32776))
  assert get(w,32800)==0xFEDCBA9876543210
  event=events.pop(0)
  code=event(s,n,o,c,w,z)
  calls.append({"op":op,"code":code,"token":get(w,32784),"capacity":c,"drive_end":code not in (1,2,3,4,6,8)})
  return code
 except BaseException:
  errors.append(traceback.format_exc());put(w,32792,0);return 0xFFFFFFFF
@CALL
def json_fixture(s,n,o,c,w,z):
 try:
  companion.append({"kind":"json","input":s,"input_bytes":n,"output":o,"output_capacity":c,"work":w,"work_capacity":z})
  if n==c==z==0:return 123
  assert n==8 and c==32 and z==64
  C.memmove(o,read(s,n)+b"J"*24,32);C.memset(w,0x73,64)
  return 32
 except BaseException:
  errors.append(traceback.format_exc());return 0xFFFFFFFF
@CALL
def sha_fixture(s,n,o,c,w,z):
 try:
  companion.append({"kind":"sha","input":s,"input_bytes":n,"output":o,"output_capacity":c,"work":w,"work_capacity":z})
  assert 1<=n<=65537 and c==32 and z==1184
  C.memset(o,0xA7,32);C.memset(w,0x39,1184)
  return 32
 except BaseException:
  errors.append(traceback.format_exc());return 0xFFFFFFFF
service_path=ARGS.service
service_raw=service_path.read_bytes();service=C.create_string_buffer(service_raw)
manifest_raw=str(root/"service-lease-audit/d2-baseline/controller/hia-controller.json").encode()
manifest=C.create_string_buffer(manifest_raw);digest=C.create_string_buffer(b"a"*64)
envbytes=[b"A=one",b"B=\xff\xfe",b""]
envstrings=[C.create_string_buffer(v) for v in envbytes]
env=(PTR*(len(envstrings)+1))(*(C.addressof(x) for x in envstrings),None)
descriptor=(U*12)(int.from_bytes(b"HHUBCF01","little"),C.addressof(service),len(service_raw),C.cast(policy,PTR).value,C.cast(json_fixture,PTR).value,C.cast(sha_fixture,PTR).value,C.addressof(env),C.addressof(manifest),len(manifest_raw),C.addressof(digest),64,0)
rows=[];owned=[];futures=[]
def record(name,**kw):rows.append({"case":name,"passed":True,**kw})
def create(desc=descriptor):
 ctx=lib.runtime_hia_hub_create(desc,96);assert ctx>0,ctx
 put(get(ctx,8),32800,0xFEDCBA9876543210);owned.append(ctx);return ctx
def drive(fn,fut,seq,request=None):
 global current
 current=request;events[:]=seq;calls.append({"drive_end":True,"boundary":True})
 result=fn(fut)
 assert not errors,errors
 assert not events,("unconsumed policy actions",len(events),result)
 return result
def start(ctx,seq,label):
 raw=(label.encode()+b"\0"*96)[:96];src=C.create_string_buffer(raw,len(raw));fut=C.create_string_buffer(4096);p=C.addressof(fut)
 put(p,456,102)
 request={"ptr":C.addressof(src),"size":len(raw),"raw":raw}
 global current
 current=request;events[:]=seq;calls.append({"drive_end":True,"boundary":True})
 rc=lib.runtime_hia_request_start(fut,ctx,src,len(raw))
 assert not errors,errors
 assert not events,("unconsumed start actions",len(events),rc)
 futures.append((fut,src,request,ctx))
 assert get(p,48)==request["ptr"] and get(p,56)==len(raw) and get(p,456)==102
 assert get(p,472)==102 and get(p,480)==request["ptr"] and get(p,488)==len(raw)
 assert read(request["ptr"],len(raw))==raw
 return fut,src,request,rc
def reset(fut):assert lib.runtime_hia_request_reset(fut)==0;assert read(C.addressof(fut),4096)==bytes(4096)
def close(ctx):
 global current
 current=None
 rc=drive(lib.runtime_hia_hub_shutdown,ctx,[terminal(0)])
 assert rc==0 and lib.runtime_hia_hub_destroy(ctx)==0
 owned.remove(ctx)
def cleanup_active(fut,request):
 assert drive(lib.runtime_hia_request_drop,fut,[terminal(0xFFFFFFF7)],request)==0
 assert get(C.addressof(fut),8)==2;reset(fut)
report={"schema":"hepta.runtime.public-hia-hub.mechanical-boundary-controls.v1","passed":False,
 "scope":"assembled mechanical ABI against explicit adversarial callback fixtures; actual HIA policy and Worker business are separate qualifications",
 "actual_hia_policy_qualified":False,"actual_worker_business_qualified":False,"cases":rows}
save=lambda:(out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
try:
 ctx=create();w=get(ctx,8)
 expected_fields={96:sum(len(x)+1 for x in envbytes),104:len(envbytes),112:4,120:len(service_raw),2080:65536,2088:len(manifest_raw),2096:65536+len(manifest_raw)+1,2104:64,32800:0xFEDCBA9876543210}
 blocks=[(o,struct.pack("<Q",v)) for o,v in expected_fields.items()]
 blocks += [(65536,manifest_raw+b"\0"+b"a"*64+b"\0"),(144<<20,service_raw)]
 at=262144
 for i,value in enumerate(envbytes):blocks.extend([(53248+8*i,struct.pack("<Q",at)),(at,value+b"\0")]);at+=len(value)+1
 blocks.append((53248+8*len(envbytes),b"\xff"*8))
 # Compare all 192MiB in bounded chunks, including every unused byte.
 h=hashlib.sha256()
 for startoff in range(0,STATE,1<<20):
  wanted=bytearray(min(1<<20,STATE-startoff))
  for off,raw in blocks:
   lo=max(startoff,off);hi=min(startoff+len(wanted),off+len(raw))
   if lo<hi:wanted[lo-startoff:hi-startoff]=raw[lo-off:hi-off]
  actual=read(w+startoff,len(wanted));assert actual==wanted,("whole state",startoff);h.update(actual)
 record("complete-192mib-zero-init-service-admin-environment",sha256=h.hexdigest())
 assert lib.runtime_hia_hub_destroy(ctx)==-16
 record("destroy-before-shutdown-refused")
 # Every raw terminal remains a terminal code, rather than being swallowed.
 for code in (64,0xFFFFFFFF,0xFFFFFFFC,0xFFFFFFF7):
  fut,src,req,rc=start(ctx,[terminal(code)],"terminal-"+str(code));p=C.addressof(fut)
  assert rc==0 and get(p,8)==2 and get(p,464)==code and get(ctx,40)==0
  assert lib.runtime_hia_request_poll(fut)==0 and lib.runtime_hia_request_drop(fut)==0
  reset(fut);record("raw-terminal-"+str(code))
 fut,src,req,rc=start(ctx,[terminal(0xFFFFFFDF)],"pending");p=C.addressof(fut);token=get(p,240)
 assert rc==0 and get(p,8)==1 and get(ctx,40)==1 and token==get(p,496)>0
 assert lib.runtime_hia_request_reset(fut)==-16 and lib.runtime_hia_hub_shutdown(ctx)==-16
 assert drive(lib.runtime_hia_request_poll,fut,[terminal(0xFFFFFFDF)],req)==1
 assert drive(lib.runtime_hia_request_poll,fut,[terminal(64)],req)==0
 assert get(p,240)==token and get(p,8)==2 and get(ctx,40)==0
 reset(fut);record("pending-poll-terminal-original-token")
 # Two independent futures retain separate output maps and cancellation.
 first=start(ctx,[terminal(0xFFFFFFDF)],"future-first");second=start(ctx,[terminal(0xFFFFFFDF)],"future-second")
 a,b=C.addressof(first[0]),C.addressof(second[0])
 assert get(a,224)!=get(b,224) and get(a,240)!=get(b,240) and get(ctx,40)==2
 assert drive(lib.runtime_hia_request_drop,first[0],[terminal(0xFFFFFFDF)],first[2])==1
 assert get(ctx,40)==2 and get(b,8)==1
 cleanup_active(first[0],first[2]);assert get(ctx,40)==1 and get(b,8)==1
 assert drive(lib.runtime_hia_request_poll,second[0],[terminal(64)],second[2])==0
 reset(second[0]);record("independent-futures-drop-waits-original-terminal")
 for offset in (48,56,456,240):
  fut,src,req,rc=start(ctx,[terminal(0xFFFFFFDF)],"identity-"+str(offset));p=C.addressof(fut);before=get(p,offset);put(p,offset,before^1)
  assert lib.runtime_hia_request_poll(fut)==-22 and lib.runtime_hia_request_drop(fut)==-22
  put(p,offset,before);cleanup_active(fut,req);record("immutable-future-"+str(offset))
 # All intermediate actions execute inside one public call.
 def syscall_getpid(s,n,o,c,w,z):
  for i,v in enumerate((39,0,0,0,0,0,0,0)):put(o,i*8,v)
  return 1
 def gotpid(s,n,o,c,w,z):assert get(w,8)==os.getpid();return 6
 fut,src,req,rc=start(ctx,[syscall_getpid,gotpid,terminal()],"syscall-getpid")
 assert rc==0;reset(fut);record("real-syscall-result-and-action6")
 for kind in ("input","plan","state"):
  rd,wr=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC)
  payload=b"ABCDEFGH"
  def write_action(s,n,o,c,w,z,kind=kind):
   off,mask=(32,4) if kind=="input" else ((64,8) if kind=="plan" else (90000,12))
   if kind=="input":C.memmove(s+32,payload,8)
   elif kind=="plan":C.memmove(o+64,payload,8)
   else:C.memmove(w+90000,payload,8)
   for i,v in enumerate((1,wr,off,8,0,0,0,mask)):put(o,i*8,v)
   return 1
  # The input fixture's payload is created before the borrowed source is used.
  if kind=="input":
   def input_write(s,n,o,c,w,z):
    for i,v in enumerate((1,wr,32,8,0,0,0,4)):put(o,i*8,v)
    return 1
   chosen=input_write
  else:chosen=write_action
  def wrote(s,n,o,c,w,z):assert get(w,8)==8;return terminal()(s,n,o,c,w,z)
  fut,src,req,rc=start(ctx,[chosen,wrote],"pointer-"+kind)
  assert rc==0 and os.read(rd,8)==(req["raw"][32:40] if kind=="input" else payload)
  reset(fut);os.close(rd);os.close(wr);record("real-syscall-"+kind+"-pointer")
 def relocate(s,n,o,c,w,z):
  for i,v in enumerate((0,(1<<64)-1,STATE-1)):put(w,90000+i*8,v)
  for i,v in enumerate((90000,3,90024)):put(o,i*8,v)
  return 2
 def relocated(s,n,o,c,w,z):
  assert [get(w,90024+i*8) for i in range(3)]==[w,0,w+STATE-1]
  assert get(w,8)==0
  return terminal()(s,n,o,c,w,z)
 fut,src,req,rc=start(ctx,[relocate,relocated],"relocate")
 assert rc==0;reset(fut);record("relocate-array-none-and-last-byte")
 def json_action(s,n,o,c,w,z):
  C.memmove(w+100000,b"12345678",8)
  for i,v in enumerate((100000,8,110000,32,120000,64)):put(o,i*8,v)
  return 4
 def json_done(s,n,o,c,w,z):
  assert get(w,8)==32 and read(w+110000,32)==b"12345678"+b"J"*24 and read(w+120000,64)==b"s"*64
  return terminal()(s,n,o,c,w,z)
 fut,src,req,rc=start(ctx,[json_action,json_done],"json-spans");assert rc==0;reset(fut);record("json-full-three-buffer-spans")
 for length in (1,65537):
  def sha_action(s,n,o,c,w,z,length=length):put(o,0,length);return 3
  def sha_done(s,n,o,c,w,z):
   assert get(w,8)==32 and read(w+196608,32)==b"\xa7"*32 and read(w+200704,1184)==b"9"*1184
   return terminal()(s,n,o,c,w,z)
  fut,src,req,rc=start(ctx,[sha_action,sha_done],"sha-"+str(length));assert rc==0;reset(fut);record("sha-fixed-spans-"+str(length))
 for minimum in (1,4096,4097,MAX):
  def reserve(s,n,o,c,w,z,minimum=minimum):C.memset(o,0x5A,c);put(o,0,minimum);return 8
  def reserved(s,n,o,c,w,z,minimum=minimum):
   assert c>=minimum and get(w,8)==0
   assert read(o+8,4088)==b"Z"*4088
   assert read(o+4096,c-4096)==bytes(c-4096)
   return terminal()(s,n,o,c,w,z)
  fut,src,req,rc=start(ctx,[reserve,reserved],"reserve-"+str(minimum));assert rc==0
  p=C.addressof(fut);capacity=get(p,232);address=get(p,224)
  pid=os.fork()
  if pid==0:
   import resource
   resource.setrlimit(resource.RLIMIT_CORE,(0,0))
   C.c_ubyte.from_address(address+capacity).value=1
   os._exit(77)
  _,status=os.waitpid(pid,0)
  assert os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGSEGV,status
  reset(fut);record("reserve-full-copy-and-prot-none-"+str(minimum),capacity=capacity)
 # Malformed action spans retain active ownership for an actual drop.
 bad_actions=[]
 for name,mask,offset in (("input-end",4,96),("plan-end",8,128),("state-end",12,STATE),("high-mask",1<<12,0)):
  def act(s,n,o,c,w,z,mask=mask,offset=offset):
   for i,v in enumerate((39,0,offset,0,0,0,0,mask)):put(o,i*8,v)
   return 1
  bad_actions.append((name,act))
 for name,source,count,dest in (("reloc-empty",10000,0,20000),("reloc-count",10000,4100,20000),("reloc-source-end",STATE,1,20000),("reloc-destination-span",10000,2,STATE-8)):
  def act(s,n,o,c,w,z,source=source,count=count,dest=dest):
   for i,v in enumerate((source,count,dest)):put(o,i*8,v)
   return 2
  bad_actions.append((name,act))
 for name,offset,length in (("json-offset",STATE+1,0),("json-span",STATE,1)):
  def act(s,n,o,c,w,z,offset=offset,length=length):
   for i,v in enumerate((offset,length,0,0,0,0)):put(o,i*8,v)
   return 4
  bad_actions.append((name,act))
 for name,value,action in (("sha-empty",0,3),("sha-over",65538,3),("reserve-empty",0,8),("reserve-over",MAX+1,8)):
  def act(s,n,o,c,w,z,value=value,action=action):put(o,0,value);return action
  bad_actions.append((name,act))
 bad_actions.append(("unknown-action",lambda *args:7))
 bad_actions.append(("terminal-extent-over",lambda s,n,o,c,w,z:terminal(64,c+1)(s,n,o,c,w,z)))
 for name,action in bad_actions:
  fut,src,req,rc=start(ctx,[action],name)
  assert rc==-22 and get(C.addressof(fut),8)==1 and get(ctx,40)==1,(name,rc)
  cleanup_active(fut,req);record("bad-action-"+name)
 # Exact zero spans at state end are legal without dereferencing the guard.
 def zero_json(s,n,o,c,w,z):
  for i,v in enumerate((STATE,0,STATE,0,STATE,0)):put(o,i*8,v)
  return 4
 def zero_json_done(s,n,o,c,w,z):assert get(w,8)==123;return terminal()(s,n,o,c,w,z)
 fut,src,req,rc=start(ctx,[zero_json,zero_json_done],"json-empty-end");assert rc==0;reset(fut);record("json-empty-at-state-end")
 def reenter(s,n,o,c,w,z):
  active=futures[-1][0] if False else current_future[0]
  assert lib.runtime_hia_request_poll(active)==-16
  assert get(ctx,48)==1
  return terminal()(s,n,o,c,w,z)
 # Bind the current future before entering start for the reentry fixture.
 current_future=[C.create_string_buffer(4096)];cf=current_future[0];cp=C.addressof(cf);put(cp,456,102)
 raw=b"R"*96;cs=C.create_string_buffer(raw,96);cr={"ptr":C.addressof(cs),"size":96,"raw":raw};current=cr;events[:]=[reenter];calls.append({"drive_end":True})
 assert lib.runtime_hia_request_start(cf,ctx,cs,96)==0 and not errors and not events
 reset(cf);record("lexical-reentry-preserves-outer-guard")
 # Shutdown must be genuinely driven to its terminal, then destruction.
 current=None
 assert drive(lib.runtime_hia_hub_shutdown,ctx,[terminal(0xFFFFFFDF)])==1
 assert lib.runtime_hia_hub_destroy(ctx)==-16
 assert drive(lib.runtime_hia_hub_shutdown,ctx,[terminal(0)])==0
 assert lib.runtime_hia_hub_shutdown(ctx)==0
 assert lib.runtime_hia_hub_destroy(ctx)==0;owned.remove(ctx);record("shutdown-pending-before-destroy")
 # Fixed descriptor and original environment boundary cases.
 bad_desc=[]
 for index,value,name in ((0,0,"magic"),(2,63,"service-short"),(2,(16<<20)+1,"service-long"),(1,0,"service-null"),(3,0,"policy-null"),(4,0,"json-null"),(5,0,"sha-null"),(8,0,"path-empty"),(8,4096,"path-over"),(10,63,"pin-length"),(11,1,"reserved")):
  d=(U*12)(*descriptor);d[index]=value;bad_desc.append((name,d,None))
 nulpath=C.create_string_buffer(b"/ab\0cd");d=(U*12)(*descriptor);d[7]=C.addressof(nulpath);d[8]=6;bad_desc.append(("path-nul",d,nulpath))
 nulpin=C.create_string_buffer(b"a"*10+b"\0"+b"b"*53);d=(U*12)(*descriptor);d[9]=C.addressof(nulpin);bad_desc.append(("pin-nul",d,nulpin))
 for name,d,keep in bad_desc:
  assert lib.runtime_hia_hub_create(d,96)==-22,name
  record("descriptor-"+name)
 assert lib.runtime_hia_hub_create(descriptor,95)==-22;record("descriptor-short-record")
 for name,values,success in (("empty",[],True),("maximum-count",[b"A"]*128,True),("count-over",[b"A"]*129,False),("maximum-string",[b"A"*8191],True),("string-over",[b"A"*8192],False),("maximum-total",[b"A"*8191]*64,True),("total-over",[b"A"*8191]*65,False)):
  strings=[C.create_string_buffer(x) for x in values];ev=(PTR*(len(strings)+1))(*(C.addressof(x) for x in strings),None);d=(U*12)(*descriptor);d[6]=C.addressof(ev)
  result=lib.runtime_hia_hub_create(d,96)
  if success:
   assert result>0;owned.append(result);sw=get(result,8);put(sw,32800,0xFEDCBA9876543210)
   assert get(sw,104)==len(values) and get(sw,96)==sum(len(x)+1 for x in values)
   assert read(sw+262144,get(sw,96))==b"".join(x+b"\0" for x in values)
   close(result)
  else:assert result==-22,(name,result)
  record("environment-"+name)
 assert not errors and not owned
 report.update(passed=True,case_count=len(rows),native_machine_boundary_calls=len(calls),companion_invocations=len(companion),assembled_source=pin(ARGS.assembled_source.read_bytes()),flat=pin(ARGS.flat.read_bytes()),whole_source_service_stable=service_path.read_bytes()==service_raw)
 save();print(json.dumps({k:v for k,v in report.items() if k!="cases"},sort_keys=True))
except BaseException:
 report["error"]=traceback.format_exc();report["callback_errors"]=errors;save();raise
