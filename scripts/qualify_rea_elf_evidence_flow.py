"""Actual HIA fresh Evidence flow on real retained owned Values and edit leases.
The declared Python child only emits immutable QA JSON bytes. It is not the
default ELF worker route and no public/default/whole qualification is claimed.
"""
from pathlib import Path
import ctypes,hashlib,json,mmap,os,resource,shlex,struct,sys,time,traceback
O=Path(sys.argv[1]).resolve();O.mkdir(mode=0o700,exist_ok=False)
C=Path("/home/qian-qi/hia-runtime-rea-public-envelope-reference-v1-20261128-2ac5")
Q=Path("/home/qian-qi/hia-runtime-rea-value-reader-v2-20261128-2ac5")
EDIT=Path("/home/qian-qi/hia-runtime-rea-private-capabilities-v1-20261128-2ac5/edit-actual")
SHA=lambda b:hashlib.sha256(b).hexdigest()
MASK=(1<<64)-1
source=(Q/"qualify.py").read_bytes()
assert SHA(source)=="560aa9c0600f1db87e9b9d9ccc03604a49bfb371503f383fe9f24baa225bdd2c"
prefix=source.decode().split("started=time.monotonic()\ntry:")[0]
g={"__file__":str(Q/"qualify.py"),"__name__":"_qualified_actual_parent"}
saved_argv=sys.argv[:];sys.argv=[str(Q/"qualify.py"),str(O/"retained"),"fresh-evidence-flow"]
exec(compile(prefix,str(Q/"qualify.py"),"exec"),g);sys.argv=saved_argv
libc=g["libc"];U=g["U"];P=g["P"];I=g["I"]
CF=ctypes.CFUNCTYPE(ctypes.c_uint32,P,U,P,U,P,U)
def direct(folder,source_pin,image_pin,size):
 obs=json.loads((folder/"compiler-observation.json").read_bytes())
 full=(folder/"compiler-output.full.bin").read_bytes()
 assert len(full)==1048576 and SHA(full)==obs["output_sha256"]
 assert obs["source_sha256"]==source_pin and obs["source_unchanged"]and not obs["forbidden_compiler_modules_loaded"]
 raw=full[:obs["return"]];assert len(raw)==size and SHA(raw)==image_pin
 return CF(g["image"](raw,str(folder)))
def lowered(folder,source_pin,manifest_pin,image_pin):
 raw=(folder/"manifest.json").read_bytes();assert SHA(raw)==manifest_pin
 m=json.loads(raw);assert m["source_sha256"]==source_pin==SHA((folder/"source.hepta").read_bytes())
 assert m["compiler_commit"]=="d3e2c90173cf733e42b299d0c4274df4b593a12f" and m["compiler_sha256"]=="bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
 assert m["lowering"]["product_is_direct_b3_output"]is False
 raw=(folder/"module.image.bin").read_bytes();assert SHA(raw)==image_pin==m["image_sha256"]
 return CF(g["image"](raw,str(folder)))
flow=direct(C/"native-evidence-flow-build-v2/build-1","534cb6824742dc93fb8dde40f7aa7960e3ac6c13ab063c838cf70254c3d3d766","bf1e6accc953e58e6941b3aebc8e3943d23b21fe111ff8e4764c152c8d66a673",166644)
report=direct(C/"native-report-build-v1/build-1","9b578bcc770ce9a8ae9c56b90271c4d8e5b5c44bb81a64aa9758cfecd504bd3b","f1593bf005e438048e61fa7ba7615a12816a38b2553544b1146efd4228554121",78610)
native={
 4:direct(C/"native-evidence-append-build-v1/build-1","9a0e85043d354907ca861e5a0c2d619d2991dd5793f78b984c642328cb7fc409","bc83e92f8de565d481bb8f5ce211c6e82a0414309455a65e2f94d6ba8be571cc",136212),
 5:direct(C/"native-evidence-finalize-build-v1/build-1","2cc6acd70fe34f214d9cc2b967cfcbead6d4a9a8c0f2145d276e1e723173cda7","7abdf7399fc49b74f95654ab2be439f8387c07608ea09b37de519095288fa425",71819),
 6:lowered(C/"native-canonical-sha-lowering-build-v1/construction/canonical-native","795abbdd9736b8a18a7df67918ec6ed094b45ade9d434cebb89f1cd982ef7b6c","e8ec92b7b0dfdf410750d9adc23cbd96f395e0f469dea8e69936d550013e52eb","3b138797d2066f234d44848a3f74b699782208744b445242a0648f85d9d0432d"),
 7:lowered(C/"native-canonical-sha-lowering-build-v1/construction/sha256-native","00031e22b4de34715b18adfd9c2e38d97f428fcd63ed96b3df6f6405a8f408a7","7f6c046e7e0c8f2cca5de8f5aaba6ed106aa1ebefd87ff8c1cc77c706eaaae4c","4d2f81a56f1600cad1f27ebc99fdf8ed1445624839b0b887e45a104327929c5b"),
 8:direct(C/"native-js-number-build-v1/build-1","a5aacbce6e941acdfc2b34ebafaca2e75889e4d18368e166458c43b358d7fdb4","1fc6d2108f1a25007ef5ad2eef0d05ab83ed93b8e864cb2f401d2f04012c7142",52673),
 9:CF(g["value"]),10:CF(g["finish"])}
em=(EDIT/"manifest.json").read_bytes();m=json.loads(em);frame=(EDIT/"emitted-frame.bin").read_bytes()
assert m["two_actual_constructions"]and m["assembler_used_in_construction"]is False
assert SHA(frame)==m["emitted_sha256"]=="1be354ae1e4d04d039e080d3f540d61efa8852ce7b4c2e37dd8962896876f40a"
head=struct.unpack("<8Q",frame[:64]);assert head[:4]==(int.from_bytes(b"HREVPK01","little"),1,64,1377)
assert SHA(frame[64:])=="5ae2ab0f814a839011a80ff210b45ed25c6137db69c9417a93ea5c67a83df953"
addr=g["image"](frame[64:],"actual-HIA-edit")
edit_begin=ctypes.CFUNCTYPE(I,P,P,U)(addr+head[4])
edit_reserve=ctypes.CFUNCTYPE(I,P,U,P,U)(addr+head[5])
edit_commit=ctypes.CFUNCTYPE(I,P,P,U)(addr+head[6])
libc.mmap.argtypes=[P,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long];libc.mmap.restype=P
libc.munmap.argtypes=[P,ctypes.c_size_t]
libc.mincore.argtypes=[P,ctypes.c_size_t,P]
sys.path.insert(0,str(Path(__file__).resolve().parent))
from hia_full_frame_capture_nativecmp import FrameCaptureWriter
rawlog=(O/"full-frame-preimages.bin").open("xb");log=FrameCaptureWriter(rawlog)
calls=0;counts={};timing={};observations=[];controls=[];leases=[];live=0;blocking=None
writer=O/"fixture_writer.py"
writer.write_text("import os,sys\nfrom pathlib import Path\nsys.stdin.buffer.read()\nraw=Path(sys.argv[1]).read_bytes();n=int(sys.argv[2])\nfor at in range(0,len(raw),n):\n part=memoryview(raw)[at:at+n]\n while part:\n  amount=os.write(1,part);part=part[amount:]\n")
cases_raw=(C/"report-cases.jsonl").read_bytes();ref_raw=(C/"report-reference.stdout").read_bytes()
cases=[json.loads(x)for x in cases_raw.splitlines()];ref_lines=ref_raw.splitlines();reference=[json.loads(x)for x in ref_lines]
old_rows=json.loads((C/"complete-evidence-qualification-v2/native/complete-rows.json").read_bytes())
assert len(cases)==744 and len(old_rows)==200 and sum(x["status"]=="success"for x in old_rows)==165

capacity_cases_raw=(C/"evidence-flow-capacity-original-v2/cases.jsonl").read_bytes()
capacity_reference_raw=(C/"evidence-flow-capacity-original-v2/reference.stdout").read_bytes()
assert SHA(capacity_cases_raw)=="201d4adf1cd5d6881babf4333bf0c48e4bfdfe7d67242c5d796008911d64b115"
assert SHA(capacity_reference_raw)=="1f12456bf4e42497f888cd9dff23ec10d534865ef2522ee0caacffd656f7d337"
capacity_cases=[json.loads(x)for x in capacity_cases_raw.splitlines()]
capacity_lines=capacity_reference_raw.splitlines()
assert len(capacity_cases)==len(capacity_lines)==4
for case,line in zip(capacity_cases,capacity_lines):
 case["ordinal"]=len(cases);cases.append(case);ref_lines.append(line);reference.append(json.loads(line))
slow_writer=O/"capacity_fixture_writer.py"
slow_writer.write_text(writer.read_text().replace("import os,sys","import os,sys,time",1)+" time.sleep(float(sys.argv[3]))\n")
GUARD=b"\x91"*64
_buffer_pool={}
def _observed_buffer(role,data_length):
 key=(role,data_length)
 if key not in _buffer_pool:_buffer_pool[key]=ctypes.create_string_buffer(data_length+129)
 buf=_buffer_pool[key];address=ctypes.addressof(buf)
 ctypes.memmove(address,GUARD,64);ctypes.memmove(address+64+data_length,GUARD,64)
 return address,buf
def _observed_data(role,data):
 address,buf=_observed_buffer(role,len(data))
 ctypes.memmove(address+64,data,len(data))
 return buf,address+64
def _observed_output(role,capacity):
 address,buf=_observed_buffer(role,capacity)
 ctypes.memset(address+64,0xa5,capacity)
 return buf,address+64

_arena_snapshot_cache={}
_snapshot_bytes_address=ctypes.pythonapi.PyBytes_AsString
_snapshot_bytes_address.argtypes=[ctypes.py_object];_snapshot_bytes_address.restype=ctypes.c_void_p
_snapshot_memory_compare=ctypes.PyDLL(None).memcmp
_snapshot_memory_compare.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t];_snapshot_memory_compare.restype=ctypes.c_int
def arena_snapshot(address,size):
 old=_arena_snapshot_cache.get(size)
 if old is not None and _snapshot_memory_compare(address,old[1],size)==0:return old[0]
 raw=ctypes.string_at(address,size);_arena_snapshot_cache[size]=(raw,_snapshot_bytes_address(raw))
 return raw

def guarded(data):
 b=ctypes.create_string_buffer(GUARD+data+GUARD);return b,ctypes.addressof(b)+64
def guards(b,n):
 a=ctypes.addressof(b)
 assert ctypes.string_at(a,64)==ctypes.string_at(a+64+n,64)==GUARD
def frame_log(tag,returned,wire,out,before,after):
 global calls
 meta=json.dumps({"number":calls,"tag":tag,"result":returned&MASK},sort_keys=True).encode()
 for data in (struct.pack("<6Q",len(meta),len(wire),len(out),len(before),len(after),0),meta,wire,out,before,after):log.write(data)
 calls+=1;counts[tag.split(":")[0]]=counts.get(tag.split(":")[0],0)+1
 if calls%5000==0:(O/"progress.json").write_text(json.dumps({"calls":calls,"observations":len(observations),"elapsed":time.monotonic()-started,"native_seconds":{k:v/1e9 for k,v in timing.items()}})+"\n")
def call_timed(name,fn,*args):
 t=time.perf_counter_ns();r=fn(*args);timing[name]=timing.get(name,0)+time.perf_counter_ns()-t;return r
def flow_call(wire,state,label,cap=66048,wcap=2048):
 ib,ip=_observed_data(0,wire);ob,op=_observed_output(1,cap);wb,wp=_observed_data(2,state)
 r=call_timed("flow",flow,ip,len(wire),op,cap,wp,wcap)
 out=ctypes.string_at(op,cap);after=ctypes.string_at(wp,len(state))
 assert ib.raw[64:64+len(wire)]==wire
 for b,n in [(ib,len(wire)),(ob,cap),(wb,len(state))]:guards(b,n)
 if r<=cap:assert out[r:]==b"\xa5"*(cap-r)
 frame_log("flow:"+label,r,wire,out,state,after)
 return r,out,after
def words(handle):return struct.unpack("<16Q",ctypes.string_at(handle,128))
def acquired(raw,label,chunk):
 global live
 p=O/("fixture-"+label+".json");p.write_bytes(raw)
 args=["/usr/bin/python3","-I","-S","-B",str(writer),str(p),str(chunk)]
 if label.startswith("capacity-"):args=["/usr/bin/python3","-I","-S","-B",str(slow_writer),str(p),str(chunk),"0.001"]
 script="exec "+shlex.join(args)
 c=g["begin"](script,deadline=30000,limit=3288334336)
 f=g["until"](c,lambda v:v[1]!=0,seconds=35);assert f[1]==1,f
 assert g["release"](c)==0;f=g["query"](c)
 assert f[1]==2 and f[2]==1 and f[26]==1 and f[12:16]==(0,0,0,0),f
 handle=g["take_value"](c);assert 0<handle<(1<<63)
 g["child"].returncode=os.waitstatus_to_exitcode(f[5])
 try:os.waitpid(g["child"].pid,os.WNOHANG)
 except ChildProcessError:pass
 else:raise AssertionError("actual child not reaped")
 assert g["destroy"](c)==0;g["context"]=0;live=handle
 return handle
def destroy_owned(handle,label):
 global live
 h=words(handle);before=ctypes.string_at(handle,128)
 assert g["value_destroy"](handle)==0;live=0
 vec=ctypes.create_string_buffer(1)
 for p in (handle,h[5]):
  ctypes.set_errno(0);assert libc.mincore(p,4096,ctypes.addressof(vec))==-1 and ctypes.get_errno()==12,(label,p)
 leases.append({"label":label,"action":"destroy","actual_unmapped":True,"handle_before":before.hex()})
def report_reply(handle,case,label):
 h=words(handle);arena,cap=h[5:7];raw=arena_snapshot(arena,cap)
 path=case["input"]["path"].encode();digest=case["digest"].encode()
 ctx=struct.pack("<8s15Q",b"HREARVQ1",1,h[10],h[11],case["length"],case["input"]["max_file_bytes"],case["input"]["max_entries"],128,len(path),128+len(path),len(digest),0,0,0,0,0)+path+digest
 ob,op=_observed_output(1,128);wb,wp=_observed_data(2,ctx)
 r=call_timed("report",report,arena,cap,op,128,wp,len(ctx))
 out=ctypes.string_at(op,128);after=ctypes.string_at(wp,len(ctx))
 guards(ob,128);guards(wb,len(ctx));assert arena_snapshot(arena,cap)==raw
 frame_log("report:"+label,r,raw,out,ctx,after)
 rh=struct.unpack("<8s15Q",out);assert r==128 and rh[:3]==(b"HREARVR1",1,0)
 assert after[:96]==ctx[:96]and after[96:104]==bytes(8)and after[104:]==ctx[104:]
 return out
def flow_request(op,seq,callee=0,result=0,payload=b""):
 return struct.pack("<8s7Q",b"HREFLQ01",1,op,seq,callee,result&MASK,len(payload),0)+payload
def protocol_controls(init):
 for label,wire,cap,wcap in [("short-input",init[:63],66048,2048),("short-output",init,66047,2048),("short-work",init,66048,2047)]:
  r,o,w=flow_call(wire,bytes(2048),"control:"+label,cap,wcap)
  assert r==4294967294 and w==bytes(2048)and o==b"\xa5"*cap
  controls.append({"label":label,"result":r})
 for label,at,value in [("magic",0,0),("version",8,2),("op",16,3),("sequence",24,2),("callee",32,1),("return",40,1),("extent",48,159),("reserved",56,1),("file-low",64,63),("file-high",64,536870913),("entries-low",72,0),("entries-high",72,257),("capture-too-big",80,536870913),("payload-reserved",88,1),("report-magic",96,0),("report-version",104,0),("report-status",112,1),("report-root",120,0),("report-used",184,0)]:
  bad=bytearray(init);struct.pack_into("<Q",bad,at,value)
  r,o,w=flow_call(bytes(bad),bytes(2048),"control:"+label)
  assert r==4294967295 and w==bytes(2048)and o==b"\xa5"*66048
  controls.append({"label":label,"result":r})
def ack_controls(wire,state,callee,label):
 for name,at,value in [("stale-seq",24,struct.unpack_from("<Q",wire,24)[0]-1),("wrong-callee",32,99),("reserved",56,1),("extent",48,len(wire))]:
  bad=bytearray(wire);struct.pack_into("<Q",bad,at,value)
  r,o,w=flow_call(bytes(bad),state,"control:"+label+":"+name)
  assert r==4294967295 and w==state and o==b"\xa5"*66048
  controls.append({"label":label+":"+name,"callee":callee,"result":r})
 if len(wire)>=72:
  bad=bytearray(wire);bad[64]^=0x80
  r,o,w=flow_call(bytes(bad),state,"control:"+label+":bad-callee-frame")
  h=struct.unpack("<8s15Q",o[:128]);assert r==128 and h[2]==3 and struct.unpack_from("<Q",w,16)[0]==0
  controls.append({"label":label+":bad-callee-frame","callee":callee,"result":r,"private_failure":list(h[12:15])})
 if callee==1:
  actual_root=struct.unpack_from("<Q",wire,96)[0];actual_used=struct.unpack_from("<Q",wire,104)[0]
  for name,at,value in [("borrow-root-zero",96,0),("borrow-root-unaligned",96,actual_root+1),("borrow-root-short",96,actual_used-88),("borrow-used-mismatch",104,actual_used+8),("borrow-sequence-zero",112,0),("borrow-finish-zero",120,0)]:
   bad=bytearray(wire);struct.pack_into("<Q",bad,at,value)
   r,o,w=flow_call(bytes(bad),state,"control:"+label+":"+name)
   h=struct.unpack("<8s15Q",o[:128]);assert r==128 and h[2]==3 and h[12:14]==(1,7)and struct.unpack_from("<Q",w,16)[0]==0
   controls.append({"label":label+":"+name,"callee":callee,"result":r,"private_failure":list(h[12:15])})
def invoke_action(handle,h,inline,buffers,label,force_move):
 global blocking
 callee=h[4];suffix_at,suffix_len=h[6:8];kind,reset,wcap,cap=h[8:12]
 hh=words(handle);arena,arena_cap=hh[5:7]
 handle_before=ctypes.string_at(handle,128)
 assert h[15]==0 and 1<=callee<=10 and reset in(0,1)
 expected={1:(0,0,64),2:(0,0,64),3:(0,0,0),4:(1,arena_cap,128),5:(1,arena_cap,128),6:(1,arena_cap,65600),7:(2,1184,128),8:(3,512,128),9:(4,8192,32),10:(1,arena_cap,64)}
 assert (kind,wcap,cap)==expected[callee],(callee,kind,wcap,cap)
 assert suffix_at<=arena_cap and suffix_len<=arena_cap-suffix_at
 if suffix_len:assert callee==8 and suffix_len<=32
 else:assert suffix_at==0
 wire=inline+ctypes.string_at(arena+suffix_at,suffix_len)
 ib,ip=_observed_data(0,wire);ob,op=_observed_output(1,cap)
 if callee<=3:
  assert reset==0 and not suffix_len
  before=arena_snapshot(arena,arena_cap)
  if callee==1:
   assert wire==b"" and h[12:15]==(0,0,0)
   ret=call_timed("edit-begin",edit_begin,handle,op,64)
  elif callee==2:
   assert wire==b"" and h[12]>arena_cap
   if force_move and blocking is None:
    neighbour=arena+((arena_cap+4095)&~4095);ctypes.set_errno(0)
    block=libc.mmap(neighbour,4096,0,2|32|0x100000,-1,0)
    if block==ctypes.c_void_p(-1).value:assert ctypes.get_errno()==17
    else:assert block==neighbour;blocking=block
   ret=call_timed("edit-reserve",edit_reserve,handle,h[12],op,64)
  else:
   assert len(wire)==64
   ret=call_timed("edit-commit",edit_commit,handle,ip,64)
  new=words(handle);after=arena_snapshot(new[5],new[6])
  if callee==2 and ret==64:
   assert after[:len(before)]==before
   if force_move:assert new[5]!=arena
  if blocking is not None:assert libc.munmap(blocking,4096)==0;blocking=None
  leases.append({"label":label,"callee":callee,"result":ret,"handle_before":handle_before.hex(),"handle_after":ctypes.string_at(handle,128).hex(),"arena_moved":new[5]!=arena})
 else:
  if kind==1:
   assert reset==0;wp=arena;before=arena_snapshot(arena,arena_cap);wb=None
  else:
   wb,wp,n=buffers[kind];assert n==wcap
   if reset:ctypes.memset(wp,0,wcap)
   before=ctypes.string_at(wp,wcap)
  ret=call_timed("callee-"+str(callee),native[callee],ip,len(wire),op,cap,wp,wcap)
  after=arena_snapshot(wp,wcap) if kind==1 else ctypes.string_at(wp,wcap)
  if wb is not None:guards(wb,wcap)
  assert ctypes.string_at(handle,128)==handle_before
 out=ctypes.string_at(op,cap);guards(ob,cap);guards(ib,len(wire));assert ib.raw[64:64+len(wire)]==wire
 if 0<=ret<=cap:assert out[ret:]==b"\xa5"*(cap-ret)
 frame_log("callee"+str(callee)+":"+label,ret,wire,out,before,after)
 return ret,out[:ret]if 0<=ret<=cap else b""
def render_owned(handle,label):
 h=words(handle);seq=h[7];total=0;parts=[]
 while True:
  hh=words(handle);before=arena_snapshot(hh[5],hh[6]);ob,op=_observed_output(1,65600)
  ret=call_timed("owned-render",g["value_step"],handle,op,65600)
  after=arena_snapshot(hh[5],hh[6]);out=ctypes.string_at(op,65600);guards(ob,65600)
  assert 64<=ret<=65600 and out[ret:]==b"\xa5"*(65600-ret)
  frame_log("owned-render:"+label,ret,b"",out,before,after)
  rh=struct.unpack("<8s7Q",out[:64]);seq+=1;total+=ret-64
  assert rh[0]==b"HRAVFR01"and rh[1]in(2,3)and rh[2]==ret-64 and rh[3]==seq and rh[4]==total
  parts.append(out[64:ret])
  if rh[1]==3:break
 assert g["value_step"](handle,op,65600)==-114
 actual=b"".join(parts);(O/("record-"+label+".json")).write_bytes(actual)
 destroy_owned(handle,label)
 return actual
control_callees=set()
def observe(case,want,label,chunk,raw=None,force_move=False,main=True):
 _arena_snapshot_cache.clear()
 handle=acquired(case["result_json"].encode()if raw is None else raw,label,chunk)
 initial=words(handle);reply=report_reply(handle,case,label)
 payload=struct.pack("<4Q",case["input"]["max_file_bytes"],case["input"]["max_entries"],case["length"],0)+reply
 wire=flow_request(1,1,payload=payload);state=bytes(2048);buffers={}
 for kind,size in [(2,1184),(3,512),(4,8192)]:
  b,p=guarded(bytes(size));buffers[kind]=(b,p,size)
 if not observations:protocol_controls(wire)
 loops=0;reserve_count=0
 while True:
  r,out,state=flow_call(wire,state,label);assert 128<=r<=66048,(label,r)
  h=struct.unpack("<8s15Q",out[:128])
  assert h[:2]==(b"HREFLR01",1)and r==128+h[5]and h[3]==struct.unpack_from("<Q",wire,24)[0]
  inline=out[128:r];loops+=1
  if h[2]!=1:
   if not observations:
    test=flow_request(2,h[3]+1,1,0,b"")
    rr,oo,ww=flow_call(test,state,"control:terminal-ack")
    assert rr==4294967295 and ww==state and oo==b"\xa5"*66048
    controls.append({"label":"terminal-ack","result":rr})
   break
  callee=h[4];ret,payload=invoke_action(handle,h,inline,buffers,label,force_move)
  reserve_count+=int(callee==2)
  ack=flow_request(2,h[3]+1,callee,ret,payload)
  if callee not in control_callees:
   ack_controls(ack,state,callee,label);control_callees.add(callee)
  wire=ack
  assert loops<100000
 if h[2]==0:
  assert "ok"in want and len(inline)==32 and h[12:14]==words(handle)[10:12]
  assert want["ok"]["evidence_id"]=="ev_"+inline.hex()
  actual=render_owned(handle,label)
  expected=ref_lines[case["ordinal"]];assert expected.startswith(b'{"ok":')and expected.endswith(b"}")
  expected=expected[6:-1]
  if actual!=expected:(O/("mismatch-"+label+"-expected.json")).write_bytes(expected)
  assert actual==expected,(label,"original complete record differs")
  row={"label":label,"status":"success","bytes":len(actual),"sha256":SHA(actual),"evidence_id":"ev_"+inline.hex()}
 elif h[2]==2:
  assert "error"in want and inline.decode()==want["error"]["details"]["reason"],(label,inline,want)
  destroy_owned(handle,label);row={"label":label,"status":"original_error","reason":inline.decode()}
 else:
  (O/("flow-private-failure-"+label+".bin")).write_bytes(out[:r])
  raise AssertionError((label,"private flow failure",h))
 row.update({"calls":loops,"reserve_calls":reserve_count,"initial_capacity":initial[6],"initial_used":initial[11],"actual_owned_value":True,"actual_edit_lease":True,"main":main})
 observations.append(row);(O/"progress.json").write_text(json.dumps({"calls":calls,"observations":len(observations),"last":row,"elapsed":time.monotonic()-started,"native_seconds":{k:v/1e9 for k,v in timing.items()}})+"\n")
 return row
started=time.monotonic();result={"state":"FAIL","public_qualified":False,"whole_runtime_qualified":False}
try:
 for old in old_rows:
  ordinal,chunk=map(int,old["label"].split("-"));case=cases[ordinal];assert case["ordinal"]==ordinal
  observe(case,reference[ordinal],old["label"],chunk)
 assert len(observations)==200 and sum(x["status"]=="success"for x in observations)==165
 moved=False
 for attempt,case in enumerate(capacity_cases):
  row=observe(case,reference[case["ordinal"]],"capacity-"+str(attempt),7,force_move=True,main=False)
  if row["reserve_calls"]:
   moved=True;break
 assert moved,"no real capacity/mremap continuation reached"
 assert control_callees==set(range(1,11)),control_callees
 assert g["tasks"]()==g["before_tasks"]
 for a,raw,name in g["images"]:assert ctypes.string_at(a,len(raw))==raw,name
 assert (C/"report-cases.jsonl").read_bytes()==cases_raw and(C/"report-reference.stdout").read_bytes()==ref_raw
 result={"state":"PASS","original_observations":200,"exact_original_success_records":165,"capacity_control_observations":len(observations)-200,"controls":len(controls),"calls":calls,"counts":counts,"actual_parent_acquisition":True,"actual_native_flow":True,"actual_edit_begin_reserve_commit":True,"actual_mremap_move":moved,"original_complete_records_exact":True,"elapsed":time.monotonic()-started,"public_qualified":False,"whole_runtime_qualified":False}
except BaseException:
 result.update(error=traceback.format_exc(),calls=calls,counts=counts,observations=len(observations),elapsed=time.monotonic()-started)
 raise
finally:
 if blocking is not None:libc.munmap(blocking,4096);blocking=None
 if live:
  try:destroy_owned(live,"failure-cleanup")
  except BaseException:result["cleanup_error"]=traceback.format_exc()
 log.close();rawlog.close()
 result["lossless_frame_stream"]=log.receipt();result["native_seconds"]={k:v/1e9 for k,v in timing.items()}
 result["tasks_equal"]=g["tasks"]()==g["before_tasks"];result["fds_equal"]=sorted(os.listdir("/proc/self/fd"))==g["before_fds"]
 if result["state"]=="PASS"and not(result["tasks_equal"]and result["fds_equal"]):
  result["state"]="FAIL";result["cleanup_error"]="Original task/FD baseline differs"
 for name,value in [("observations.json",observations),("controls.json",controls),("leases.json",leases),("terminal.json",result)]:
  (O/name).write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
 print(json.dumps(result),flush=True)
 if not(result["tasks_equal"]and result["fds_equal"]):raise AssertionError("original task/FD baseline differs")
