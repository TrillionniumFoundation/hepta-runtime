"""Qualify the independent HIA general-verification owner on actual Values.
All 1583 frozen original results and four additional acquisition/text lanes
are preserved. Python only acquires fixtures, records complete boundaries
and checks ownership/results; no verification decision runs in Python.
"""
from pathlib import Path
import ctypes,hashlib,json,os,resource,struct,sys,time,traceback
BASE=Path(__file__).resolve().parent
REFERENCE=BASE/"qualified-flow-ffa093.py"
raw_reference=REFERENCE.read_bytes()
assert hashlib.sha256(raw_reference).hexdigest()=="ffa093c04310ce5a28681e4c1b92e2f603be732a3bbadc0c87a8df9d069bff92"
split="started=time.monotonic();result="
assert raw_reference.count(split.encode())==1
prefix=raw_reference.decode().split(split)[0]
assert prefix.count("from hia_full_frame_capture_nativecmp import FrameCaptureWriter")==1
executed_prefix=prefix.replace("from hia_full_frame_capture_nativecmp import FrameCaptureWriter","from hia_full_frame_capture_paircache import FrameCaptureWriter")
h={"__file__":str(REFERENCE),"__name__":"_qualified_real_owned_value_helpers"}
exec(compile(executed_prefix,str(REFERENCE),"exec"),h)
O=h["O"];C=h["C"];g=h["g"];libc=h["libc"];SHA=h["SHA"]
(O/"executed-qualified-prefix.py").write_text(executed_prefix)
P=ctypes.c_void_p;U=ctypes.c_uint64;I=ctypes.c_int64
CTX_SIZE=303104;TABLE_AT=256;BORROW_AT=512;REQUEST_AT=20480
ACTION_AT=90112;INPUT_AT=159744;OUTPUT_AT=229376;IO_CAP=66048
D=Path("/home/qian-qi/hia-runtime-general-verify-flow-engine-native-v1-20261129-2ac5")
roles=["create","step","state","result","read_text","take_value","destroy"]
entries=[0,443,2640,2782,2892,3055,3223]
fixed=json.loads((BASE/"fixed-spec.json").read_bytes())
assert fixed["roles"]==roles and fixed["entries"]==entries and fixed["flat"]==3755
assert fixed["flat_sha256"]=="42fefe6a44c9d3d05510ece6d3153163d63df5f6dc4530a72e3ec4640084ee86"
cap_inputs={};cap_images=[]
for n in(1,2):
 folder=D/("build-"+str(n))/"products/rea-cap-verify_flow"
 values={name:(folder/name).read_bytes()for name in("manifest.json","emitted-frame.bin","module.image.bin")}
 m=json.loads(values["manifest.json"])
 assert m["schema"]=="hepta.runtime.closed-rea-capability-build.v1"and m["kind"]=="verify_flow"
 assert m["compiler_commit"]=="d3e2c90173cf733e42b299d0c4274df4b593a12f"
 assert m["compiler_sha256"]=="bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
 assert m["source_sha256"]==fixed["source_sha256"]=="a58b6d0536ac97e2e914052be4fa2d442bd0d7b26640b56f5f1d21bf500ae5e7"
 assert m["composition_sha256"]==fixed["composition_sha256"]
 assert m["mechanical_source_sha256"]==fixed["mechanical_sha256"]=="5ce52ece4fb1e4217f325c6bc2a9c8a828d67d0e9fae460dca8d601559f1095c"
 assert m["roles"]==roles and m["entries"]==entries and m["header_bytes"]==96
 assert m["assembler_used_in_construction"]is False and m["reference_product_used"]is False
 flat=values["module.image.bin"];frame=values["emitted-frame.bin"]
 assert len(flat)==3755 and SHA(flat)==m["image_sha256"]==fixed["flat_sha256"]
 assert frame==struct.pack("<8s11Q",b"HRGVPK01",1,96,3755,*entries,0)+flat
 assert SHA(frame)==m["frame_sha256"]and len(frame)==m["frame_bytes"]
 receipt=m["native_emitter_receipt"]
 assert receipt["status"]=="returned"and receipt["abi_status"]==0
 assert receipt["core_u32"]==receipt["result_u64"]==3851 and receipt["source_unchanged"]is True
 assert receipt["artifact_sha256"]==m["emitter_image_sha256"]and receipt["forbidden_compiler_modules_loaded"]==[]
 cap_images.append(flat)
 for name,value in values.items():
  dest=O/("cap-build-"+str(n));dest.mkdir(exist_ok=True)
  (dest/name).write_bytes(value);cap_inputs[str(folder/name)]=value
assert cap_images[0]==cap_images[1]
cap_address=g["image"](cap_images[0],"actual-HIA-general-verification-owner")
create=ctypes.CFUNCTYPE(I,P,P)(cap_address+entries[0])
step=ctypes.CFUNCTYPE(I,P)(cap_address+entries[1])
state=ctypes.CFUNCTYPE(I,P,P,U)(cap_address+entries[2])
result_frame=ctypes.CFUNCTYPE(I,P,P,U)(cap_address+entries[3])
read_text=ctypes.CFUNCTYPE(I,P,U,P,U)(cap_address+entries[4])
take=ctypes.CFUNCTYPE(I,P)(cap_address+entries[5])
destroy=ctypes.CFUNCTYPE(I,P)(cap_address+entries[6])
h["flow"]=h["direct"](C/"native-general-verify-flow-build-v1/build-1","7ea89ecb31c1a2e30397d8c75512b378e65f7173ab4a098383eebedb40bc2983","72efd0abd0d49e362db4772ffc118a361c865db003998534bbd2ac1d4e2f10b1",172652)
native={
 3:h["direct"](C/"native-generic-verify-build-v1/build-1","9cee06a2e532d7d869291db16414c05b86ab57ad712643efe08a1f93878cf5c4","62339e77089ee4b56309b26efaeb2338dc4e62f9b20ae0bba9f069c3f4865311",349459),
 4:h["direct"](C/"native-generic-canonical-build-v1/build-1","4ed7fd760aa87da2044301fd182547fb1db35a2038e4bb07316058ae10e66822","e789a24de67249065443e86d5b0025a0ad96a2b5afdcf9c3c28b8a927f106e0b",163457),
 5:h["native"][7],6:h["native"][8],7:h["native"][9],8:h["native"][10]}
def pointer(fn):return ctypes.cast(fn,P).value
table=struct.pack("<8s11Q",b"HRGVET01",1,pointer(h["flow"]),*(pointer(native[k])for k in range(3,8)),pointer(h["edit_begin"]),pointer(h["edit_commit"]),pointer(g["value_destroy"]),0)
assert len(table)==96
owner_live=0;actual_live=0;created_table_pointer=0
observations=[];controls=[];callee_counts={};callee_samples={};flow_controls_done=set();constructor_controls_done=False
words=h["words"];snapshot=h["arena_snapshot"];frame_log=h["frame_log"]
cases_raw=(C/"generic-verify-original-v1/cases.jsonl").read_bytes()
assert len(cases_raw)==6195616 and SHA(cases_raw)=="85890a7cec16871f0da1a37bb93b2b03f94686ee22363e0adcc47860983139a2"
cases=[json.loads(x)for x in cases_raw.splitlines()];assert len(cases)==1583
(O/"original-general-cases.jsonl").write_bytes(cases_raw)
def u64(raw,at):return struct.unpack_from("<Q",raw,at)[0]
def signed(value):return ctypes.c_int64(value).value
def flow_request(op,seq,callee=0,result=0,payload=b""):
 return struct.pack("<8s7Q",b"HRGVFQ01",1,op,seq,callee,result&((1<<64)-1),len(payload),0)+payload
def assert_unmapped(address,label):
 vec=ctypes.create_string_buffer(1);ctypes.set_errno(0)
 assert libc.mincore(address,4096,ctypes.addressof(vec))==-1 and ctypes.get_errno()==12,(label,address)
def control(label,returned,**extra):controls.append(dict(label=label,result=returned,**extra))
def state_value(ctx,label):
 before=snapshot(ctx,CTX_SIZE);ob,op=h["_observed_output"](30,64)
 returned=h["call_timed"]("owner-state",state,ctx,op,64)
 out=ctypes.string_at(op,64);h["guards"](ob,64)
 assert returned==64 and snapshot(ctx,CTX_SIZE)==before
 value=struct.unpack("<8s7Q",out)
 assert value==(b"HRGVEO01",u64(before,40),u64(before,48),u64(before,120),u64(before,56),u64(before,104),int(u64(before,32)!=0),u64(before,112)),(label,value)
 return value
def create_actual(handle,label,source_table=table):
 global owner_live,actual_live,created_table_pointer
 hb=ctypes.string_at(handle,128);hh=words(handle);ab=snapshot(hh[5],hh[6])
 tb,tp=h["_observed_data"](32,source_table)
 ctx=h["call_timed"]("owner-create",create,handle,tp)
 h["guards"](tb,len(source_table));assert tb.raw[64:64+len(source_table)]==source_table
 assert ctypes.string_at(handle,128)==hb and snapshot(hh[5],hh[6])==ab
 frame_log("owner-create:"+label,ctx,source_table,hb,ab,ab)
 if ctx>0:
  assert ctx<(1<<63);owner_live=ctx;actual_live=handle;h["live"]=0;created_table_pointer=tp
  raw=snapshot(ctx,CTX_SIZE)
  assert raw[:8]==b"HRGVEC01"and u64(raw,8)==os.getpid()and u64(raw,16)==ctx and u64(raw,24)==CTX_SIZE
  assert u64(raw,32)==handle and raw[TABLE_AT:TABLE_AT+96]==source_table
  assert raw[REQUEST_AT:REQUEST_AT+64]==flow_request(1,1)
  assert u64(raw,64)==64 and raw[4096:4096+2048]==bytes(2048)and raw[136:160]==bytes(24)
  state_value(ctx,label)
 return ctx
def rejected_constructor(handle,label,table_raw=table,null_table=False):
 hh=words(handle);hb=ctypes.string_at(handle,128);before=snapshot(hh[5],hh[6])
 tb,tp=h["_observed_data"](32,table_raw)
 ret=h["call_timed"]("owner-create-reject",create,handle,0 if null_table else tp)
 h["guards"](tb,len(table_raw))
 assert ctypes.string_at(handle,128)==hb and snapshot(hh[5],hh[6])==before
 assert ret==-22,(label,ret)
 frame_log("owner-create-reject:"+label,ret,table_raw,hb,before,before)
 control(label,ret,caller_still_owns_actual_value=True)
def limited_call(fn,*args):
 original=resource.getrlimit(resource.RLIMIT_AS)
 virtual=int(Path("/proc/self/statm").read_text().split()[0])*os.sysconf("SC_PAGE_SIZE")
 target=virtual if original[0]==resource.RLIM_INFINITY else min(original[0],virtual);assert target>=virtual
 try:
  resource.setrlimit(resource.RLIMIT_AS,(target,original[1]))
  return fn(*args)
 finally:resource.setrlimit(resource.RLIMIT_AS,original)
def constructor_controls(handle):
 global constructor_controls_done
 if constructor_controls_done:return
 rejected_constructor(handle,"create-null-table",null_table=True)
 for label,at,value in [("table-magic",0,0),("table-version",8,2),("table-reserved",88,1)]+[("table-null-entry-"+str(at),at,0)for at in range(16,88,8)]:
  bad=bytearray(table);struct.pack_into("<Q",bad,at,value);rejected_constructor(handle,label,bytes(bad))
 tb,tp=h["_observed_data"](32,table)
 hb=ctypes.string_at(handle,128);hh=words(handle);before=snapshot(hh[5],hh[6])
 returned=limited_call(create,handle,tp);assert returned==-12,returned
 assert ctypes.string_at(handle,128)==hb and snapshot(hh[5],hh[6])==before
 frame_log("owner-create-actual-ENOMEM",returned,table,hb,before,before)
 control("create-actual-mmap-ENOMEM",returned,caller_still_owns_actual_value=True)
 constructor_controls_done=True
def initial_flow_controls():
 init=flow_request(1,1)
 for label,wire,cap,wcap in [("short-input",init[:63],66048,2048),("short-output",init,66047,2048),("short-work",init,66048,2047)]:
  r,o,w=h["flow_call"](wire,bytes(2048),"control:"+label,cap,wcap)
  assert r==4294967294 and w==bytes(2048)and o==b"\xa5"*cap;control(label,r)
 for label,at,value in [("magic",0,0),("version",8,2),("op",16,3),("sequence",24,2),("callee",32,1),("return",40,1),("extent",48,1),("reserved",56,1)]:
  bad=bytearray(init);struct.pack_into("<Q",bad,at,value)
  r,o,w=h["flow_call"](bytes(bad),bytes(2048),"control:"+label)
  assert r==4294967295 and w==bytes(2048)and o==b"\xa5"*66048;control(label,r)
def ack_controls(after,callee):
 if callee in flow_controls_done:return
 wire=after[REQUEST_AT:REQUEST_AT+u64(after,64)];work=after[4096:6144]
 for label,at,value in [("stale-seq",24,u64(wire,24)-1),("wrong-callee",32,99),("reserved",56,1),("extent",48,len(wire))]:
  bad=bytearray(wire);struct.pack_into("<Q",bad,at,value)
  r,o,w=h["flow_call"](bytes(bad),work,"control:ack-"+str(callee)+"-"+label)
  assert r==4294967295 and w==work and o==b"\xa5"*66048;control("ack-"+str(callee)+"-"+label,r)
 if len(wire)>=72:
  bad=bytearray(wire);bad[64]^=0x80
  r,o,w=h["flow_call"](bytes(bad),work,"control:ack-"+str(callee)+"-bad-frame")
  hh=struct.unpack("<8s15Q",o[:128])
  assert r==128 and hh[:3]==(b"HRGVFR01",1,3)and u64(w,16)==0,(callee,hh)
  control("ack-"+str(callee)+"-bad-frame",r,private_failure=list(hh[12:15]))
 flow_controls_done.add(callee)
def preliminary_controls(ctx,handle,label):
 before=snapshot(ctx,CTX_SIZE);hh=words(handle);hb=ctypes.string_at(handle,128)
 assert take(ctx)==-16;control("take-before-commit",-16)
 ob,op=h["_observed_output"](30,IO_CAP)
 assert result_frame(ctx,op,IO_CAP)==-11 and read_text(ctx,0,op,IO_CAP)==-11
 assert ob.raw[64:64+IO_CAP]==b"\xa5"*IO_CAP;control("result-and-text-before-terminal",-11)
 for name,at,size,want in [("state-short",op,63,-28),("state-null",0,64,-22),("state-context-alias",ctx+ACTION_AT,64,-22),("state-handle-alias",handle,64,-22),("state-arena-alias",hh[5],64,-22),("state-wrap",(1<<64)-32,64,-22)]:
  ret=state(ctx,at,size);assert ret==want,(name,ret)
  assert snapshot(ctx,CTX_SIZE)==before and ctypes.string_at(handle,128)==hb;control(name,ret)
def mechanical_step(ctx,label,ordinal=None,allow_controls=True,deny_allocation=False):
 handle=u64(ctypes.string_at(ctx+32,8),0);hh=words(handle);hb=ctypes.string_at(handle,128)
 before=snapshot(ctx,CTX_SIZE);arena_before=snapshot(hh[5],hh[6])
 tb=ctypes.string_at(u64(before,136),u64(before,144))if u64(before,136)else b""
 returned=limited_call(step,ctx)if deny_allocation else h["call_timed"]("owner-step",step,ctx)
 after=snapshot(ctx,CTX_SIZE);new=words(handle);ha=ctypes.string_at(handle,128);arena_after=snapshot(new[5],new[6])
 frame_log("owner-step:"+label,returned,hb,ha,before,after)
 frame_log("owner-arena:"+label,returned,struct.pack("<4Q",hh[5],hh[6],new[5],new[6]),b"",arena_before,arena_after)
 assert returned in(0,1,2,3,4),(label,returned)
 assert after[TABLE_AT:TABLE_AT+96]==table and u64(after,32)==handle and u64(after,112)==u64(before,112)+1
 assert state_value(ctx,label)[1]==returned
 if returned==0:
  action=struct.unpack("<8s15Q",after[ACTION_AT:ACTION_AT+128]);assert action[:3]==(b"HRGVFR01",1,1)
  callee=action[4];callee_counts[callee]=callee_counts.get(callee,0)+1
  if ordinal is not None:callee_samples.setdefault(callee,ordinal)
  assert 1<=callee<=10 and u64(after,72)==callee
  amount=action[5];offset,length=action[6:8]
  assert offset<=len(arena_before)and length<=len(arena_before)-offset
  expected=after[ACTION_AT+128:ACTION_AT+128+amount]+arena_before[offset:offset+length]
  assert after[INPUT_AT:INPUT_AT+u64(after,80)]==expected
  count=u64(after,128);actual=u64(after,120)
  assert count==(actual if actual<=u64(after,96)else 0)
  assert after[REQUEST_AT:REQUEST_AT+u64(after,64)]==flow_request(2,action[3]+1,callee,actual,after[OUTPUT_AT:OUTPUT_AT+count])
  if callee not in(1,2):assert ha==hb
  if callee==1 and actual==64:
   assert new[9]==3 and new[12]==int.from_bytes(b"HREVLS01","little")
   assert struct.unpack("<8s7Q",after[BORROW_AT:BORROW_AT+64])==(b"HREVBR01",1,new[5],new[6],new[10],new[11],new[7],new[4])
  if callee==2 and actual==0:assert u64(after,104)==1 and new[9]==1 and new[8]==0 and new[12]==0
  if callee==3:
   assert arena_after==arena_before
   assert after[18432:18432+len(expected)]==expected
  if callee==10:
   assert expected==after[OUTPUT_AT:OUTPUT_AT+96]and actual==96 and arena_after==arena_before
  if callee==9:
   ta=ctypes.string_at(u64(after,136),u64(after,144))if u64(after,136)else b""
   frame_log("owner-text-store:"+label,actual,expected,struct.pack("<4Q",action[12],action[13],action[14],u64(after,152)),tb,ta)
   if signed(actual)>=0:
    assert actual==len(expected)and u64(after,144)==action[12]and u64(after,152)==action[13]+actual
    assert ta[action[13]:action[13]+actual]==expected
    assert ta[:action[13]]==tb[:action[13]]
    assert ta[action[13]+actual:]==(tb[action[13]+actual:]if tb else bytes(len(ta)-action[13]-actual))
  if allow_controls:ack_controls(after,callee)
 else:assert u64(after,40)==returned
 return returned,after
def actual_destroy(ctx,label,transferred=False):
 global owner_live,actual_live
 raw=snapshot(ctx,CTX_SIZE);handle=u64(raw,32)
 if handle:hh=words(handle);hb=ctypes.string_at(handle,128)
 else:hh=None;hb=b""
 text_address=u64(raw,136);text_capacity=u64(raw,144)
 if text_address:frame_log("owner-text-before-destroy:"+label,0,b"",b"",ctypes.string_at(text_address,text_capacity),b"")
 ret=h["call_timed"]("owner-destroy",destroy,ctx);assert ret==0,(label,ret)
 owner_live=0;actual_live=0;assert_unmapped(ctx,label+":context")
 if text_address:assert_unmapped(text_address,label+":text")
 if handle:assert_unmapped(handle,label+":handle");assert_unmapped(hh[5],label+":arena")
 frame_log("owner-destroy:"+label,ret,hb,struct.pack("<Q",int(transferred)),raw,b"")
 h["leases"].append(dict(label=label,action="actual-general-owner-destroy",transferred=transferred,value_destroyed=bool(handle),text_destroyed=bool(text_address),context_unmapped=True))
def terminal_result(ctx,label):
 before=snapshot(ctx,CTX_SIZE);handle=u64(before,32);hh=words(handle);extent=u64(before,56)
 assert extent==128
 ob,op=h["_observed_output"](30,IO_CAP)
 if not observations:
  for name,at,size,want in [("result-short",op,127,-28),("result-context-alias",ctx+ACTION_AT,128,-22),("result-handle-alias",handle,128,-22),("result-arena-alias",hh[5],128,-22),("result-text-alias",u64(before,136),128,-22)]:
   ret=result_frame(ctx,at,size);assert ret==want,(label,name,ret);assert snapshot(ctx,CTX_SIZE)==before;control(name,ret)
 ret=result_frame(ctx,op,IO_CAP);h["guards"](ob,IO_CAP);data=ctypes.string_at(op,IO_CAP)
 assert ret==extent and data[ret:]==b"\xa5"*(IO_CAP-ret)and data[:ret]==before[ACTION_AT:ACTION_AT+ret]
 assert snapshot(ctx,CTX_SIZE)==before
 repeated=step(ctx);assert repeated==u64(before,40)and snapshot(ctx,CTX_SIZE)==before
 if not observations:control("terminal-step-idempotent",repeated)
 frame_log("owner-result:"+label,ret,b"",data,before,before)
 return data[:ret]
def complete_text(ctx,label,chunk):
 before=snapshot(ctx,CTX_SIZE);total=u64(before,144);handle=u64(before,32);hh=words(handle)
 assert total==u64(before,152)and total>0
 ob,op=h["_observed_output"](30,chunk)
 if not observations:
  for name,offset,address,cap,want in [("read-text-beyond-end",total+1,op,chunk,-22),("read-text-null",0,0,chunk,-22),("read-text-context-alias",0,ctx+ACTION_AT,chunk,-22),("read-text-handle-alias",0,handle,chunk,-22),("read-text-arena-alias",0,hh[5],chunk,-22),("read-text-self-alias",0,u64(before,136),chunk,-22),("read-text-wrap",0,(1<<64)-2,chunk,-22)]:
   ret=read_text(ctx,offset,address,cap);assert ret==want,(name,ret);assert snapshot(ctx,CTX_SIZE)==before;control(name,ret)
 pieces=[];at=0
 while at<total:
  ob,op=h["_observed_output"](30,chunk)
  ret=h["call_timed"]("owner-read-text",read_text,ctx,at,op,chunk)
  expected=min(chunk,total-at);data=ctypes.string_at(op,chunk);h["guards"](ob,chunk)
  assert ret==expected and data[ret:]==b"\xa5"*(chunk-ret)and snapshot(ctx,CTX_SIZE)==before
  frame_log("owner-read-text:"+label,ret,struct.pack("<2Q",at,chunk),data,before,before)
  pieces.append(data[:ret]);at+=ret
 ob,op=h["_observed_output"](30,chunk)
 assert read_text(ctx,total,op,chunk)==0 and read_text(ctx,0,op,0)==0 and ob.raw[64:64+chunk]==b"\xa5"*chunk
 if not observations:control("read-text-exact-end-and-zero-capacity",0)
 actual=b"".join(pieces);assert actual==ctypes.string_at(u64(before,136),total)
 folder=O/"results";folder.mkdir(exist_ok=True);(folder/(label+".bin")).write_bytes(actual)
 return actual,len(pieces)
def expected_text(case):
 if "ok"in case["reference"]:
  raw=bytes.fromhex(case["original_line_hex"]);assert raw.startswith(b'{"ok":')and raw.endswith(b"}");return 0,raw[6:-1]
 return 4,case["reference"]["error"].encode()
def observe(case,lane="primary",input_chunk=65536,text_chunk=65536):
 global actual_live
 label=str(case["ordinal"])+"-"+lane;h["_arena_snapshot_cache"].clear()
 handle=h["acquired"](case["record_json"].encode(),label,input_chunk);initial=words(handle)
 arena_before=snapshot(initial[5],initial[6]);constructor_controls(handle)
 ctx=create_actual(handle,label);assert ctx>0
 if not observations:preliminary_controls(ctx,handle,label)
 ctypes.memset(created_table_pointer,0,96)
 loops=0
 while True:
  status,after=mechanical_step(ctx,label,case["ordinal"]);loops+=1
  if status!=0:break
  assert loops<100000
 assert ctypes.string_at(created_table_pointer,96)==bytes(96);ctypes.memmove(created_table_pointer,table,96)
 if not observations:control("copied-caller-table-remains-independent",0)
 raw=terminal_result(ctx,label);frame=struct.unpack("<8s15Q",raw)
 assert frame[:2]==(b"HRGVFR01",1)and frame[12:14]==initial[10:12]
 actual,parts=complete_text(ctx,label,text_chunk);want,text=expected_text(case)
 assert actual==text and len(actual)==frame[14],(label,len(actual),len(text),actual[:200],text[:200])
 if status==1:
  assert frame[2]==0 and want==0
  now=words(handle);arena_after=snapshot(now[5],now[6])
  assert now[5:7]==initial[5:7]and now[10:12]==initial[10:12]
  assert arena_after[:1024]==arena_before[:1024]and arena_after[2048:]==arena_before[2048:],(label,"original complete Value changed")
  old=snapshot(ctx,CTX_SIZE);transferred=h["call_timed"]("owner-take",take,ctx)
  assert transferred==handle;h["live"]=handle;actual_live=0
  assert state_value(ctx,label)[5:7]==(1,0)and take(ctx)==-114
  after=snapshot(ctx,CTX_SIZE);assert u64(after,32)==0 and after[BORROW_AT+16:BORROW_AT+32]==bytes(16)
  frame_log("owner-take:"+label,transferred,b"",ctypes.string_at(handle,128),old,after)
  actual_destroy(ctx,label,transferred=True)
  rendered=h["render_owned"](handle,label);assert rendered
 else:
  assert status==2 and frame[2]==2 and want==4,(label,status,frame,case["reference"])
  assert take(ctx)==-16;actual_destroy(ctx,label)
 row=dict(label=label,ordinal=case["ordinal"],lane=lane,status=want,bytes=len(actual),sha256=SHA(actual),steps=loops,text_reads=parts,input_chunk=input_chunk,text_chunk=text_chunk,actual_parent_value=True,actual_edit_lease=True,actual_complete_owned_text=True)
 observations.append(row);h["observations"].append(row)
 (O/"progress.json").write_text(json.dumps(dict(calls=h["calls"],observations=len(observations),last=row,elapsed=time.monotonic()-started,native_seconds={k:v/1e9 for k,v in h["timing"].items()}))+"\n")
 return row
def abandon_case(case,target):
 label="abandon-"+str(target);handle=h["acquired"](case["record_json"].encode(),label,65536);ctx=create_actual(handle,label);assert ctx>0
 if target:
  for unused in range(100000):
   status,after=mechanical_step(ctx,label,allow_controls=False);assert status==0
   if u64(after,72)==target:break
  else:raise AssertionError((label,"callee not reached"))
 old=words(handle);actual_destroy(ctx,label)
 control(label,0,actual_value_state=old[9],actual_lease=old[12],actual_resources_unmapped=True)
def busy_control(case):
 handle=h["acquired"](case["record_json"].encode(),"existing-lease",65536)
 ob,op=h["_observed_output"](30,64);assert h["edit_begin"](handle,op,64)==64 and words(handle)[9]==3
 tb,tp=h["_observed_data"](32,table);before=ctypes.string_at(handle,128);ret=create(handle,tp)
 assert ret==-16 and ctypes.string_at(handle,128)==before;control("create-existing-edit",ret)
 h["destroy_owned"](handle,"existing-lease")
def protocol_failure(case):
 handle=h["acquired"](case["record_json"].encode(),"invalid-flow-frame",65536);ctx=create_actual(handle,"invalid-flow-frame");assert ctx>0
 ctypes.c_uint64.from_address(ctx+REQUEST_AT+8).value=2
 ret,after=mechanical_step(ctx,"invalid-flow-frame",allow_controls=False)
 assert ret==3 and signed(u64(after,48))==-71 and u64(after,56)==0
 ob,op=h["_observed_output"](30,128)
 assert result_frame(ctx,op,128)==-71 and take(ctx)==-16 and read_text(ctx,0,op,128)==-71
 actual_destroy(ctx,"invalid-flow-frame");control("invalid-flow-no-synthetic-terminal",ret,error=-71)
def text_oom(case):
 label="actual-text-ENOMEM";handle=h["acquired"](case["record_json"].encode(),label,65536);ctx=create_actual(handle,label);assert ctx>0
 for unused in range(100000):
  ret,after=mechanical_step(ctx,label,allow_controls=False);assert ret==0
  if u64(after,72)==3 and after[OUTPUT_AT:OUTPUT_AT+8]==b"HREVRR01"and u64(after,OUTPUT_AT+16)in(5,6):break
 else:raise AssertionError("text action not reached")
 ret,after=mechanical_step(ctx,label,allow_controls=False,deny_allocation=True)
 assert ret==0 and u64(after,72)==9 and signed(u64(after,120))==-12 and u64(after,136)==0
 ret,after=mechanical_step(ctx,label,allow_controls=False)
 assert ret==3 and u64(after,ACTION_AT+104)==1 and signed(u64(after,ACTION_AT+112))==-12
 actual_destroy(ctx,label);control("actual-text-mmap-ENOMEM",ret,real_errno=-12,actual_value_destroyed=True)
started=time.monotonic();h["started"]=started
outcome=dict(state="FAIL",public_qualified=False,whole_runtime_qualified=False)
try:
 initial_flow_controls()
 for case in cases:observe(case)
 assert len(observations)==1583 and sum(x["status"]==0 for x in observations)==591 and sum(x["status"]==4 for x in observations)==992
 observe(cases[0],"one-byte-acquire",1,7)
 observe(cases[2],"utf16-text-chunks",7,31)
 prof=next(c for c in cases if c["label"]=="committed-profile-valid");observe(prof,"profile-text-bytes",7,1)
 long=next(c for c in cases if c["label"].startswith("root-extra-")and len(c["record_json"].encode())>100000);observe(long,"long-error",1024,257)
 assert len(observations)==1587 and set(callee_counts)==set(range(1,11))and flow_controls_done==set(range(1,11))
 small=min((c for c in cases if "ok"in c["reference"]),key=lambda c:len(c["record_json"]))
 busy_control(small);abandon_case(small,0)
 for target in range(1,11):abandon_case(cases[callee_samples[target]],target)
 protocol_failure(small);text_oom(small)
 assert g["tasks"]()==g["before_tasks"]
 for address,raw,name in g["images"]:assert ctypes.string_at(address,len(raw))==raw,name
 assert REFERENCE.read_bytes()==raw_reference and all(Path(p).read_bytes()==v for p,v in cap_inputs.items())
 assert (C/"generic-verify-original-v1/cases.jsonl").read_bytes()==cases_raw
 outcome=dict(state="PASS",primary_cases=1583,primary_success=591,primary_errors=992,observations=1587,additional_acquisition_text_lanes=4,controls=len(controls),frames=h["calls"],callee_counts=callee_counts,actual_hia_emitted_mechanical_owner=True,actual_parent_acquisition=True,actual_edit_begin_commit=True,complete_owned_error_and_metadata_text=True,all_successful_original_value_bytes_preserved=True,actual_once_only_transfers=True,elapsed=time.monotonic()-started,public_qualified=False,whole_runtime_qualified=False)
except BaseException:
 outcome.update(error=traceback.format_exc(),frames=h["calls"],observations=len(observations),elapsed=time.monotonic()-started);raise
finally:
 if owner_live:
  try:actual_destroy(owner_live,"failure-cleanup")
  except BaseException:outcome["cleanup_error"]=traceback.format_exc()
 if h["live"]:
  try:h["destroy_owned"](h["live"],"failure-before-transfer")
  except BaseException:outcome["value_cleanup_error"]=traceback.format_exc()
 h["log"].close();h["rawlog"].close();outcome["lossless_frame_stream"]=h["log"].receipt()
 outcome["native_seconds"]={k:v/1e9 for k,v in h["timing"].items()}
 outcome["tasks_equal"]=g["tasks"]()==g["before_tasks"]
 outcome["fds_equal"]=sorted(os.listdir("/proc/self/fd"))==g["before_fds"]
 if outcome["state"]=="PASS"and not(outcome["tasks_equal"]and outcome["fds_equal"]):
  outcome["state"]="FAIL";outcome["cleanup_error"]="original task/FD baseline differs"
 for name,value in [("observations.json",observations),("controls.json",controls),("leases.json",h["leases"]),("terminal.json",outcome)]:
  (O/name).write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
 print(json.dumps(outcome),flush=True)
 if not(outcome["tasks_equal"]and outcome["fds_equal"]):raise AssertionError("original task/FD baseline differs")
