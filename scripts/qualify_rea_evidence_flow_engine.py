"""Qualify the actual HIA-emitted fresh Evidence mechanical owner.
Uses real parent-acquired owned Values and the frozen original 200/165
flow cases. The mechanical capability performs every flow/callee call.
Python records complete boundary preimages and checks original results.
The immutable fixture child is QA-only, not the default ELF worker.
"""
from pathlib import Path
import ctypes,hashlib,json,os,resource,struct,sys,time,traceback
BASE=Path(__file__).resolve().parent
REFERENCE=BASE/"qualified-flow-ffa093.py"
raw_reference=REFERENCE.read_bytes()
assert hashlib.sha256(raw_reference).hexdigest()=="ffa093c04310ce5a28681e4c1b92e2f603be732a3bbadc0c87a8df9d069bff92"
split="started=time.monotonic();result="
assert raw_reference.count(split.encode())==1
h={"__file__":str(REFERENCE),"__name__":"_frozen_real_owned_value_flow"}
prefix=raw_reference.decode().split(split)[0]
assert prefix.count("from hia_full_frame_capture_nativecmp import FrameCaptureWriter")==1
executed_prefix=prefix.replace("from hia_full_frame_capture_nativecmp import FrameCaptureWriter","from hia_full_frame_capture_paircache import FrameCaptureWriter")
exec(compile(executed_prefix,str(REFERENCE),"exec"),h)
(h["O"]/"executed-qualified-prefix.py").write_text(executed_prefix)
O=h["O"];C=h["C"];g=h["g"];libc=h["libc"];SHA=h["SHA"]
P=ctypes.c_void_p;U=ctypes.c_uint64;I=ctypes.c_int64
CTX_SIZE=303104;TABLE_AT=256;BORROW_AT=512;REQUEST_AT=20480
ACTION_AT=90112;INPUT_AT=159744;OUTPUT_AT=229376;IO_CAP=66048
D=Path("/home/qian-qi/hia-runtime-rea-evidence-flow-engine-native-v1-20261128-2ac5")
roles=["create","step","state","result","take_value","destroy"]
entries=[0,500,2128,2270,2380,2548]
cap_inputs={};cap_images=[]
for n in (1,2):
 folder=D/("build-"+str(n))/"products/rea-cap-flow"
 values={name:(folder/name).read_bytes()for name in("manifest.json","emitted-frame.bin","module.image.bin")}
 m=json.loads(values["manifest.json"])
 assert m["schema"]=="hepta.runtime.closed-rea-capability-build.v1"and m["kind"]=="flow"
 assert m["compiler_commit"]=="d3e2c90173cf733e42b299d0c4274df4b593a12f"
 assert m["compiler_sha256"]=="bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
 assert m["source_sha256"]=="44f34fb7a22e7fb96fd8f3f1e987cb6050dde71648bff81af6fab1e4ee96b99f"
 assert m["composition_sha256"]=="0cad152a647e2710b8693be0d10e8cced14fb52f0beb24163ff88a694820efe5"
 assert m["mechanical_source_sha256"]=="4562907e278a1020a9881d64d6aa073474b4c5823376d2210f22063a9d93e4e5"
 assert m["roles"]==roles and m["entries"]==entries and m["header_bytes"]==88
 assert m["assembler_used_in_construction"]is False and m["reference_product_used"]is False
 flat=values["module.image.bin"];frame=values["emitted-frame.bin"]
 assert len(flat)==2966 and SHA(flat)==m["image_sha256"]=="36da1017dfb81f9a6970fb1ba8134f55e1901d193dc76e98aa6daee2ac6e414d"
 assert frame==struct.pack("<8s10Q",b"HREFPK01",1,88,2966,*entries,0)+flat
 assert SHA(frame)==m["frame_sha256"]and len(frame)==m["frame_bytes"]
 receipt=m["native_emitter_receipt"]
 assert receipt["status"]=="returned"and receipt["abi_status"]==0
 assert receipt["core_u32"]==receipt["result_u64"]==3054 and receipt["source_unchanged"]is True
 assert receipt["artifact_sha256"]==m["emitter_image_sha256"]and receipt["forbidden_compiler_modules_loaded"]==[]
 cap_images.append(flat)
 for name,value in values.items():
  dest=O/("cap-build-"+str(n));dest.mkdir(exist_ok=True)
  (dest/name).write_bytes(value);cap_inputs[str(folder/name)]=value
assert cap_images[0]==cap_images[1]
cap_address=g["image"](cap_images[0],"actual-HIA-fresh-Evidence-mechanical-owner")
create=ctypes.CFUNCTYPE(I,P,P,P,U)(cap_address+entries[0])
step=ctypes.CFUNCTYPE(I,P)(cap_address+entries[1])
state=ctypes.CFUNCTYPE(I,P,P,U)(cap_address+entries[2])
result_frame=ctypes.CFUNCTYPE(I,P,P,U)(cap_address+entries[3])
take=ctypes.CFUNCTYPE(I,P)(cap_address+entries[4])
destroy=ctypes.CFUNCTYPE(I,P)(cap_address+entries[5])
def pointer(fn):return ctypes.cast(fn,P).value
table=struct.pack("<8s13Q",b"HREFET01",1,pointer(h["flow"]),*(pointer(h["native"][k])for k in range(4,10)),pointer(h["edit_begin"]),pointer(h["edit_reserve"]),pointer(h["edit_commit"]),pointer(g["value_destroy"]),0)
assert len(table)==112
table_buffer=ctypes.create_string_buffer(table);table_pointer=ctypes.addressof(table_buffer)
owner_live=0;actual_live=0;blocking=None;created_table_pointer=0
observations=[];controls=[];moves=[];callee_counts={};constructor_controls_done=False
words=h["words"];snapshot=h["arena_snapshot"];frame_log=h["frame_log"]
def u64(raw,at):return struct.unpack_from("<Q",raw,at)[0]
def signed(value):return ctypes.c_int64(value).value
def assert_unmapped(address,label):
 vec=ctypes.create_string_buffer(1);ctypes.set_errno(0)
 assert libc.mincore(address,4096,ctypes.addressof(vec))==-1 and ctypes.get_errno()==12,(label,address)
def make_payload(handle,case,label):
 reply=h["report_reply"](handle,case,label)
 return struct.pack("<4Q",case["input"]["max_file_bytes"],case["input"]["max_entries"],case["length"],0)+reply
def state_value(ctx,label):
 before=snapshot(ctx,CTX_SIZE);ob,op=h["_observed_output"](30,64)
 returned=h["call_timed"]("owner-state",state,ctx,op,64)
 out=ctypes.string_at(op,64);h["guards"](ob,64)
 assert returned==64 and snapshot(ctx,CTX_SIZE)==before
 value=struct.unpack("<8s7Q",out)
 assert value==(b"HREFEO01",u64(before,40),u64(before,48),u64(before,120),u64(before,56),u64(before,104),int(u64(before,32)!=0),u64(before,112)),(label,value)
 return value
def control(label,returned,**extra):
 controls.append(dict(label=label,result=returned,**extra))
def create_actual(handle,payload,label,source_table=table):
 global owner_live,actual_live,created_table_pointer
 hb=ctypes.string_at(handle,128);hh=words(handle);ab=snapshot(hh[5],hh[6])
 ib,ip=h["_observed_data"](31,payload);tb,tp=h["_observed_data"](32,source_table)
 ctx=h["call_timed"]("owner-create",create,handle,tp,ip,len(payload))
 h["guards"](ib,len(payload));h["guards"](tb,len(source_table))
 assert ib.raw[64:64+len(payload)]==payload and tb.raw[64:64+len(source_table)]==source_table
 assert ctypes.string_at(handle,128)==hb and snapshot(hh[5],hh[6])==ab
 frame_log("owner-create:"+label,ctx,source_table+payload,hb,ab,ab)
 if ctx>0:
  assert ctx<(1<<63);owner_live=ctx;actual_live=handle;h["live"]=0;created_table_pointer=tp
  raw=snapshot(ctx,CTX_SIZE)
  assert raw[:8]==b"HREFEC01"and u64(raw,8)==os.getpid()and u64(raw,16)==ctx and u64(raw,24)==CTX_SIZE
  assert u64(raw,32)==handle and raw[TABLE_AT:TABLE_AT+112]==source_table
  assert raw[REQUEST_AT:REQUEST_AT+224]==h["flow_request"](1,1,payload=payload)
  assert u64(raw,64)==224 and raw[4096:4096+2048]==bytes(2048)
  state_value(ctx,label)
 return ctx
def rejected_constructor(handle,payload,label,table_raw=table,size=None,null_table=False,null_payload=False):
 hh=words(handle);hb=ctypes.string_at(handle,128);before=snapshot(hh[5],hh[6])
 tb,tp=h["_observed_data"](32,table_raw);ib,ip=h["_observed_data"](31,payload)
 ret=h["call_timed"]("owner-create-reject",create,handle,0 if null_table else tp,0 if null_payload else ip,len(payload)if size is None else size)
 h["guards"](tb,len(table_raw));h["guards"](ib,len(payload))
 assert ctypes.string_at(handle,128)==hb and snapshot(hh[5],hh[6])==before
 assert ret==-22,(label,ret)
 frame_log("owner-create-reject:"+label,ret,table_raw+payload,hb,before,before)
 control(label,ret,caller_still_owns_actual_value=True)
def constructor_controls(handle,payload):
 global constructor_controls_done
 if constructor_controls_done:return
 for label,size in [("create-short-payload",159),("create-long-payload",161)]:
  rejected_constructor(handle,payload,label,size=size)
 rejected_constructor(handle,payload,"create-null-table",null_table=True)
 rejected_constructor(handle,payload,"create-null-payload",null_payload=True)
 for label,at,value in [("table-magic",0,0),("table-version",8,2),("table-reserved",104,1)]+[("table-null-entry-"+str(at),at,0)for at in range(16,104,8)]:
  bad=bytearray(table);struct.pack_into("<Q",bad,at,value)
  rejected_constructor(handle,payload,label,bytes(bad))
 tb,tp=h["_observed_data"](32,table);ib,ip=h["_observed_data"](31,payload)
 hb=ctypes.string_at(handle,128);hh=words(handle);before=snapshot(hh[5],hh[6])
 original_limit=resource.getrlimit(resource.RLIMIT_AS)
 resident_virtual=int(Path("/proc/self/statm").read_text().split()[0])*os.sysconf("SC_PAGE_SIZE")
 target=resident_virtual if original_limit[0]==resource.RLIM_INFINITY else min(original_limit[0],resident_virtual)
 assert target>=resident_virtual
 try:
  resource.setrlimit(resource.RLIMIT_AS,(target,original_limit[1]))
  returned=create(handle,tp,ip,160)
 finally:resource.setrlimit(resource.RLIMIT_AS,original_limit)
 assert returned==-12,returned
 assert ctypes.string_at(handle,128)==hb and snapshot(hh[5],hh[6])==before
 frame_log("owner-create-actual-ENOMEM",returned,table+payload,hb,before,before)
 control("create-actual-mmap-ENOMEM",returned,caller_still_owns_actual_value=True)
 constructor_controls_done=True
def create_busy_control(case):
 handle=h["acquired"](case["result_json"].encode(),"control-busy-create",65536)
 payload=make_payload(handle,case,"control-busy-create")
 ob,op=h["_observed_output"](30,64)
 hh=words(handle);old_arena=snapshot(hh[5],hh[6]);old_handle=ctypes.string_at(handle,128)
 assert h["edit_begin"](handle,op,64)==64 and words(handle)[9]==3
 frame_log("actual-edit-existing-lease-control",64,old_handle,ctypes.string_at(op,64),old_arena,snapshot(hh[5],hh[6]))
 tb,tp=h["_observed_data"](32,table);ib,ip=h["_observed_data"](31,payload)
 before=ctypes.string_at(handle,128);returned=create(handle,tp,ip,160)
 assert returned==-16 and ctypes.string_at(handle,128)==before
 control("create-actual-existing-edit",returned)
 h["destroy_owned"](handle,"control-busy-create")
def preliminary_controls(ctx,handle,label):
 before=snapshot(ctx,CTX_SIZE);hh=words(handle);hb=ctypes.string_at(handle,128)
 assert take(ctx)==-16
 control("take-before-commit",-16)
 ob,op=h["_observed_output"](30,IO_CAP)
 assert result_frame(ctx,op,IO_CAP)==-11 and ob.raw[64:64+IO_CAP]==b"\xa5"*IO_CAP
 control("result-before-terminal",-11)
 for name,at,size,want in [("state-short",op,63,-28),("state-null",0,64,-22),("state-context-alias",ctx+ACTION_AT,64,-22),("state-handle-alias",handle,64,-22),("state-arena-alias",hh[5],64,-22),("state-wrap",(1<<64)-32,64,-22)]:
  ret=state(ctx,at,size);assert ret==want,(name,ret)
  assert snapshot(ctx,CTX_SIZE)==before and ctypes.string_at(handle,128)==hb
  control(name,ret)
 assert state_value(ctx,label)[1]==0
def block_next_to_arena(handle):
 global blocking
 hh=words(handle);neighbour=hh[5]+((hh[6]+4095)&~4095)
 ctypes.set_errno(0);address=libc.mmap(neighbour,4096,0,2|32|0x100000,-1,0)
 if address==P(-1).value:
  assert ctypes.get_errno()==17
  return False
 assert address==neighbour;blocking=address
 return True
def free_block():
 global blocking
 if blocking is not None:
  assert libc.munmap(blocking,4096)==0;blocking=None
def mechanical_step(ctx,label):
 handle=u64(ctypes.string_at(ctx+32,8),0)
 hh=words(handle);hb=ctypes.string_at(handle,128)
 before=snapshot(ctx,CTX_SIZE);arena_before=snapshot(hh[5],hh[6])
 returned=h["call_timed"]("owner-step",step,ctx)
 after=snapshot(ctx,CTX_SIZE);new=words(handle);ha=ctypes.string_at(handle,128)
 arena_after=snapshot(new[5],new[6])
 frame_log("owner-step:"+label,returned,hb,ha,before,after)
 frame_log("owner-arena:"+label,returned,struct.pack("<4Q",hh[5],hh[6],new[5],new[6]),b"",arena_before,arena_after)
 assert returned in(0,1,2,3,4),(label,returned)
 assert after[TABLE_AT:TABLE_AT+112]==table
 assert u64(after,32)==handle and u64(after,112)==u64(before,112)+1
 st=state_value(ctx,label);assert st[1]==returned
 if returned==0:
  actual=struct.unpack("<8s15Q",after[ACTION_AT:ACTION_AT+128])
  assert actual[:3]==(b"HREFLR01",1,1)
  callee=actual[4];callee_counts[callee]=callee_counts.get(callee,0)+1
  assert 1<=callee<=10 and u64(after,72)==callee
  amount=actual[5];suffix_offset,suffix_length=actual[6:8]
  assert suffix_offset<=len(arena_before)and suffix_length<=len(arena_before)-suffix_offset
  expected_input=after[ACTION_AT+128:ACTION_AT+128+amount]+arena_before[suffix_offset:suffix_offset+suffix_length]
  assert after[INPUT_AT:INPUT_AT+u64(after,80)]==expected_input
  payload_length=u64(after,128);actual_return=u64(after,120)
  assert payload_length==(actual_return if actual_return<=u64(after,96)else 0)
  expected_ack=h["flow_request"](2,actual[3]+1,callee,actual_return,after[OUTPUT_AT:OUTPUT_AT+payload_length])
  assert after[REQUEST_AT:REQUEST_AT+u64(after,64)]==expected_ack
  if callee>3:assert ha==hb
  if callee==1 and actual_return==64:
   assert new[9]==3 and new[12]==int.from_bytes(b"HREVLS01","little")
  if callee==2 and actual_return==64:
   assert arena_after[:len(arena_before)]==arena_before
   borrow=after[BORROW_AT:BORROW_AT+64]
   assert struct.unpack("<8s7Q",borrow)==(b"HREVBR01",1,new[5],new[6],new[10],new[11],new[7],new[4])
   moves.append(dict(label=label,old_address=hh[5],new_address=new[5],old_capacity=hh[6],new_capacity=new[6],moved=hh[5]!=new[5]))
  if callee==3 and actual_return==0:
   assert u64(after,104)==1 and new[9]==1 and new[8]==0 and new[12]==0
   assert expected_input[:8]==b"HRAVFR01"
 else:
  assert u64(after,40)==returned
 return returned,after
def actual_destroy(ctx,label,transferred=False):
 global owner_live,actual_live
 raw=snapshot(ctx,CTX_SIZE);handle=u64(raw,32)
 if handle:
  hh=words(handle);hb=ctypes.string_at(handle,128);arena=snapshot(hh[5],hh[6])
 else:hh=None;hb=b"";arena=b""
 ret=h["call_timed"]("owner-destroy",destroy,ctx);assert ret==0,(label,ret)
 owner_live=0;actual_live=0
 assert_unmapped(ctx,label+":context")
 if handle:
  assert_unmapped(handle,label+":handle");assert_unmapped(hh[5],label+":arena")
 frame_log("owner-destroy:"+label,ret,hb,struct.pack("<Q",int(transferred)),raw,b"")
 h["leases"].append(dict(label=label,action="actual-owner-destroy",transferred=transferred,context_unmapped=True,value_destroyed=bool(handle)))
def terminal_result(ctx,label):
 cap_before=snapshot(ctx,CTX_SIZE);handle=u64(cap_before,32);hh=words(handle)
 extent=u64(cap_before,56);assert 128<=extent<=IO_CAP
 ob,op=h["_observed_output"](30,IO_CAP)
 for name,at,size,want in [("result-short",op,extent-1,-28),("result-context-alias",ctx+ACTION_AT,extent,-22),("result-handle-alias",handle,extent,-22),("result-arena-alias",hh[5],extent,-22)]:
  ret=result_frame(ctx,at,size);assert ret==want,(label,name,ret)
  assert snapshot(ctx,CTX_SIZE)==cap_before
  if not observations:control(name,ret)
 ret=result_frame(ctx,op,IO_CAP);h["guards"](ob,IO_CAP)
 data=ctypes.string_at(op,IO_CAP);assert ret==extent and data[ret:]==b"\xa5"*(IO_CAP-ret)
 assert data[:ret]==cap_before[ACTION_AT:ACTION_AT+ret]
 assert snapshot(ctx,CTX_SIZE)==cap_before
 repeated=step(ctx);assert repeated==u64(cap_before,40)and snapshot(ctx,CTX_SIZE)==cap_before
 if not observations:control("terminal-step-idempotent",repeated)
 frame_log("owner-result:"+label,ret,b"",data,cap_before,cap_before)
 return data[:ret]
def observe(case,want,label,chunk,force_move=False,main=True):
 global owner_live,actual_live
 h["_arena_snapshot_cache"].clear()
 handle=h["acquired"](case["result_json"].encode(),label,chunk)
 initial=words(handle);payload=make_payload(handle,case,label)
 constructor_controls(handle,payload)
 ctx=create_actual(handle,payload,label);assert ctx>0
 if not observations:preliminary_controls(ctx,handle,label)
 # The immutable caller table was copied at construction. Mutating this
 # private, now-unborrowed copy cannot change the live engine table.
 ctypes.memset(created_table_pointer,0,112)
 if force_move:block_next_to_arena(handle)
 loops=0;reserve_before=len(moves)
 while True:
  status,after=mechanical_step(ctx,label);loops+=1
  if status!=0:break
  assert loops<100000
 free_block()
 assert ctypes.string_at(created_table_pointer,112)==bytes(112)
 ctypes.memmove(created_table_pointer,table,112)
 if not observations:control('copied-caller-table-remains-independent',0)
 raw=terminal_result(ctx,label);frame=struct.unpack("<8s15Q",raw[:128]);inline=raw[128:]
 assert frame[:2]==(b"HREFLR01",1)
 if status==1:
  assert frame[2]==0 and "ok"in want and len(inline)==32
  assert frame[12:14]==words(handle)[10:12]
  assert want["ok"]["evidence_id"]=="ev_"+inline.hex()
  before_take=snapshot(ctx,CTX_SIZE)
  transferred=h["call_timed"]("owner-take",take,ctx)
  assert transferred==handle
  h["live"]=handle;actual_live=0
  st=state_value(ctx,label);assert st[1]==1 and st[5:7]==(1,0)
  assert take(ctx)==-114
  after_take=snapshot(ctx,CTX_SIZE)
  assert u64(after_take,32)==0 and after_take[BORROW_AT+16:BORROW_AT+32]==bytes(16)
  frame_log("owner-take:"+label,transferred,b"",ctypes.string_at(handle,128),before_take,after_take)
  actual_destroy(ctx,label,transferred=True)
  assert words(handle)[9]==1
  actual=h["render_owned"](handle,label)
  expected=h["ref_lines"][case["ordinal"]];assert expected.startswith(b'{"ok":')and expected.endswith(b"}")
  expected=expected[6:-1]
  if actual!=expected:(O/("mismatch-"+label+"-expected.json")).write_bytes(expected)
  assert actual==expected,(label,"original complete record differs")
  row=dict(label=label,status="success",bytes=len(actual),sha256=SHA(actual),evidence_id="ev_"+inline.hex())
 elif status==2:
  assert frame[2]==2 and "error"in want and inline.decode()==want["error"]["details"]["reason"],(label,inline,want)
  assert take(ctx)==-16
  actual_destroy(ctx,label)
  row=dict(label=label,status="original_error",reason=inline.decode())
 else:
  (O/("private-owner-failure-"+label+".bin")).write_bytes(raw)
  raise AssertionError((label,status,frame))
 own_moves=moves[reserve_before:]
 if force_move and own_moves:assert any(x["moved"]for x in own_moves)
 row.update(calls=loops,reserve_calls=len(own_moves),initial_capacity=initial[6],initial_used=initial[11],actual_owned_value=True,actual_mechanical_owner=True,actual_edit_lease=True,main=main)
 observations.append(row);h["observations"].append(row)
 (O/"progress.json").write_text(json.dumps(dict(calls=h["calls"],observations=len(observations),last=row,elapsed=time.monotonic()-started,native_seconds={k:v/1e9 for k,v in h["timing"].items()}))+"\n")
 return row
def abandon_case(case,target):
 global owner_live,actual_live
 label="abandon-"+str(target)
 handle=h["acquired"](case["result_json"].encode(),label,65536)
 payload=make_payload(handle,case,label);ctx=create_actual(handle,payload,label)
 assert ctx>0
 if target:
  for unused in range(100000):
   status,after=mechanical_step(ctx,label);assert status==0,(label,status)
   if u64(after,72)==target:break
  else:raise AssertionError((label,"callee not reached"))
 before=words(handle);actual_destroy(ctx,label)
 control(label,0,actual_value_state=before[9],actual_lease=before[12],actual_unmapped=True)
def protocol_failure_case(case):
 label="actual-flow-invalid-frame"
 handle=h["acquired"](case["result_json"].encode(),label,65536)
 payload=make_payload(handle,case,label);ctx=create_actual(handle,payload,label)
 assert ctx>0
 ctypes.c_uint64.from_address(ctx+REQUEST_AT+8).value=2
 returned,after=mechanical_step(ctx,label)
 assert returned==3 and signed(u64(after,48))==-71 and u64(after,56)==0
 ob,op=h["_observed_output"](30,64)
 assert result_frame(ctx,op,64)==-71 and take(ctx)==-16
 actual_destroy(ctx,label)
 control(label,returned,real_flow_return=4294967295,error=-71,no_synthetic_terminal=True)
for name,raw in [("original-report-cases.jsonl",h["cases_raw"]),("original-report-reference.stdout",h["ref_raw"]),("original-capacity-cases.jsonl",h["capacity_cases_raw"]),("original-capacity-reference.stdout",h["capacity_reference_raw"])]:
 (O/name).write_bytes(raw)
(O/"original-observation-map.json").write_text(json.dumps(h["old_rows"],sort_keys=True,indent=2)+"\n")
started=time.monotonic();h["started"]=started
outcome=dict(state="FAIL",public_qualified=False,whole_runtime_qualified=False)
try:
 for old in h["old_rows"]:
  ordinal,chunk=map(int,old["label"].split("-"));case=h["cases"][ordinal]
  assert case["ordinal"]==ordinal
  observe(case,h["reference"][ordinal],old["label"],chunk)
 assert len(observations)==200 and sum(x["status"]=="success"for x in observations)==165
 moved=False
 for attempt,case in enumerate(h["capacity_cases"]):
  row=observe(case,h["reference"][case["ordinal"]],"capacity-"+str(attempt),7,force_move=True,main=False)
  if row["reserve_calls"]:moved=True;break
 assert moved and set(callee_counts)==set(range(1,11)),callee_counts
 small=min((h["cases"][int(x["label"].split("-")[0])]for x in observations[:200]if x["status"]=="success"),key=lambda c:len(c["result_json"]))
 create_busy_control(small)
 for target in (0,1,4,5,6,7,8,9,10,3):abandon_case(small,target)
 protocol_failure_case(small)
 assert g["tasks"]()==g["before_tasks"]
 for address,raw,name in g["images"]:assert ctypes.string_at(address,len(raw))==raw,name
 assert REFERENCE.read_bytes()==raw_reference
 assert all(Path(path).read_bytes()==raw for path,raw in cap_inputs.items())
 assert (C/"report-cases.jsonl").read_bytes()==h["cases_raw"]and(C/"report-reference.stdout").read_bytes()==h["ref_raw"]
 assert (C/"evidence-flow-capacity-original-v2/cases.jsonl").read_bytes()==h["capacity_cases_raw"]
 assert (C/"evidence-flow-capacity-original-v2/reference.stdout").read_bytes()==h["capacity_reference_raw"]
 outcome=dict(state="PASS",original_observations=200,exact_original_success_records=165,capacity_observations=len(observations)-200,controls=len(controls),frames=h["calls"],callee_counts=callee_counts,actual_hia_emitted_mechanical_owner=True,actual_parent_acquisition=True,actual_edit_begin_reserve_commit=True,actual_mremap_move=moved,original_complete_records_exact=True,elapsed=time.monotonic()-started,public_qualified=False,whole_runtime_qualified=False)
except BaseException:
 outcome.update(error=traceback.format_exc(),frames=h["calls"],observations=len(observations),elapsed=time.monotonic()-started)
 raise
finally:
 free_block()
 if owner_live:
  try:actual_destroy(owner_live,"failure-cleanup")
  except BaseException:outcome["cleanup_error"]=traceback.format_exc()
 if h["live"]:
  try:h["destroy_owned"](h["live"],"failure-before-transfer")
  except BaseException:outcome["value_cleanup_error"]=traceback.format_exc()
 h["log"].close();h["rawlog"].close()
 outcome["lossless_frame_stream"]=h["log"].receipt()
 outcome["capture_pair_cache_hits"]=h["log"]._memo_hits
 outcome["native_seconds"]={k:v/1e9 for k,v in h["timing"].items()}
 outcome["tasks_equal"]=g["tasks"]()==g["before_tasks"]
 outcome["fds_equal"]=sorted(os.listdir("/proc/self/fd"))==g["before_fds"]
 if outcome["state"]=="PASS"and not(outcome["tasks_equal"]and outcome["fds_equal"]):
  outcome["state"]="FAIL";outcome["cleanup_error"]="Original task/FD baseline differs"
 for name,value in [("observations.json",observations),("controls.json",controls),("moves.json",moves),("leases.json",h["leases"]),("terminal.json",outcome)]:
  (O/name).write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
 print(json.dumps(outcome),flush=True)
 if not(outcome["tasks_equal"]and outcome["fds_equal"]):raise AssertionError("original task/FD baseline differs")
