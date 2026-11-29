"""Actual retained ValueRef lifecycle on parent-acquired, flow-committed Values.
No fabricated positive Value handle and no mutable callee on a shared arena.
The final-drop failure scenarios are isolated processes with one narrowly
denied munmap address; their sticky custody is never relabelled as cleanup.
"""
from pathlib import Path
import ctypes,hashlib,json,os,resource,signal,struct,subprocess,sys,threading,time,traceback
HERE=Path(__file__).resolve().parent
SOURCE=HERE/"qualified-mechanical-flow.py";raw=SOURCE.read_bytes()
assert hashlib.sha256(raw).hexdigest()=="f1089768f335a56bb5226a78938f47262929b8fafd10635fb1f473adf788861a"
marker='started=time.monotonic();h["started"]=started'
assert raw.count(marker.encode())==1
q={"__file__":str(SOURCE),"__name__":"_actual_qualified_mechanical_flow"}
exec(compile(raw.decode().split(marker)[0],str(SOURCE),"exec"),q)
h=q["h"];g=q["g"];O=q["O"];libc=q["libc"];snapshot=q["snapshot"];words=q["words"]
P=ctypes.c_void_p;I=ctypes.c_int64;U=ctypes.c_uint64
started=time.monotonic();q["started"]=started;h["started"]=started
scenario=sys.argv[2]if len(sys.argv)>2 else"main"
D=Path("/home/qian-qi/hia-runtime-rea-value-ref-native-build-v1-20261129-2ac5")
entries=[0,253,337,565,762];roles=["create","retain","borrow","release","state"]
actuals=[];new_inputs={}
for number in(1,2):
 folder=D/("build-"+str(number))/"products/rea-cap-value_ref"
 values={n:(folder/n).read_bytes()for n in("manifest.json","module.image.bin","emitted-frame.bin")}
 m=json.loads(values["manifest.json"]);flat=values["module.image.bin"];frame=values["emitted-frame.bin"]
 assert m["schema"]=="hepta.runtime.retained-value-reference-build.v1"and m["kind"]=="value_ref"
 assert m["source_sha256"]=="7ae81962a25debbc63181a45611a9c9ec8e72c9ca57c309b7405773b26f08f01"
 assert m["composition_sha256"]=="2156df12dfaf81f2f605e4d89fcab81f5e42e6f808aa7c5d61e464cf2b4cbaa1"
 assert m["mechanical_source_sha256"]=="85ca2de99a1a69b7fbcd5e97f3365e858cf24a04dc0ca258f19299855711d461"
 assert m["compiler_commit"]=="d3e2c90173cf733e42b299d0c4274df4b593a12f"and m["compiler_sha256"]=="bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
 assert m["entries"]==entries and m["roles"]==roles and m["header_bytes"]==80
 assert m["assembler_used_in_construction"]is False and m["reference_product_used"]is False
 assert len(flat)==1437 and hashlib.sha256(flat).hexdigest()==m["image_sha256"]=="ef62b42417d982a93708b6469e824a3c7174059c158629c956f51766a680f3cb"
 assert frame==struct.pack("<8s9Q",b"HRVFPK01",1,80,1437,*entries,0)+flat
 assert hashlib.sha256(frame).hexdigest()==m["frame_sha256"]
 receipt=m["native_emitter_receipt"]
 assert receipt["status"]=="returned"and receipt["abi_status"]==0 and receipt["source_unchanged"]
 assert receipt["core_u32"]==receipt["result_u64"]==1517 and receipt["forbidden_compiler_modules_loaded"]==[]
 actuals.append(flat)
 for name,b in values.items():
  target=O/("ref-build-"+str(number));target.mkdir(exist_ok=True);(target/name).write_bytes(b);new_inputs[str(folder/name)]=b
assert actuals[0]==actuals[1]
address=g["image"](actuals[0],"actual-HIA-ValueRef")
ref_create=ctypes.CFUNCTYPE(I,P,P)(address+entries[0])
ref_retain=ctypes.CFUNCTYPE(I,P)(address+entries[1])
ref_borrow=ctypes.CFUNCTYPE(I,P,P,U)(address+entries[2])
ref_release=ctypes.CFUNCTYPE(I,P)(address+entries[3])
ref_state=ctypes.CFUNCTYPE(I,P,P,U)(address+entries[4])
actual_destroy_pointer=ctypes.cast(g["value_destroy"],P).value
live_ref=0;sticky=False;controls=[];observations=[];outcome={"state":"FAIL"}
vec=ctypes.create_string_buffer(1)
def resident(p):
 ctypes.set_errno(0);r=libc.mincore(p,4096,ctypes.addressof(vec))
 return dict(result=r,errno=ctypes.get_errno())
def mapped(p):assert resident(p)["result"]==0,p
def unmapped(p):
 result=resident(p);assert result==dict(result=-1,errno=12),(p,result)
 return result
def save(n,v):(O/n).write_text(json.dumps(v,sort_keys=True,indent=2)+"\n")
def ready(label,rawvalue=False):
 choices=[h["cases"][int(x["label"].split("-")[0])]for x in h["old_rows"]if x["status"]=="success"]
 case=h["cases"][736]if rawvalue else min(choices,key=lambda x:len(x["result_json"]))
 assert"ok"in h["reference"][case["ordinal"]]
 handle=h["acquired"](case["result_json"].encode(),label,65536)
 payload=q["make_payload"](handle,case,label);ctx=q["create_actual"](handle,payload,label);assert ctx>0
 for step_index in range(100000):
  status,unused=q["mechanical_step"](ctx,label)
  if status:break
 else:raise AssertionError("flow did not terminate")
 assert status==1,(label,status)
 terminal=q["terminal_result"](ctx,label);assert terminal[128:].hex()==h["reference"][case["ordinal"]]["ok"]["evidence_id"][3:]
 transferred=q["take"](ctx);assert transferred==handle
 h["live"]=handle;q["actual_live"]=0
 assert q["take"](ctx)==-114
 q["actual_destroy"](ctx,label,transferred=True)
 hh=words(handle);assert hh[9]==1 and hh[8]==0 and hh[12]==0
 save("ready-"+label+".json",dict(actual_parent=True,actual_flow=True,actual_commit=True,case=case["ordinal"],handle=handle,root=hh[10],used=hh[11],sequence=hh[7]))
 return handle
def capture_ref(ref):
 first=ctypes.string_at(ref,4096);handle=struct.unpack_from("<Q",first,32)[0]
 if not handle:return first
 hb=ctypes.string_at(handle,65536);arena,cap=struct.unpack_from("<2Q",hb,40)
 return first+hb+(snapshot(arena,cap)if arena else b"")
def log(label,r,wire=b"",out=b"",before=b"",after=b""):
 h["frame_log"]("value-ref:"+label,r,wire,out,before,after)
def control(label,r,**kwargs):controls.append(dict(label=label,result=r,**kwargs))
def create_ref(handle,label):
 global live_ref
 hh=words(handle);hb=ctypes.string_at(handle,65536);arena=snapshot(hh[5],hh[6])
 r=ref_create(handle,actual_destroy_pointer)
 assert r>0 and r<(1<<63),(label,r)
 live_ref=r;h["live"]=0
 assert ctypes.string_at(handle,65536)==hb and snapshot(hh[5],hh[6])==arena
 before=hb+arena;after=capture_ref(r)
 expected=struct.pack("<8s7Q",b"HREVBR01",1,hh[5],hh[6],hh[10],hh[11],hh[7],hh[4])
 assert after[:8]==b"HRAVRF01"and struct.unpack_from("<7Q",after,8)==(os.getpid(),r,4096,handle,actual_destroy_pointer,1,0)
 assert after[128:192]==expected
 log("create:"+label,r,struct.pack("<2Q",handle,actual_destroy_pointer),after[:4096],before,hb+arena)
 return r,expected
def state(ref):
 before=capture_ref(ref)
 b,p=h["_observed_output"](41,64);r=ref_state(ref,p,64);h["guards"](b,64)
 assert r==64;raw=ctypes.string_at(p,64)
 assert raw[:8]==b"HRAVRS01"and struct.unpack_from("<Q",raw,8)[0]==1
 assert capture_ref(ref)==before
 log("state",r,struct.pack("<Q",ref),raw,before,before)
 return struct.unpack("<8s7Q",raw)
def borrow(ref,wanted,label):
 before=capture_ref(ref);b,p=h["_observed_output"](42,64)
 r=ref_borrow(ref,p,64);h["guards"](b,64);raw=ctypes.string_at(p,64)
 assert r==64 and raw==wanted and capture_ref(ref)==before
 log("borrow:"+label,r,struct.pack("<Q",ref),raw,before,before)
 return raw
def last_success(ref,label):
 global live_ref
 before=capture_ref(ref);handle=struct.unpack_from("<Q",before,32)[0]
 arena=struct.unpack_from("<Q",before,4096+40)[0]
 assert state(ref)[2:6]==(1,0,0,1)
 r=ref_release(ref);assert r==0,(label,r)
 live_ref=0
 evidence={name:unmapped(p)for name,p in(("reference",ref),("handle",handle),("arena",arena))}
 log("last-release:"+label,r,struct.pack("<3Q",ref,handle,arena),json.dumps(evidence,sort_keys=True).encode(),before,b"")
 control(label,r,all_three_actual_mappings_unmapped=True)
def constructor_controls(handle):
 hh=words(handle);hb=ctypes.string_at(handle,65536);arena=snapshot(hh[5],hh[6])
 def rejected(label,pointer=handle,destroy=actual_destroy_pointer,want=-22):
  global live_ref
  r=ref_create(pointer,destroy)
  if r>0:live_ref=r;h["live"]=0
  assert r==want,(label,r)
  assert ctypes.string_at(handle,65536)==current and snapshot(hh[5],hh[6])==arena
  log("reject-create:"+label,r,struct.pack("<2Q",pointer,destroy),b"",current+arena,current+arena)
  control(label,r,original_custody_kept=True)
 current=hb
 rejected("null-value",pointer=0);rejected("wrap-value",pointer=(1<<64)-65535);rejected("null-destroy",destroy=0)
 for label,at,value,want in [
 ("bad-magic",0,0,-22),("bad-pid",8,os.getpid()+1,-22),("bad-self",16,handle+8,-22),
 ("bad-extent",24,65535,-22),("missing-finish",32,0,-22),("missing-sequence",56,0,-22),
 ("already-emitted",64,1,-16),("mutable-edit-state",72,3,-16),("active-lease",96,1,-16),
 ("missing-arena",40,0,-22),("short-arena",48,77919,-22),
 ("used-beyond-arena",88,hh[6]+8,-22),("unaligned-root",80,hh[10]+1,-22)]:
  ctypes.c_uint64.from_address(handle+at).value=value;current=ctypes.string_at(handle,65536)
  try:rejected(label,want=want)
  finally:ctypes.memmove(handle,hb,len(hb));current=hb
 assert ctypes.string_at(handle,65536)==hb
 limit=resource.getrlimit(resource.RLIMIT_AS)
 vm=int(Path("/proc/self/statm").read_text().split()[0])*os.sysconf("SC_PAGE_SIZE")
 assert limit[0]==resource.RLIM_INFINITY or vm<=limit[0]
 try:
  resource.setrlimit(resource.RLIMIT_AS,(vm,limit[1]));r=ref_create(handle,actual_destroy_pointer)
 finally:resource.setrlimit(resource.RLIMIT_AS,limit)
 if r>0:
  globals()["live_ref"]=r;h["live"]=0
 assert r==-12 and ctypes.string_at(handle,65536)==hb and snapshot(hh[5],hh[6])==arena
 log("create-real-ENOMEM",r,struct.pack("<2Q",handle,actual_destroy_pointer),b"",hb+arena,hb+arena)
 control("real-mmap-ENOMEM",r,original_custody_kept=True)
def private_ref_controls(ref,wanted):
 original=capture_ref(ref);handle=struct.unpack_from("<Q",original,32)[0];arena=struct.unpack_from("<Q",wanted,16)[0]
 b,p=h["_observed_output"](43,64)
 for fn,name in((ref_state,"state"),(ref_borrow,"borrow")):
  for suffix,at,n,want in [
   ("short",p,63,-28),("null",0,64,-22),("wrap",(1<<64)-32,64,-22),
   ("context-alias",ref+128,64,-22),("handle-alias",handle+80,64,-22),("arena-alias",arena,64,-22)]:
   r=fn(ref,at,n);assert r==want and capture_ref(ref)==original,(name,suffix,r)
   h["guards"](b,64);assert ctypes.string_at(p,64)==b"\xa5"*64
   log("reject-"+name+":"+suffix,r,struct.pack("<3Q",ref,at,n),ctypes.string_at(p,64),original,original)
   control(name+"-"+suffix,r)
 for at,value,want,label in [(48,(1<<64)-1,-75,"count-overflow"),(48,0,-16,"count-zero"),(56,1,-16,"cleanup-state")]:
  ctypes.c_uint64.from_address(ref+at).value=value
  before=capture_ref(ref);r=ref_retain(ref);assert r==want and capture_ref(ref)==before,(label,r)
  ctypes.c_uint64.from_address(ref+at).value=struct.unpack_from("<Q",original,at)[0]
  log("reject-retain:"+label,r,b"",b"",before,before);control(label,r)
 for at in(16,24,32,40,48,56):
  old=ctypes.c_uint64.from_address(ref+128+at).value
  ctypes.c_uint64.from_address(ref+128+at).value=old^8
  before=capture_ref(ref);r=ref_borrow(ref,p,64)
  assert r==-71 and capture_ref(ref)==before
  log("reject-frozen-view:"+str(at),r,struct.pack("<Q",ref),ctypes.string_at(p,64),before,before)
  ctypes.c_uint64.from_address(ref+128+at).value=old
  control("frozen-view-"+str(at),r)
 assert capture_ref(ref)==original
 borrow(ref,wanted,"after-private-ref-controls")
def threaded(ref,wanted):
 before=capture_ref(ref);rows=[None]*32;errors=[];barrier=threading.Barrier(33,timeout=10)
 for unused in range(32):
  seed_before=capture_ref(ref);r=ref_retain(ref);assert r==0
  log("seed-thread-reference:"+str(unused),r,struct.pack("<Q",ref),b"",seed_before,capture_ref(ref))
 assert state(ref)[2]==33
 outputs=[ctypes.create_string_buffer(64)for unused in range(32)]
 def worker(index):
  try:
   r=ref_retain(ref);assert r==0
   rr=ref_borrow(ref,ctypes.addressof(outputs[index]),64);assert rr==64 and outputs[index].raw==wanted
   rows[index]=dict(index=index,native_tid=threading.get_native_id(),retain=r,borrow=rr,view=outputs[index].raw.hex())
   barrier.wait();barrier.wait()
   a=ref_release(ref);b=ref_release(ref);assert a==b==0
   rows[index].update(inner_release=a,own_release=b)
  except BaseException:
   errors.append(traceback.format_exc())
   try:barrier.abort()
   except BaseException:pass
 threads=[threading.Thread(target=worker,args=(j,))for j in range(32)]
 for thread in threads:thread.start()
 barrier.wait()
 assert len({r["native_tid"]for r in rows})==32 and state(ref)[2]==65
 active_tasks=set(map(int,os.listdir("/proc/self/task")));assert{r["native_tid"]for r in rows}<=active_tasks
 midpoint=capture_ref(ref);assert midpoint[4096:]==before[4096:]
 barrier.wait()
 for thread in threads:thread.join(timeout=10);assert not thread.is_alive()
 assert not errors,errors
 assert state(ref)[2]==1 and capture_ref(ref)==before
 log("32-independent-OS-threads",0,json.dumps(rows,sort_keys=True).encode(),wanted,before,capture_ref(ref))
 save("threads.json",rows);control("32-real-independent-reference-threads",0,peak_count=65,final_count=1)
def deny_exact_munmap(address):
 class F(ctypes.Structure):_fields_=[("code",ctypes.c_ushort),("jt",ctypes.c_ubyte),("jf",ctypes.c_ubyte),("k",ctypes.c_uint)]
 class Program(ctypes.Structure):_fields_=[("len",ctypes.c_ushort),("filter",ctypes.POINTER(F))]
 rows=[(0x20,0,0,0),(0x15,0,5,11),(0x20,0,0,16),(0x15,0,3,address&0xffffffff),(0x20,0,0,20),(0x15,0,1,address>>32),(0x06,0,0,0x50001),(0x06,0,0,0x7fff0000)]
 array=(F*len(rows))(*(F(*r)for r in rows));program=Program(len(rows),array)
 assert libc.prctl(38,1,0,0,0)==0
 assert libc.prctl(22,2,ctypes.byref(program),0,0)==0
 return array,program
def cleanup_failure(which):
 global live_ref,sticky
 handle=ready("sticky-"+which);ref,wanted=create_ref(handle,"sticky-"+which)
 arena=words(handle)[5];target={"arena":arena,"handle":handle,"reference":ref}[which]
 before=capture_ref(ref);native_filter=deny_exact_munmap(target)
 result=ref_release(ref);assert result==-1
 sticky=True
 after=capture_ref(ref);st=state(ref)
 assert st[2:5]==(0,2,(1<<64)-1)and st[5]==int(which!="reference")
 expected={"reference":resident(ref),"handle":resident(handle),"arena":resident(arena)}
 assert expected["reference"]["result"]==0
 if which=="arena":
  assert expected["handle"]["result"]==expected["arena"]["result"]==0
  assert words(handle)[9]==4
 elif which=="handle":
  assert expected["handle"]["result"]==0 and expected["arena"]==dict(result=-1,errno=12)
  assert words(handle)[5:7]==(0,0)and words(handle)[9]==4
 else:
  assert expected["handle"]==expected["arena"]==dict(result=-1,errno=12)
  assert struct.unpack_from("<Q",after,32)[0]==0 and after[144:160]==bytes(16)
 assert ref_retain(ref)==-16
 b,p=h["_observed_output"](43,64);assert ref_borrow(ref,p,64)==-16
 assert ref_release(ref)==-1 and capture_ref(ref)==after
 log("last-release-sticky-"+which,result,struct.pack("<4Q",ref,handle,arena,target),json.dumps(expected,sort_keys=True).encode(),before,after)
 control("real-munmap-denied-"+which,result,sticky_custody=True,all_remaining_mappings=expected)
 save("sticky-custody.json",dict(target=target,reference=ref,handle=handle,arena=arena,state=list(st[1:]),mappings=expected,error=-1,successfully_destroyed=False))
try:
 if scenario=="main":
  handle=ready("shared")
  constructor_controls(handle);ref,wanted=create_ref(handle,"shared")
  private_ref_controls(ref,wanted);borrow(ref,wanted,"initial")
  threaded(ref,wanted);borrow(ref,wanted,"after-threads");last_success(ref,"last-threaded-release")
  handle=ready("rawvalue",rawvalue=True);ref,wanted=create_ref(handle,"rawvalue")
  borrow(ref,wanted,"rawvalue-ready");last_success(ref,"rawvalue-last-release")
  child_rows=[]
  for which in("arena","handle","reference"):
   args=["/usr/bin/python3","-I","-S","-B",str(Path(__file__).resolve()),str(O/("isolated-"+which)),which]
   with(O/("isolated-"+which+".stdout")).open("xb")as so,(O/("isolated-"+which+".stderr")).open("xb")as se:
    p=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=so,stderr=se,start_new_session=True);timed=False;t=time.monotonic()
    save("isolated-"+which+".command.json",dict(argv=args,pid=p.pid,deadline_seconds=20))
    try:rc=p.wait(timeout=20)
    except subprocess.TimeoutExpired:timed=True;os.killpg(p.pid,signal.SIGKILL);rc=p.wait(timeout=3)
   row=dict(scenario=which,exit_code=rc,timed_out=timed,seconds=time.monotonic()-t,deadline_seconds=20);save("isolated-"+which+".wait.json",row)
   assert rc==0 and not timed,row
   child=json.loads((O/("isolated-"+which)/"terminal.json").read_bytes());assert child["state"]=="PASS"and child["sticky_custody_preserved"]
   child_rows.append(row)
  save("isolated-processes.json",child_rows)
 else:
  assert scenario in("arena","handle","reference");cleanup_failure(scenario)
 assert g["tasks"]()==g["before_tasks"]
 for at,b,name in g["images"]:assert ctypes.string_at(at,len(b))==b,name
 assert SOURCE.read_bytes()==raw and all(Path(p).read_bytes()==b for p,b in new_inputs.items())
 outcome=dict(state="PASS",scenario=scenario,controls=len(controls),frames=h["calls"],actual_HIA_reference=True,actual_parent_flow_commit=True,immutable_arena=True,sticky_custody_preserved=sticky,public_qualified=False,whole_runtime_qualified=False)
except BaseException:outcome.update(error=traceback.format_exc())
finally:
 if live_ref and not sticky:
  try:
   st=state(live_ref)
   if st[2:4]!=(1,0):
    outcome["cleanup_custody_retained"]=dict(reference=live_ref,state=list(st[1:]));outcome["state"]="FAIL"
   else:
    cleanup_result=ref_release(live_ref)
    if cleanup_result==0:live_ref=0
    else:outcome["cleanup_custody_retained"]=dict(reference=live_ref,error=cleanup_result);outcome["state"]="FAIL"
  except BaseException:outcome["cleanup_error"]=traceback.format_exc();outcome["state"]="FAIL"
 if q["owner_live"]:
  try:q["actual_destroy"](q["owner_live"],"failure-before-ref")
  except BaseException:outcome["owner_cleanup_error"]=traceback.format_exc();outcome["state"]="FAIL"
 if h["live"]:
  try:h["destroy_owned"](h["live"],"failure-before-ref")
  except BaseException:outcome["value_cleanup_error"]=traceback.format_exc();outcome["state"]="FAIL"
 h["log"].close();h["rawlog"].close()
 outcome.update(lossless_frame_stream=h["log"].receipt(),frames=h["calls"],seconds=time.monotonic()-started,tasks_equal=g["tasks"]()==g["before_tasks"],fds_equal=sorted(os.listdir("/proc/self/fd"))==g["before_fds"])
 if not outcome["tasks_equal"]or not outcome["fds_equal"]:outcome["state"]="FAIL"
 save("controls.json",controls);save("terminal.json",outcome);print(json.dumps(outcome),flush=True)
raise SystemExit(0 if outcome["state"]=="PASS"else 1)
