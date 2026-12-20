"""One released public two-tensor BF16 ABI qualification, no model forward."""
from pathlib import Path
import argparse,ctypes,hashlib,importlib.util,json,os,resource,signal,sys,time,traceback
EVENT="wsp4e1f-bf16-scatter-undo-qwen-two-tensor-20261220-r1"
C={k:0 for k in ("ELF_load_intents","ELF_loads_returned","native_call_intents","native_calls_returned",
"fenv_reads_started","fenv_reads_returned","runtime_handle_acquisitions","parent_guard_calls",
"full_tensor_payload_loads","full_original_tensor_postchecks","input_plan_verification_entries","NPY_parse_entries",
"assembly_entries","emission_entries","compile_wrapper_entries","reference_evaluate_entries",
"model_forwards","Actor_calls","DP_calls","optimizer_calls","production_publications",
"complete_native_edited_tensors","complete_native_restored_tensors")}
def need(v,m):
 if not v:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(x):return (json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def put(p,b):
 need(len(b)<=8<<20,"bounded evidence member")
 with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
def jsave(p,x):put(p,enc(x))
def pin(path,spec):
 p=Path(path);st=p.lstat()
 need(p.is_file() and not p.is_symlink() and st.st_nlink==1,"unique regular pinned input")
 need(st.st_size==spec["bytes"] and st.st_size<=32<<20,"pinned extent")
 b=p.read_bytes();now=p.stat()
 need(len(b)==spec["bytes"] and sha(b)==spec["sha256"],"pinned exact bytes")
 need((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)==(now.st_dev,now.st_ino,now.st_size,now.st_mtime_ns),"stable pinned identity")
 return b
def module(path,name):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec)
 sys.modules[name]=m;spec.loader.exec_module(m);return m
def static_pins(p):
 for row in p["source_files"]:pin(Path(p["source_root"])/row["path"],row)
 for row in p["host_files"].values():pin(row["path"],row)
 q={}
 for role,row in p["qualified_artifacts"].items():
  raw=pin(row["path"],row)
  if role!="kernel":q[role]=json.loads(raw)
 w,o=q["worker"],q["owner"];k=p["qualified_artifacts"]["kernel"]
 need(w["status"]=="COMPLETE_ARTIFICIAL_ABI_ONLY" and w["protocol_sha256"]==p["artificial_protocol_sha256"],"original qualification")
 need(w["counts"]["native_call_intents"]==w["counts"]["native_calls_returned"]==17 and
      len(w["functional"]["cases"])==17 and all(c["passed"] for c in w["functional"]["cases"]),"all original17 passed")
 need(o["passed"] is True and o["exit_code"]==0 and o["worker_reaped"] is True and
      o["protocol_sha256"]==p["artificial_protocol_sha256"],"original outer terminal")
 need(w["functional"]["kernel_sha256"]==k["sha256"] and w["functional"]["kernel_bytes"]==k["bytes"],"qualified ELF")
def run_blocks(p,out,support,contract):
 raw=pin(p["block_plan"]["path"],p["block_plan"]);plan=json.loads(raw);ps=sha(raw)
 need(ps==p["plan_sha256"],"plan commitment")
 bases=[];targets=[];records=[]
 for t in p["tensors"]:
  C["full_tensor_payload_loads"]+=1;bases.append(pin(t["base"]["path"],t["base"]))
  C["full_tensor_payload_loads"]+=1;targets.append(pin(t["published"]["path"],t["published"]))
  records.append(pin(t["records"]["path"],t["records"]))
 delta=pin(p["edit"]["path"],p["edit"])
 manifest=json.loads(pin(p["author_manifest"]["path"],p["author_manifest"]))
 need(sys.getprofile() is None,"no inherited observer")
 def watch(frame,event,arg):
  if event=="call" and frame.f_code.co_filename==str(Path(p["source_root"])/"qwen_bf16_block_contract.py"):
   key={"inspect_pairs":"input_plan_verification_entries","npy":"NPY_parse_entries"}.get(frame.f_code.co_name)
   if key:
    C[key]+=1;need(C[key]<=(1 if key=="input_plan_verification_entries" else 4),"input verification count")
 sys.setprofile(watch)
 try:rp,rr=contract.inspect_pairs(bases,targets,delta,manifest)
 finally:sys.setprofile(None)
 need(contract.canonical(rp)==raw and rr==records,"original NPZ/full-tensor/frozen-plan relation")
 need(plan["total_records"]==130188 and plan["total_noop_records"]==0 and
      plan["forward_native_calls"]==plan["undo_native_calls"]==224,"frozen input counts")
 jsave(out/"HOST_INPUT_VERIFICATION.json",{"plan_sha256":ps,"NPZ_records":130188,"noop_records":0,
       "records_filtered":0,"grid_unchanged_cells_not_in_NPZ":884,"header_commitments_checked_by_host":True,
       "native_full_tensor_SHA_check":False,"counts":dict(C)})
 k=p["qualified_artifacts"]["kernel"];pin(k["path"],k)
 C["ELF_load_intents"]+=1;support.log(out,{"phase":"ELF_load_intent","kernel":k,"counts":dict(C)})
 lib=ctypes.CDLL(k["path"],mode=os.RTLD_NOW|os.RTLD_LOCAL);C["ELF_loads_returned"]+=1
 fn=getattr(lib,"hia_bf16_scatter_undo_v1")
 fn.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t];fn.restype=ctypes.c_uint64
 C["runtime_handle_acquisitions"]+=1
 libm=ctypes.CDLL(p["host_files"]["libm"]["path"],mode=os.RTLD_NOW|os.RTLD_LOCAL)
 get_env=libm.fegetenv;get_env.argtypes=[ctypes.c_void_p];get_env.restype=ctypes.c_int
 def environment():
  a=(ctypes.c_ubyte*p["fenv_bytes"])();C["fenv_reads_started"]+=1
  need(get_env(ctypes.byref(a))==0,"fenv read");C["fenv_reads_returned"]+=1;return bytes(a)
 def call(name,packet,expected):
  put(out/(name+".packet.bin"),packet)
  inp,output=support.Guarded(packet),support.Guarded(bytes([0xa5])*len(expected))
  C["native_call_intents"]+=1;need(C["native_call_intents"]<=448,"fixed native cap")
  support.log(out,{"phase":"native_intent","call":name,"input_sha256":sha(packet),"output_bytes":len(expected),"counts":dict(C)})
  before=environment();status=fn(inp.pointer,inp.n,output.pointer,output.n);C["native_calls_returned"]+=1
  after=environment();actual=output.bytes();put(out/(name+".actual.bin"),actual)
  row={"call":name,"packed_status":status,"ABI_status":status>>32,"core_status":status&0xffffffff,
       "input_unchanged":inp.bytes()==packet,"input_guard_intact":inp.valid(),"output_guard_intact":output.valid(),
       "output_exact":actual==expected,"fenv_unchanged":before==after,
       "actual_sha256":sha(actual),"expected_sha256":sha(expected),"counts":dict(C)}
  row["passed"]=status==0 and all(row[k] for k in ("input_unchanged","input_guard_intact","output_guard_intact","output_exact","fenv_unchanged"))
  jsave(out/(name+".RESULT.json"),row)
  support.log(out,{"phase":"native_return","call":name,"passed":row["passed"],"counts":dict(C)})
  need(row["passed"],"first failed native call stops; preserve partial evidence");return actual
 results=[]
 for i,t in enumerate(plan["tensors"]):
  edited=bytearray(bases[i]);saved={}
  for row in t["dirty_blocks"]:
   start,n=row["tensor_word_start"],row["words"];block=bases[i][2*start:2*(start+n)]
   local=contract.block_records(records[i],row)
   packet=contract.make_packet(block,local,row,t,ps,0)
   need(packet[64:96].hex()==t["base_sha256"] and packet[96:128].hex()==ps,"host header commitments")
   expected=targets[i][2*start:2*(start+n)]+contract.swap_records(local)
   actual=call(f"t{i}.b{row['block']:03d}.forward",packet,expected)
   edited[2*start:2*(start+n)]=actual[:2*n];saved[row["block"]]=(actual,local)
  put(out/f"tensor{i}.native_edited.bf16",bytes(edited))
  need(bytes(edited)==targets[i] and sha(edited)==t["published_sha256"],"complete native tensor equals published bytes")
  C["complete_native_edited_tensors"]+=1;restored=bytearray(edited)
  for row in reversed(t["dirty_blocks"]):
   start,n=row["tensor_word_start"],row["words"];previous,original_records=saved[row["block"]]
   native_block,native_inverse=previous[:2*n],previous[2*n:]
   need(restored[2*start:2*(start+n)]==native_block,"actual current inverse input")
   packet=contract.make_packet(native_block,native_inverse,row,t,ps,1)
   actual=call(f"t{i}.b{row['block']:03d}.undo",packet,bases[i][2*start:2*(start+n)]+original_records)
   restored[2*start:2*(start+n)]=actual[:2*n]
  put(out/f"tensor{i}.native_restored.bf16",bytes(restored))
  need(bytes(restored)==bases[i] and sha(restored)==t["base_sha256"],"complete native inverse restores original bytes")
  C["complete_native_restored_tensors"]+=1
  results.append({"name":t["name"],"bytes":len(bases[i]),"base_sha256":sha(bases[i]),
    "published_sha256":sha(targets[i]),"native_edited_sha256":sha(edited),"native_restored_sha256":sha(restored),
    "dirty_blocks":len(t["dirty_blocks"]),"records":t["records"],"native_inverse_records_used":True,
    "complete_edited_byte_equality":True,"complete_restore_byte_equality":True})
 need(C["native_call_intents"]==C["native_calls_returned"]==448 and
      C["fenv_reads_started"]==C["fenv_reads_returned"]==896 and
      C["complete_native_edited_tensors"]==C["complete_native_restored_tensors"]==2,"exact completion counts")
 for t in p["tensors"]:
  for role in ("base","published"):C["full_original_tensor_postchecks"]+=1;pin(t[role]["path"],t[role])
 static_pins(p)
 need(not any(n.split(".")[0] in {"numpy","scipy","torch","jax","tensorflow","hepta"} for n in sys.modules),"no framework/compiler imports")
 return {"tensor_results":results,"kernel_sha256":k["sha256"],"complete_tensor_byte_qualification":True,
         "whole_checkpoint_verified":False,"full_model_atomic_transaction_qualified":False,
         "MCP_route_installed":False,"header_commitments_verified_by_host":True,
         "quality_admission":False,"production_eligible":False}
def main(protocol,expected,release,parent):
 b=Path(protocol).read_bytes();need(sha(b)==expected,"frozen protocol");p=json.loads(b);r=json.loads(Path(release).read_bytes())
 need(p["event_key"]==EVENT and p["status"]=="FROZEN_REQUIRES_SEPARATE_RELEASE" and
      r["approved"] is True and r["event_key"]==EVENT and r["protocol_sha256"]==expected,"specific separate release")
 need(str(Path(__file__).resolve().parent)==p["source_root"],"fixed source location");static_pins(p)
 out=Path(p["output_root"]);out.mkdir(mode=0o700,exist_ok=False)
 wall,cpu=time.monotonic(),time.process_time()
 jsave(out/"RUN_STARTED.json",{"event_key":EVENT,"protocol_sha256":expected,"counts":dict(C)})
 result={"schema":"hepta.bf16.qwen-two-tensor-native-qualification.v1","event_key":EVENT,
         "protocol_sha256":expected,"status":"INCOMPLETE","automatic_retry":False,"actual_model_forward":False}
 try:
  support=module(Path(p["source_root"])/"qualify_bf16_scatter_once.py","retained_bf16_support");support.COUNTS=C
  support.owned_setup(p,parent)
  contract=module(Path(p["source_root"])/"qwen_bf16_block_contract.py","qwen_bf16_contract")
  result["functional"]=run_blocks(p,out,support,contract);result["status"]="COMPLETE_TWO_TENSOR_BYTE_ONLY"
 except BaseException as e:
  result["status"]="FAILED_PRESERVED_NO_RETRY";result["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
 finally:
  sys.setprofile(None);signal.alarm(0);ru=resource.getrusage(resource.RUSAGE_SELF)
  result.update(counts=dict(C),worker_wall_before_receipt=time.monotonic()-wall,
    worker_CPU_before_receipt=time.process_time()-cpu,max_RSS_bytes=ru.ru_maxrss*1024)
  jsave(out/"RESULT.json",result)
 print(json.dumps({"status":result["status"],"counts":C}),flush=True)
 return 0 if result["status"]=="COMPLETE_TWO_TENSOR_BYTE_ONLY" else 2
if __name__=="__main__":
 a=argparse.ArgumentParser()
 for k in ("protocol","expected","release"):a.add_argument("--"+k,required=True)
 a.add_argument("--parent",type=int,required=True);v=a.parse_args()
 sys.exit(main(v.protocol,v.expected,v.release,v.parent))



