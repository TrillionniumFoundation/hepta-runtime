"""One frozen 32-case native dual-coordinate block gate; synthetic data only."""
from pathlib import Path
import ctypes, datetime, hashlib, json, mmap, os, platform, resource, stat, struct, sys, time, traceback
START=time.monotonic()
ROOT=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
# Retained I/O helpers are checked before they are imported.
IO_SHA="5d0fa5342ee20e04feefdc7343128314e0524554b299a6e5aa91dee9b0881d98"
if hashlib.sha256((ROOT/"io_support.py").read_bytes()).hexdigest()!=IO_SHA:
 raise RuntimeError("retained I/O helper identity before import")
sys.path.insert(0,str(ROOT))
from io_support import PREFIX, SUFFIX, canonical, need, parse, pin_read, sha, stable_read, write_new
KEY="wsp601614-dual-coordinate-block-functional-20261220-v1"
TARGET="hia_dual_coordinate_block_v1"
SCALAR="b49_reciprocal_one_two_rne"
PUBLIC_EXPORTS=tuple(sorted((TARGET,SCALAR)))
EXPORT_BOUND=1<<20
HOSTILE_MXCSR=0xffe5
OUT=None
PROTOCOL=None
ENTRY_COUNTS={}
ENTRY_CAPS={}
ENTRY_KEYS={}
WRITTEN_BYTES=0
OUTPUT_LIMIT=8<<20
FINAL_RESERVE=262144
COUNTERS={
 "top_level_emit_calls":0,"target_ELF_load_intents":0,"target_ELF_loads_returned":0,
 "target_call_intents":0,"target_calls_returned":0,
 "normal_block_returns":0,"structural_refusal_returns":0,"numerical_refusal_returns":0,
 "pre_store_refusal_returns":0,"scalar_helper_external_calls":0,
 "fegetenv_call_intents":0,"fegetenv_calls_returned":0,
 "fesetenv_call_intents":0,"fesetenv_calls_returned":0,"hostile_MXCSR_installations":0,
 "mprotect_readonly_intents":0,"mprotect_readonly_returned":0,"anonymous_mappings":0,
 "process_global_handle_acquisitions":0,"source_generations":0,"old_functional_gates_repeated":0,
 "real_matrix_solver_model_body_head_argmax_DP_training_calls":0,
 "new_model_candidates":0,"MCP_calls":0,"owner_publications":0,
 "synthetic_row_attempts":0,"synthetic_row_commits":0,"fixture_build_intents":0,
 "reference_intents":0,"reference_returns":0,
}
def reserve(raw,terminal=False):
 global WRITTEN_BYTES
 limit=OUTPUT_LIMIT if terminal else OUTPUT_LIMIT-FINAL_RESERVE
 need(type(raw) is bytes and len(raw)<=((131072) if terminal else (2<<20)),"bounded output object")
 need(WRITTEN_BYTES+len(raw)<=limit,"tracked output budget with terminal reserve")
 WRITTEN_BYTES+=len(raw)
def save(name,value):
 raw=canonical(value)+b"\n";reserve(raw,name=="RESULT.json");write_new(OUT/name,raw)
 return {"path":name,"bytes":len(raw),"sha256":sha(raw)}
def save_bytes(name,raw):
 reserve(raw);write_new(OUT/name,raw);return {"path":name,"bytes":len(raw),"sha256":sha(raw)}
def log(value):
 raw=canonical(value)+b"\n";reserve(raw)
 with (OUT/"ATTEMPTS.jsonl").open("ab") as f:
  f.write(raw);f.flush();os.fsync(f.fileno())
 persistent_phases={"before_fixture_and_reference","before_unique_assembly",
                    "before_unique_compile_wrapper","before_unique_ELF_load",
                    "before_target_call","after_target_call"}
 if value.get("phase") in persistent_phases:
  need(PROTOCOL is not None,"protocol before persistent intent")
  durable=Path(PROTOCOL["durable_claim_root"])
  need(durable==ROOT.parent/"dual_block_execution_claim_v1","one persistent claim location")
  reserve(raw)
  fd=os.open(durable/"WORKER_INTENTS_AND_RETURNS.jsonl",
             os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_NOFOLLOW,0o600)
  try:
   st=os.fstat(fd)
   need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size+len(raw)<=524288,
        "bounded single-link persistent event stream")
   remaining=memoryview(raw)
   while remaining:
    n=os.write(fd,remaining);need(n>0,"persistent append");remaining=remaining[n:]
   os.fsync(fd)
  finally:os.close(fd)
  directory_fd=os.open(durable,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
  try:os.fsync(directory_fd)
  finally:os.close(directory_fd)
def bound_read(item,maximum=131072):
 raw=stable_read(item["path"],maximum)
 need((len(raw),sha(raw))==(item["bytes"],item["sha256"]),"bound file "+item["path"])
 return raw
def check_closure(p):
 for item in p["driver_files"]:pin_read(ROOT,item)
 source,compiler=Path(p["source_root"]),Path(p["compiler_root"])
 for item in p["source_files"]:pin_read(source,item)
 for item in p["compiler_files"]:pin_read(compiler,item)
 for item in p["bound_files"]:bound_read(item)
 source_protocol=parse(bound_read(p["source_only_protocol"]))
 need(source_protocol["schema"]=="hepta.dual-block.source-only.v1","original source-only schema")
 original={i["path"].removeprefix("source/"):(i["bytes"],i["sha256"])
           for i in source_protocol["all_files"] if i["path"].startswith("source/")}
 need(original=={i["path"]:(i["bytes"],i["sha256"]) for i in p["source_files"]},
      "same complete source-only source directory")
 need(source_protocol["retained_implementation_sha256"]==p["compiler_implementation_sha256"],
      "same retained compiler implementation")
 allow={str(source/i["path"]):i for i in p["source_files"]}
 allow.update({str(compiler/i["path"]):i for i in p["compiler_files"]})
 modules={Path(i["path"]).stem for i in p["source_files"] if i["path"].endswith(".py")}
 imported=[]
 for name,module in sorted(sys.modules.items()):
  need(not(name in {"numpy","scipy","torch","jax","tensorflow"} or
           name.startswith(("numpy.","scipy.","torch.","jax.","tensorflow."))),
       "no model/optimizer framework import")
  if not(name=="hepta" or name.startswith("hepta.") or name in modules):continue
  path=str(Path(module.__file__).resolve());need(path in allow,"closed implementation "+name)
  item=allow[path];raw=stable_read(path,item["bytes"])
  need((len(raw),sha(raw))==(item["bytes"],item["sha256"]),"loaded source identity "+name)
  imported.append({"module":name,"path":path,"sha256":sha(raw)})
 return imported
def host_check(p):
 need(platform.system()=="Linux" and platform.machine()=="x86_64","Linux x86_64")
 need(sys.byteorder=="little" and ctypes.sizeof(ctypes.c_void_p)==ctypes.sizeof(ctypes.c_size_t)==ctypes.sizeof(ctypes.c_long)==8,
      "little-endian LP64")
 need(sys.flags.isolated==sys.flags.no_site==1,"isolated no-site interpreter")
 need(os.sched_getaffinity(0)=={p["cpu"]},"one frozen CPU")
 need(os.getpriority(os.PRIO_PROCESS,0)==p["nice"]==15,"nice15")
 need(resource.getrlimit(resource.RLIMIT_CPU)==(30,30),"per-process CPU30")
 need(resource.getrlimit(resource.RLIMIT_AS)==(512<<20,512<<20),"per-process AS512MiB")
 need(resource.getrlimit(resource.RLIMIT_FSIZE)==(8<<20,8<<20),"per-file FSIZE8MiB")
 need(resource.getrlimit(resource.RLIMIT_CORE)==(0,0),"no core output")
 need(not any(k.startswith("HEPTA_HIA_") for k in os.environ),"no compiler override")
 need(str(Path(sys.executable).resolve())==p["host_files"]["python"]["path"],"actual Python")
 need(str(ROOT)==p["preparation_root"] and p["execution_key"]==KEY,"same key/preparation")
 need(str(OUT)==str(Path(p["execution_root"])/"worker"),"same output root")
 need(len(p["source_files"])==16 and len(p["compiler_files"])==52,"16 source and52 compiler files")
 for name,item in p["host_files"].items():bound_read(item,32<<20)
 return check_closure(p)
def install_entry_observer(p):
 need(sys.getprofile() is None,"no inherited profiler")
 s,c=Path(p["source_root"]),Path(p["compiler_root"])
 specs=[
  (s/"functional_cases.py","build_case","fixture.build_case",32),
  (s/"dual_reference.py","reference","reference.block",32),
  (s/"dual_codec.py","preflight","reference.preflight",32),
  (s/"dual_reference.py","positive_reciprocal","reference.reciprocal",524),
  (s/"fp_word_oracle.py","mul","reference.IEEE_mul",228477),
  (s/"fp_word_oracle.py","add","reference.IEEE_add",229001),
  (s/"fp_word_oracle.py","widen","forbidden.F32_widen",0),
  (s/"fp_word_oracle.py","head_row48","forbidden.head_row",0),
  (s/"emit_source_once.py","main","forbidden.new_source_emission",0),
  (c/"hepta/hia_agent_assembly.py","assemble_program","compiler.assembly",1),
  (c/"hepta/hia_program_native.py","emit_program_machine","compiler.emit_total",2),
  (c/"hepta/hia_program_native.py","compile_program_machine","compiler.compile_wrapper",1),
 ]
 for path,function,label,cap in specs:
  key=(str(path),function)
  need(key not in ENTRY_KEYS and label not in ENTRY_COUNTS,"unique function observer")
  ENTRY_KEYS[key]=label;ENTRY_COUNTS[label]=0;ENTRY_CAPS[label]=cap
 need(ENTRY_CAPS==p["source_entry_caps"],"frozen function-entry caps")
 def observe(frame,event,_arg):
  if event!="call":return
  label=ENTRY_KEYS.get((frame.f_code.co_filename,frame.f_code.co_name))
  if label is not None:
   ENTRY_COUNTS[label]+=1
   if ENTRY_COUNTS[label]>ENTRY_CAPS[label]:raise RuntimeError("function-entry cap: "+label)
 sys.setprofile(observe)
 return observe
class HostFunctions:
 def __init__(self):
  COUNTERS["process_global_handle_acquisitions"]+=1
  self.handle=ctypes.CDLL(None)
  self.get_fn=self.handle.fegetenv;self.set_fn=self.handle.fesetenv
  for fn in (self.get_fn,self.set_fn):fn.argtypes=[ctypes.c_void_p];fn.restype=ctypes.c_int
  self.protect_fn=self.handle.mprotect
  self.protect_fn.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];self.protect_fn.restype=ctypes.c_int
 def get(self):
  need(COUNTERS["fegetenv_call_intents"]<97,"97 fenv reads")
  a=(ctypes.c_ubyte*32)();COUNTERS["fegetenv_call_intents"]+=1
  rc=self.get_fn(ctypes.addressof(a));COUNTERS["fegetenv_calls_returned"]+=1
  need(rc==0,"fegetenv succeeded");raw=bytes(a)
  return raw,struct.unpack_from("<I",raw,28)[0]
 def set(self,raw):
  need(len(raw)==32 and COUNTERS["fesetenv_call_intents"]<33,"33 fenv installations/restorations")
  a=(ctypes.c_ubyte*32).from_buffer_copy(raw);COUNTERS["fesetenv_call_intents"]+=1
  rc=self.set_fn(ctypes.addressof(a));COUNTERS["fesetenv_calls_returned"]+=1
  need(rc==0,"fesetenv succeeded")
 def readonly(self,pointer,extent):
  need(COUNTERS["mprotect_readonly_intents"]<64,"64 readonly input mappings")
  COUNTERS["mprotect_readonly_intents"]+=1
  rc=self.protect_fn(pointer,extent,mmap.PROT_READ)
  COUNTERS["mprotect_readonly_returned"]+=1
  need(rc==0,"mprotect input PROT_READ succeeded")

class MappedGuarded:
 def __init__(self,payload,host,readonly):
  self.size=len(payload);self.before=PREFIX+payload+SUFFIX
  pagesize=os.sysconf("SC_PAGE_SIZE");self.extent=((len(self.before)+pagesize-1)//pagesize)*pagesize
  need(COUNTERS["anonymous_mappings"]<96,"96 fixed input/output mappings")
  self.mapping=mmap.mmap(-1,self.extent,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,prot=mmap.PROT_READ|mmap.PROT_WRITE)
  COUNTERS["anonymous_mappings"]+=1
  self.mapping[:len(self.before)]=self.before
  self.array=(ctypes.c_ubyte*self.extent).from_buffer(self.mapping)
  self.base=ctypes.addressof(self.array);self.pointer=self.base+len(PREFIX)
  if readonly:host.readonly(self.base,self.extent)
 def all(self):return bytes(self.array[:len(self.before)])
 def data(self):return self.all()[len(PREFIX):len(PREFIX)+self.size]
 def canaries(self):
  raw=self.all();return raw[:len(PREFIX)]==PREFIX and raw[-len(SUFFIX):]==SUFFIX
 def close(self):
  self.array=None;self.mapping.close()

def prepare_case(p,ordinal,name,previous_outputs):
 from functional_cases import build_case,EXPECTED_RETURN
 from dual_reference import reference
 need(COUNTERS["fixture_build_intents"]<32,"32 fixed fixture construction intents")
 log({"phase":"before_fixture_and_reference","ordinal":ordinal,"name":name,
      "fixture_intent_next":COUNTERS["fixture_build_intents"]+1,
      "reference_intent_next":COUNTERS["reference_intents"]+1,
      "previous_actual_output_sha256":None if ordinal not in {1,2,3} else
          sha(previous_outputs[p["case_names"][ordinal-1]])})
 COUNTERS["fixture_build_intents"]+=1
 raw_case=build_case(name,previous_outputs)
 need(set(raw_case)=={"input","expected_header","output_bytes","synthetic_warm_state"},"closed fixture fields")
 need(0<raw_case["output_bytes"]<=EXPORT_BOUND,"bounded output extent")
 item={"ordinal":ordinal,"name":name,"entry":TARGET,"output_bytes":raw_case["output_bytes"],
       "expected_return":EXPECTED_RETURN[name],"hostile_MXCSR":name=="p06_subnormal_terms",
       "synthetic_warm_state":raw_case["synthetic_warm_state"],"inputs":[]}
 need(item["expected_return"]==p["expected_core_returns"][name],"frozen semantic outcome class")
 for label,raw in (("wire",raw_case["input"]),("trusted_header",raw_case["expected_header"])):
  need(type(raw) is bytes and 0<len(raw)<=EXPORT_BOUND,"bounded immutable synthetic fixture")
  item["inputs"].append({"label":label,**save_bytes("fixtures/%02d.%s"%(ordinal,label),raw)})
 need(COUNTERS["reference_intents"]<32,"32 independent block references")
 COUNTERS["reference_intents"]+=1
 status,expected=reference(raw_case["input"],raw_case["expected_header"],raw_case["output_bytes"])
 COUNTERS["reference_returns"]+=1
 need(status==item["expected_return"] and len(expected)==item["output_bytes"],
      "independent reference matches fixed outcome/extent")
 item["expected_output"]=save_bytes("fixtures/%02d.expected_output"%ordinal,expected)
 item["pre_store_refusal"]=item["expected_return"] in {1,2,3,4,5,6}
 log({"phase":"case_reference_complete_before_target","case":item,
      "counters":dict(COUNTERS),"entries":dict(ENTRY_COUNTS)})
 return item

def run_case(function,host,case):
 inputs=[pin_read(OUT,i,EXPORT_BOUND) for i in case["inputs"]]
 guarded=[MappedGuarded(v,host,True) for v in inputs]
 output=MappedGuarded(b"\xa5"*case["output_bytes"],host,False)
 report=None
 try:
  ranges=[(g.base,g.base+g.extent) for g in guarded+[output]]
  need(all(a1<=b0 or b1<=a0 for i,(a0,a1) in enumerate(ranges) for b0,b1 in ranges[i+1:]),
       "separate real mmap ranges")
  need(COUNTERS["target_call_intents"]<32,"32 frozen target calls")
  argv=[]
  for g in guarded:argv.extend((g.pointer,g.size))
  argv.extend((output.pointer,output.size))
  log({"phase":"before_target_call","ordinal":case["ordinal"],"name":case["name"],"entry":TARGET,
       "inputs":case["inputs"],"expected_full_u64_return":case["expected_return"],
       "next_target_intent_number":COUNTERS["target_call_intents"]+1,
       "scope":"persistent intent only; absent return is possibly called and must not be retried",
       "counters":dict(COUNTERS),"entries":dict(ENTRY_COUNTS)})
  start=time.monotonic()
  original_raw,original_mxcsr=host.get()
  before_raw,before_mxcsr=original_raw,original_mxcsr
  status=None;after_raw=None;after_mxcsr=None
  try:
   if case["hostile_MXCSR"]:
    patched=bytearray(original_raw);struct.pack_into("<I",patched,28,HOSTILE_MXCSR)
    host.set(bytes(patched));COUNTERS["hostile_MXCSR_installations"]+=1
    before_raw,before_mxcsr=host.get()
    need(before_mxcsr==HOSTILE_MXCSR,"actual RZ/DAZ/FTZ fixture environment")
   COUNTERS["target_call_intents"]+=1
   status=int(function(*argv));COUNTERS["target_calls_returned"]+=1
   after_raw,after_mxcsr=host.get()
  finally:
   host.set(original_raw)
   restored_raw,restored_mxcsr=host.get()
  raw=output.data();readonly=all(g.all()==g.before for g in guarded)
  canaries=output.canaries() and all(g.canaries() for g in guarded)
  expected=pin_read(OUT,case["expected_output"],EXPORT_BOUND)
  equal=(raw==expected)
  pre_store_unchanged=(output.all()==output.before) if case["pre_store_refusal"] else None
  report={"ordinal":case["ordinal"],"name":case["name"],"entry":TARGET,
   "full_u64_return":status,"ABI_status_high32":status>>32,"Core_status_low32":status&0xffffffff,
   "expected_full_u64_return":case["expected_return"],
   "inputs_physically_readonly":True,"readonly_inputs_unchanged":readonly,"canaries_unchanged":canaries,
   "original_mxcsr":original_mxcsr,"mxcsr_before_target":before_mxcsr,"mxcsr_after_target":after_mxcsr,
   "mxcsr_restored":restored_mxcsr,"hostile_MXCSR_case":case["hostile_MXCSR"],
   "mxcsr_preserved_and_original_restored":before_mxcsr==after_mxcsr and original_mxcsr==restored_mxcsr,
   "fenv_original_hex":original_raw.hex(),"fenv_before_hex":before_raw.hex(),
   "fenv_after_hex":after_raw.hex(),"fenv_restored_hex":restored_raw.hex(),
   "fenv_claim_scope":"MXCSR equality; full32B snapshots retained without whole-fenv equality claim",
   "wall_seconds":time.monotonic()-start,
   "output":save_bytes("native_outputs/%02d.bin"%case["ordinal"],raw),
   "input_readback_sha256":[sha(g.data()) for g in guarded],
   "complete_output_equal":equal,"pre_store_refusal_output_unchanged":pre_store_unchanged,
   "synthetic_warm_state":case["synthetic_warm_state"]}
  report["passed"]=bool(status==case["expected_return"] and status>>32==0 and readonly and canaries
                       and equal and (pre_store_unchanged is not False)
                       and report["mxcsr_preserved_and_original_restored"])
  if report["passed"]:
   counter={0:"normal_block_returns",10:"structural_refusal_returns",11:"numerical_refusal_returns"}.get(
             case["expected_return"],"pre_store_refusal_returns")
   COUNTERS[counter]+=1
   if not case["pre_store_refusal"]:
    from dual_codec import parse_output
    decoded=parse_output(raw);h=decoded["header"]
    COUNTERS["synthetic_row_attempts"]+=h["attempted_in_call"]
    COUNTERS["synthetic_row_commits"]+=h["completed_in_call"]
    report["state_summary"]={k:h[k] for k in
      ("status","failure_stage","completed_in_call","attempted_in_call","next_first_row","next_sweep","failure_global_row")}
    report["complete_x_words"]=len(decoded["x"]);report["complete_lambda_words"]=len(decoded["lambda"])
    if case["name"]=="p09_dot_overflow_after_prefix":
     need(h["failure_stage"]==2 and h["completed_in_call"]==1,"dot refusal preserves committed prefix")
    if case["name"]=="p10_lambda_overflow_warm":
     need(h["failure_stage"]==5 and h["completed_in_call"]==0,"lambda refusal leaves state unchanged")
    if case["name"]=="p14_x_overflow_after_staging":
     need(h["failure_stage"]==7 and h["completed_in_call"]==0,"staged x refusal leaves committed state unchanged")
  log({"phase":"after_target_call","result":report,"counters":dict(COUNTERS)})
  return report,raw
 except BaseException as error:
  snapshot=save_bytes("native_outputs/%02d.exception_snapshot"%case["ordinal"],output.data())
  log({"phase":"call_exception_snapshot","ordinal":case["ordinal"],"error":repr(error),
       "snapshot":snapshot,"counters":dict(COUNTERS),"already_constructed_report":report})
  raise
 finally:
  for g in guarded+[output]:g.close()

def main(p,protocol_raw):
 global WRITTEN_BYTES
 before=host_check(p)
 durable=Path(p["durable_claim_root"])
 claim=parse(stable_read(durable/"CLAIM.json",16384))
 need(claim["execution_key"]==KEY and claim["expected_protocol_sha256"]==sha(protocol_raw),
      "parent persistent claim before any compiler/reference/target")
 sys.path.insert(0,p["source_root"])
 from dual_layout import TARGET as SOURCE_TARGET,EXPECTED_EXPORTS,MAX_ROWS,MAX_BLOCK_ROWS,MAX_SWEEPS
 from functional_cases import CASE_ORDER,EXPECTED_RETURN
 need(SOURCE_TARGET==TARGET and tuple(sorted(EXPECTED_EXPORTS))==PUBLIC_EXPORTS,"exact source ABI/exports")
 need((MAX_ROWS,MAX_BLOCK_ROWS,MAX_SWEEPS)==(36364,512,16),"fixed finite schedule limits")
 need(list(CASE_ORDER)==p["case_names"] and EXPECTED_RETURN==p["expected_core_returns"],
      "frozen 32-case order and outcome map")
 sys.path.insert(0,p["compiler_root"])
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 imports_before=check_closure(p)
 observer=install_entry_observer(p);need(sys.getprofile() is observer,"non-replacing entry observer")
 source=pin_read(Path(p["source_root"]),p["generated_source"],65536)
 need(source.startswith(b"hia-asm.v1 hepta.hia.program.fp64_words_research.v1 dual_coordinate_block_v1\n"),
      "actual retained research schema")
 need(p["all_ELF_public_exports"]==list(PUBLIC_EXPORTS),"two actual public symbols")
 log({"phase":"before_unique_assembly","source_sha256":sha(source),"entries":dict(ENTRY_COUNTS)})
 program=assemble_program(source)
 COUNTERS["top_level_emit_calls"]+=1
 machine=emit_program_machine(program,foreign_buffer_exports=((TARGET,EXPORT_BOUND),))
 need(tuple(sorted(machine.exports))==PUBLIC_EXPORTS,"one target wrapper plus retained scalar export")
 need(machine.implementation_sha256==p["compiler_implementation_sha256"],"unchanged compiler")
 emission=save("EMISSION_RECEIPT.json",{"exports":list(machine.exports),"target_entry":TARGET,
  "uninvoked_scalar_export":SCALAR,"implementation_sha256":machine.implementation_sha256,
  "source_sha256":sha(source),"source_function_entries":dict(ENTRY_COUNTS)})
 library=OUT/"dual_coordinate_block.so";commands=[]
 try:
  log({"phase":"before_unique_compile_wrapper","entries":dict(ENTRY_COUNTS)})
  build=compile_program_machine(machine,program=program,output=library,
    linker=p["host_files"]["linker"]["path"],timeout_seconds=20,command_log=commands,parent_death_guard=True)
  build_pin=save("BUILD_RECEIPT.json",build)
 finally:save("COMMAND_LOG.json",commands)
 need(ENTRY_COUNTS["compiler.assembly"]==1 and ENTRY_COUNTS["compiler.emit_total"]==2
      and ENTRY_COUNTS["compiler.compile_wrapper"]==1,"one assembly/two actual emits/one wrapper")
 need(build["implementation_sha256"]==p["compiler_implementation_sha256"],"actual build implementation")
 need(len(commands)==2 and commands[0]["argv"][-1]=="--version" and "-shared" in commands[1]["argv"],
      "one linker identity query and one actual link")
 need(all(x["returncode"]==0 and x["status"]=="completed" for x in commands),"linker actual terminal receipts")
 need(tuple(sorted(build["exports"]))==PUBLIC_EXPORTS,"complete actual ELF export set")
 need(set(build["binary_inventory"]["unresolved_imports"])<={"abort","memset","memcpy"},
      "retained byte imports only, no host division or optimization callback")
 check_closure(p)
 elf=stable_read(library,2<<20);kernel_sha=sha(elf);reserve(elf)
 profile=save("DUAL_BLOCK_RESEARCH_PROFILE.json",{
  "schema":"hepta.weight.hia-dual-block-profile.research.v1","kernel_sha256":kernel_sha,"source_sha256":sha(source),
  "compiler_implementation_sha256":p["compiler_implementation_sha256"],"protocol_sha256":sha(protocol_raw),
  "target_entrypoint":TARGET,"actual_public_exports":list(PUBLIC_EXPORTS),"helper_export_invocations":0,
  "physical_target_return":"u64: upper32 borrowed ABI; lower32 Core u32",
  "ratio_expression":"RN64(residual * RN64(1/computed_sequential_q))",
  "fixed_domain":"49/147-dimensional normalized F64 projected rows; no automatic exact original-problem equivalence",
  "borrowed_buffer_cap":EXPORT_BOUND,"maximum_block_rows":512,"maximum_total_rows":36364,"maximum_sweeps":16,
  "exact_monotonicity_claim_for_float_updates":False,"feasibility_optimality_or_NDU_admission":False,
  "actual_checkpoint_qualification":False,"production_eligible":False})
 log({"phase":"before_unique_ELF_load","kernel_sha256":kernel_sha,"counters":dict(COUNTERS)})
 COUNTERS["target_ELF_load_intents"]+=1
 handle=ctypes.CDLL(str(library),mode=os.RTLD_NOW|os.RTLD_LOCAL)
 COUNTERS["target_ELF_loads_returned"]+=1
 function=getattr(handle,TARGET)
 function.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3
 function.restype=ctypes.c_uint64
 host=HostFunctions()
 (OUT/"fixtures").mkdir(mode=0o700);(OUT/"native_outputs").mkdir(mode=0o700)
 reports=[];fixtures=[];previous_outputs={}
 try:
  for ordinal,name in enumerate(CASE_ORDER):
   case=prepare_case(p,ordinal,name,previous_outputs);fixtures.append(case)
   report,actual=run_case(function,host,case);reports.append(report)
   need(report["passed"],"native mismatch; stop without retry: "+name)
   # Only the fully verified actual output, never an independently generated
   # reference or a recomputed state, may become the next chain fixture.
   previous_outputs[name]=actual
 finally:
  calls=save("CALL_RESULTS.json",reports)
  fixture_manifest=save("FIXTURE_MANIFEST.json",{"cases":fixtures,
    "scope":"fixed synthetic cases; p02..p04 consume fully compared actual predecessor outputs",
    "reference_function_entries":dict(ENTRY_COUNTS)})
 need(COUNTERS["target_call_intents"]==COUNTERS["target_calls_returned"]==32,"32 actual native returns")
 need(COUNTERS["fixture_build_intents"]==COUNTERS["reference_intents"]==COUNTERS["reference_returns"]==32,
      "32 fixtures/independent references once each")
 need(COUNTERS["normal_block_returns"]==10 and COUNTERS["structural_refusal_returns"]==1
      and COUNTERS["numerical_refusal_returns"]==3 and COUNTERS["pre_store_refusal_returns"]==18,
      "10 completed,1 contradiction,3 numerical,18 pre-store refusals")
 need(COUNTERS["synthetic_row_attempts"]==527 and COUNTERS["synthetic_row_commits"]==523,
      "fixed actual logical row counts")
 need(COUNTERS["fegetenv_call_intents"]==COUNTERS["fegetenv_calls_returned"]==97,"97 actual fenv reads")
 need(COUNTERS["fesetenv_call_intents"]==COUNTERS["fesetenv_calls_returned"]==33,"33 actual fenv sets")
 need(COUNTERS["mprotect_readonly_intents"]==COUNTERS["mprotect_readonly_returned"]==64,"64 actual readonly mappings")
 need(COUNTERS["anonymous_mappings"]==96 and COUNTERS["hostile_MXCSR_installations"]==1,
      "96 mappings/one hostile initial environment")
 need(COUNTERS["scalar_helper_external_calls"]==0,"automatic helper export never called directly")
 need(ENTRY_COUNTS==ENTRY_CAPS and sys.getprofile() is observer,"all declared source entry counts exactly")
 need(sha(stable_read(library,2<<20))==kernel_sha,"executed ELF unchanged")
 after=host_check(p)
 imports=save("IMPORT_AND_SOURCE_CHECKS.json",{"before":before,"prework":imports_before,"after":after})
 return {"schema":"hepta.hia.dual-block.functional-result.v1","passed":True,"execution_key":KEY,
  "protocol_sha256":sha(protocol_raw),"kernel_sha256":kernel_sha,"kernel_bytes":len(elf),
  "profile":profile,"fixture_manifest":fixture_manifest,"emission":emission,"build":build_pin,
  "calls":calls,"source_checks":imports,"normal_blocks":10,"structural_refusals":1,
  "numerical_refusals":3,"pre_store_refusals":18,"complete_input_output_canary_checks":True,
  "fixed_synthetic_row_intents":527,"fixed_synthetic_committed_rows":523,
  "independent_IEEE_mul":228477,"independent_IEEE_add":229001,
  "independent_correct_reciprocal":524,
  "arithmetic_count_scope":"source-defined oracle operation counts, not a hardware instruction trace",
  "actual_original_problem_solver_calls":0,"fixed_original_2271_QP_replayed":False,
  "actual_checkpoint_or_model_qualification":False,"feasibility_or_optimality_admission":False,
  "NDU_quality_admission":False,"production_admission":False,
  "scope":"finite synthetic rounded-coordinate correctness only; no automatic NDU optimum or new model quality"}

def output_inventory():
 rows=[];total=0
 for path in sorted(OUT.rglob("*")):
  need(not path.is_symlink(),"no output symlinks")
  if path.is_dir():continue
  need(path.is_file(),"regular output objects")
  raw=stable_read(path,8<<20)
  rows.append({"path":str(path.relative_to(OUT)),"bytes":len(raw),"sha256":sha(raw)})
  total+=len(raw)
  need(len(rows)<=256 and total<=OUTPUT_LIMIT-FINAL_RESERVE,"actual file inventory and terminal reserve")
 return {"files":rows,"bytes_before_terminal":total,"reserved_total_output_bytes":WRITTEN_BYTES}

if __name__=="__main__":
 need(len(sys.argv)==4,"protocol path SHA and unique output")
 protocol_path,protocol_sha256,output_path=sys.argv[1:]
 OUT=Path(output_path);OUT.mkdir(mode=0o700,exist_ok=False);code=1
 try:
  raw=stable_read(protocol_path,131072);need(sha(raw)==protocol_sha256,"frozen protocol SHA")
  PROTOCOL=parse(raw)
  save("WORKER_CLAIM.json",{"execution_key":PROTOCOL["execution_key"],"protocol_sha256":protocol_sha256,
       "pid":os.getpid(),"ppid":os.getppid(),"argv":sys.argv,"start_monotonic":START})
  result=main(PROTOCOL,raw);code=0
 except BaseException as error:
  result={"schema":"hepta.hia.dual-block.functional-result.v1","passed":False,"error":repr(error),
          "traceback":traceback.format_exc(),"protocol_sha256":protocol_sha256,
          "NDU_quality_admission":False,"production_admission":False,"automatic_retry":False}
 finally:sys.setprofile(None)
 if PROTOCOL is not None:
  try:result["final_host_and_source_closure_check"]=host_check(PROTOCOL)
  except BaseException as error:
   result["passed"]=False;result["final_source_closure_error"]=repr(error);code=1
 try:inventory=output_inventory();result["output_inventory"]=save("OUTPUT_INVENTORY.json",inventory)
 except BaseException as error:
  result["passed"]=False;result["output_inventory_error"]=repr(error);code=1
 own,children=resource.getrusage(resource.RUSAGE_SELF),resource.getrusage(resource.RUSAGE_CHILDREN)
 result.update(counters=dict(COUNTERS),source_function_entries=dict(ENTRY_COUNTS),source_function_entry_caps=dict(ENTRY_CAPS),
  wall_seconds=time.monotonic()-START,own_CPU_seconds=own.ru_utime+own.ru_stime,
  completed_child_CPU_seconds=children.ru_utime+children.ru_stime,own_maxrss_KiB=own.ru_maxrss,
  completed_child_maxrss_KiB=children.ru_maxrss,memory_scope="separate rusage maxima, no cgroup aggregate peak",
  completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),automatic_retry=False,
  affinity=sorted(os.sched_getaffinity(0)),nice=os.getpriority(os.PRIO_PROCESS,0),
  rlimit_cpu=resource.getrlimit(resource.RLIMIT_CPU),rlimit_as=resource.getrlimit(resource.RLIMIT_AS),
  rlimit_fsize=resource.getrlimit(resource.RLIMIT_FSIZE),reserved_output_bytes_before_result=WRITTEN_BYTES)
 save("RESULT.json",result);print(json.dumps(result,sort_keys=True),flush=True);raise SystemExit(code)

