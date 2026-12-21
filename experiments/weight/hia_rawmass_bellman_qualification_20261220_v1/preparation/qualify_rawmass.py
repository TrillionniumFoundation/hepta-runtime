"""One closed 36-case exact raw-mass Bellman potential gate; synthetic values only."""
from pathlib import Path
import ctypes, datetime, hashlib, json, mmap, os, platform, resource, stat, struct, sys, time, traceback
START=time.monotonic()
ROOT=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
IO_SHA="5d0fa5342ee20e04feefdc7343128314e0524554b299a6e5aa91dee9b0881d98"
if hashlib.sha256((ROOT/"io_support.py").read_bytes()).hexdigest()!=IO_SHA:
 raise RuntimeError("retained I/O source identity before import")
sys.path.insert(0,str(ROOT))
from io_support import PREFIX,SUFFIX,canonical,need,parse,pin_read,sha,stable_read,write_new
KEY="wsp601614-rawmass-bellman-functional36-20261220-v1"
TARGET="hia_bellman_rawmass_f64_potential_v1"
PUBLIC_EXPORTS=(TARGET,)
EXPORT_BOUND=1<<20
HOSTILE_MXCSR=0xffe5
OUT=None
PROTOCOL=None
WRITTEN_BYTES=0
OUTPUT_LIMIT=6<<20
FINAL_RESERVE=262144
LOG_FAILED=False
ENTRY_COUNTS={}
ENTRY_RETURNS={}
ENTRY_CAPS={}
ENTRY_BINDINGS=[]
STAGES={}
COUNTERS={
 "top_level_emit_calls":0,"target_ELF_load_intents":0,"target_ELF_loads_returned":0,
 "target_call_intents":0,"target_calls_returned":0,"condition_pass_returns":0,
 "mathematical_rejection_returns":0,"pre_store_refusal_returns":0,
 "scalar_helper_external_calls":0,"fegetenv_call_intents":0,"fegetenv_calls_returned":0,
 "fesetenv_call_intents":0,"fesetenv_calls_returned":0,"hostile_MXCSR_installations":0,
 "mprotect_readonly_intents":0,"mprotect_readonly_returned":0,"anonymous_mappings":0,
 "process_global_handle_acquisitions":0,"fixture_matrix_intents":0,"fixture_matrix_returns":0,
 "reference_intents":0,"reference_returns":0,"source_generations":0,
 "old_functional_gates_repeated":0,"model_Actor_DP_RN32_solver_training_calls":0,
 "new_model_candidates":0,"MCP_calls":0,"owner_publications":0,
}
def reserve(raw,terminal=False):
 global WRITTEN_BYTES
 limit=OUTPUT_LIMIT if terminal else OUTPUT_LIMIT-FINAL_RESERVE
 need(type(raw) is bytes and len(raw)<=(131072 if terminal else 2<<20),"bounded output object")
 need(WRITTEN_BYTES+len(raw)<=limit,"tracked worker output and reserved terminal budget")
 WRITTEN_BYTES+=len(raw)
def save(name,value):
 raw=canonical(value)+b"\n";reserve(raw,name=="RESULT.json");write_new(OUT/name,raw)
 return {"path":name,"bytes":len(raw),"sha256":sha(raw)}
def save_bytes(name,raw):
 reserve(raw);write_new(OUT/name,raw)
 return {"path":name,"bytes":len(raw),"sha256":sha(raw)}
def append_exact(path,raw,cap):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_NOFOLLOW,0o600)
 try:
  s=os.fstat(fd)
  need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size+len(raw)<=cap,"bounded append")
  left=memoryview(raw)
  while left:
   n=os.write(fd,left);need(n>0,"complete append");left=left[n:]
  os.fsync(fd)
 finally:os.close(fd)
def log(value):
 global LOG_FAILED
 need(not LOG_FAILED,"failed event stream cannot be resumed")
 raw=canonical(value)+b"\n"
 try:
  reserve(raw);append_exact(OUT/"ATTEMPTS.jsonl",raw,524288)
  if value.get("phase") in {"before_fixture_matrix","before_case_reference","before_unique_assembly",
      "before_unique_compile_wrapper","before_unique_ELF_load","before_target_call","after_target_call"}:
   need(PROTOCOL is not None,"protocol before persistent event")
   durable=Path(PROTOCOL["durable_claim_root"])
   need(durable==ROOT.parent/"rawmass_execution_claim_v1","fixed independent claim path")
   append_exact(durable/"WORKER_INTENTS_AND_RETURNS.jsonl",raw,524288)
 except BaseException:
  LOG_FAILED=True
  raise
def bound_read(item,maximum=131072):
 raw=stable_read(item["path"],maximum)
 need((len(raw),sha(raw))==(item["bytes"],item["sha256"]),"bound source "+item["path"])
 return raw
def check_closure(p):
 for item in p["driver_files"]:pin_read(ROOT,item)
 source,compiler=Path(p["source_root"]),Path(p["compiler_root"])
 for item in p["source_files"]:pin_read(source,item)
 for item in p["compiler_files"]:pin_read(compiler,item)
 for item in p["bound_files"]:bound_read(item)
 source_binding=parse(bound_read(p["source_only_protocol"]))
 need(source_binding["schema"]=="hepta.rawmass-bellman.source-binding.v1","source binding schema")
 need(source_binding["all_source_files"]==p["source_files"],"complete immutable source directory")
 need(source_binding["retained_compiler_implementation_sha256"]==p["compiler_implementation_sha256"],
      "retained compiler binding")
 allowed={str(source/i["path"]):i for i in p["source_files"]}
 allowed.update({str(compiler/i["path"]):i for i in p["compiler_files"]})
 source_modules={Path(i["path"]).stem for i in p["source_files"] if i["path"].endswith(".py")}
 imported=[]
 for name,module in sorted(sys.modules.items()):
  need(not(name in {"numpy","scipy","torch","jax","tensorflow"} or
           name.startswith(("numpy.","scipy.","torch.","jax.","tensorflow."))),"no model/solver frameworks")
  if not(name=="hepta" or name.startswith("hepta.") or name in source_modules):continue
  path=str(Path(module.__file__).resolve())
  need(path in allowed,"closed imported implementation "+name)
  if name in source_modules:
   need(name in {"rawmass_layout","rawmass_codec","rawmass_reference","rawmass_cases"},
        "generators and old arithmetic helpers are not Python evaluation entrypoints")
  item=allowed[path];raw=stable_read(path,item["bytes"])
  need((len(raw),sha(raw))==(item["bytes"],item["sha256"]),"loaded source bytes "+name)
  imported.append({"module":name,"path":path,"sha256":sha(raw)})
 return imported
def host_check(p):
 need(platform.system()=="Linux" and platform.machine()=="x86_64","Linux x86_64")
 need(sys.byteorder=="little" and ctypes.sizeof(ctypes.c_void_p)==ctypes.sizeof(ctypes.c_size_t)==ctypes.sizeof(ctypes.c_long)==8,
      "little endian LP64")
 need(sys.flags.isolated==sys.flags.no_site==1,"isolated no-site Python")
 need(os.sched_getaffinity(0)=={p["cpu"]} and p["nice"]==os.getpriority(os.PRIO_PROCESS,0)==15,"frozen scheduling")
 need(resource.getrlimit(resource.RLIMIT_CPU)==(30,30),"CPU30 per process")
 need(resource.getrlimit(resource.RLIMIT_AS)==(1<<30,1<<30),"AS1GiB per process")
 need(resource.getrlimit(resource.RLIMIT_FSIZE)==(8<<20,8<<20),"FSIZE8MiB")
 need(resource.getrlimit(resource.RLIMIT_CORE)==(0,0),"no core")
 need(not any(k.startswith("HEPTA_HIA_") for k in os.environ),"no compiler override")
 need(str(Path(sys.executable).resolve())==p["host_files"]["python"]["path"],"frozen Python")
 need(str(ROOT)==p["preparation_root"] and p["execution_key"]==KEY,"one preparation and key")
 need(str(OUT)==str(Path(p["execution_root"])/"worker"),"one worker output")
 need(len(p["source_files"])==14 and len(p["compiler_files"])==52,"14 complete sources and52 compiler files")
 need(sys.getprofile() is None,"no global per-event profiler")
 for item in p["host_files"].values():bound_read(item,32<<20)
 return check_closure(p)
def counted(module,function,label,cap):
 original=getattr(module,function)
 need(str(Path(original.__code__.co_filename).resolve())==str(Path(module.__file__).resolve()),
      "original function source filename")
 need(label not in ENTRY_COUNTS,"unique entry counter")
 ENTRY_COUNTS[label]=0;ENTRY_RETURNS[label]=0;ENTRY_CAPS[label]=cap
 def wrapper(*args,**kwargs):
  need(ENTRY_COUNTS[label]<cap,"fixed function intent cap "+label)
  ENTRY_COUNTS[label]+=1
  result=original(*args,**kwargs)
  ENTRY_RETURNS[label]+=1
  return result
 setattr(module,function,wrapper);ENTRY_BINDINGS.append((module,function,wrapper))
 return wrapper
def install_counters(p):
 import rawmass_cases,rawmass_reference
 import hepta.hia_agent_assembly as assembly
 import hepta.hia_program_native as native
 for module,function,label,cap in (
  (rawmass_cases,"cases","fixture.cases",1),
  (rawmass_reference,"evaluate","reference.row_condition",36),
  (rawmass_reference,"validate","reference.preflight",36),
  (assembly,"assemble_program","compiler.assembly",1),
  (native,"emit_program_machine","compiler.emit_total",2),
  (native,"compile_program_machine","compiler.compile_wrapper",1)):
  counted(module,function,label,cap)
 need(ENTRY_CAPS==p["source_entry_caps"],"frozen explicit entry counters")
 return rawmass_cases,rawmass_reference,assembly,native
def check_counters(complete=False):
 need(all(getattr(m,f) is w for m,f,w in ENTRY_BINDINGS),"entry wrappers remain installed")
 need(sys.getprofile() is None,"entry wrappers do not install per-event profiling")
 need(all(0<=ENTRY_RETURNS[k]<=ENTRY_COUNTS[k]<=ENTRY_CAPS[k] for k in ENTRY_COUNTS),"bounded counts")
 if complete:need(ENTRY_COUNTS==ENTRY_RETURNS==ENTRY_CAPS,"all exact function intents and returns")
def timing():
 own=resource.getrusage(resource.RUSAGE_SELF);children=resource.getrusage(resource.RUSAGE_CHILDREN)
 return {"wall":time.monotonic(),"own_CPU":own.ru_utime+own.ru_stime,
         "reaped_children_CPU":children.ru_utime+children.ru_stime}
def timing_delta(before):
 after=timing()
 return {k+"_seconds":after[k]-before[k] for k in before}
class HostFunctions:
 def __init__(self):
  COUNTERS["process_global_handle_acquisitions"]+=1
  self.handle=ctypes.CDLL(None)
  self.get_fn=self.handle.fegetenv;self.set_fn=self.handle.fesetenv
  for fn in (self.get_fn,self.set_fn):fn.argtypes=[ctypes.c_void_p];fn.restype=ctypes.c_int
  self.protect_fn=self.handle.mprotect
  self.protect_fn.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];self.protect_fn.restype=ctypes.c_int
 def get(self):
  need(COUNTERS["fegetenv_call_intents"]<109,"109 fenv reads")
  a=(ctypes.c_ubyte*32)();COUNTERS["fegetenv_call_intents"]+=1
  rc=self.get_fn(ctypes.addressof(a));COUNTERS["fegetenv_calls_returned"]+=1
  need(rc==0,"fegetenv succeeded");raw=bytes(a)
  return raw,struct.unpack_from("<I",raw,28)[0]
 def set(self,raw):
  need(len(raw)==32 and COUNTERS["fesetenv_call_intents"]<37,"37 fenv installations/restorations")
  a=(ctypes.c_ubyte*32).from_buffer_copy(raw);COUNTERS["fesetenv_call_intents"]+=1
  rc=self.set_fn(ctypes.addressof(a));COUNTERS["fesetenv_calls_returned"]+=1
  need(rc==0,"fesetenv succeeded")
 def readonly(self,pointer,extent):
  need(COUNTERS["mprotect_readonly_intents"]<72,"72 readonly input mappings")
  COUNTERS["mprotect_readonly_intents"]+=1
  rc=self.protect_fn(pointer,extent,mmap.PROT_READ)
  COUNTERS["mprotect_readonly_returned"]+=1
  need(rc==0,"mprotect input PROT_READ succeeded")

class MappedGuarded:
 def __init__(self,payload,host,readonly):
  self.size=len(payload);self.before=PREFIX+payload+SUFFIX
  pagesize=os.sysconf("SC_PAGE_SIZE");self.extent=((len(self.before)+pagesize-1)//pagesize)*pagesize
  need(COUNTERS["anonymous_mappings"]<108,"108 fixed input/output mappings")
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


def prepare_case(p,ordinal,raw_case,reference_module):
 name=p["case_names"][ordinal]
 need(set(raw_case)=={"name","wire","expected","out_len","expected_code","expected_all_pass"},
      "closed fixture fields")
 need(raw_case["name"]==name,"fixed case order")
 need(raw_case["expected_code"]==p["expected_core_returns"][name]
      and raw_case["expected_all_pass"]==p["expected_all_pass"][name],"frozen semantic class")
 length=raw_case["out_len"]
 need(type(length) is int and 0<length<=887136,"fixed output range")
 item={"ordinal":ordinal,"name":name,"entry":TARGET,"output_bytes":length,
       "expected_return":raw_case["expected_code"],"expected_all_pass":raw_case["expected_all_pass"],
       "hostile_MXCSR":name=="minimum_product_grid_bit","pre_store_refusal":raw_case["expected_code"]!=0,
       "inputs":[]}
 for label,raw in (("wire",raw_case["wire"]),("trusted_header",raw_case["expected"])):
  need(type(raw) is bytes and 0<len(raw)<=491904,"bounded immutable fixture")
  item["inputs"].append({"label":label,**save_bytes("fixtures/%02d.%s"%(ordinal,label),raw)})
 need(COUNTERS["reference_intents"]<36,"36 fixed independent references")
 log({"phase":"before_case_reference","ordinal":ordinal,"name":name,"inputs":item["inputs"],
      "next_reference_intent_number":COUNTERS["reference_intents"]+1})
 before=timing();COUNTERS["reference_intents"]+=1
 status,expected=reference_module.evaluate(raw_case["wire"],raw_case["expected"],length)
 COUNTERS["reference_returns"]+=1
 item["independent_reference_cost"]=timing_delta(before)
 need(status==item["expected_return"],"reference status agrees with fixed case")
 if status:
  need(expected is None,"preflight reference has no computed output")
  expected=b"\xa5"*length
 else:
  need(type(expected) is bytes and len(expected)==length,"complete independent output")
  need((struct.unpack_from("<Q",expected,56)[0]==0)==item["expected_all_pass"],
       "fixed all-row lower/upper condition")
  need(struct.unpack_from("<Q",expected,96)[0]==1,"complete independent row pass")
  need(expected[104:136]==bytes(32),"reference never grants source full-DAG NDU or production")
 item["expected_output"]=save_bytes("fixtures/%02d.expected_output"%ordinal,expected)
 check_counters()
 return item

def run_case(function,host,case):
 guarded=[];output=None;report=None;output_pin=None
 try:
  inputs=[pin_read(OUT,i,EXPORT_BOUND) for i in case["inputs"]]
  for value in inputs:guarded.append(MappedGuarded(value,host,True))
  output=MappedGuarded(b"\xa5"*case["output_bytes"],host,False)
  ranges=[(g.base,g.base+g.extent) for g in guarded+[output]]
  need(all(a1<=b0 or b1<=a0 for i,(a0,a1) in enumerate(ranges) for b0,b1 in ranges[i+1:]),
       "three independent mmap ranges")
  need(COUNTERS["target_call_intents"]<36,"36 fixed native target calls")
  argv=[]
  for g in guarded:argv.extend((g.pointer,g.size))
  argv.extend((output.pointer,output.size))
  log({"phase":"before_target_call","ordinal":case["ordinal"],"name":case["name"],"entry":TARGET,
       "inputs":case["inputs"],"expected_full_u64_return":case["expected_return"],
       "next_target_intent_number":COUNTERS["target_call_intents"]+1,
       "scope":"durable intent without return means possibly called; never automatically replay",
       "counters":dict(COUNTERS),"entries":dict(ENTRY_COUNTS)})
  start=time.monotonic()
  original_raw,original_mxcsr=host.get()
  before_raw,before_mxcsr=original_raw,original_mxcsr
  status=None;after_raw=None;after_mxcsr=None;native_wall_ns=None;native_CPU_ns=None
  try:
   if case["hostile_MXCSR"]:
    patched=bytearray(original_raw);struct.pack_into("<I",patched,28,HOSTILE_MXCSR)
    host.set(bytes(patched));COUNTERS["hostile_MXCSR_installations"]+=1
    before_raw,before_mxcsr=host.get()
    need(before_mxcsr==HOSTILE_MXCSR,"actual RZ DAZ FTZ hostile environment")
   COUNTERS["target_call_intents"]+=1
   wall0=time.monotonic_ns();cpu0=time.process_time_ns()
   status=int(function(*argv))
   native_CPU_ns=time.process_time_ns()-cpu0;native_wall_ns=time.monotonic_ns()-wall0
   COUNTERS["target_calls_returned"]+=1
   after_raw,after_mxcsr=host.get()
  finally:
   host.set(original_raw)
   restored_raw,restored_mxcsr=host.get()
  raw=output.data()
  output_pin=save_bytes("native_outputs/%02d.bin"%case["ordinal"],raw)
  readonly=all(g.all()==g.before for g in guarded)
  canaries=output.canaries() and all(g.canaries() for g in guarded)
  expected=pin_read(OUT,case["expected_output"],EXPORT_BOUND)
  equal=(raw==expected)
  untouched=(output.all()==output.before) if case["pre_store_refusal"] else None
  report={"ordinal":case["ordinal"],"name":case["name"],"entry":TARGET,
    "full_u64_return":status,"ABI_status_high32":status>>32,"Core_status_low32":status&0xffffffff,
    "expected_full_u64_return":case["expected_return"],"expected_all_pass":case["expected_all_pass"],
    "inputs_physically_readonly":True,"readonly_inputs_unchanged":readonly,"canaries_unchanged":canaries,
    "original_mxcsr":original_mxcsr,"mxcsr_before_target":before_mxcsr,"mxcsr_after_target":after_mxcsr,
    "mxcsr_restored":restored_mxcsr,"hostile_MXCSR_case":case["hostile_MXCSR"],
    "mxcsr_preserved_and_original_restored":before_mxcsr==after_mxcsr and original_mxcsr==restored_mxcsr,
    "fenv_original_hex":original_raw.hex(),"fenv_before_hex":before_raw.hex(),
    "fenv_after_hex":after_raw.hex(),"fenv_restored_hex":restored_raw.hex(),
    "fenv_claim_scope":"MXCSR equality; full32B snapshots retained without entire-fenv equality claim",
    "wall_seconds":time.monotonic()-start,"native_invocation_wall_ns":native_wall_ns,
    "native_invocation_self_CPU_ns":native_CPU_ns,"output":output_pin,
    "input_readback_sha256":[sha(g.data()) for g in guarded],
    "complete_output_equal":equal,"pre_store_refusal_output_unchanged":untouched}
  report["passed"]=bool(status==case["expected_return"] and status>>32==0 and readonly and canaries
    and equal and (untouched is not False) and report["mxcsr_preserved_and_original_restored"])
  if status==0:
   h=struct.unpack_from("<32Q",raw)
   report["bellman_summary"]={
    "states":h[2],"edges":h[3],"direction":h[4],"attempted_rows":h[5],"completed_rows":h[6],
    "mathematically_refused_rows":h[7],"first_refused_row":h[8],"negative_numerators":h[9],
    "positive_numerators":h[10],"zero_numerators":h[11],"DONE":h[12],
    "source_qualified":h[13],"whole_DAG_qualified":h[14],"NDU_admitted":h[15],"production":h[16],
    "grid_shift":h[17],"magnitude_limbs":h[18],
    "residual_scale":"continuation numerator/2^2148=M*(T(W)-W); terminal=reward-W"}
  if report["passed"]:
   counter=("pre_store_refusal_returns" if status else
            "condition_pass_returns" if case["expected_all_pass"] else "mathematical_rejection_returns")
   COUNTERS[counter]+=1
  log({"phase":"after_target_call","result":report,"counters":dict(COUNTERS)})
  return report,raw
 except BaseException as error:
  if output is not None and output_pin is None:
   output_pin=save_bytes("native_outputs/%02d.exception_snapshot"%case["ordinal"],output.data())
  if not LOG_FAILED:
   log({"phase":"call_exception_snapshot","ordinal":case["ordinal"],"error":repr(error),
        "snapshot":output_pin,"counters":dict(COUNTERS),"already_constructed_report":report})
  raise
 finally:
  for g in guarded+([output] if output is not None else []):g.close()

def main(p,protocol_raw):
 before=host_check(p)
 durable=Path(p["durable_claim_root"])
 claim=parse(stable_read(durable/"CLAIM.json",16384))
 need(claim["execution_key"]==KEY and claim["expected_protocol_sha256"]==sha(protocol_raw),
      "create-only parent claim before work")
 sys.path.insert(0,p["source_root"]);sys.path.insert(0,p["compiler_root"])
 import rawmass_layout
 need(rawmass_layout.EXPORT==TARGET and rawmass_layout.EXPORT_BOUND==EXPORT_BOUND,
      "exact source target and borrowed cap")
 need((rawmass_layout.MAX_N,rawmass_layout.MAX_EDGES,rawmass_layout.MAX_DEGREE,
       rawmass_layout.MAG_LIMBS,rawmass_layout.NODE_BYTES,rawmass_layout.EDGE_BYTES,
       rawmass_layout.OUTPUT_NODE_BYTES,rawmass_layout.WORKSPACE_BYTES)==(1536,16384,64,66,64,24,576,2144),
      "fixed raw-mass graph and complete-output ABI")
 cases_module,reference_module,assembly,native=install_counters(p)
 imports_before=check_closure(p)
 source=pin_read(Path(p["source_root"]),p["generated_source"],131072)
 need(source.startswith(b"hia-asm.v1 hepta.hia.program.v9 rawmass_f64_bellman_potential_v1\n"),
      "frozen integer HIA schema")
 need(p["all_ELF_public_exports"]==list(PUBLIC_EXPORTS),"complete predicted ELF export set")
 build_start=timing()
 STAGES["compiler_start_observation"]=build_start
 log({"phase":"before_unique_assembly","source_sha256":sha(source),"entries":dict(ENTRY_COUNTS)})
 program=assembly.assemble_program(source)
 COUNTERS["top_level_emit_calls"]+=1
 machine=native.emit_program_machine(program,foreign_buffer_exports=((TARGET,EXPORT_BOUND),))
 need(tuple(sorted(machine.exports))==PUBLIC_EXPORTS,"one target wrapper and no other public exports")
 need(machine.implementation_sha256==p["compiler_implementation_sha256"],"unchanged compiler implementation")
 need(len(machine.object_bytes)<=1<<20 and len(machine.text_bytes)<=1<<20,"new object and code bound")
 emission=save("EMISSION_RECEIPT.json",{
  "exports":list(machine.exports),"target_entry":TARGET,"uninvoked_scalar_exports":[],
  "implementation_sha256":machine.implementation_sha256,"source_sha256":sha(source),
  "object_bytes":len(machine.object_bytes),"machine_text_bytes":len(machine.text_bytes),
  "source_function_entries":dict(ENTRY_COUNTS)})
 library=OUT/"rawmass_bellman.so";commands=[]
 try:
  log({"phase":"before_unique_compile_wrapper","entries":dict(ENTRY_COUNTS)})
  build=native.compile_program_machine(machine,program=program,output=library,
   linker=p["host_files"]["linker"]["path"],timeout_seconds=20,command_log=commands,parent_death_guard=True)
  build_pin=save("BUILD_RECEIPT.json",build)
 finally:
  STAGES["compiler_parse_emit_link_and_receipts"]=timing_delta(build_start)
  save("COMMAND_LOG.json",commands)
 need(ENTRY_COUNTS["compiler.assembly"]==ENTRY_RETURNS["compiler.assembly"]==1
      and ENTRY_COUNTS["compiler.emit_total"]==ENTRY_RETURNS["compiler.emit_total"]==2
      and ENTRY_COUNTS["compiler.compile_wrapper"]==ENTRY_RETURNS["compiler.compile_wrapper"]==1,
      "one assembly two actual emits one compile wrapper")
 need(build["implementation_sha256"]==p["compiler_implementation_sha256"],"actual build implementation")
 need(len(commands)==2 and commands[0]["argv"][-1]=="--version" and "-shared" in commands[1]["argv"],
      "one linker identity query and one shared link")
 need(all(x["returncode"]==0 and x["status"]=="completed" for x in commands),"actual linker receipts")
 need(tuple(sorted(build["exports"]))==PUBLIC_EXPORTS,"complete ELF public exports")
 need(set(build["binary_inventory"]["unresolved_imports"])<={"abort","memset","memcpy"},
      "only retained byte imports, no value or rational callback")
 check_closure(p);check_counters()
 elf=stable_read(library,2<<20);kernel_sha=sha(elf);reserve(elf)
 profile=save("RAWMASS_BELLMAN_RESEARCH_PROFILE.json",{
  "schema":"hepta.rawmass-bellman.native-profile.research.v1",
  "kernel_sha256":kernel_sha,"kernel_bytes":len(elf),"source_sha256":sha(source),
  "compiler_implementation_sha256":p["compiler_implementation_sha256"],"protocol_sha256":sha(protocol_raw),
  "target_entrypoint":TARGET,"actual_public_exports":list(PUBLIC_EXPORTS),"external_helper_invocations":0,
  "physical_target_return":"u64 upper32 borrowed-buffer wrapper status; lower32 Core u32",
  "numeric_mode":"RAW_MASS_F64_POTENTIAL","grid_exponent":-2148,
  "magnitude_limbs":66,"magnitude_bits":4224,"separate_sign":True,
  "maximum_states":1536,"maximum_edges":16384,"maximum_degree":64,"borrowed_buffer_cap":EXPORT_BOUND,
  "arithmetic":"exact 53x53 product, shifted signed66-limb sum; raw normalization cancelled without FP",
  "directions":["lower","upper"],"normalized_residual_reported":False,
  "arbitrary_rational_inputs_supported":False,"protected_fraction_floor_implemented":False,
  "source_provenance_admission":False,"actual_checkpoint_qualification":False,
  "NDU_quality_admission":False,"production_eligible":False})
 log({"phase":"before_unique_ELF_load","kernel_sha256":kernel_sha,"counters":dict(COUNTERS)})
 COUNTERS["target_ELF_load_intents"]+=1
 handle=ctypes.CDLL(str(library),mode=os.RTLD_NOW|os.RTLD_LOCAL)
 COUNTERS["target_ELF_loads_returned"]+=1
 function=getattr(handle,TARGET)
 function.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3
 function.restype=ctypes.c_uint64
 host=HostFunctions()
 (OUT/"fixtures").mkdir(mode=0o700);(OUT/"native_outputs").mkdir(mode=0o700)
 log({"phase":"before_fixture_matrix","fixed_case_count":36,"fixture_matrix_intent_next":1})
 fixture_start=timing();COUNTERS["fixture_matrix_intents"]+=1
 raw_cases=cases_module.cases();COUNTERS["fixture_matrix_returns"]+=1
 STAGES["synthetic_fixture_matrix"]=timing_delta(fixture_start)
 need(type(raw_cases) is list and len(raw_cases)==36,"one closed36 fixture matrix")
 need([c["name"] for c in raw_cases]==p["case_names"],"actual fixed case names")
 need(sum(c["expected_code"]==0 and c["expected_all_pass"] is True for c in raw_cases)==15
      and sum(c["expected_code"]==0 and c["expected_all_pass"] is False for c in raw_cases)==5
      and sum(c["expected_code"]!=0 for c in raw_cases)==16,"15/5/16 closed classes")
 need(sum(len(c["wire"])+len(c["expected"])+2*c["out_len"] for c in raw_cases)<=2621440,
      "complete raw I/O evidence bound")
 reports=[];fixtures=[];cases_start=timing()
 try:
  for ordinal,raw_case in enumerate(raw_cases):
   case=prepare_case(p,ordinal,raw_case,reference_module);fixtures.append(case)
   report,_actual=run_case(function,host,case);reports.append(report)
   need(report["passed"],"native functional mismatch; preserve without retry: "+case["name"])
 finally:
  STAGES["all_references_native_calls_and_case_io"]=timing_delta(cases_start)
  calls=save("CALL_RESULTS.json",reports)
  fixture_manifest=save("FIXTURE_MANIFEST.json",{
    "cases":fixtures,"scope":"fixed synthetic finite-F64 graph cases; no model data",
    "source_function_entries":dict(ENTRY_COUNTS),"source_function_returns":dict(ENTRY_RETURNS)})
 need(COUNTERS["target_call_intents"]==COUNTERS["target_calls_returned"]==36,"36 actual target returns")
 need(COUNTERS["fixture_matrix_intents"]==COUNTERS["fixture_matrix_returns"]==1
      and COUNTERS["reference_intents"]==COUNTERS["reference_returns"]==36,"one matrix and36 references")
 need(COUNTERS["condition_pass_returns"]==15 and COUNTERS["mathematical_rejection_returns"]==5
      and COUNTERS["pre_store_refusal_returns"]==16,"all semantic and refusal classes")
 need(COUNTERS["fegetenv_call_intents"]==COUNTERS["fegetenv_calls_returned"]==109,"109 actual fenv reads")
 need(COUNTERS["fesetenv_call_intents"]==COUNTERS["fesetenv_calls_returned"]==37,"37 actual fenv sets")
 need(COUNTERS["mprotect_readonly_intents"]==COUNTERS["mprotect_readonly_returned"]==72,"72 readonly mappings")
 need(COUNTERS["anonymous_mappings"]==108 and COUNTERS["hostile_MXCSR_installations"]==1,
      "108 mappings and one hostile initial environment")
 need(COUNTERS["scalar_helper_external_calls"]==0,"no scalar helper external invocation")
 check_counters(complete=True)
 need(sha(stable_read(library,2<<20))==kernel_sha,"executed ELF unchanged")
 after=host_check(p)
 imports=save("IMPORT_AND_SOURCE_CHECKS.json",{"before":before,"prework":imports_before,"after":after})
 STAGES["native_invocation_totals"]={
  "wall_ns":sum(r["native_invocation_wall_ns"] for r in reports),
  "self_CPU_ns":sum(r["native_invocation_self_CPU_ns"] for r in reports)}
 STAGES["independent_reference_totals"]={
  k:sum(c["independent_reference_cost"][k] for c in fixtures)
  for k in ("wall_seconds","own_CPU_seconds","reaped_children_CPU_seconds")}
 return {"schema":"hepta.rawmass-bellman.functional-result.v1","passed":True,"execution_key":KEY,
  "protocol_sha256":sha(protocol_raw),"kernel_sha256":kernel_sha,"kernel_bytes":len(elf),
  "profile":profile,"fixture_manifest":fixture_manifest,"emission":emission,"build":build_pin,
  "calls":calls,"source_checks":imports,"condition_passes":15,"mathematical_rejections":5,"preflight_refusals":16,
  "complete_input_output_canary_checks":True,"reference_scope":"independent Python unbounded integers",
  "original_177_Fraction_values_qualified":False,"actual_checkpoint_or_model_qualification":False,
  "source_provenance_admission":False,"NDU_quality_admission":False,"production_admission":False,
  "scope":"fixed synthetic original-raw-mass/F64-potential row arithmetic only"}

def output_inventory():
 rows=[];total=0
 for path in sorted(OUT.rglob("*")):
  need(not path.is_symlink(),"no output symlinks")
  if path.is_dir():continue
  need(path.is_file(),"regular output objects")
  raw=stable_read(path,8<<20)
  rows.append({"path":str(path.relative_to(OUT)),"bytes":len(raw),"sha256":sha(raw)})
  total+=len(raw)
  need(len(rows)<=256 and total<=OUTPUT_LIMIT-FINAL_RESERVE,"actual output and terminal reserve")
 return {"files":rows,"bytes_before_terminal":total,"reserved_worker_bytes":WRITTEN_BYTES}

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
  result={"schema":"hepta.rawmass-bellman.functional-result.v1","passed":False,"error":repr(error),
    "traceback":traceback.format_exc(),"protocol_sha256":protocol_sha256,
    "NDU_quality_admission":False,"production_admission":False,"automatic_retry":False}
 if PROTOCOL is not None:
  try:result["final_host_and_source_closure_check"]=host_check(PROTOCOL)
  except BaseException as error:
   result["passed"]=False;result["final_source_closure_error"]=repr(error);code=1
 try:
  check_counters()
  inventory=output_inventory();result["output_inventory"]=save("OUTPUT_INVENTORY.json",inventory)
 except BaseException as error:
  result["passed"]=False;result["output_inventory_error"]=repr(error);code=1
 own,children=resource.getrusage(resource.RUSAGE_SELF),resource.getrusage(resource.RUSAGE_CHILDREN)
 result.update(counters=dict(COUNTERS),source_function_entries=dict(ENTRY_COUNTS),
  source_function_returns=dict(ENTRY_RETURNS),source_function_entry_caps=dict(ENTRY_CAPS),
  stage_costs=STAGES,wall_seconds=time.monotonic()-START,own_CPU_seconds=own.ru_utime+own.ru_stime,
  completed_child_CPU_seconds=children.ru_utime+children.ru_stime,own_maxrss_KiB=own.ru_maxrss,
  completed_child_maxrss_KiB=children.ru_maxrss,memory_scope="separate rusage maxima; no cgroup aggregate peak",
  completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),automatic_retry=False,
  event_stream_poisoned=LOG_FAILED,affinity=sorted(os.sched_getaffinity(0)),
  nice=os.getpriority(os.PRIO_PROCESS,0),rlimit_cpu=resource.getrlimit(resource.RLIMIT_CPU),
  rlimit_as=resource.getrlimit(resource.RLIMIT_AS),rlimit_fsize=resource.getrlimit(resource.RLIMIT_FSIZE),
  reserved_worker_output_bytes_before_result=WRITTEN_BYTES)
 save("RESULT.json",result);print(json.dumps(result,sort_keys=True),flush=True);raise SystemExit(code)
