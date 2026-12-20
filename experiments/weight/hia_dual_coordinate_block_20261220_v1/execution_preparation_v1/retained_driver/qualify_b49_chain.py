"""One frozen 14-call native B49 sigmoid-chain gate; synthetic inputs only."""
from pathlib import Path
import ctypes, datetime, json, mmap, os, platform, resource, struct, sys, time, traceback
START=time.monotonic()
ROOT=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(ROOT))
from io_support import PREFIX, SUFFIX, canonical, need, parse, pin_read, sha, stable_read, write_new
KEY="wsp601614-b49-native-chain-functional-20261220-v1"
HEAD="hia_saved_b49_sigmoid_chain_v1"
PROBE="hia_b49_sigmoid_probe_v1"
SCALAR="b49_reciprocal_one_two_rne"
PUBLIC_EXPORTS=tuple(sorted((HEAD,PROBE,SCALAR)))
EXPORT_BOUND=1<<20
HOSTILE_MXCSR=0xffe5
OUT=None
PROTOCOL=None
ENTRY_COUNTS={}
ENTRY_CAPS={}
ENTRY_KEYS={}
COUNTERS={
 "top_level_emit_calls":0,"target_ELF_load_intents":0,"target_ELF_loads_returned":0,
 "target_call_intents":0,"target_calls_returned":0,"head_target_calls":0,"probe_target_calls":0,
 "valid_target_calls":0,"refusal_target_calls":0,"scalar_helper_external_calls":0,
 "fegetenv_call_intents":0,"fegetenv_calls_returned":0,
 "fesetenv_call_intents":0,"fesetenv_calls_returned":0,"hostile_MXCSR_installations":0,
 "mprotect_readonly_intents":0,"mprotect_readonly_returned":0,"anonymous_mappings":0,
 "process_global_handle_acquisitions":0,"actual_checkpoint_rows":0,"source_generations":0,
 "old_functional_gates_repeated":0,"body_Actor_DP_solver_training_calls":0,
 "new_candidates":0,"MCP_calls":0,"owner_publications":0,
}

def save(name,value):
 raw=canonical(value)+b"\n";write_new(OUT/name,raw)
 return {"path":name,"bytes":len(raw),"sha256":sha(raw)}

def save_bytes(name,raw):
 write_new(OUT/name,raw);return {"path":name,"bytes":len(raw),"sha256":sha(raw)}

def log(value):
 with (OUT/"ATTEMPTS.jsonl").open("ab") as f:
  f.write(canonical(value)+b"\n");f.flush();os.fsync(f.fileno())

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
 manifest_raw=bound_read(p["math_source_manifest"])
 manifest=parse(manifest_raw)
 need(source_protocol["math_source_manifest"]=={"bytes":len(manifest_raw),"sha256":sha(manifest_raw)},
      "source-only math closure binding")
 original={i["path"].removeprefix("source/"):(i["bytes"],i["sha256"]) for i in manifest["files"]}
 need(original=={i["path"]:(i["bytes"],i["sha256"]) for i in p["source_files"]},"same 15 reviewed math files")
 need(manifest["retained_compiler_implementation_sha256"]==p["compiler_implementation_sha256"],"same compiler implementation")
 allow={str(source/i["path"]):i for i in p["source_files"]}
 allow.update({str(compiler/i["path"]):i for i in p["compiler_files"]})
 modules={Path(i["path"]).stem for i in p["source_files"] if i["path"].endswith(".py")}
 imported=[]
 for name,module in sorted(sys.modules.items()):
  need(not(name in {"numpy","scipy","torch","jax","tensorflow"} or name.startswith(("numpy.","scipy.","torch.","jax.","tensorflow."))),
       "no model/scientific framework import")
  if not(name=="hepta" or name.startswith("hepta.") or name in modules):continue
  path=str(Path(module.__file__).resolve());need(path in allow,"closed imported implementation "+name)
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
 need(len(p["source_files"])==15 and len(p["compiler_files"])==52,"15 math and52 compiler files")
 for name,item in p["host_files"].items():bound_read(item,32<<20)
 return check_closure(p)

def install_entry_observer(p):
 need(sys.getprofile() is None,"no inherited profiler")
 s,c=Path(p["source_root"]),Path(p["compiler_root"])
 specs=[
 (s/"functional_cases.py","fixed_cases","fixture.fixed_cases",1),
 (s/"functional_cases.py","valid_bases","fixture.valid_bases",1),
 (s/"exact_chain_reference.py","constants_from_bytes","reference.constants_parse",1),
 (s/"exact_chain_reference.py","saved_head_record","reference.saved_head",12),
 (s/"exact_chain_reference.py","sigmoid_record","reference.sigmoid",44),
 (s/"exact_chain_reference.py","independent_accuracy","reference.accuracy",44),
 (s/"exact_chain_reference.py","assemble_expected_output","reference.output_encoding",2),
 (s/"independent_sigmoid_interval.py","interval_for_clipped_logit","reference.true_sigmoid_interval",44),
 (s/"independent_sigmoid_interval.py","absolute_error_upper","reference.error_upper",132),
 (s/"fp_word_oracle.py","head_row48","reference.IEEE_head",12),
 (s/"fp_word_oracle.py","mul","reference.IEEE_mul",1544),
 (s/"fp_word_oracle.py","add","reference.IEEE_add",1556),
 (s/"fp_word_oracle.py","widen","reference.IEEE_widen",588),
 (s/"emit_constants_once.py","derive","forbidden.new_constant_derivation",0),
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

def fraction_record(x):
 return {"numerator":str(x.numerator),"denominator":str(x.denominator)}

def prepare_fixtures(p):
 from functional_cases import fixed_cases,GATE_COUNTS
 from exact_chain_reference import constants_from_bytes,sigmoid_record,saved_head_record,independent_accuracy,assemble_expected_output
 need(GATE_COUNTS==p["planned_counts"],"same fixed scientific counts")
 cases,_unused_valid_bases=fixed_cases()
 need(len(cases)==14 and [x["name"] for x in cases]==p["case_names"],"same14 fixed cases/order")
 need(sum(x["expected_status"]==0 for x in cases)==2,"two valid plus12 refusals")
 constants=constants_from_bytes(pin_read(Path(p["source_root"]),p["constant_file"]))
 (OUT/"fixtures").mkdir(mode=0o700)
 frozen=[];accuracy=[]
 for ordinal,case in enumerate(cases):
  need(case["entry"] in {HEAD,PROBE},"only two target entrypoints")
  need(0<case["output_bytes"]<=EXPORT_BOUND,"bounded exact output")
  kind="head" if case["entry"]==HEAD else "probe"
  item={"ordinal":ordinal,"name":case["name"],"kind":kind,"entry":case["entry"],
        "expected_return":case["expected_status"],"output_bytes":case["output_bytes"],
        "hostile_MXCSR":case["name"]=="valid_head12","inputs":[]}
  for label,raw in (("wire",case["wire"]),("trusted_header",case["expected"])):
   need(type(raw) is bytes and 0<len(raw)<=EXPORT_BOUND,"bounded immutable fixture")
   item["inputs"].append({"label":label,**save_bytes("fixtures/%02d.%s"%(ordinal,label),raw)})
  if case["expected_status"]==0:
   n=struct.unpack_from("<Q",case["wire"],16)[0]
   need((kind,n) in {("probe",32),("head",12)},"fixed valid row counts")
   records=[]
   if kind=="probe":
    for z in struct.unpack_from("<32Q",case["wire"],256):records.append(sigmoid_record(z,constants))
   else:
    w=struct.unpack_from("<49Q",case["wire"],256)
    for i in range(12):
     h=struct.unpack_from("<49Q",case["wire"],648+i*392)
     records.append(saved_head_record(w,h,constants))
   for row,record in enumerate(records):
    proof=independent_accuracy(record)
    need(proof["passed"],"independent mathematical sigmoid bound")
    accuracy.append({"case":case["name"],"row":row,"logit_word":"%016x"%record[0],
      "probability_error_upper":fraction_record(proof["probability_error_upper"]),
      "minus_terminal_error_upper":fraction_record(proof["minus_terminal_error_upper"]),
      "plus_terminal_error_upper":fraction_record(proof["plus_terminal_error_upper"]),
      "passed":True,"independent_series_degree":33,"outward_squarings":11})
   expected=assemble_expected_output(case["expected"],records)
   need(len(expected)==case["output_bytes"],"complete output reference")
   item["expected_output"]=save_bytes("fixtures/%02d.expected_output"%ordinal,expected)
  frozen.append(item)
 need(len(accuracy)==44,"44 independent transcendental enclosures")
 for label,cap in ENTRY_CAPS.items():
  if label.startswith("compiler."):continue
  need(ENTRY_COUNTS[label]==cap,"exact pre-build entry count "+label)
 reference_pin=save("INDEPENDENT_SIGMOID_BOUND_RESULTS.json",{"rows":accuracy,"passed":True,
   "claim":"mathematical clipped sigmoid accuracy, not original NumPy bit equality",
   "actual_checkpoint_rows":0,"independent_reference_evaluations":44})
 fixture_pin=save("FIXTURE_MANIFEST.json",{"schema":"hepta.b49-chain.functional-fixtures.v1","cases":frozen,
  "reference_accuracy":reference_pin,"entry_counts":dict(ENTRY_COUNTS),"native_calls_so_far":0})
 log({"phase":"all_fixed_fixtures_and_references_complete_before_build","manifest":fixture_pin,"entries":dict(ENTRY_COUNTS)})
 return frozen,fixture_pin,reference_pin

class HostFunctions:
 def __init__(self):
  COUNTERS["process_global_handle_acquisitions"]+=1
  self.handle=ctypes.CDLL(None)
  self.get_fn=self.handle.fegetenv;self.set_fn=self.handle.fesetenv
  for fn in (self.get_fn,self.set_fn):fn.argtypes=[ctypes.c_void_p];fn.restype=ctypes.c_int
  self.protect_fn=self.handle.mprotect
  self.protect_fn.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];self.protect_fn.restype=ctypes.c_int
 def get(self):
  need(COUNTERS["fegetenv_call_intents"]<43,"43 fenv reads")
  a=(ctypes.c_ubyte*32)();COUNTERS["fegetenv_call_intents"]+=1
  rc=self.get_fn(ctypes.addressof(a));COUNTERS["fegetenv_calls_returned"]+=1
  need(rc==0,"fegetenv succeeded");raw=bytes(a)
  return raw,struct.unpack_from("<I",raw,28)[0]
 def set(self,raw):
  need(len(raw)==32 and COUNTERS["fesetenv_call_intents"]<15,"15 fenv installations/restorations")
  a=(ctypes.c_ubyte*32).from_buffer_copy(raw);COUNTERS["fesetenv_call_intents"]+=1
  rc=self.set_fn(ctypes.addressof(a));COUNTERS["fesetenv_calls_returned"]+=1
  need(rc==0,"fesetenv succeeded")
 def readonly(self,pointer,extent):
  need(COUNTERS["mprotect_readonly_intents"]<28,"28 readonly input mappings")
  COUNTERS["mprotect_readonly_intents"]+=1
  rc=self.protect_fn(pointer,extent,mmap.PROT_READ)
  COUNTERS["mprotect_readonly_returned"]+=1
  need(rc==0,"mprotect input PROT_READ succeeded")

class MappedGuarded:
 def __init__(self,payload,host,readonly):
  self.size=len(payload);self.before=PREFIX+payload+SUFFIX
  pagesize=os.sysconf("SC_PAGE_SIZE");self.extent=((len(self.before)+pagesize-1)//pagesize)*pagesize
  need(COUNTERS["anonymous_mappings"]<42,"42 fixed input/output mappings")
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

def run_case(function,host,case):
 inputs=[pin_read(OUT,i,EXPORT_BOUND) for i in case["inputs"]]
 guarded=[MappedGuarded(v,host,True) for v in inputs]
 output=MappedGuarded(b"\xa5"*case["output_bytes"],host,False)
 report=None
 try:
  ranges=[(g.base,g.base+g.extent) for g in guarded+[output]]
  need(all(a1<=b0 or b1<=a0 for i,(a0,a1) in enumerate(ranges) for b0,b1 in ranges[i+1:]),"separate mmap ranges")
  need(COUNTERS["target_call_intents"]<14,"14 target calls")
  argv=[]
  for g in guarded:argv.extend((g.pointer,g.size))
  argv.extend((output.pointer,output.size))
  log({"phase":"before_target_call","ordinal":case["ordinal"],"name":case["name"],"entry":case["entry"],
       "inputs":case["inputs"],"expected_full_u64_return":case["expected_return"],
       "next_target_intent_number":COUNTERS["target_call_intents"]+1,
       "scope":"durable intent only; absent return means possibly called, never retry",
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
    need(before_mxcsr==HOSTILE_MXCSR,"actual hostile RZ/DAZ/FTZ MXCSR installed")
   COUNTERS["target_call_intents"]+=1;COUNTERS[case["kind"]+"_target_calls"]+=1
   COUNTERS["valid_target_calls" if case["expected_return"]==0 else "refusal_target_calls"]+=1
   status=int(function(*argv));COUNTERS["target_calls_returned"]+=1
   after_raw,after_mxcsr=host.get()
  finally:
   host.set(original_raw)
   restored_raw,restored_mxcsr=host.get()
  raw=output.data();readonly=all(g.all()==g.before for g in guarded)
  canaries=output.canaries() and all(g.canaries() for g in guarded)
  report={"ordinal":case["ordinal"],"name":case["name"],"kind":case["kind"],
   "full_u64_return":status,"ABI_status_high32":status>>32,"Core_status_low32":status&0xffffffff,
   "expected_full_u64_return":case["expected_return"],
   "inputs_physically_readonly":True,"readonly_inputs_unchanged":readonly,"canaries_unchanged":canaries,
   "original_mxcsr":original_mxcsr,"mxcsr_before_target":before_mxcsr,"mxcsr_after_target":after_mxcsr,
   "mxcsr_restored":restored_mxcsr,"hostile_MXCSR_case":case["hostile_MXCSR"],
   "mxcsr_preserved_and_original_restored":before_mxcsr==after_mxcsr and original_mxcsr==restored_mxcsr,
   "fenv_original_hex":original_raw.hex(),"fenv_before_hex":before_raw.hex(),
   "fenv_after_hex":after_raw.hex(),"fenv_restored_hex":restored_raw.hex(),
   "fenv_claim_scope":"MXCSR equality; full32B fenv retained, no whole-fenv equality claim",
   "wall_seconds":time.monotonic()-start,"output":save_bytes("native_outputs/%02d.bin"%case["ordinal"],raw),
   "input_readback_sha256":[sha(g.data()) for g in guarded]}
  if case["expected_return"]==0:
   expected=pin_read(OUT,case["expected_output"],EXPORT_BOUND)
   report["complete_output_equal"]=raw==expected;semantic=raw==expected
  else:
   report["complete_output_unchanged"]=output.all()==output.before;semantic=report["complete_output_unchanged"]
  report["passed"]=bool(status==case["expected_return"] and readonly and canaries and semantic
                        and report["mxcsr_preserved_and_original_restored"])
  log({"phase":"after_target_call","result":report,"counters":dict(COUNTERS)})
  return report
 except BaseException as error:
  snapshot=save_bytes("native_outputs/%02d.exception_snapshot"%case["ordinal"],output.data())
  log({"phase":"call_exception_snapshot","ordinal":case["ordinal"],"error":repr(error),
       "snapshot":snapshot,"counters":dict(COUNTERS),"already_constructed_report":report})
  raise
 finally:
  for g in guarded+[output]:g.close()

def main(p,protocol_raw):
 before=host_check(p)
 sys.path.insert(0,p["source_root"])
 from belief_layout import WEIGHTS,OUT_ROW_BYTES
 need(WEIGHTS==49 and OUT_ROW_BYTES==72,"B49 diagnostic ABI")
 sys.path.insert(0,p["compiler_root"])
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 imports_before_work=check_closure(p)
 observer=install_entry_observer(p);need(sys.getprofile() is observer,"observer without function replacement")
 cases,fixtures,accuracy=prepare_fixtures(p)
 source=pin_read(Path(p["source_root"]),p["generated_source"],65536)
 need(source.startswith(b"hia-asm.v1 hepta.hia.program.fp64_words_research.v1 "),"actual FP research schema")
 need(p["all_ELF_public_exports"]==list(PUBLIC_EXPORTS),"three actual public symbols")
 log({"phase":"before_unique_assembly","source_sha256":sha(source),"entries":dict(ENTRY_COUNTS)})
 program=assemble_program(source)
 COUNTERS["top_level_emit_calls"]+=1
 machine=emit_program_machine(program,foreign_buffer_exports=((HEAD,EXPORT_BOUND),(PROBE,EXPORT_BOUND)))
 need(tuple(sorted(machine.exports))==PUBLIC_EXPORTS,"two target wrappers plus automatic scalar reciprocal export")
 need(machine.implementation_sha256==p["compiler_implementation_sha256"],"unchanged compiler")
 emission=save("EMISSION_RECEIPT.json",{"exports":list(machine.exports),"target_entries":[HEAD,PROBE],
  "uninvoked_scalar_export":SCALAR,"implementation_sha256":machine.implementation_sha256,
  "source_sha256":sha(source),"source_function_entries":dict(ENTRY_COUNTS)})
 library=OUT/"b49_sigmoid_chain.so";commands=[]
 try:
  log({"phase":"before_unique_compile_wrapper","entries":dict(ENTRY_COUNTS)})
  build=compile_program_machine(machine,program=program,output=library,
    linker=p["host_files"]["linker"]["path"],timeout_seconds=20,command_log=commands,parent_death_guard=True)
  build_pin=save("BUILD_RECEIPT.json",build)
 finally:save("COMMAND_LOG.json",commands)
 need(ENTRY_COUNTS["compiler.assembly"]==1 and ENTRY_COUNTS["compiler.emit_total"]==2 and ENTRY_COUNTS["compiler.compile_wrapper"]==1,
      "one assembly, two actual emits, one wrapper")
 need(build["implementation_sha256"]==p["compiler_implementation_sha256"],"actual build implementation")
 need(len(commands)==2 and commands[0]["argv"][-1]=="--version" and "-shared" in commands[1]["argv"],
      "one linker identity query and one actual link")
 need(all(x["returncode"]==0 and x["status"]=="completed" for x in commands),"linker actual terminal receipts")
 need(tuple(sorted(build["exports"]))==PUBLIC_EXPORTS,"complete actual ELF public export set")
 need(set(build["binary_inventory"]["unresolved_imports"])<={"abort","memset","memcpy"},
      "only retained byte imports; no host exp/div/math callbacks")
 check_closure(p)
 elf=stable_read(library,2<<20);kernel_sha=sha(elf)
 profile=save("B49_CHAIN_RESEARCH_PROFILE.json",{
  "schema":"hepta.weight.hia-b49-chain-profile.research.v1","kernel_sha256":kernel_sha,"source_sha256":sha(source),
  "compiler_implementation_sha256":p["compiler_implementation_sha256"],"protocol_sha256":sha(protocol_raw),
  "target_entrypoints":[HEAD,PROBE],"actual_public_exports":list(PUBLIC_EXPORTS),"helper_export_invocations":0,
  "physical_target_return":"u64: upper32 borrowed ABI status; lower32 Core u32 status",
  "probability_absolute_bound":"2^-47 relative to ideal sigmoid at this native clipped logit",
  "terminal_absolute_bound":"2^-46 relative to ideal terminal at this native clipped logit",
  "NumPy_bit_equivalence":False,"actual_checkpoint_qualification":False,"candidate_quality_passed":False,
  "production_eligible":False})
 log({"phase":"before_unique_ELF_load","kernel_sha256":kernel_sha,"counters":dict(COUNTERS)})
 COUNTERS["target_ELF_load_intents"]+=1
 handle=ctypes.CDLL(str(library),mode=os.RTLD_NOW|os.RTLD_LOCAL)
 COUNTERS["target_ELF_loads_returned"]+=1
 functions={}
 for name in (HEAD,PROBE):
  fn=getattr(handle,name);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;fn.restype=ctypes.c_uint64;functions[name]=fn
 host=HostFunctions();(OUT/"native_outputs").mkdir(mode=0o700)
 reports=[]
 try:
  for case in cases:
   report=run_case(functions[case["entry"]],host,case);reports.append(report)
   need(report["passed"],"native mismatch; no retry: "+case["name"])
 finally:calls=save("CALL_RESULTS.json",reports)
 need(COUNTERS["target_call_intents"]==COUNTERS["target_calls_returned"]==14,"14 actual native returns")
 need(COUNTERS["head_target_calls"]==12 and COUNTERS["probe_target_calls"]==2,"12 head-entry/2 probe-entry calls")
 need(COUNTERS["valid_target_calls"]==2 and COUNTERS["refusal_target_calls"]==12,"two success/12 refusals")
 need(COUNTERS["fegetenv_call_intents"]==COUNTERS["fegetenv_calls_returned"]==43,"43 actual fenv reads")
 need(COUNTERS["fesetenv_call_intents"]==COUNTERS["fesetenv_calls_returned"]==15,"15 actual fenv sets")
 need(COUNTERS["mprotect_readonly_intents"]==COUNTERS["mprotect_readonly_returned"]==28,"28 actual readonly mappings")
 need(COUNTERS["anonymous_mappings"]==42 and COUNTERS["hostile_MXCSR_installations"]==1,"42 mappings/one hostile profile")
 need(COUNTERS["scalar_helper_external_calls"]==0,"automatic scalar export never dispatched")
 need(ENTRY_COUNTS==ENTRY_CAPS,"all declared function counts exactly")
 need(sha(stable_read(library,2<<20))==kernel_sha,"executed ELF unchanged")
 after=host_check(p)
 imports=save("IMPORT_AND_SOURCE_CHECKS.json",{"before":before,"prework":imports_before_work,"after":after})
 return {"schema":"hepta.hia.B49-chain.functional-result.v1","passed":True,"execution_key":KEY,
  "protocol_sha256":sha(protocol_raw),"kernel_sha256":kernel_sha,"kernel_bytes":len(elf),
  "profile":profile,"fixture_manifest":fixtures,"independent_accuracy":accuracy,"emission":emission,"build":build_pin,
  "calls":calls,"source_checks":imports,"semantic_cases":2,"refusal_cases":12,
  "actual_native_sigmoid_rows":44,"actual_native_B49_rows":12,
  "independent_true_sigmoid_enclosures":44,"readonly_and_canary_and_complete_output_checks":True,
  "source_defined_native_add_mul_operations":3144,"source_defined_native_F32_widens":588,
  "FP_count_scope":"source-defined counts for successful inputs, not a hardware instruction trace",
  "NumPy_bit_equivalence":False,"actual_saved_H_qualification":False,"actual_candidate_quality_passed":False,
  "NDU_quality_admission":False,"production_admission":False,
  "known_fixed_candidate_PAIRED2288_regressions":86,"known_fixed_candidate_quality_rejection_preserved":True,
  "scope":"finite synthetic correctness and absolute error checks; no checkpoint or model quality claim"}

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
  result={"schema":"hepta.hia.B49-chain.functional-result.v1","passed":False,"error":repr(error),
          "traceback":traceback.format_exc(),"protocol_sha256":protocol_sha256,
          "NDU_quality_admission":False,"production_admission":False,"automatic_retry":False}
 finally:sys.setprofile(None)
 if PROTOCOL is not None:
  try:result["final_host_and_source_closure_check"]=host_check(PROTOCOL)
  except BaseException as error:
   result["passed"]=False;result["final_source_closure_error"]=repr(error);code=1
 own,children=resource.getrusage(resource.RUSAGE_SELF),resource.getrusage(resource.RUSAGE_CHILDREN)
 result.update(counters=dict(COUNTERS),source_function_entries=dict(ENTRY_COUNTS),source_function_entry_caps=dict(ENTRY_CAPS),
  wall_seconds=time.monotonic()-START,own_CPU_seconds=own.ru_utime+own.ru_stime,
  completed_child_CPU_seconds=children.ru_utime+children.ru_stime,own_maxrss_KiB=own.ru_maxrss,
  completed_child_maxrss_KiB=children.ru_maxrss,memory_scope="separate rusage maxima, no cgroup aggregate peak",
  completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),automatic_retry=False,
  affinity=sorted(os.sched_getaffinity(0)),nice=os.getpriority(os.PRIO_PROCESS,0),
  rlimit_cpu=resource.getrlimit(resource.RLIMIT_CPU),rlimit_as=resource.getrlimit(resource.RLIMIT_AS),
  rlimit_fsize=resource.getrlimit(resource.RLIMIT_FSIZE))
 save("RESULT.json",result);print(json.dumps(result,sort_keys=True),flush=True);raise SystemExit(code)

