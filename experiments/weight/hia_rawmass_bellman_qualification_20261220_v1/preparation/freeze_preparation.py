"""Freeze source/metadata only: no scientific module import or function call."""
from pathlib import Path
import ast, hashlib, json, os, platform, re, shlex, stat, sys
ROOT=Path(__file__).resolve().parent
BASE=ROOT.parent
SOURCE=BASE/"rawmass_bellman_source_v1"
PREVIOUS=BASE/"secant_execution_preparation_v1"
COMPILER=BASE/"retained_native32/restored/compiler"
KEY="wsp601614-rawmass-bellman-functional36-20261220-v1"

def sha(raw):return hashlib.sha256(raw).hexdigest()
def read(path,maximum=32<<20):
 path=Path(path)
 if not path.is_absolute() or path.resolve()!=path:raise ValueError("canonical path")
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  a=os.fstat(fd)
  if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or not 0<=a.st_size<=maximum:raise ValueError("single regular bounded file")
  data=[];count=0
  while True:
   block=os.read(fd,65536)
   if not block:break
   count+=len(block)
   if count>maximum:raise ValueError("read bound")
   data.append(block)
  b=os.fstat(fd)
  fields=("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_nlink")
  if any(getattr(a,k)!=getattr(b,k) for k in fields):raise ValueError("stable source")
  raw=b"".join(data)
  if len(raw)!=a.st_size:raise ValueError("complete source")
  return raw
 finally:os.close(fd)
def pin(path,relative=None):
 raw=read(path)
 return {"path":str(path if relative is None else Path(path).relative_to(relative)),
         "bytes":len(raw),"sha256":sha(raw)}
def write(name,value):
 raw=(json.dumps(value,sort_keys=True,indent=2,ensure_ascii=False)+"\n").encode()
 path=ROOT/name
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 return pin(path)

def main():
 claim=BASE/"rawmass_execution_claim_v1";out=BASE/"actual_rawmass36_v1"
 if any(q.exists() or q.is_symlink() for q in (claim,out)):raise ValueError("execution identity already exists")
 old_raw=read(PREVIOUS/"PROTOCOL_FROZEN.json")
 if sha(old_raw)!="f08a956108fddceb8613d9f52171dfb9633ec31fc584e96a171dddab8720abe0":raise ValueError("original qualified protocol")
 old=json.loads(old_raw)
 compiler=[]
 for item in old["compiler_files"]:
  actual=pin(COMPILER/item["path"],COMPILER)
  if actual!=item:raise ValueError("unchanged original compiler byte closure")
  compiler.append(actual)
 if len(compiler)!=52 or sum(x["bytes"] for x in compiler)!=695781:raise ValueError("52 compiler files")
 host_files={}
 for name,item in old["host_files"].items():
  actual=pin(Path(item["path"]))
  if actual!={k:item[k] for k in ("path","bytes","sha256")}:raise ValueError("actual host bytes "+name)
  actual["nlink"]=Path(item["path"]).stat().st_nlink
  host_files[name]=actual
 affinity=sorted(os.sched_getaffinity(0))
 if affinity!=list(range(9)) or os.getpriority(os.PRIO_PROCESS,0)>15:raise ValueError("frozen CPU8/nice15 available")
 host=write("HOST_READINESS.json",{
  "host_files":host_files,"host_files_equal_previous_qualified_gate":True,
  "affinity":affinity,"selected_cpu":8,"selected_nice":15,
  "system":platform.system(),"machine":platform.machine(),"byteorder":sys.byteorder,
  "metadata_interpreter":str(Path(sys.executable).resolve()),
  "metadata_python_version":sys.version,
  "available_bytes":os.statvfs(BASE).f_bavail*os.statvfs(BASE).f_frsize,
  "current_device":BASE.stat().st_dev,"no_host_binary_or_native_program_executed":True})
 source_files=[pin(q,SOURCE) for q in sorted(SOURCE.iterdir())
               if q.name.endswith(".py") or q.name=="rawmass_bellman.hepta"]
 if len(source_files)!=14:raise ValueError("14 source files")
 generated=next(x for x in source_files if x["path"]=="rawmass_bellman.hepta")
 if (generated["bytes"],generated["sha256"])!=(58232,"f9c4d6221163ba56aacb4b10ba73b1557a5177617acfd6269b620ec4a70d3c78"):
  raise ValueError("new frozen assembly text identity")
 for item in source_files:
  if item["path"].endswith(".py"):ast.parse(read(SOURCE/item["path"]),filename=item["path"])
 tree=ast.parse(read(SOURCE/"rawmass_cases.py"))
 fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="cases")
 names=[];returns={};conditions={}
 for stmt in fn.body:
  if not(isinstance(stmt,ast.Expr) and isinstance(stmt.value,ast.Call)
         and isinstance(stmt.value.func,ast.Name) and stmt.value.func.id in {"add","leaf"}):continue
  call=stmt.value
  if not isinstance(call.args[0],ast.Constant) or type(call.args[0].value) is not str:
   raise ValueError("literal fixed name")
  name=call.args[0].value;names.append(name)
  if call.func.id=="leaf":
   if len(call.args)!=5 or not isinstance(call.args[4],ast.Constant) or type(call.args[4].value) is not bool:
    raise ValueError("literal terminal condition")
   returns[name]=0;conditions[name]=call.args[4].value
  else:
   flag=next((k.value for k in call.keywords if k.arg=="all_pass"),None)
   if flag is not None:
    if not isinstance(flag,ast.Constant) or type(flag.value) is not bool or len(call.args)!=2:
     raise ValueError("literal semantic condition")
    returns[name]=0;conditions[name]=flag.value
   else:
    if len(call.args)!=3 or not isinstance(call.args[2],ast.Constant) or type(call.args[2].value) is not int:
     raise ValueError("literal preflight code")
    returns[name]=call.args[2].value;conditions[name]=None
 if (len(names)!=36 or len(set(names))!=36 or
     sum(v is True for v in conditions.values())!=15 or
     sum(v is False for v in conditions.values())!=5 or
     sum(v is None for v in conditions.values())!=16):
  raise ValueError("fixed36 literal matrix classes")
 signatures=re.findall(r"^fn .*$",read(SOURCE/"rawmass_bellman.hepta").decode(),re.M)
 if len(signatures)!=17 or not all("buf" in line.split(" -> ")[0] for line in signatures):
  raise ValueError("17 buffer-bearing functions, no scalar export")
 binding=write("SOURCE_BINDING.json",{
  "schema":"hepta.rawmass-bellman.source-binding.v1","all_source_files":source_files,
  "retained_compiler_implementation_sha256":old["compiler_implementation_sha256"],
  "source_git_commit":"abf2408260c83bef3dbb6469f6598fce55d69185",
  "source_library_file_id":"libfile_fde3_f-2ba048b87994819197cb033e79e67806_8da960a3c0b48191a74898256d846263",
  "source_library_archive_sha256":"d5eaa4456cd2c0b0c1c1878f257c70a42509267469f32630a926fba028896e01",
  "all_source_function_signatures":signatures,"assembly_text_already_generated":True,
  "new_execution_generator_calls":0,"original_fraction_value_identity_qualified":False})
 driver_names=("qualify_rawmass.py","launch_rawmass_once.py","io_support.py")
 for name in driver_names:ast.parse(read(ROOT/name),filename=name)
 drivers=[pin(ROOT/name,ROOT) for name in driver_names]
 bound=[
  SOURCE/"METHOD_ZH.md",SOURCE/"ABI.md",SOURCE/"FUNCTIONAL_GATE_PLAN.md",
  SOURCE/"SOURCE_MANIFEST.json",SOURCE/"SYMBOLIC_SOURCE_GENERATION_RECEIPT.json",
  SOURCE/"WSP_PRODUCT_STATIC_REVIEW_ZH.md",
  BASE/"RAWMASS_SOURCE_LIBRARY_RETENTION.json",
  BASE/"rawmass_source_delivery_v1/GIT_PUBLICATION_FULL_READBACK.json",
  ROOT/"EXECUTION_METHOD_ZH.md",ROOT/"RETAINED_WORKER_TO_RAWMASS.diff",
  ROOT/"RETAINED_LAUNCHER_TO_RAWMASS.diff",
  ROOT/"RETAINED_qualify_secant.py.txt",ROOT/"RETAINED_launch_secant_once.py.txt",
  PREVIOUS/"PROTOCOL_FROZEN.json",ROOT/"HOST_READINESS.json",ROOT/"freeze_preparation.py"]
 protocol={
  "schema":"hepta.rawmass-bellman.native-functional.v1","execution_key":KEY,
  "preparation_root":str(ROOT),"source_root":str(SOURCE),"compiler_root":str(COMPILER),
  "durable_claim_root":str(claim),"execution_root":str(out),"cpu":8,"nice":15,
  "source_files":source_files,"compiler_files":compiler,"driver_files":drivers,
  "source_only_protocol":binding,"bound_files":[pin(q) for q in bound],
  "host_files":host_files,"compiler_implementation_sha256":old["compiler_implementation_sha256"],
  "generated_source":generated,"all_ELF_public_exports":["hia_bellman_rawmass_f64_potential_v1"],
  "foreign_buffer_exports":[["hia_bellman_rawmass_f64_potential_v1",1048576]],
  "external_scalar_helper_calls":0,"case_names":names,
  "expected_core_returns":returns,"expected_all_pass":conditions,
  "source_entry_caps":{"fixture.cases":1,"reference.row_condition":36,"reference.preflight":36,
                       "compiler.assembly":1,"compiler.emit_total":2,"compiler.compile_wrapper":1},
  "fixed_call_numbers":{"target":36,"reference":36,"synthetic_fixture_matrix":1,
   "mathematical_condition_pass":15,"mathematical_refusal":5,"pre_store_refusal":16,
   "ELF_load":1,"fegetenv":109,"fesetenv":37,"hostile_MXCSR_install":1,
   "mmap":108,"mprotect":72,"top_level_emit":1,"all_actual_emits":2,
   "linker_identity_query":1,"linker_shared_link":1},
  "runtime_limits":{"worker_CPU_seconds":30,"worker_AS_bytes":1<<30,"worker_wall_seconds":45,
   "launcher_CPU_seconds":10,"launcher_AS_bytes":256<<20,"outer_wall_seconds":55,
   "per_file_limit_bytes":8<<20,"worker_tracked_output_limit_bytes":6<<20,
   "worker_terminal_reserve_bytes":262144,"persistent_event_limit_bytes":524288,
   "complete_execution_plus_claim_limit_bytes":8<<20,"final_completion_reserve_bytes":131072,
   "aggregate_cgroup_CPU_or_memory_cap":False},
  "fixed_raw_io_evidence_upper_bound_bytes":2621440,
  "analytic_complete_case_bytes_upper_bound":2600320,
  "maximum_input_bytes":491904,"maximum_output_bytes":887136,
  "resource_scope":"PPID descendants across sessions, sampled CPU plus final wait4 and worker self+reaped CPU each<=30",
  "new_assembly_text_generation":0,"old_qualifications_replayed":False,
  "model_Actor_DP_RN32_solver_training_calls":0,"new_weight_artifacts":0,"MCP_calls":0,
  "same_key_automatic_retry":False,"original_177_Fraction_values_qualified":False,
  "source_provenance_admission":False,"model_quality_admission":False,
  "NDU_quality_admission":False,"production_admission":False,
  "protected_fraction_floor_implemented":False,
  "claim_scope":"fixed synthetic exact raw-mass/F64-potential lower and upper row conditions"}
 pp=write("PROTOCOL_FROZEN.json",protocol)
 argv=[host_files["timeout"]["path"],"--signal=KILL","55s",
       host_files["python"]["path"],"-I","-S",str(ROOT/"launch_rawmass_once.py"),
       str(ROOT/"PROTOCOL_FROZEN.json"),pp["sha256"],str(out)]
 rp=write("REQUEST_FROZEN.json",{
  "schema":"hepta.rawmass-bellman.request.v1","execution_key":KEY,"argv":argv,
  "protocol_sha256":pp["sha256"],
  "tool_request":{"cmd":shlex.join(argv),"workdir":"/","shell":"/bin/bash","login":False,
                  "max_output_tokens":2500,"yield_time_ms":1000},
  "science_starts_only_after_root_admission":True,"automatic_retry":False})
 allpins=[*source_files,*compiler,*drivers,*protocol["bound_files"],binding,*host_files.values()]
 ready=write("READY.json",{
  "schema":"hepta.rawmass-bellman.ready.v1","protocol":pp,"request":rp,
  "source_files":14,"compiler_files":52,"drivers":3,"bound_files":len(bound),"host_files":7,
  "all_input_pins":len(allpins),"all_input_pin_bytes":sum(x["bytes"] for x in allpins),
  "case_names_from_AST_only":names,"claim_absent":not claim.exists(),"output_absent":not out.exists(),
  "new_compiler_fixture_reference_native_calls":0,"root_execution_admission":False,
  "preparation_library_retention":"pending direct Library full-source save",
  "available_bytes":os.statvfs(BASE).f_bavail*os.statvfs(BASE).f_frsize})
 print(json.dumps({"protocol":pp,"request":rp,"ready":ready,"bound_inputs_including_host":len(allpins),
                   "bound_input_bytes":sum(x["bytes"] for x in allpins),"science_calls":0,"argv":argv}))
if __name__=="__main__":main()
