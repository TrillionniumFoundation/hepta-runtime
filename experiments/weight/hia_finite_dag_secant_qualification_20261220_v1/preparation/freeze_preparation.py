"""Source/metadata freeze only. Does not import or run any scientific source."""
from pathlib import Path
import ast,hashlib,json,os,re,shlex,stat
ROOT=Path(__file__).resolve().parent
BASE=ROOT.parent
SOURCE=BASE/"finite_dag_secant_source_v1"
RETAINED=BASE/"retained_native32/restored"
COMPILER=RETAINED/"compiler"
KEY="wsp601614-finite-dag-secants-functional32-20261220-v1"
def sha(raw):return hashlib.sha256(raw).hexdigest()
def read(path,maximum=32<<20):
 path=Path(path)
 if not path.is_absolute() or path.resolve()!=path:raise ValueError("canonical path")
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  a=os.fstat(fd)
  if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or not 0<=a.st_size<=maximum:raise ValueError("single regular bounded file")
  raw=b""
  while True:
   chunk=os.read(fd,65536)
   if not chunk:break
   raw+=chunk
   if len(raw)>maximum:raise ValueError("file cap")
  b=os.fstat(fd)
  if (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)!=(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns):
   raise ValueError("stable source")
  if len(raw)!=a.st_size:raise ValueError("complete source")
  return raw
 finally:os.close(fd)
def pin(path,relative=None):
 raw=read(path)
 return {"path":str(path if relative is None else Path(path).relative_to(relative)),"bytes":len(raw),"sha256":sha(raw)}
def write(name,value):
 raw=(json.dumps(value,sort_keys=True,indent=2,ensure_ascii=False)+"\n").encode()
 path=ROOT/name
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 return pin(path)
def main():
 claim=BASE/"secant_execution_claim_v1";out=BASE/"actual_native32_v1"
 if claim.exists() or claim.is_symlink() or out.exists() or out.is_symlink():raise ValueError("scientific identity already present")
 old=json.loads(read(RETAINED/"execution_preparation/PROTOCOL_FROZEN.json"))
 compiler_files=[]
 for item in old["compiler_files"]:
  actual=pin(COMPILER/item["path"],COMPILER)
  if actual!=item:raise ValueError("original compiler byte mismatch")
  compiler_files.append(actual)
 if len(compiler_files)!=52 or sum(x["bytes"] for x in compiler_files)!=695781:raise ValueError("52 compiler closure")
 source_files=[pin(p,SOURCE) for p in sorted(SOURCE.iterdir()) if p.name.endswith(".py") or p.name=="finite_dag_secant.hepta"]
 if len(source_files)!=16:raise ValueError("complete16 source directory")
 generated=next(x for x in source_files if x["path"]=="finite_dag_secant.hepta")
 if (generated["bytes"],generated["sha256"])!=(112356,"77d125ca03d679e04ea267e6fdf804840b804a3f5dd6392b5f5f27eece0623a4"):
  raise ValueError("historical assembly identity")
 for item in source_files:
  if item["path"].endswith(".py"):ast.parse(read(SOURCE/item["path"]),filename=item["path"])
 case_tree=ast.parse(read(SOURCE/"secant_cases.py"))
 calls=sorted((n for n in ast.walk(case_tree)
  if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id in {"add","refuse","header_refusal"}
  and n.args and isinstance(n.args[0],ast.Constant) and type(n.args[0].value) is str),
  key=lambda n:(n.lineno,n.col_offset))
 names=[];returns={};pairs={}
 for n in calls:
  name=n.args[0].value;names.append(name)
  if n.func.id=="add":
   returns[name]=0
   if not isinstance(n.args[-1],ast.Constant) or type(n.args[-1].value) is not bool:raise ValueError("literal pair expectation")
   pairs[name]=n.args[-1].value
  else:
   if not isinstance(n.args[-1],ast.Constant) or type(n.args[-1].value) is not int:raise ValueError("literal return")
   returns[name]=n.args[-1].value;pairs[name]=None
 if len(names)!=32 or len(set(names))!=32 or sum(v is True for v in pairs.values())!=11 or sum(v is False for v in pairs.values())!=7:
  raise ValueError("fixed32 literal cases")
 assembly=read(SOURCE/"finite_dag_secant.hepta").decode()
 signatures=re.findall(r"^fn .*$",assembly,re.M)
 if len(signatures)!=24:raise ValueError("24 source functions")
 host=json.loads(read(ROOT/"HOST_READINESS.json"))
 for name,item in host["host_files"].items():
  check=pin(Path(item["path"]))
  if check!={k:item[k] for k in ("path","bytes","sha256")}:raise ValueError("actual host source changed")
 if not host["host_files_equal_previous_qualified_gate"] or host["affinity"]!=list(range(9)):raise ValueError("retained host profile")
 source_binding={
  "schema":"hepta.finite-dag-secants.source-binding.v1","all_source_files":source_files,
  "retained_compiler_implementation_sha256":old["compiler_implementation_sha256"],
  "source_git_commit":"327bc6dc3bdf9b1579070f452ef2a89e6ddb046c",
  "source_library_file_id":"libfile_fde3_f-46df8a212ee08191af2c6524bcd1e99f_8da960a3c0b48191a74898256d846263",
  "source_library_archive_sha256":"3a1e2b8bc596bf369114381156e1fd0cede140f41cc124ed5c711d7ce1b2e420",
  "all_source_function_signatures":signatures,
  "assembly_text_already_emitted":True,"execution_does_not_call_generator":True,
  "qualified_actual_model_or_rational177":False}
 binding_pin=write("SOURCE_BINDING.json",source_binding)
 for name in ("qualify_secant.py","launch_secant_once.py","io_support.py"):
  ast.parse(read(ROOT/name),filename=name)
 drivers=[pin(ROOT/n,ROOT) for n in ("qualify_secant.py","launch_secant_once.py","io_support.py")]
 bound_names=[
  SOURCE/"ABI_ZH.md",SOURCE/"FUNCTIONAL_GATE_PLAN_ZH.md",SOURCE/"SOURCE_RESTORATION_RECEIPT.json",
  SOURCE/"LIBRARY_RETENTION.json",SOURCE/"SOURCE_GIT_PUBLICATION_FULL_READBACK.json",
  BASE/"retained_native32/COMPILER_CLOSURE_RECOVERY.json",
  ROOT/"EXECUTION_METHOD_ZH.md",ROOT/"RETAINED_LAUNCHER_TO_SECANT.diff",
  ROOT/"RETAINED_launch_dual_once.py.txt",ROOT/"RETAINED_qualify_dual_block.py.txt",
  ROOT/"HOST_READINESS.json",ROOT/"freeze_preparation.py"]
 protocol={
  "schema":"hepta.finite-dag-secants.native-functional.v1","execution_key":KEY,
  "preparation_root":str(ROOT),"source_root":str(SOURCE),"compiler_root":str(COMPILER),
  "durable_claim_root":str(claim),"execution_root":str(out),"cpu":8,"nice":15,
  "source_files":source_files,"compiler_files":compiler_files,"driver_files":drivers,
  "source_only_protocol":binding_pin,"bound_files":[pin(p) for p in bound_names],
  "host_files":host["host_files"],"compiler_implementation_sha256":old["compiler_implementation_sha256"],
  "generated_source":generated,"all_ELF_public_exports":["hia_finite_dag_secant_pair_v1","secant_compare_f64_bits"],
  "foreign_buffer_exports":[["hia_finite_dag_secant_pair_v1",1048576]],"external_scalar_helper_calls":0,
  "case_names":names,"expected_core_returns":returns,"expected_pair_pass":pairs,
  "source_entry_caps":{"fixture.cases":1,"reference.pair":32,"reference.preflight":32,
                       "compiler.assembly":1,"compiler.emit_total":2,"compiler.compile_wrapper":1},
  "fixed_call_numbers":{"target":32,"reference":32,"synthetic_fixture_matrix":1,
   "mathematical_pair_pass":11,"mathematical_refusal":7,"pre_store_refusal":14,
   "ELF_load":1,"fegetenv":97,"fesetenv":33,"hostile_MXCSR_install":1,"mmap":96,"mprotect":64,
   "top_level_emit":1,"all_actual_emits":2,"linker_identity_query":1,"linker_shared_link":1},
  "runtime_limits":{"worker_CPU_seconds":30,"worker_AS_bytes":1<<30,"worker_wall_seconds":45,
   "launcher_CPU_seconds":10,"launcher_AS_bytes":256<<20,"outer_wall_seconds":55,
   "per_file_limit_bytes":8<<20,"worker_tracked_output_limit_bytes":6<<20,
   "worker_terminal_reserve_bytes":262144,"persistent_event_limit_bytes":524288,
   "complete_execution_plus_claim_limit_bytes":8<<20,"final_completion_reserve_bytes":131072,
   "aggregate_cgroup_CPU_or_memory_cap":False},
  "resource_scope":"CPU sampled across PPID descendants including separate sessions; final wait4 and worker self+reaped CPU both<=30",
  "fixed_raw_io_evidence_upper_bound_bytes":1962864,
  "new_assembly_text_generation":0,"old_qualifications_replayed":False,
  "model_Actor_DP_RN32_solver_training_calls":0,"new_weight_artifacts":0,"MCP_calls":0,
  "same_key_automatic_retry":False,"original_177_Fraction_values_qualified":False,
  "source_provenance_admission":False,"model_quality_admission":False,
  "NDU_quality_admission":False,"production_admission":False,
  "claim_scope":"fixed finite-F64 synthetic DAG arithmetic functionality, not real value provenance"}
 protocol_pin=write("PROTOCOL_FROZEN.json",protocol)
 argv=[host["host_files"]["timeout"]["path"],"--signal=KILL","55s",
       host["host_files"]["python"]["path"],"-I","-S",str(ROOT/"launch_secant_once.py"),
       str(ROOT/"PROTOCOL_FROZEN.json"),protocol_pin["sha256"],str(out)]
 request={"schema":"hepta.finite-dag-secants.request.v1","execution_key":KEY,
  "argv":argv,"protocol_sha256":protocol_pin["sha256"],
  "tool_request":{"cmd":shlex.join(argv),"workdir":"/","shell":"/bin/bash","login":False,
                  "max_output_tokens":2500,"yield_time_ms":1000},
  "science_starts_only_after_root_admission":True,"automatic_retry":False}
 request_pin=write("REQUEST_FROZEN.json",request)
 allpins=[*source_files,*compiler_files,*drivers,*protocol["bound_files"],binding_pin]
 ready={"schema":"hepta.finite-dag-secants.ready.v1","protocol":protocol_pin,"request":request_pin,
  "source_files":16,"compiler_files":52,"drivers":3,"bound_files":len(protocol["bound_files"]),
  "host_files":7,"source_and_compiler_bytes":sum(x["bytes"] for x in source_files+compiler_files),
  "case_names_from_AST_only":names,"claim_absent":not claim.exists(),"output_absent":not out.exists(),
  "new_compiler_fixture_reference_native_calls":0,"root_execution_admission":False,
  "preparation_library_retention":"pending separate direct Library save",
  "available_bytes":os.statvfs(BASE).f_bavail*os.statvfs(BASE).f_frsize}
 ready_pin=write("READY.json",ready)
 print(json.dumps({"protocol":protocol_pin,"request":request_pin,"ready":ready_pin,
                   "bound_inputs_including_host":len(allpins)+7,"science_calls":0,"argv":argv}))
if __name__=="__main__":main()
