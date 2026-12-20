"""Freeze metadata and bytes only; no fixture/reference/compiler/native imports."""
from pathlib import Path
import ast, hashlib, json, os, platform, re, sys
R=Path(__file__).resolve().parent
S=R.parent/"belief_chain_source_preparation_v1"
OLD=R.parent/"f64_bridge_execution_preparation_v1"
KEY="wsp601614-b49-native-chain-functional-20261220-v1"
OUT=Path("/tmp/wsp601614-b49-chain-native-functional-run-20261220-v1")
CLAIM=R.parent/"b49_chain_execution_claim_v1"
def pin(p):
 p=Path(p);s=p.lstat()
 assert p.is_file() and not p.is_symlink() and s.st_nlink==1,str(p)
 b=p.read_bytes();return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def bound(p):return {"path":str(p),**pin(p)}
def write(name,value):
 with (R/name).open("x") as f:json.dump(value,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n")
 return pin(R/name)
assert not OUT.exists() and not CLAIM.exists()
old=json.loads((OLD/"PROTOCOL_FROZEN.json").read_text())
host=old["host_files"]
for name,p in host.items():assert pin(p["path"])=={k:p[k] for k in ("bytes","sha256")},name
assert platform.system()=="Linux" and platform.machine()=="x86_64" and sys.byteorder=="little"
assert 8 in os.sched_getaffinity(0)
for f in R.glob("*.py"):ast.parse(f.read_bytes(),filename=str(f))
source_manifest=json.loads((S/"MATH_SOURCE_MANIFEST.json").read_text())
sources=[{**v,"path":v["path"].removeprefix("source/")} for v in source_manifest["files"]]
for f in sources:assert pin(S/"source"/f["path"])=={k:f[k] for k in ("bytes","sha256")}
compiler=json.loads((S/"RETAINED_COMPILER_BINDING.json").read_text())
for f in compiler["files"]:assert pin(Path(compiler["root"])/f["path"])=={k:f[k] for k in ("bytes","sha256")}
assert len(sources)==15 and len(compiler["files"])==52
tree=ast.parse((S/"source/functional_cases.py").read_bytes())
gate=ast.literal_eval(next(n.value for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="GATE_COUNTS" for t in n.targets)))
func=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="fixed_cases")
case_calls=[]
for n in func.body:
 if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="out" for t in n.targets):
  case_calls+=n.value.elts
 if isinstance(n,ast.AugAssign) and isinstance(n.target,ast.Name) and n.target.id=="out":
  case_calls+=n.value.elts
names=[ast.literal_eval(n.args[0]) for n in case_calls]
kinds=["head" if n.func.id=="head_changed" else ast.literal_eval(n.args[1]) for n in case_calls]
assert len(names)==len(set(names))==14 and kinds.count("head")==12 and kinds.count("probe")==2
worker_tree=ast.parse((R/"qualify_b49_chain.py").read_bytes())
observe=next(n for n in worker_tree.body if isinstance(n,ast.FunctionDef) and n.name=="install_entry_observer")
specs=next(n.value for n in observe.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="specs" for t in n.targets))
caps={ast.literal_eval(n.elts[2]):ast.literal_eval(n.elts[3]) for n in specs.elts}
defined=[m.group(1) for m in re.finditer(r"^fn ([A-Za-z0-9_]+)\(",(S/"source/b49_sigmoid_chain.hepta").read_text(),re.M)]
assert len(defined)==6
root_review=[R/"reviews/ROOT_B49_MATH_SOURCE_REVIEW.json",R/"reviews/ROOT_B49_MATH_SOURCE_REVIEW_ZH.md"]
bound_files=[S/"SOURCE_ONLY_PROTOCOL.json",S/"MATH_SOURCE_MANIFEST.json",S/"source/CONSTANT_EXACT_BOUND_RESULT.json",
 S/"source_preparation_run_v1/RESULT.json",S/"ABI_ZH.md",S/"METHOD_ZH.md",S/"RETAINED_COMPILER_BINDING.json",
 S/"PREPARATION_LIBRARY_RETENTION.json",S/"GIT_PUBLICATION_FULL_READBACK.json",
 R/"ABI_EXECUTION_ADDENDUM_ZH.md",R/"EXECUTION_METHOD_ZH.md",R/"LAUNCHER_REUSE_DIFF.patch",Path(__file__)]+root_review
p={"schema":"hepta.b49-chain.functional-execution-protocol.v1","execution_key":KEY,"preparation_root":str(R),
 "execution_root":str(OUT),"durable_claim_root":str(CLAIM),"source_root":str(S/"source"),"compiler_root":compiler["root"],
 "source_only_protocol":bound(S/"SOURCE_ONLY_PROTOCOL.json"),"math_source_manifest":bound(S/"MATH_SOURCE_MANIFEST.json"),
 "source_commit":"73d8f9dde898e63bc809767393da43b6577d3a06",
 "source_preparation_Library_file_id":"libfile_fde3_f-aed6b080fc1081919d1a8e369a3d3950_8da960a3c0b48191a74898256d846263",
 "source_preparation_archive":{"bytes":272401,"sha256":"c894edec48ba421b10a6c4de6918ddeaf75aee2b31ff91d26d683655ac550394"},
 "driver_files":[{"path":n,**pin(R/n)} for n in ["qualify_b49_chain.py","launch_b49_once.py","io_support.py"]],
 "source_files":sources,"compiler_files":compiler["files"],"bound_files":[bound(x) for x in bound_files],
 "host_files":host,"compiler_implementation_sha256":compiler["expected_implementation_sha256"],
 "generated_source":next(x for x in sources if x["path"]=="b49_sigmoid_chain.hepta"),
 "constant_file":next(x for x in sources if x["path"]=="CONSTANTS_FROZEN.json"),
 "planned_counts":gate,"case_names":names,"source_entry_caps":caps,
 "all_HIA_defined_functions":defined,
 "target_entrypoints":["hia_saved_b49_sigmoid_chain_v1","hia_b49_sigmoid_probe_v1"],
 "all_ELF_public_exports":sorted(["hia_saved_b49_sigmoid_chain_v1","hia_b49_sigmoid_probe_v1","b49_reciprocal_one_two_rne"]),
 "physical_target_return":"u64: ABI status high32, Core status low32","external_helper_calls":0,
 "native_foreign_buffer_cap_bytes":1048576,"native_count":14,"head_entry_call_count":12,"probe_entry_call_count":2,
 "positive_native_count":2,"refusal_native_count":12,"native_B49_rows":12,"native_sigmoid_rows":44,
 "reference_IEEE_add":1556,"reference_IEEE_mul":1544,"reference_IEEE_widen":588,
 "reference_true_sigmoid_intervals":44,"reference_true_sigmoid_degree":33,"reference_fixed_point_precision":192,
 "reference_outward_squarings_per_interval":11,
 "assembly_calls":1,"top_level_emit_calls":1,"compile_wrapper_calls":1,"total_actual_emit_entries":2,
 "linker_identity_query_count":1,"actual_link_count":1,"compile_wrapper_wall_seconds":20,
 "target_ELF_load_count":1,"process_global_host_handle_count":1,
 "glibc_fegetenv_calls":43,"glibc_fesetenv_calls":15,"glibc_mprotect_PROT_READ_calls":28,
 "anonymous_mapping_count":42,"hostile_MXCSR_installations":1,"hostile_MXCSR_u32":65509,
 "hostile_MXCSR_case":"valid_head12","fenv_bytes":32,"MXCSR_byte_offset":28,
 "fenv_scope":"full raw fenv retained; qualification asserts actual MXCSR before/after/restored",
 "launcher_prctl_parent_death_guard_calls":1,"linker_parent_death_guards":"retained helper for each of two commands",
 "CPU_hard_seconds_per_process":30,"CPU_complete_child_tree_pass_seconds":30,
 "wall_seconds":45,"outer_seconds":55,"termination_collection_seconds":5,
 "AS_bytes_per_worker_and_linker":536870912,"FSIZE_bytes_per_file":8388608,
 "launcher_own_CPU_hard_seconds":10,"launcher_AS_bytes":268435456,"cpu":8,"nice":15,
 "minimum_output_free_bytes":33554432,"minimum_durable_free_bytes":1048576,
 "maximum_observed_live_tree_members":2,"maximum_distinct_worker_and_linker_identities":3,
 "preparation_library_retention_required_before_fork":True,
 "source_generations_in_this_event":0,"old_native_gates_repeated":0,"actual_checkpoint_rows":0,
 "body_Actor_DP_solver_training_calls":0,"new_candidates":0,"MCP_calls":0,"owner_publications":0,
 "NumPy_bit_equivalence":False,"actual_checkpoint_quality_qualification":False,
 "known_B49_candidate_regressions":86,"NDU_quality_admission":False,"production_admission":False,
 "automatic_retry":False,"failure_policy":"same persistent key; preserve original failures/cost; read-only reconcile only"}
protocol_pin=write("PROTOCOL_FROZEN.json",p)
request={"schema":"hepta.b49-chain.native-functional-request.v1","execution_key":KEY,"one_shot":True,
 "protocol_sha256":protocol_pin["sha256"],"cwd":str(R),"automatic_retry":False,
 "authorization_state_at_freeze":"awaiting explicit root full execution review",
 "argv":[host["timeout"]["path"],"--signal=KILL","55s",host["python"]["path"],"-I","-S",
 str(R/"launch_b49_once.py"),str(R/"PROTOCOL_FROZEN.json"),protocol_pin["sha256"],str(OUT)]}
request_pin=write("REQUEST_FROZEN.json",request)
observation={"schema":"hepta.b49-chain.host-and-static-freeze.v1","host_files_all_original_pins":True,
 "source_and_compiler_pins_verified":67,"driver_files_verified":3,"bound_files_verified":len(bound_files),
 "platform":platform.system(),"machine":platform.machine(),"byteorder":sys.byteorder,
 "affinity":sorted(os.sched_getaffinity(0)),"python_version":sys.version,"source_and_driver_AST_only":True,
 "case_names_AST_only":names,"HIA_function_names_text_only":defined,
 "execution_root_exists":OUT.exists(),"claim_root_exists":CLAIM.exists(),
 "new_fixtures_references_compiler_native_model_calls":0,
 "free_tmp_bytes":os.statvfs("/tmp").f_bavail*os.statvfs("/tmp").f_frsize,
 "free_workspace_bytes":os.statvfs(R).f_bavail*os.statvfs(R).f_frsize}
write("STATIC_FREEZE_BINDING_RESULT.json",observation)
ready={"schema":"hepta.b49-chain.READY.v1","protocol":protocol_pin,"request":request_pin,
 "driver_files":p["driver_files"],"ABI_addendum":pin(R/"ABI_EXECUTION_ADDENDUM_ZH.md"),
 "method":pin(R/"EXECUTION_METHOD_ZH.md"),"native_calls":0,"pending_execution_review":True,
 "science_key":KEY,"source_and_compiler_files":67,"claim_absent":not CLAIM.exists(),"output_absent":not OUT.exists(),
 "next_step":"complete preparation Library retention, root reads worker/launcher/protocol/request, then at most one original request"}
write("READY_FOR_ROOT_EXECUTION_REVIEW.json",ready)
print(json.dumps(ready,sort_keys=True))

