"""Create-only byte bindings and protocol; no scientific modules or target invocation."""
from pathlib import Path
import ast,hashlib,json,os,shlex,stat,struct,sys,zipfile
ROOT=Path(__file__).resolve().parent
BASE=ROOT.parent.parent
KEY="wsp601614-b49-saved2288-native-belief-only-20261220-v1"
PAIR=BASE/"paired2288_preparation_v1/local_inputs16"
SCI=BASE/"paired2288_execution_local_v1/wsp601614-belief49-paired2288-20261220-v1/scientific"
COMMON=ROOT.parent
OUT=Path("/tmp/wsp601614-b49-saved2288-native-belief-only-20261220-v1")
CLAIM=COMMON/"b49_saved2288_execution_claim_v1"
N=2288

def need(v,m):
 if not v:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(v):return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def read(path,cap=32<<20):
 need(path.is_absolute() and path.resolve()==path,"canonical source")
 a=path.stat();need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=cap,"bounded single-link source")
 b=path.read_bytes();z=path.stat()
 need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns) and len(b)==a.st_size,"stable source")
 return b
def pin(path):
 b=read(path);return {"path":str(path),"bytes":len(b),"sha256":sha(b)}
def write(path,b):
 with path.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
def add_file(table,name,path,expected=None):
 v=pin(path)
 if expected is not None:need((v["bytes"],v["sha256"])==(expected["bytes"],expected["sha256"]),"original source/output manifest "+name)
 table[name]=v
 return v
def b49_words(raw):
 length=struct.unpack_from("<Q",raw)[0];head=json.loads(raw[8:8+length]);base=8+length
 need(head["network.w2"]["dtype"]==head["network.b2"]["dtype"]=="F32" and head["network.w2"]["shape"]==[4,48] and head["network.b2"]["shape"]==[4],"original B49 layout")
 w=base+head["network.w2"]["data_offsets"][0]+144*4;b=base+head["network.b2"]["data_offsets"][0]+12
 words=list(struct.unpack_from("<48I",raw,w))+[struct.unpack_from("<I",raw,b)[0]]
 need(all(x&0x7f800000!=0x7f800000 for x in words),"finite original parameter words")
 return words

def main():
 need(not OUT.exists() and not CLAIM.exists(),"same scientific key has never run")
 need(sha(read(ROOT/"PREPARATION_CLAIM.json"))=="476ba0737ff775ca3066f0b75cac290e70948a5dcf399511b1ab7a1c391aedae","original source-only attempt retained")
 need(sorted(x.name for x in (ROOT/"private_inputs").iterdir())==["SOURCE_OWNER_BINDING.json"],"only original source-owner prefix exists")
 need(sha(read(ROOT/"private_inputs/SOURCE_OWNER_BINDING.json"))=="72bcf47d3eec026cab4555f2232b3455d7dd2d7bf7896bb4688a5924eaca2308","original provenance bytes")
 need(not (ROOT/"PROTOCOL_FROZEN.json").exists() and not (ROOT/"REQUEST_FROZEN.json").exists(),"no previous completed freeze")
 write(ROOT/"SOURCE_PREPARATION_RECONCILIATION.json",enc({"execution_key":KEY,"prior_source_only_failure":"network tensor-name lookup before any wire/reference/native","same_source_owner_prefix_preserved":True,"new_native_reference_model_compiler_calls":0,"scientific_key_changed":False}))
 data={}
 protocol=read(PAIR/"PROTOCOL_FROZEN.json")
 need(sha(protocol)=="af2a6664f6fa44b76be78dc282544cb8074c35d09e59e18f73c1ee3444c22a87","original paired protocol")
 pp=json.loads(protocol)
 result=read(SCI/"RESULT.json")
 need(sha(result)=="e8f808cfe34af37bc36e46e8b8d866babca27aa0cb25f80efbcdeaab7396b062","original paired result")
 pr=json.loads(result);output_pins={v["path"]:v for v in pr["outputs"]}
 need(pr["scientific_completed"] is True and pr["candidate_sha256"]==pp["candidate_sha256"] and not pr["deployment_eligible"],"original completed/rejected pair")
 for name in ("BP4","CANDIDATE","IDENTITIES","LABELS","MASKS"):
  spec=pp["files"][name];add_file(data,name,PAIR/spec["name"],spec)
 add_file(data,"PAIRED_PROTOCOL",PAIR/"PROTOCOL_FROZEN.json")
 add_file(data,"PAIRED_RESULT",SCI/"RESULT.json")
 add_file(data,"PAIRED_WORKER",PAIR/pp["worker"]["name"],pp["worker"])
 add_file(data,"PAIRED_ACTOR_SOURCE",PAIR/pp["files"]["ACTOR_SOURCE"]["name"],pp["files"]["ACTOR_SOURCE"])
 add_file(data,"PAIRED_ROOT_REVIEW",BASE/"paired2288_root_review_v1/ROOT_SAVED_OUTPUT_REVIEW.json")
 add_file(data,"H",SCI/"CURRENT_H48.f64le",output_pins["CURRENT_H48.f64le"])
 for name in ("ARRAY_PROVENANCE.json","PROFILE_BEFORE.json","PROFILE_AFTER.json"):
  add_file(data,name.removesuffix(".json"),SCI/name,output_pins[name])
 for arm in ("BASELINE","CANDIDATE"):
  for role,suffix in (("OUT4","f64le"),("P","f64le"),("Q6","f64le"),("ACTIONS","uint8"),("MATCHES","uint8")):
   name=arm+"_"+role+"."+suffix
   add_file(data,arm+"_"+role,SCI/name,output_pins[name])
 need(data["BP4"]["sha256"]=="1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134" and data["CANDIDATE"]["sha256"]=="b980a64de159f9f6c1b7aaf4881d088c62a5e64599d76549b46f4b0950635feb","two original models only")
 source_root=COMMON/"belief_chain_source_preparation_v1"
 reference_root=source_root/"source"
 reference_modules={n:pin(reference_root/(n+".py")) for n in ("belief_layout","belief_codec","fp_word_oracle","independent_sigmoid_interval")}
 chain_profile=pin(COMMON/"belief_chain_qualified_v1/B49_CHAIN_RESEARCH_PROFILE.json")
 argmax_root=COMMON/"quantized13452_preparation_v1/retained_argmax"
 argmax_artifact=pin(argmax_root/"kernel/ARTIFACT.json")
 kernels={"head":pin(COMMON/"belief_chain_qualified_v1/b49_sigmoid_chain.so"),
          "argmax":pin(argmax_root/"kernel/f64_first_legal_argmax.so")}
 need(kernels["head"]["sha256"]=="ef57f123f94f2190f8715d7bb6b0266acb856e30a1c7d436c2d9aaaed3c02761" and kernels["argmax"]["sha256"]=="d101fb3671fbdf609d25273d485c649a41e88a01b97887c79644e1fb83d4bd24","two immutable qualified ELFs")
 cp=json.loads(read(Path(chain_profile["path"])));ap=json.loads(read(argmax_root/"PROTOCOL_FROZEN.json"))
 need(cp["kernel_sha256"]==kernels["head"]["sha256"] and ap["format"]["maximum_rows"]==4096 and ap["format"]["maximum_input_bytes"]==229424,"actual retained ABI capacities")
 owner={"schema":"hepta.saved2288-source-binding.v1","execution_key":KEY,
        "role":"source provenance only; not runtime owner authentication","original_scientific_key":pp["scientific_key"],
        "paired_protocol_sha256":sha(protocol),"paired_result_sha256":sha(result),
        "baseline_sha256":data["BP4"]["sha256"],"candidate_sha256":data["CANDIDATE"]["sha256"],
        "original_H48_sha256":data["H"]["sha256"],"ordered_identity_sha256":data["IDENTITIES"]["sha256"],
        "score_semantics":"saved Q0..3 plus newly computed B49/clip/sigmoid/both terminals",
        "native_Q147_body_law_or_DP":False,"production_admission":False}
 need(read(ROOT/"private_inputs/SOURCE_OWNER_BINDING.json")==enc(owner),"same original source-owner identity after source-only repair")
 owner_pin=pin(ROOT/"private_inputs/SOURCE_OWNER_BINDING.json")
 h=read(Path(data["H"]["path"]));need(len(h)==878592,"complete original H")
 hidden=bytearray()
 for i in range(N):hidden.extend(h[i*384:(i+1)*384]);hidden.extend(struct.pack("<Q",0x3ff0000000000000))
 hidden_sha=sha(hidden);heads={};headers={}
 for arm,role in (("BASELINE","BP4"),("CANDIDATE","CANDIDATE")):
  weights=struct.pack("<49Q",*b49_words(read(Path(data[role]["path"]))))
  header=struct.pack("<8Q",int.from_bytes(b"HB49CH01","little"),1,N,392,49,8,N,0)
  for value in (data[role]["sha256"],hidden_sha,data["IDENTITIES"]["sha256"],chain_profile["sha256"],owner_pin["sha256"],sha(weights)):
   header+=bytes.fromhex(value)
  need(len(header)==256,"closed exact header")
  wire=header+weights+hidden;need(len(wire)==897544,"closed full wire extent")
  file=ROOT/"private_inputs"/(arm+"_HEAD_INPUT.bin");write(file,wire)
  heads[arm]=pin(file);headers[arm]=header.hex()
 retained=[]
 for value in list(reference_modules.values())+[chain_profile,argmax_artifact,*kernels.values()]:retained.append(value)
 paths=[
 source_root/"METHOD_ZH.md",source_root/"ABI_ZH.md",source_root/"MATH_SOURCE_MANIFEST.json",
 reference_root/"b49_sigmoid_chain.hepta",reference_root/"CONSTANTS_FROZEN.json",reference_root/"CONSTANT_EXACT_BOUND_RESULT.json",
 COMMON/"belief_chain_execution_preparation_v1/ABI_EXECUTION_ADDENDUM_ZH.md",
 COMMON/"belief_chain_execution_preparation_v1/PROTOCOL_FROZEN.json",
 COMMON/"belief_chain_qualified_v1/QUALIFICATION_RESULT.json",COMMON/"belief_chain_qualified_v1/LAUNCH_RESULT.json",
 COMMON/"belief_chain_qualified_v1/ACTUAL_LIBRARY_RETENTION.json",
 argmax_root/"PROTOCOL_FROZEN.json",argmax_root/"source/generate_argmax.py",argmax_root/"source/f64_first_legal_argmax.hepta",
 argmax_root/"evidence/output/RESULT.json",
 COMMON/"quantized13452_preparation_v1/launch_transfer_once.py",
 COMMON/"quantized13452_qualified_v1/WORKER_RESULT.json",COMMON/"quantized13452_qualified_v1/LAUNCH_RESULT.json",
 COMMON/"quantized13452_qualified_v1/ACTUAL_LIBRARY_RETENTION.json",
 ]
 retained.extend(pin(path) for path in paths)
 retained.extend(pin(path) for path in sorted((ROOT/"source_preparation_failure_v1").iterdir()))
 retained.extend(pin(ROOT/name) for name in ("SOURCE_PREPARATION_FAILURE_V1.json","SOURCE_PREPARATION_RECONCILIATION.json"))
 drivers=[pin(ROOT/name) for name in ("native_belief_saved.py","binding_integrity.py","io_support.py","launch_belief_saved_once.py",
 "freeze_preparation_once.py","METHOD_FOR_REVIEW_ZH.md","LAUNCHER_FROM_QUALIFIED_TRANSFER.diff","SOURCE_PREPARATION_NAME_FIX.diff")]
 for file in ROOT.glob("*.py"):ast.parse(read(file),filename=str(file))
 hp=json.loads(read(COMMON/"quantized13452_preparation_v1/PROTOCOL_FROZEN.json"))["host_files"]
 host={name:dict(hp[name]) for name in ("python","libc","libm","fenv_header","timeout")}
 for value in host.values():
  actual=pin(Path(value["path"]));need(all(actual[k]==value[k] for k in ("path","bytes","sha256")) and Path(value["path"]).stat().st_nlink==1,"same actual host image")
 need(8 in os.sched_getaffinity(0),"actual CPU8 available")
 inputs=list(data.values())+list(heads.values())+[owner_pin]
 all_paths=[v["path"] for v in drivers+retained+inputs+list(host.values())]
 need(len(all_paths)==len(set(all_paths)),"unique complete source/input/host closure")
 same50=pp["same50_positions"];need(len(same50)==len(set(same50))==50 and 2131 in same50,"original fifty identities")
 p={"schema":"hepta.native-Belief-only-saved2288.protocol.v1","execution_key":KEY,"preparation_root":str(ROOT),
    "execution_root":str(OUT),"durable_claim_root":str(CLAIM),"cpu":8,"nice":15,"host_files":host,
    "driver_files":drivers,"retained_files":retained,"input_files":inputs,"complete_pin_count":len(all_paths),
    "data":data,"head_inputs":heads,"head_headers_hex":headers,"hidden49_sha256":hidden_sha,
    "source_owner_binding":owner_pin,"chain_profile":chain_profile,"argmax_artifact":argmax_artifact,
    "reference_root":str(reference_root),"reference_modules":reference_modules,"kernels":kernels,
    "all_chain_exports":cp["actual_public_exports"],"native_called_exports":["hia_saved_b49_sigmoid_chain_v1","hia_f64_first_legal_argmax_v1"],
    "probe_and_scalar_helper_calls":0,"baseline_sha256":data["BP4"]["sha256"],"candidate_sha256":data["CANDIDATE"]["sha256"],
    "states":N,"arms":["BASELINE","CANDIDATE"],"same50_positions":same50,
    "expected_saved_quality_summary":{"rows":2288,"baseline_matches":2267,"candidate_matches":2186,"corrections":5,"regressions":86,"both_incorrect":16,"action_changes":91},
    "saved_Q0_through_Q3_preserved":True,"native_calls":4,"head_calls":2,"argmax_calls":2,
    "native_head_rows":4576,"native_argmax_rows":4576,"integer_head_reference_rows":4576,
    "independent_sigmoid_reference_rows":4576,"independent_exact_error_comparisons":13728,
    "native_vs_NumPy_exact_dyadic_difference_pairs":18304,"saved_action_equalities":4576,"new_action_label_equalities":4576,
    "saved_non_B_Q_words":18304,"recomputed_native_terminal_words":9152,"reference_exp_interval_bytes":292864,
    "reference_head_add":224224,"reference_head_mul":219648,"reference_head_widen":224224,
    "native_chain_add_mul":649792,"native_F32_widens":224224,"operation_count_scope":"source-defined, not hardware/profiler trace",
    "old_gamma97_proof_rederived":False,"reference_dot_error_bound_evaluations":0,
    "reference_interval_precision_bits":192,"reference_alternating_degree":33,"reference_outward_squarings":11,
    "probability_bound_strict":"2^-47 relative to ideal sigmoid(native clipped z)","each_terminal_bound_strict":"2^-46",
    "NumPy_exp_error_bound_assumed":False,"NumPy_bit_equivalence_required":False,
    "native_Q147_calls":0,"body_H_Actor_law_DP_optimizer_training_calls":0,"MCP_owner_patch_calls":0,
    "new_parameter_choice_or_candidates":0,"assembly_emission_linker_build_calls":0,"old_functional_gates_repeated":0,
    "ELF_load_calls":2,"process_global_host_handle_calls":1,"anonymous_mappings":10,"mprotect_readonly_calls":6,
    "fegetenv_calls":12,"fesetenv_calls":4,"fenv_bytes":32,"MXCSR_offset":28,"whole_fenv_equality_claimed":False,
    "physical_target_return":"capture complete u64; expected whole zero; 6 scalar head and4 scalar argmax arguments",
    "worker_CPU_seconds":30,"worker_AS_bytes":512<<20,"FSIZE_bytes":8<<20,"launcher_CPU_seconds":10,
    "launcher_AS_bytes":256<<20,"group_wall_seconds":45,"outer_seconds":55,"max_worker_children":0,
    "output_aggregate_cap_bytes":8<<20,"terminal_reserve_bytes":262144,"terminal_file_cap_bytes":131072,
    "ordinary_file_cap_bytes":2<<20,"expected_complete_binary_science_outputs_bytes":1148928,
    "minimum_output_free_bytes":32<<20,"minimum_durable_free_bytes":1<<20,
    "failure_policy":"no second execution; durable intent is not a return; any unknown only same-key read-only reconciliation",
    "completed_numeric_or_policy_mismatch":"finish only the other fixed arm and refuse; no new candidate or row",
    "archive_host_binary_exclusion":"installed host Python/libc/libm/timeout and fenv header are pinned, not duplicated into archive",
    "source_preparation_failed_attempts":1,"source_preparation_reconciliations":1,
    "NDU_quality_admission":False,"production_admission":False,"new_scientific_executions_so_far":0}
 write(ROOT/"PROTOCOL_FROZEN.json",enc(p));ph=sha(read(ROOT/"PROTOCOL_FROZEN.json"))
 argv=[host["timeout"]["path"],"--signal=KILL","55s",host["python"]["path"],"-I","-S",str(ROOT/"launch_belief_saved_once.py"),
       str(ROOT/"PROTOCOL_FROZEN.json"),ph,str(OUT)]
 request={"schema":"hepta.b49-saved2288-exact-request.v1","execution_key":KEY,"argv":argv,"cmd":shlex.join(argv),
          "protocol_sha256":ph,"tool":"exec_command","new_executions_so_far":0,"approval_required_before_dispatch":True}
 write(ROOT/"REQUEST_FROZEN.json",enc(request))
 ready={"schema":"hepta.b49-saved2288-source-ready.v1","execution_key":KEY,"protocol":pin(ROOT/"PROTOCOL_FROZEN.json"),
        "request":pin(ROOT/"REQUEST_FROZEN.json"),"all_pins":len(all_paths),"bound_input_bytes":sum(v["bytes"] for v in inputs),
        "source_AST_only_checked":True,"pure_byte_head_wires_prepared":2,"native_reference_model_compiler_calls":0,
        "execution_and_durable_roots_absent":not OUT.exists() and not CLAIM.exists(),"expected_target_calls":4,
        "expected_reference_head_and_sigmoid_rows_each":4576}
 write(ROOT/"READY_FOR_ROOT_REVIEW.json",enc(ready))
 archive=Path("/tmp/Hepta_Belief49_Native_Saved2288_Preparation_20261220_v1.private.zip")
 files=[]
 for group,items in (("drivers",drivers),("retained",retained),("inputs",inputs)):
  for i,v in enumerate(items):files.append((group+"/%03d_%s"%(i,Path(v["path"]).name),read(Path(v["path"])),v["path"]))
 for name in ("PREPARATION_CLAIM.json","PROTOCOL_FROZEN.json","REQUEST_FROZEN.json","READY_FOR_ROOT_REVIEW.json"):
  files.append(("freeze/"+name,read(ROOT/name),str(ROOT/name)))
 manifest={"schema":"hepta.b49-saved2288-complete-preparation-archive.v1","execution_key":KEY,"no_scientific_execution":True,
  "files":[{"path":n,"source_path":s,"bytes":len(b),"sha256":sha(b)} for n,b,s in files],
  "installed_host_pins_not_copied":host,"exact_reference_modules_not_evaluated":True}
 with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
  for n,b,s in files:z.writestr(n,b)
  z.writestr("COMPLETE_MANIFEST.json",enc(manifest))
 with zipfile.ZipFile(archive) as z:
  need(len(z.namelist())==len(files)+1,"complete archive members")
  for n,b,s in files:need(z.read(n)==b,"complete archive byte identity")
 receipt={"path":str(archive),"bytes":archive.stat().st_size,"sha256":sha(read(archive)),"members":len(files)+1,
          "all_members_verified":True,"protocol_sha256":ph,"new_native_reference_model_compiler_calls":0}
 write(ROOT/"PREPARATION_ARCHIVE_RECEIPT.json",enc(receipt))
 print(json.dumps({"ready":ready,"archive":receipt},sort_keys=True))

if __name__=="__main__":main()
