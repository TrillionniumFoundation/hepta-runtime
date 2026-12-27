"""Pinned E6 renewal dependency inspection and preflight; no Torch or Actor calls."""
import argparse,copy,gzip,hashlib,io,json,math,os,platform,stat,sys,time
from pathlib import Path
MAX_FILE=4<<20
MAX_JSON=4<<20
CONTEXTS=tuple((dt,drive) for dt in (.25,.5,.75,1.5) for drive in (-1,0,1))
PHYSICAL_KEYS={"boundary","diffusion","gain","drift_bias","reset_plus","reset_minus","recovery_rate","reset_sd"}
TOL={"physical_abs":2e-14,"generator_abs":2e-12,"transition_abs":2e-11}
COUNTS={"law_rebuilds":0,"generator_calls":0,"matrix_exponentials":0,"Actor_calls":0,"world_evaluations":0,"explicit_RNG_calls":0}
BANK="no-new-observation predictive state probability at next boundary, two boundaries and deadline6; thresholds normalized(-.5,0,.5), strict>; actual scheduled future drives and durations"
TARGET="sign(X_deadline6)>0, including early submit; learned belief is not privileged posterior"
TOP={"schema","family","fit","n_grid","public_dimensions","head_dimensions","coordinates","confusion","nominal_raw","network","bank_semantics","target","core","parameter_count"}
CORE={"kind","tables","generators","raw","physical","optimizer_constraint"}
class DependencyError(RuntimeError):
 def __init__(self,code,message):self.code=code;super().__init__(message)
def need(ok,code,message):
 if not ok:raise DependencyError(code,message)
def encoded(d):return (json.dumps(d,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def value_pin(d):return pin(encoded(d))
def unique(pairs):
 d={}
 for k,v in pairs:
  need(k not in d,"DuplicateJSONKey",k);d[k]=v
 return d
def parse(b):
 try:return json.loads(b,object_pairs_hook=unique,parse_constant=lambda x:(_ for _ in ()).throw(ValueError("nonfinite JSON")))
 except (ValueError,UnicodeError) as e:raise DependencyError("InvalidJSON","finite duplicate-free JSON required") from e
def read_file(path,limit=MAX_FILE):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=limit,"InvalidFile","bounded independent regular file")
  out=[];size=0
  while True:
   b=os.read(fd,min(65536,limit-size+1))
   if not b:break
   out.append(b);size+=len(b);need(size<=limit,"InvalidFile","file grew")
  z=os.fstat(fd)
  need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns),"ChangedFile","unstable input")
  return b"".join(out)
 finally:os.close(fd)
def load_artifact(path):
 stored=read_file(path)
 if stored.startswith(b"\x1f\x8b"):
  with gzip.GzipFile(fileobj=io.BytesIO(stored),mode="rb") as f:raw=f.read(MAX_JSON+1)
  need(len(raw)<=MAX_JSON,"InvalidFile","expanded JSON bound")
 else:raw=stored
 doc=parse(raw);validate(doc)
 return doc,{"stored":pin(stored),"json_bytes":pin(raw),"canonical_JSON_with_newline":value_pin(doc)}
def number(x):
 need(type(x) in (float,int),"InvalidNumeric","numeric scalar required")
 try:value=float(x)
 except (ValueError,OverflowError) as e:raise DependencyError("InvalidNumeric","binary64 scalar required") from e
 need(math.isfinite(value),"InvalidNumeric","finite scalar required")
 if type(x) is int:need(abs(x)<=1<<53,"InvalidNumeric","exact binary64 integer required")
 return value
def vector(v,n):
 need(type(v) is list and len(v)==n,"Shape","vector shape")
 return [number(x) for x in v]
def matrix(m,n,k):
 need(type(m) is list and len(m)==n,"Shape","matrix rows")
 return [vector(row,k) for row in m]

def validate(a):
 need(type(a) is dict and set(a)==TOP,"Schema","exact joint-policy-v1 fields")
 need(a["schema"]=="joint-policy-v1" and a["family"]=="renewal","UnsupportedProfile","renewal joint-policy-v1 only")
 need(type(a["n_grid"]) is int and a["n_grid"]==31 and type(a["public_dimensions"]) is int and a["public_dimensions"]==43
      and a["head_dimensions"]==[85,48,4] and all(type(x) is int for x in a["head_dimensions"])
      and type(a["parameter_count"]) is int and a["parameter_count"]==4332,"UnsupportedProfile","fixed E6 dimensions")
 need(type(a["fit"]) is int and 0<=a["fit"]<1<<64,"Schema","fit u64")
 need(a["bank_semantics"]==BANK and a["target"]==TARGET,"Schema","semantic strings")
 vector(a["nominal_raw"],8)
 need(vector(a["coordinates"],33)==[i/16-1 for i in range(1,32)]+[-1.,1.],"Coordinates","normalized grid")
 confusion=matrix(a["confusion"],2,2)
 need(all(all(x>0 for x in row) and abs(math.fsum(row)-1)<=1e-12 for row in confusion),"Confusion","positive stochastic decoder")
 n=a["network"];need(type(n) is dict and set(n)=={"w1","b1","w2","b2"},"Schema","head fields")
 matrix(n["w1"],48,85);vector(n["b1"],48);matrix(n["w2"],4,48);vector(n["b2"],4)
 c=a["core"];need(type(c) is dict and set(c)==CORE and c["kind"]=="full_distribution_ctmc","Schema","CTMC fields")
 need(type(c["optimizer_constraint"]) is str and bool(c["optimizer_constraint"]),"Schema","constraint label")
 vector(c["raw"],8);need(type(c["physical"]) is dict and set(c["physical"])==PHYSICAL_KEYS,"Schema","physical fields")
 for x in c["physical"].values():number(x)
 need(type(c["generators"]) is dict and set(c["generators"])=={"-1","0","1"},"Schema","three generators")
 for q in c["generators"].values():
  q=matrix(q,33,33)
  need(all(abs(math.fsum(row))<=1e-7 for row in q)
       and all(q[i][j]>=-1e-12 for i in range(33) for j in range(33) if i!=j),"GeneratorAdmission","generator metadata")
 need(type(c["tables"]) is list and len(c["tables"])==12,"Contexts","twelve contexts")
 seen=[]
 for t in c["tables"]:
  need(type(t) is dict and set(t)=={"dt","drive","matrix"},"Schema","table fields")
  dt=number(t["dt"]);d=t["drive"]
  need(type(d) is int and (dt,d) in CONTEXTS and (dt,d) not in seen,"Contexts","unique fixed context")
  seen.append((dt,d));p=matrix(t["matrix"],33,33)
  need(all(all(x>=-1e-12 for x in row) and abs(math.fsum(row)-1)<=1e-9 for row in p),"TableAdmission","stochastic table")
 need(set(seen)==set(CONTEXTS),"Contexts","complete context domain")
 return a
FIELD_MAP={
 "numeric_execution":["family","n_grid","coordinates","confusion","network.w1","network.b1","network.w2","network.b2","core.tables[].dt","core.tables[].drive","core.tables[].matrix"],
 "numpy_admission_only":["schema","public_dimensions","head_dimensions"],
 "rust_additional_admission":["core.kind","core.generators","core.raw","core.physical","nominal_raw","parameter_count","bank_semantics","target","core.optimizer_constraint"],
 "not_numeric_execution_metadata":["fit","nominal_raw","parameter_count","bank_semantics","target","core.kind","core.optimizer_constraint","core.raw","core.physical","core.generators"],
 "derivation":["raw -> physical under learned-boundary factory","physical+n_grid+drive at reliability1 -> generators","generator[drive] and dt -> exponential table","normalized coordinates/confusion are separate inputs; physical boundary does not rescale joint-export coordinates"],
 "interpretation":"Axes overlap; numerically unused fields may be native admission inputs. Mapping is for pinned immutable-artifact E6 consumers."}
def execution_projection(a):
 return {"family":a["family"],"n_grid":a["n_grid"],"coordinates":a["coordinates"],"confusion":a["confusion"],
 "network":a["network"],"tables":sorted(a["core"]["tables"],key=lambda t:(t["dt"],t["drive"]))}
def inspect_artifact(a):
 validate(a)
 return {"schema":"hepta.wsp.e6-dependency-inspection.v1","profile":"pinned E6 renewal learned-boundary source",
  "artifact":value_pin(a),"execution_projection":value_pin(execution_projection(a)),
  "field_map":FIELD_MAP,"contexts":[list(x) for x in CONTEXTS],
  "physical_or_raw_field_change_alone_executes_in_numpy":False,"raw_to_table_numerical_consistency_verified":False,
  "quality_proved":False,"source_scope":"Static pinned-source mapping; no Actor invocation."}

SOURCE_PINS = {
  "joint_law.py": {
    "bytes": 4396,
    "sha256": "2e7f19a2534567e31370eea24dec096a309e4db4aa42770efbf544bed84bcf65"
  },
  "legacy_task.py": {
    "bytes": 12163,
    "sha256": "d8e88364932bb344e4df811f40163550e9c198b8e34778b5664c72367f4bde06"
  },
  "joint_model.py": {
    "bytes": 10575,
    "sha256": "250ec083ce30e11ea55c0347ed2fbc549be02a514e97c6da472699820afd3284"
  },
  "joint_native_policy.rs": {
    "bytes": 16990,
    "sha256": "424e42f9f100736ebb65c8ac0e6df06763d17576d93e4750c0435e0575197b4d"
  },
  "joint_deploy.py": {
    "bytes": 4445,
    "sha256": "c91ef40c484000e2a2b923425467c03fbbfb4e15a1f54856f6c850f9242c8e26"
  },
  "joint_task.py": {
    "bytes": 12845,
    "sha256": "51139ba57004f2a5d69381af2f781b3717404318f122d8b6bec8416004efffa5"
  },
  "joint_kernel.py": {
    "bytes": 10539,
    "sha256": "0439cf12f4519c29b1b079adb2ebc66eb86a252c59a2754770acc58ed5cff0e9"
  }
}

def verify_sources(path):
 root=Path(path).resolve(strict=True);raw={}
 for name,expected in SOURCE_PINS.items():
  b=read_file(root/name);need(pin(b)==expected,"SourceIdentity",name);raw[name]=b
 return root,raw
def rebuild(a,sources):
 validate(a);root,source=verify_sources(sources)
 need(not any(n=="torch" or n.startswith("torch.") for n in sys.modules),"TorchLoaded","Torch must not be imported")
 import numpy as np
 import scipy
 from scipy.linalg import expm
 need(np.__version__=="2.3.5" and scipy.__version__=="1.17.0","NumericalEnvironment","frozen NumPy/SciPy versions required")
 before=COUNTS.copy();start=time.process_time()
 namespace={"__name__":"hepta_pinned_independent_law","__file__":str(root/"joint_law.py")}
 exec(compile(source["joint_law.py"],str(root/"joint_law.py"),"exec"),namespace)
 law=namespace["IndependentLaw"](a["core"]["raw"],n_grid=31);COUNTS["law_rebuilds"]+=1
 physical={k:float(v) for k,v in law.physical.items()};q={};tables={}
 for drive in (-1,0,1):
  q[drive]=law.generator(drive);COUNTS["generator_calls"]+=1
  need(q[drive].shape==(33,33) and np.isfinite(q[drive]).all(),"RebuildNumeric","finite generator")
 for dt,drive in CONTEXTS:
  p=expm(float(dt)*q[drive]);COUNTS["matrix_exponentials"]+=1
  need(np.isfinite(p).all() and float(p.min())>=-2e-12
       and float(np.max(np.abs(p.sum(1)-1)))<=2e-11,"RebuildNumeric","existing independent transition envelope")
  tables[(dt,drive)]=p
 need(not any(n=="torch" or n.startswith("torch.") for n in sys.modules),"TorchLoaded","unexpected Torch import")
 evidence={"schema":"hepta.wsp.e6-live-numerical-rebuild.v1",
  "raw":value_pin(a["core"]["raw"]),"source_pins":SOURCE_PINS,
  "environment":{"numpy":np.__version__,"scipy":scipy.__version__,"python":platform.python_version(),"dtype":"float64"},
  "method":"pinned IndependentLaw physical/generator plus scipy.linalg.expm for every frozen context",
  "contexts":[list(x) for x in CONTEXTS],"counter_delta":{k:COUNTS[k]-before[k] for k in COUNTS},
  "rebuild_body_CPU_seconds":time.process_time()-start,"quality_proved":False,
  "bitwise_original_Torch_recovery":False,"certified_all_input_error_bound":False}
 return physical,q,tables,evidence
def numerical_check(a,sources):
 import numpy as np
 physical,q,tables,evidence=rebuild(a,sources)
 per_physical={k:abs(float(a["core"]["physical"][k])-physical[k]) for k in sorted(PHYSICAL_KEYS)}
 per_generator={str(d):float(np.max(np.abs(np.asarray(a["core"]["generators"][str(d)],dtype=np.float64)-q[d]))) for d in (-1,0,1)}
 observed={(float(t["dt"]),int(t["drive"])):t["matrix"] for t in a["core"]["tables"]}
 per_table=[{"dt":dt,"drive":d,"max_abs_error":float(np.max(np.abs(np.asarray(observed[(dt,d)],dtype=np.float64)-tables[(dt,d)])))} for dt,d in CONTEXTS]
 maxima={"physical_abs":max(per_physical.values()),"generator_abs":max(per_generator.values()),
         "transition_abs":max(x["max_abs_error"] for x in per_table)}
 passed=all(maxima[k]<=TOL[k] for k in TOL)
 return {"schema":"hepta.wsp.e6-numerical-dependency-check.v1",
  "status":"numerically_consistent" if passed else "numerical_mismatch",
  "passed":passed,"artifact":value_pin(a),"tolerances":TOL.copy(),"maximum_errors":maxima,
  "physical_errors":per_physical,"generator_errors":per_generator,"table_errors":per_table,
  "live_rebuild":evidence,"source_pin_alone_is_proof":False,"quality_proved":False,
  "scope":"Complete candidate arrays compared with actual pinned independent replay at fixed tolerances; no bitwise Torch or model-quality claim."}
def materialize_engineering(a,sources):
 child=copy.deepcopy(a);child["core"]["raw"][2]=float(child["core"]["raw"][2])+.25
 physical,q,tables,evidence=rebuild(child,sources)
 child["core"]["physical"]=physical
 child["core"]["generators"]={str(d):q[d].tolist() for d in (-1,0,1)}
 child["core"]["tables"]=[{"dt":float(t["dt"]),"drive":int(t["drive"]),
    "matrix":tables[(float(t["dt"]),int(t["drive"]))].tolist()} for t in a["core"]["tables"]]
 validate(child)
 need(encoded(child["network"])==encoded(a["network"]),"EngineeringScope","head must remain fixed")
 return child,{"schema":"hepta.wsp.e6-engineering-materialization.v1","parent":value_pin(a),"candidate":value_pin(child),
  "operation":"core.raw[2] += 1/4; rebuild physical, generators and all stored tables",
  "live_rebuild":evidence,"quality_improvement_claim":False,"original_input_modified":False}

def preflight(parent,candidate,sources,external_evidence=None):
 validate(parent);validate(candidate);verify_sources(sources)
 changed_top=[k for k in sorted(TOP) if encoded(parent[k])!=encoded(candidate[k])]
 changed_core=[k for k in sorted(CORE) if encoded(parent["core"][k])!=encoded(candidate["core"][k])]
 projection_equal=encoded(execution_projection(parent))==encoded(execution_projection(candidate))
 core_equal=encoded(parent["core"])==encoded(candidate["core"])
 result={"schema":"hepta.wsp.e6-patch-preflight.v1","parent":value_pin(parent),"candidate":value_pin(candidate),
  "changed_top_fields":changed_top,"changed_core_fields":changed_core,
  "execution_projection_identical":projection_equal,"complete_core_value_identity":core_equal,
  "external_evidence_received":external_evidence is not None,
  "external_evidence_identity":None if external_evidence is None else value_pin(external_evidence),
  "external_evidence_authoritative":False,"ready_for_isolated_evaluation":False,
  "functional_repair_proved":False,"quality_proved":False,"production_update_authorized":False,
  "old_gauge_theorem_rerun":False}
 if projection_equal:
  return {**result,"status":"rejected_no_executable_change",
   "reason":"Metadata/raw/physical/generator changes alone do not alter the pinned NumPy executable payload. No functional-repair label is supported.",
   "live_rebuild_performed":False}
 unsupported=[k for k in changed_top if k not in ("network","core")]
 if unsupported:
  return {**result,"status":"rejected_unsupported_dependency_edit","unsupported_fields":unsupported,"live_rebuild_performed":False}
 if core_equal and changed_top==["network"]:
  return {**result,"status":"head_edit_inherits_exact_unchanged_core","ready_for_isolated_evaluation":True,
   "live_rebuild_performed":False,"baseline_dependency_consistency_verified_in_this_call":False,
   "reason":"The entire baseline core is value-identical; this does not independently certify baseline physics or candidate quality."}
 if "network" in changed_top:
  return {**result,"status":"rejected_mixed_head_and_physics_edit","live_rebuild_performed":False,
   "reason":"This narrow profile requires separate head and physics proposals."}
 if any(k not in ("raw","physical","generators","tables") for k in changed_core) or "raw" not in changed_core:
  return {**result,"status":"rejected_unsupported_dependency_edit","live_rebuild_performed":False,
   "reason":"Renewal physics update must change its raw source and retain kind/constraint/layout profile."}
 check=numerical_check(candidate,sources)
 return {**result,"status":"physics_dependencies_numerically_consistent" if check["passed"] else "rejected_numeric_dependency_mismatch",
  "ready_for_isolated_evaluation":check["passed"],"live_rebuild_performed":True,"dependency_check":check,
  "reason":"Only live full dependency replay determines this numerical preflight result; quality remains unproved."}

def main():
 p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="command",required=True)
 x=sub.add_parser("inspect");x.add_argument("--artifact",required=True);x.add_argument("--sources",required=True);x.add_argument("--replay",action="store_true")
 x=sub.add_parser("patch-preflight");x.add_argument("--parent",required=True);x.add_argument("--candidate",required=True);x.add_argument("--sources",required=True);x.add_argument("--external-evidence")
 args=p.parse_args();start=time.process_time()
 try:
  verify_sources(args.sources)
  if args.command=="inspect":
   artifact,identity=load_artifact(args.artifact);answer=inspect_artifact(artifact);answer["input"]=identity
   if args.replay:
    answer["dependency_check"]=numerical_check(artifact,args.sources)
    answer["raw_to_table_numerical_consistency_verified"]=answer["dependency_check"]["passed"]
   code=0 if not args.replay or answer["dependency_check"]["passed"] else 3
  else:
   parent,pi=load_artifact(args.parent);child,ci=load_artifact(args.candidate)
   external=None if args.external_evidence is None else parse(read_file(args.external_evidence,65536))
   answer=preflight(parent,child,args.sources,external);answer["parent_input"]=pi;answer["candidate_input"]=ci
   code=0 if answer["ready_for_isolated_evaluation"] else 3
 except (DependencyError,OSError) as e:
  answer={"schema":"hepta.wsp.e6-preflight-error.v1","status":"rejected","error":{"code":getattr(e,"code",type(e).__name__),"message":str(e)},"quality_proved":False};code=3
 answer["workload_counters"]=COUNTS.copy();answer["body_CPU_seconds"]=time.process_time()-start
 answer["Torch_imported"]=any(n=="torch" or n.startswith("torch.") for n in sys.modules)
 print(json.dumps(answer,sort_keys=True,allow_nan=False));return code
if __name__=="__main__":raise SystemExit(main())
