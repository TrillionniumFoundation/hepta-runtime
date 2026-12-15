"""One retained-byte audit/archive of completed LP/PG new32 output. No model/DP/solver."""
import hashlib,io,json,os,resource,signal,stat,sys,tarfile,time,traceback
from fractions import Fraction as F
from pathlib import Path
ROOT=Path("/home/qian-qi/wsp_fair_fixed_lp_pg_new32_20261215_5177_v3/run_v1")
OUT=ROOT.parent/"retention_audit_v1"
PINS={"RESULTS.json":(174678,"d4358b749231a6da832578718859607d27b311d75eb52048cd5115ea49946746"),"MANIFEST.json":(21519,"b1ba51df65cc871159ff67e1edcdc52200b4a769e0c32a4be826627a2768866f"),"COMPLETE.json":(657,"0d4106c9f8478cd94974eaa5b1df15c9e48eaa7c48a144353f99ea545304cb4c")}
ARMS=("direct_lp","projected_supergradient");LAWS=("learned","independent")
os.umask(0o077);os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,)*2)
resource.setrlimit(resource.RLIMIT_CPU,(60,65))
resource.setrlimit(resource.RLIMIT_FSIZE,(32*1024**2,)*2)
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
def alarm(a,b):raise TimeoutError("90 second audit/archive limit")
signal.signal(signal.SIGALRM,alarm);signal.alarm(90)
sys.set_int_max_str_digits(100000)
start=time.monotonic();cpu=time.process_time();checks=0
def need(ok,msg):
 global checks
 checks+=1
 if not ok:raise ValueError(msg)
def ident(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def encode(v):return (json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def sync(p):
 fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
def write(name,raw):
 with (OUT/name).open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 sync(OUT);return ident(raw)
def read(path,expected):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and a.st_size<=16*1024**2,"bounded file")
  raw=b""
  while True:
   part=os.read(fd,1048576)
   if not part:break
   raw+=part
  b=os.fstat(fd)
  need(all(getattr(a,k)==getattr(b,k) for k in ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")),"stable file")
  need(ident(raw)==expected,"file identity:"+str(path))
  return raw
 finally:os.close(fd)
def pair(v):
 need(len(v)==16,"paired16")
 strings=[str(x) for x in v]
 return {"count":16,"mean_exact":str(sum(v,F(0))/16),"minimum_exact":str(min(v)),"maximum_exact":str(max(v)),"negative":sum(x<0 for x in v),"zero":sum(x==0 for x in v),"positive":sum(x>0 for x in v),"exact_vector_sha256":hashlib.sha256(json.dumps(strings,sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()}
OUT.mkdir(exist_ok=False);sync(OUT.parent);sync(OUT)
source=sys.orig_argv[sys.orig_argv.index("-c")+1].encode()
write("SOURCE.py",source)
write("ATTEMPT.json",encode({"schema":"lp-pg-new32-retention-audit-v1","status":"STARTED","no_retry":True,"source":ident(source),"original_scientific_job":"1a278a65538-10ced-1cac6","new_model_forward":0,"new_DP":0,"new_solver":0,"new_native":0}))
try:
 need(os.statvfs(OUT).f_bavail*os.statvfs(OUT).f_frsize>=128*1024**2,"free disk admission")
 raws={name:read(ROOT/name,{"bytes":x[0],"sha256":x[1]}) for name,x in PINS.items()}
 manifest=json.loads(raws["MANIFEST.json"]);res=json.loads(raws["RESULTS.json"]);done=json.loads(raws["COMPLETE.json"])
 need(done["results"]==ident(raws["RESULTS.json"]) and done["manifest"]==ident(raws["MANIFEST.json"]),"complete crosslinks")
 need(done["status"]==res["status"]=="COMPLETE_MEASUREMENT_NO_AUTOMATIC_ADOPTION","completed status")
 files=manifest["files"];need(len(files)==166,"manifest166")
 names=set(files)|{"MANIFEST.json","COMPLETE.json"}
 actual={str(p.relative_to(ROOT)) for p in ROOT.rglob("*") if p.is_file()}
 need(names==actual and len(names)==168,"complete original file set")
 for name,expected in files.items():
  need(not Path(name).is_absolute() and ".." not in Path(name).parts,"relative member")
  if name in raws:need(ident(raws[name])==expected,"already read identity")
  else:raws[name]=read(ROOT/name,expected)
 total=sum(len(x) for x in raws.values());need(total==83348744,"original byte total")
 rows=[json.loads(raws["worlds/"+split+"_"+str(i).zfill(2)+".json"]) for split in ("iid","ood") for i in range(16)]
 need(sum(r["states"] for r in rows)==15066,"state total")
 for row in rows:
  cf=row["complete_forward"];n=row["states"]
  need(cf["original_A_reused_complete_predict_calls"]==n and cf["new_original_A_predict_calls"]==0 and cf["separate_hidden_audit_calls"]==0,"forward reuse scope")
  for arm in ARMS:
   f=cf["arms"][arm]
   need(f["actual_complete_predict_calls"]==n and f["returned_representation_matches_retained_A"] is True and f["terminal_scores_and_belief_words_match_retained_A"] is True and f["internal_H_independently_captured"] is False,"full forward receipts")
  need(cf["arms"][ARMS[0]]["returned_representation_sha256"]==cf["arms"][ARMS[1]]["returned_representation_sha256"],"same representations")
 for split in ("iid","ood"):
  selected=[r for r in rows if r["split"]==split];need(len(selected)==16,"split16")
  for law in LAWS:
   g=res["summary"]["groups"][split+"/"+law];need(g["state_count"]==sum(r["states"] for r in selected) and g["world_count"]==16,"group extent")
   roots_by_arm={}
   for arm in ARMS:
    es=[r["laws"][law]["arms"][arm] for r in selected]
    roots=[F(e["normalized_delta_from_A"]["root_exact"]) for e in es]
    vals=[F(e["normalized_value"]["root_exact"]) for e in es]
    base=[F(r["laws"][law]["reused_A"]["normalized_value"]["root_exact"]) for r in selected]
    for x,y,z in zip(vals,base,roots):need(x-y==z,"world delta identity")
    roots_by_arm[arm]=roots;actual=g["arms"][arm]
    need(pair(roots)==actual["paired_root_delta"],"paired root summary")
    need(str(sum(vals,F(0))/16)==actual["root_value_mean_exact"] and str(sum(base,F(0))/16)==actual["reused_A_root_value_mean_exact"],"root means")
    signs={k:sum(e["normalized_delta_from_A"][k] for e in es) for k in ("negative","zero","positive")}
    need(signs==actual["all_state_sign_counts"] and sum(signs.values())==g["state_count"],"all-state counts")
    need(actual["all_state_non_drop"]==(signs["negative"]==0) and actual["finite_group_strict_improvement"]==(signs["negative"]==0 and sum(roots,F(0))>0),"protection gate")
    for scope in ("absolute_terminal_charge","future_incremental_charge"):
     for metric in ("mean","variance","negative_probability","expected_shortfall_at_zero","lower_CVaR_5_percent"):
      vs=[F(e["risk_delta_from_A"][scope][metric]["root_exact"]) for e in es]
      need(pair(vs)==actual["root_risk_paired_summary"][scope][metric],"risk summary")
   diff=[a-b for a,b in zip(roots_by_arm[ARMS[0]],roots_by_arm[ARMS[1]])]
   need(pair(diff)==g["LP_minus_PG_paired_root_delta"],"LP versus PG summary")
 for arm in ARMS:
  groups=list(res["summary"]["groups"].values());means=[F(g["arms"][arm]["paired_root_delta"]["mean_exact"]) for g in groups]
  negatives=sum(g["arms"][arm]["all_state_sign_counts"]["negative"] for g in groups);o=res["summary"]["overall"][arm]
  need(o["equal_four_group_root_delta_exact"]==str(sum(means,F(0))/4) and o["all_state_negative_count"]==negatives,"overall exact summary")
  need(o["law_state_comparisons"]==30132 and o["all_state_non_drop"]==(negatives==0) and o["finite_cohort_strict_improvement"]==(negatives==0 and sum(means,F(0))>0),"overall gate")
 for split in ("iid","ood"):
  b=min(F(res["summary"]["groups"][split+"/"+law]["arms"][ARMS[0]]["reused_A_root_value_mean_exact"]) for law in LAWS)
  for arm in ARMS:
   v=min(F(res["summary"]["groups"][split+"/"+law]["arms"][arm]["root_value_mean_exact"]) for law in LAWS)
   actual=res["summary"]["fixed_law_robust_diagnostic"][split][arm]
   need(actual=={"minimum_of_two_fixed_law_split_mean_values_exact":str(v),"same_functional_reused_A_exact":str(b),"difference_exact":str(v-b),"rectangular_law_switching":False},"fixed-law robust mean")
 expected_counts={"worlds_completed":32,"states_loaded":15066,"actual_predict_calls_started":30132,"actual_predict_calls_returned":30132,"exact_normalized_value_passes_started":128,"exact_normalized_value_passes_completed":128,"exact_normalized_value_state_updates_completed":60264,"exact_normalized_occupancy_passes_started":128,"exact_normalized_occupancy_passes_completed":128,"risk_distribution_passes":128,"risk_distribution_passes_completed":128,"original_file_reads_completed":232,"original_file_bytes_read":186962117}
 for k,v in expected_counts.items():need(res["actual_counts_at_RESULT_serialization"][k]==v,"scientific counter")
 for k in ("LP_QP_calls","gradient_steps","graph_generations","native_calls","new_candidate_files","original_A_DP_passes","original_A_forward_calls","original_float_DP_passes","raw_word_DP_passes","schedule_generations","separate_hidden_audit_forwards","state_enumerations"):
  need(res["actual_counts_at_RESULT_serialization"][k]==0,"zero scientific counter")
 audit_elapsed=time.monotonic()-start
 archives={}
 for group in ("PUBLIC","PRIVATE"):
  members=sorted(n for n in names if n.startswith("private/")==(group=="PRIVATE"))
  dest=OUT/(group+"_ORIGINALS.tar.xz")
  with dest.open("xb") as f:
   with tarfile.open(fileobj=f,mode="w:xz",preset=3) as tf:
    for name in members:
     raw=raws[name];info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o600;info.mtime=0
     tf.addfile(info,io.BytesIO(raw))
   f.flush();os.fsync(f.fileno())
  sync(OUT);raw=dest.read_bytes()
  need(len(raw)<=32*1024**2,"bounded archive")
  archives[group]={**ident(raw),"members":len(members),"original_bytes":sum(len(raws[n]) for n in members),"path":str(dest)}
 report={"schema":"lp-pg-new32-retention-audit-result-v1","status":"PASS_RETAINED_BYTE_AND_SUMMARY_AUDIT","checks":checks,"original_files":len(names),"original_bytes":total,"public_world_JSON_decodes":32,"private_JSON_decodes":0,"checkpoint_JSON_decodes":0,"model_forward":0,"DP_passes":0,"solver_calls":0,"native_calls":0,"original_scientific_job":"1a278a65538-10ced-1cac6","original_result":ident(raws["RESULTS.json"]),"archives":archives,"audit_before_archive_seconds":audit_elapsed,"wall_seconds":time.monotonic()-start,"CPU_seconds":time.process_time()-cpu,"scope":"Every original byte member checked; independent summary/root/risk accounting only. Does not recompute Bellman values, actor outputs, model quality or population statistics."}
 rr=write("AUDIT_RESULT.json",encode(report))
 write("COMPLETE.json",encode({"status":report["status"],"result":rr,"archives":archives,"no_retry":True}))
 print(json.dumps({"status":report["status"],"result":rr,"checks":checks,"archives":archives,"wall_seconds":time.monotonic()-start},sort_keys=True),flush=True)
except BaseException as e:
 try:write("FAILURE.json",encode({"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc(),"checks":checks,"no_retry":True,"new_model_DP_solver_native":0}))
 except BaseException:pass
 raise
finally:signal.alarm(0)
