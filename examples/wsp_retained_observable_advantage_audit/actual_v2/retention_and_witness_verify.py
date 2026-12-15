"""Retain every actual audit output; independently check the selected label and value arithmetic."""
import hashlib,io,json,os,pathlib,resource,signal,stat,struct,tarfile,time,zipfile
from fractions import Fraction as F
ROOT=pathlib.Path("/tmp/wsp_retained_observable_advantage_20261215_5177_v2")
E=ROOT/"retained_observable_audit_attempt_v1/evidence"
OUT=ROOT/"retention_audit_v1"
OLD=pathlib.Path("/workspace/scratch/51771058d29e/pending_sources/wsp_new32_rog_execution_v2/evidence_archive_v1/public_originals")
ZIP=pathlib.Path("/tmp/wsp_new32_private_originals_recovery_qvi_5177_v1/PRIVATE_ORIGINALS.zip")
start=time.monotonic();cpu=time.process_time();checks=0
resource.setrlimit(resource.RLIMIT_CPU,(10,10))
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
signal.alarm(15)
OUT.mkdir(mode=0o700,exist_ok=False)
def ok(test):
 global checks
 checks+=1
 if not test:raise ValueError("retention or witness check "+str(checks))
def hh(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def canon(o):return json.dumps(o,sort_keys=True,separators=(",",":"),allow_nan=False)
def read(p):
 a=p.lstat();ok(stat.S_ISREG(a.st_mode) and a.st_size<=16*1024*1024)
 b=p.read_bytes();z=p.lstat();ok((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns))
 return b
def save(name,b):
 fd=os.open(OUT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 return hh(b)
raws={str(p.relative_to(E)):read(p) for p in sorted(E.rglob("*")) if p.is_file()}
r=json.loads(raws["RESULTS.json"]);m=json.loads(raws["MANIFEST.json"]);c=json.loads(raws["COMPLETE.json"])
ok(set(raws)==set(m["files"])|{"MANIFEST.json","COMPLETE.json"})
for n,rr in m["files"].items():ok(hh(raws[n])==rr)
ok(hh(raws["RESULTS.json"])==c["RESULTS"])
ok(hh(raws["MANIFEST.json"])==c["MANIFEST"])
ok(r["status"]==c["status"]=="COMPLETE_LABEL_DIAGNOSTIC_NO_WEIGHT_CANDIDATE")
owner=json.loads(read(ROOT/"DISPATCH_RECEIPT.json"))
ok(owner["returncode"]==0 and not owner["watchdog125_triggered"] and not owner["log_truncated"] and owner["error"] is None)
ok(r["science_acceptance_elapsed_seconds"]<=90 and owner["wrapper_wall_seconds"]<120)
count=r["counts_at_scientific_acceptance"]
for k,v in {"worlds_completed":32,"states_loaded":15066,"baseline_value_residual_rows":30132,"baseline_flow_residual_rows":30132,"action_slots_hashed":180792,"class_member_records":15066,"label_plan_rows_materialized":15066,"positive_label_plans_written":1}.items():ok(count[k]==v)
for k in ["model_forward_calls","new_value_DP_calls","new_occupancy_solver_calls","solver_calls","native_calls","gradient_updates","checkpoint_decodes","checkpoint_writes","model_candidates_created"]:ok(count[k]==0)
s=r["summary"];ok(s["class_action_rows"]==6*s["classes"]==sum(s["partition_counts"].values()))
ok(s["partition_counts"]["baseline_zero"]==s["classes"])
ok(s["all_legal_aggregate_gain_signs"]["positive"]==s["partition_counts"]["eligible_nonbaseline_positive"]+s["overlapping_diagnostic_counts"]["safe_positive_but_terminal_rank_excluded"]+s["overlapping_diagnostic_counts"]["positive_aggregate_but_state_unsafe"])
for side in ["STDOUT","STDERR"]:ok(hh(read(ROOT/("SCIENTIFIC_"+side+".raw")))==owner[side.lower()])
cert=json.loads(raws["private/WITNESS_CERTIFICATE.json"]);plan=json.loads(raws["private/SELECTED_LABEL_PLAN.json"])
ok(cert["owner"]==plan["owner"]==r["owner"])
for n in ["private/WITNESS_CERTIFICATE.json","private/SELECTED_LABEL_PLAN.json"]:ok(hh(raws[n])==r["private_witness_artifacts"][n])
ok(cert["class_ordinal"]==plan["class_ordinal"] and cert["action"]==plan["selected_action"])
ok(hashlib.sha256(cert["consumed_view_canonical_json"].encode()).hexdigest()==cert["consumed_view_sha256"]==plan["consumed_view_sha256"])
changes={}
for x in cert["members"]:
 k=(x["world"],x["state_index"]);ok(k not in changes);changes[k]=x
ok(len(changes)==plan["changed_states"]==1 and plan["all_states"]==15066)
original_raw=read(ROOT/"source_v2/ORIGINAL_INPUT_MANIFEST.json")
ok(hh(original_raw)==r["owner"]["original_manifest"])
original=json.loads(original_raw)
global_h=hashlib.sha256();total=0
for w in plan["worlds"]:
 name=w["world"];praw=read(OLD/("worlds/"+name+".json"));pub=json.loads(praw)
 ok(hh(praw)==original["files"]["worlds/"+name+".json"]==w["original_world_report"])
 labels=w["target_actions"];ok(len(labels)==w["states"]==pub["states"]);total+=len(labels)
 b=b"".join(struct.pack("<q",a) for a in labels);global_h.update(b)
 ok(hashlib.sha256(b).hexdigest()==w["target_actions_word_sha256"])
 old=list(labels)
 for (world,i),x in changes.items():
  if world==name:ok(labels[i]==x["selected_action"]!=x["baseline_action"]);old[i]=x["baseline_action"]
 oldsha=hashlib.sha256(b"".join(struct.pack("<q",a) for a in old)).hexdigest()
 ok(oldsha==w["baseline_actions_word_sha256"]==pub["full_forward"]["actions_sha256"]["A"])
ok(total==15066 and global_h.hexdigest()==plan["all_target_action_words_sha256"])
gain={k:F(0) for k in ["iid/learned","iid/independent","ood/learned","ood/independent"]}
member_reads=0;arithmetic_rows=0
with zipfile.ZipFile(ZIP,"r") as z:
 for x in cert["members"]:
  world=x["world"];i=x["state_index"]
  def old_member(leaf):
   global member_reads
   n="private/"+world+"/"+leaf;b=z.read(n);ok(hh(b)==original["files"][n]);member_reads+=1
   return json.loads(b)
  inp=old_member("INPUTS.json")
  ok(hashlib.sha256(inp["state_keys"][i].encode()).hexdigest()==x["state_key_sha256"])
  ok(inp["states"][i]["tick"]==cert["fixed_tick"])
  for law in ["learned","independent"]:
   vfile=old_member(law+"_VALUES.json");V=[F(a) for a in vfile["values"]["normalized"]["A"]]
   d=F(vfile["occupancy"]["A"][i]);row=x["laws"][law];raw=inp["raw"][law]
   ok(vfile["actions"]["A"][i]==x["baseline_action"])
   def qa(a):
    global arithmetic_rows
    arithmetic_rows+=1
    if a in (0,4,5):return F.from_float(float(raw["terminal_rewards"][i][a]))
    edges=raw["edges"][i][a-1];mass=sum((F.from_float(float(e[0])) for e in edges),F(0))
    ok(mass>0 and all(e[1]>i and inp["states"][e[1]]["tick"]==cert["fixed_tick"]+1 for e in edges))
    return sum((F.from_float(float(p))/mass*(V[j]-F.from_float(float(fee))) for p,j,fee in edges),F(0))
   ok(qa(x["baseline_action"])==V[i])
   adv=qa(x["selected_action"])-V[i]
   ok(adv>=0 and str(adv)==row["advantage_exact"] and str(V[i])==row["baseline_value_exact"] and str(d)==row["baseline_root_occupancy_exact"])
   ok(str(d*adv)==row["unweighted_root_delta_contribution_exact"])
   gain[world.split("_")[0]+"/"+law]+=d*adv/16
ok({k:str(v) for k,v in gain.items()}==cert["group_mean_root_delta_exact"])
overall=sum(gain.values(),F(0))/4
ok(overall>0 and str(overall)==cert["equal_four_group_root_delta_exact"])
extra={}
for n in ["DISPATCH_CLAIM.json","DISPATCH_RECEIPT.json","CHILD_STARTED.json","SCIENTIFIC_STDOUT.raw","SCIENTIFIC_STDERR.raw"]:
 extra["owner/"+n]=read(ROOT/n)
extra["ATTEMPT.json"]=read(ROOT/"retained_observable_audit_attempt_v1/ATTEMPT.json")
allfiles={**raws,**extra}
archives={}
for role in ["PUBLIC","PRIVATE"]:
 selected={n:b for n,b in allfiles.items() if n.startswith("private/")==(role=="PRIVATE")}
 dest=OUT/(role+"_ORIGINALS.tar.xz")
 with tarfile.open(dest,"x:xz",preset=3) as t:
  for n,b in sorted(selected.items()):
   info=tarfile.TarInfo(n);info.size=len(b);info.mode=0o600;info.mtime=0
   t.addfile(info,io.BytesIO(b))
 with dest.open("rb") as f:os.fsync(f.fileno())
 ar=read(dest)
 with tarfile.open(fileobj=io.BytesIO(ar),mode="r:xz") as t:
  ok(set(t.getnames())==set(selected))
  for n,b in selected.items():ok(t.extractfile(n).read()==b)
 archives[role]={"path":str(dest),**hh(ar),"members":len(selected),"original_bytes":sum(map(len,selected.values()))}
result={"schema":"retained-observable-retention-witness-audit-v1","status":"PASS_OUTPUT_BYTES_LABEL_PLAN_AND_SELECTED_EXACT_ARITHMETIC","checks":checks,"original_output_members":len(allfiles),"original_output_bytes":sum(map(len,allfiles.values())),"original_private_member_reads":member_reads,"selected_exact_action_rows":arithmetic_rows,"label_plan_rows_checked":15066,"all_class_advantage_scan_repeated":False,"all_state_theorem_relies_on_original_complete_C_and_graph_audit":True,"new_model_or_solver_or_value_DP_or_native":0,"archives":archives,"wall_seconds":time.monotonic()-start,"CPU_seconds":time.process_time()-cpu,"scope":"Independent output/plan hashes and selected exact advantages; no full scientific rerun, hidden inference, weight candidate or risk claim."}
result_id=save("AUDIT_RESULT.json",(json.dumps(result,sort_keys=True,indent=2)+"\n").encode())
save("RETENTION_MANIFEST.json",(json.dumps({"files":{n:hh(b) for n,b in allfiles.items()}},sort_keys=True,indent=2)+"\n").encode())
save("COMPLETE.json",(json.dumps({"status":result["status"],"AUDIT_RESULT":result_id,"archives":archives},sort_keys=True,indent=2)+"\n").encode())
fd=os.open(OUT,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
signal.alarm(0);print(json.dumps(result,sort_keys=True))
