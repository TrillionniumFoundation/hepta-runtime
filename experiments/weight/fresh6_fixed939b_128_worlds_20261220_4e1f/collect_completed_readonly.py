#!/usr/bin/env python3
"""Collect a completed Fresh6 event without importing or executing its science.
Only saved byte hashes, exact Fraction root aggregation, sign/Holm statistics,
and an append-only exposure ledger are computed. No NumPy/Torch/Actor/DP/RNG.
"""
from __future__ import annotations
import argparse,collections,csv,datetime,gzip,hashlib,json,math,time
from fractions import Fraction
from pathlib import Path
RESULT_SHA="fdf62ee654633e822d6a122c043bf607f835cc9a3ee1ce26e8c6cb02b882b124"
PROTOCOL_SHA="a6b51cead065f9d32c4a37ae93226bc78d07907c7ec7b56f2bd51f03fb7f4712"
def enc(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def q(x):
 if isinstance(x,dict):return Fraction(int(x["numerator_hex"],16),int(x["denominator_hex"],16))
 if isinstance(x,list) and len(x)==2:return Fraction(int(x[0],16),int(x[1],16))
 raise TypeError("EXACT_ENCODING")
def e(x):return {"numerator_hex":hex(x.numerator),"denominator_hex":hex(x.denominator),"display_float":float(x)}
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--root",required=True);ap.add_argument("--output",required=True);a=ap.parse_args()
 started=time.monotonic();cpu=time.process_time();root=Path(a.root).resolve();out=Path(a.output)
 if out.exists():raise ValueError("NEW_COLLECTION_DIRECTORY_REQUIRED")
 pins={};checked=0;checked_bytes=0
 def read(p,expected=None):
  nonlocal checked,checked_bytes
  p=Path(p);b=p.read_bytes()
  if expected is not None and sha(b)!=expected:raise ValueError("IDENTITY:"+str(p))
  pins[str(p)]={"bytes":len(b),"sha256":sha(b)};checked+=1;checked_bytes+=len(b)
  return b
 def js(p,expected=None):return json.loads(read(p,expected))
 protocol=js(root/"preparation/PROTOCOL_FROZEN.json",PROTOCOL_SHA);original_root=Path(protocol["root"])
 def resolve(p):
  p=Path(p)
  return root/p.relative_to(original_root)
 def pin(rec):
  b=read(resolve(rec["path"]),rec["sha256"])
  assert len(b)==rec["bytes"]
  return b
 sources=json.loads(pin(protocol["source_manifest_pin"]));inputs=json.loads(pin(protocol["input_manifest_pin"]))
 assert len(sources["files"])==11 and len(inputs["files"])==34
 for f in sources["files"]+inputs["files"]:pin(f)
 manifest=js(root/"run/MANIFEST.json");total=0
 for name,rec in manifest["files"].items():
  if Path(name).is_absolute() or ".." in Path(name).parts:raise ValueError("MANIFEST_PATH")
  b=read(root/"run"/name,rec["sha256"]);assert len(b)==rec["bytes"];total+=len(b)
 assert total==manifest["bytes_before_manifest"]
 result=js(root/"run/RESULT.json",RESULT_SHA);outer=js(root/"OUTER_RESULT.json");sup=js(root/"SUPERVISOR_RESULT.json")
 assert outer["status"]==sup["status"]=="COMPLETE" and outer["exit_code"]==sup["exit_code"]==0
 assert outer["identity_error"] is None and sup["identity_recheck_error"] is None and outer["failure"] is None and sup["termination"] is None
 assert outer["protocol_sha256"]==sup["protocol_sha256"]==result["protocol_sha256"]==PROTOCOL_SHA
 assert sup["worker_result_sha256"]==RESULT_SHA and outer["no_retry"] and sup["no_retry"] and outer["owner_calls"]==1
 assert not result["quality_admission"] and not outer["quality_admission"] and not sup["quality_admission"]
 assert outer["combined_CPU_at_sample"]==outer["full_reaped_child_CPU_seconds"]+outer["owner_CPU_until_pre_receipt_seconds"]
 assert outer["combined_CPU_at_sample"]<=protocol["limits"]["science_cpu_seconds"]
 assert sup["wall_seconds"]<=protocol["limits"]["science_wall_seconds"]
 arms=result["arms"];assert arms==protocol["arms"]==["parent","reference","r3","f32_576","candidate_939b"]
 for name,p in protocol["models"].items():pin(p)
 original_ledger=pin(protocol["known_ledger_pin"]);original_mirror=pin(protocol["known_mirror_pin"])
 known=[json.loads(x) for x in original_ledger.splitlines()]
 assert len(known)==len(set(known))==4112 and original_ledger.endswith(b"\n")
 assert original_mirror==b"".join(hashlib.sha256(x.encode()).digest() for x in known)
 worlds=json.loads(gzip.decompress(read(root/"run/private/ALL_WORLDS_BEFORE_ANY_ACTOR_FORWARD.json.gz")))
 assert len(worlds)==len(result["world_reports"])==128
 worldrows=[];summaries=[];states=0
 for wi,(meta,w) in enumerate(zip(worlds,result["world_reports"])):
  split="iid" if wi<64 else "ood";idx=wi%64
  assert meta["global_index"]==w["global_index"]==wi and meta["split"]==w["split"]==split and meta["index"]==w["index"]==idx
  folder=root/"run/private"/("world_%02d"%wi);done=js(folder/"WORLD_COMPLETE.json")
  original=json.loads(gzip.decompress(read(folder/"INPUTS.json.gz")))
  allvalues=json.loads(gzip.decompress(read(folder/"ALL_EXACT_VALUES.json.gz")))
  assert done["global_index"]==wi and done["index"]==idx and done["split"]==split and done["proposal_slot"]==meta["slot"]
  assert original["public"]==meta["public"] and done["public_sha256"]==sha(enc(meta["public"]))
  assert done["root"]==original["root"] and done["states"]==len(original["states"])
  assert done["state_order_sha256"]==sha(enc([enc(x).decode() for x in original["states"]]))
  assert done["action_changes"]==w["action_changes"]
  states+=done["states"]
  for law in ("learned","independent"):
   values={}
   for arm in arms:
    av=allvalues["values"][law][arm];assert len(av)==done["states"]
    value=q(av[done["root"]]);assert value==q(done["root_utility"][law][arm])==q(w["laws"][law][arm]["root"])
    assert done["all_state_comparisons"][law][arm]==w["laws"][law][arm]["versus"]
    values[arm]=value
   row={"global_index":wi,"index":idx,"split":split,"law":law,"states":done["states"],"root":done["root"],"root_values":{k:e(v) for k,v in values.items()}}
   row["candidate_deltas"]={k:e(values["candidate_939b"]-values[k]) for k in arms if k!="candidate_939b"}
   worldrows.append(row)
  summaries.append(done)
 counts=result["counts"]
 assert counts["states_total"]==states and counts["worlds_completed"]==128
 assert counts["actor_predict_calls_started"]==counts["actor_predict_calls_completed"]==states*5
 assert counts["fresh_value_passes"]==1280 and counts["fresh_value_updates"]==states*10 and counts["state_value_comparisons"]==states*24
 assert counts["law_graph_calls"]==counts["law_graphs_validated"]==counts["oracle_instances"]==256
 assert counts["autograd_backward_calls"]==counts["optimizer_calls"]==0 and counts["scientific_entropy_calls_completed"]==counts["scientific_entropy_calls_started"]==1
 assert counts["proposal_calls_started"]==counts["proposal_calls_completed"]==128 and counts["default_rng_calls"]==128 and counts["rng_choice_calls"]==768
 for k,v in summaries[-1]["counts"].items():assert counts[k]==v
 aggregates={};contrast_rows=[];primary=[]
 for split in ("iid","ood"):
  aggregates[split]={}
  for law in ("learned","independent"):
   selected=[x for x in worldrows if x["split"]==split and x["law"]==law];assert len(selected)==64
   aggregates[split][law]={}
   for arm in arms:
    values=[q(x["root_values"][arm]) for x in selected]
    dst=result["aggregate"][split][law][arm]
    assert dst["n_worlds"]==64 and q(dst["mean_root_utility"])==sum(values,Fraction(0))/64
    assert q(dst["minimum_root_utility"])==min(values) and q(dst["maximum_root_utility"])==max(values)
    aggregates[split][law][arm]={"mean_root":e(sum(values,Fraction(0))/64),"minimum_root":e(min(values)),"maximum_root":e(max(values))}
   for arm,comparison in result["all_declared_contrasts"]:
    diffs=[q(x["root_values"][arm])-q(x["root_values"][comparison]) for x in selected]
    positive=sum(x>0 for x in diffs);negative=sum(x<0 for x in diffs);equal=sum(x==0 for x in diffs)
    dst=result["aggregate"][split][law][arm]["versus"][comparison]
    assert dst["positive_worlds"]==positive and dst["negative_worlds"]==negative and dst["equal_worlds"]==equal
    assert q(dst["mean_root_delta"])==sum(diffs,Fraction(0))/64 and q(dst["worst_root_delta"])==min(diffs) and q(dst["best_root_delta"])==max(diffs)
    state_summaries=[w["laws"][law][arm]["versus"][comparison] for w in result["world_reports"] if w["split"]==split]
    assert dst["all_state_count"]==sum(x["states"] for x in state_summaries)
    for k,rk in [("positive","all_state_positive_count"),("negative","all_state_negative_count"),("equal","all_state_equal_count")]:assert dst[rk]==sum(x[k] for x in state_summaries)
    assert q(dst["all_state_minimum_delta"])==min(q(x["minimum"]) for x in state_summaries)
    assert q(dst["all_state_maximum_delta"])==max(q(x["maximum"]) for x in state_summaries)
    record={"split":split,"law":law,"arm":arm,"comparison":comparison,"n_worlds":64,"positive":positive,"negative":negative,"equal":equal,
      "mean_root_delta":e(sum(diffs,Fraction(0))/64),"worst_root_delta":e(min(diffs)),"best_root_delta":e(max(diffs)),
      "negative_world_global_indices":[x["global_index"] for x,d in zip(selected,diffs) if d<0],
      "all_state_positive":dst["all_state_positive_count"],"all_state_negative":dst["all_state_negative_count"],"all_state_equal":dst["all_state_equal_count"],
      "all_state_minimum_delta":dst["all_state_minimum_delta"],"all_state_maximum_delta":dst["all_state_maximum_delta"]}
    contrast_rows.append(record)
    if arm=="candidate_939b" and comparison=="f32_576":
     n=positive+negative;k=min(positive,negative);p=Fraction(1) if n==0 else min(Fraction(1),Fraction(2*sum(math.comb(n,i) for i in range(k+1)),2**n))
     primary.append({**record,"two_sided_exact_p":e(p)})
 ps=[q(x["two_sided_exact_p"]) for x in primary];adjusted=[None]*4;running=Fraction(0)
 for i,k in enumerate(sorted(range(4),key=lambda k:ps[k])):
  running=max(running,min(Fraction(1),(4-i)*ps[k]));adjusted[k]=running
 reported={(x["split"],x["law"]):x for x in result["primary_sign_tests"]["endpoints"]}
 for i,x in enumerate(primary):
  dst=reported[(x["split"],x["law"])];x["Holm_adjusted_p"]=e(adjusted[i]);x["reject_sign_null_at_0_05"]=adjusted[i]<=Fraction(1,20)
  assert q(dst["two_sided_exact_p"])==ps[i] and q(dst["Holm_adjusted_p"])==adjusted[i]
  assert (dst["positive"],dst["negative"],dst["zero"])==(x["positive"],x["negative"],x["equal"])
  assert dst["reject_sign_null_at_0_05"]==x["reject_sign_null_at_0_05"]
 signatures=[w["signature"] for w in worlds]
 assert all(s not in set(known) for s in signatures)
 assert result["sampling"]["retained_peer_duplicates"]==128-len(set(signatures))
 # Keep the original4112 bytes and order. Append all exposed128, even if peers duplicate.
 next_ledger=original_ledger+b"".join(enc(s)+b"\n" for s in signatures)
 next_mirror=original_mirror+b"".join(hashlib.sha256(s.encode()).digest() for s in signatures)
 assert next_ledger[:len(original_ledger)]==original_ledger and next_mirror[:len(original_mirror)]==original_mirror
 decoded=[json.loads(x) for x in next_ledger.splitlines()];assert len(decoded)==4240 and decoded[:4112]==known and decoded[4112:]==signatures
 assert next_mirror==b"".join(hashlib.sha256(s.encode()).digest() for s in decoded)
 out.mkdir(parents=True,exist_ok=False);(out/"ledger").mkdir()
 (out/"ledger/NEXT_KNOWN4240.private.jsonl").write_bytes(next_ledger);(out/"ledger/NEXT_KNOWN4240.sha256.bin").write_bytes(next_mirror)
 exposure={"schema":"wsp.fresh6.completed.exposure_append.v1","original4112":protocol["known_ledger_pin"],"original_mirror":protocol["known_mirror_pin"],
 "appended":128,"new_count":4240,"unique_count":len(set(decoded)),"peer_duplicates_preserved":128-len(set(signatures)),
 "new_ledger":{"bytes":len(next_ledger),"sha256":sha(next_ledger)},"new_mirror":{"bytes":len(next_mirror),"sha256":sha(next_mirror)},
 "all128_exposed_after_completion":True,"fresh_holdout_reuse_forbidden":True,"source_result_sha256":RESULT_SHA}
 summary={"schema":"wsp.fresh6.completed.readonly_audit.v1","status":"PASS_SAVED_OUTPUT_CONSISTENCY","completed_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
 "protocol_sha256":PROTOCOL_SHA,"result_sha256":RESULT_SHA,"source_files_verified":11,"input_files_verified":34,"run_manifest_files_verified":len(manifest["files"]),
 "run_manifest_member_bytes":total,"root_values_checked_against_all_exact_values":1280,"world_complete_receipts_checked":128,
 "counts_from_completed_event":counts,"outer_resource_receipt":outer,"supervisor_resource_receipt":sup,
 "aggregates":aggregates,"contrasts":contrast_rows,"primary_sign_tests":primary,"exposure":exposure,
 "scope":"Only saved-byte identity and arithmetic audit, no new world, Actor, transition law, scalar/polynomial DP, fit, RNG, tokenizer or model import. Statistics unit=world, n64 per endpoint; two laws/states are not independent replicates; sign null is not mean utility.",
 "audit_scientific_calls":{"Actor":0,"law":0,"DP":0,"RNG":0,"optimizer":0,"framework_imports":0},
 "quality_admission":False,"native_F32_forward_claimed":False}
 for name,obj in [("INDEPENDENT_COMPLETED_AUDIT.json",summary),("WORLD_ROOTS.private.json",worldrows),("EXPOSURE_APPEND4240.private.json",exposure),("CONSUMED_INPUTS.private.json",{"files":[{"path":k,**v} for k,v in sorted(pins.items())]})]:
  (out/name).write_bytes(enc(obj)+b"\n")
 with (out/"WORLD_ROOTS.private.csv").open("w",newline="") as f:
  fields=["global_index","index","split","law","states"]+arms+["delta_vs_"+x for x in arms if x!="candidate_939b"];writer=csv.DictWriter(f,fieldnames=fields);writer.writeheader()
  for row in worldrows:
   writer.writerow({**{k:row[k] for k in fields[:5]},**{k:row["root_values"][k]["display_float"] for k in arms},
     **{"delta_vs_"+k:v["display_float"] for k,v in row["candidate_deltas"].items()}})
 cost={"scope":"Independent saved-output IO/Fraction summary/exposure collection, excluding original science event","CPU_seconds":time.process_time()-cpu,"wall_seconds":time.monotonic()-started,
  "unique_files_read":len(pins),"unique_file_bytes":sum(x["bytes"] for x in pins.values()),"all_reads_including_reuse":checked,"all_read_bytes_including_reuse":checked_bytes,"audit_scientific_calls":summary["audit_scientific_calls"]}
 (out/"AUDIT_COST.json").write_bytes(enc(cost)+b"\n")
 print(json.dumps({"status":summary["status"],"manifest_files":len(manifest["files"]),"states":states,"exposure":exposure,
  "primary":[{k:x[k] for k in ["split","law","positive","negative","equal","mean_root_delta","worst_root_delta","Holm_adjusted_p"]} for x in primary],"cost":cost},sort_keys=True))
 return 0
if __name__=="__main__":raise SystemExit(main())
