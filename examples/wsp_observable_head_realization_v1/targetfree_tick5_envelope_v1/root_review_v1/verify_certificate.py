#!/usr/bin/env python3
"""Independent certificate accounting: no producer imports, forward, solver or DP."""
import collections,gzip,hashlib,io,json,os,resource,signal,time,zipfile
from fractions import Fraction as F
from pathlib import Path
ROOT=Path(__file__).resolve().parent
counts=collections.Counter()
def need(ok,kind):
    counts[kind]+=1
    if not ok: raise AssertionError(kind)
def sha(b):return hashlib.sha256(b).hexdigest()
resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
resource.setrlimit(resource.RLIMIT_CPU,(20,20))
signal.alarm(25)
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
start=time.monotonic(); cpu=time.process_time()
input_raw=(ROOT/"review_input.json").read_bytes()
need(len(input_raw)<400000,"bounded_input")
packages=json.loads(input_raw)
public={}
for package in packages.values():
    for f in package["files"]:
        b=f["content"].encode()
        need(len(b)==f["bytes"] and sha(b)==f["sha256"],"original_public_identity")
        need(f["path"] not in public,"unique_public_path")
        public[f["path"]]=b
def suffix(name):
    matches=[b for p,b in public.items() if p.endswith(name)]
    need(len(matches)==1,"unique_public_suffix")
    return matches[0]
result=json.loads(suffix("/evidence/RESULTS.json"))
summary=result["summary"]
owner=json.loads(suffix("/owner/OWNER_RECEIPT.json"))
tool=json.loads(suffix("/TOOL_OBSERVATIONS.json"))
complete=json.loads(suffix("/COMPLETE.json"))
need(owner["accepted"] and owner["child_reaped"] and owner["child_exit_code"]==0 and owner["child_interval_seconds"]<=60 and not owner["kill_requested"],"owner_exit_reap")
need(tool["observation_1"]["exit_code"]==0 and tool["scientific_exec_command_calls"]==1,"single_scientific_dispatch")
need(json.loads(tool["observation_1"]["output"])==owner,"tool_owner_equality")
need(complete["RESULTS"]["sha256"]==sha(suffix("/evidence/RESULTS.json")),"complete_result_identity")
for rec in owner["original_logs"]:
    b=suffix("/owner/"+rec["path"])
    need(len(b)==rec["bytes"] and sha(b)==rec["sha256"],"original_owner_log")
zp=Path("/dev/shm/wsp_targetfree_T5_execution_5177_v1/retention_v1/PRIVATE_ORIGINALS.zip")
zb=zp.read_bytes()
need(len(zb)==557955 and sha(zb)=="cb797fef680ac5923d3a9e37c22405ea2616bb0ad41abeb139211fbd1dc1bdd1","original_private_zip")
with zipfile.ZipFile(io.BytesIO(zb)) as z:
    need(set(z.namelist())=={"evidence/private/CLASS_MAXIMA.jsonl.gz","evidence/private/ROOT_DECOMPOSITION.json"} and len(z.namelist())==2,"private_member_set")
    class_bytes=z.read("evidence/private/CLASS_MAXIMA.jsonl.gz")
    root_bytes=z.read("evidence/private/ROOT_DECOMPOSITION.json")
for name,b in (("CLASS_MAXIMA.jsonl.gz",class_bytes),("ROOT_DECOMPOSITION.json",root_bytes)):
    pin=result["private_certificate_refs"][name]
    need(len(b)==pin["bytes"] and sha(b)==pin["sha256"],"private_member_identity")
root=json.loads(root_bytes)
keys={f"{split}_{i:02d}/{law}" for split in ("iid","ood") for i in range(16) for law in ("learned","independent")}
base={k:F(v) for k,v in root["baseline64_roots_exact"].items()}
need(set(base)==keys,"baseline64_domain")
J=sum(base.values(),F())/64
need(J==F(summary["A_equal64_mean_exact"])==F(root["A_equal64_mean_exact"]),"baseline_exact_mean")
families=("common_safe","safe_fixed_terminal_necessary")
totals={f:F() for f in families}
byroot={f:{k:F() for k in keys} for f in families}
positive=collections.Counter(); changed=collections.Counter(); tied=collections.Counter()
members=set(); classes=set()
logical=hashlib.sha256(); logical_bytes=0; rows=0
with gzip.GzipFile(fileobj=io.BytesIO(class_bytes)) as stream:
    while True:
        line=stream.readline(65537)
        if not line:break
        need(len(line)<=65536,"bounded_class_row")
        logical.update(line); logical_bytes+=len(line)
        need(logical_bytes<=11000000,"bounded_logical_stream")
        c=json.loads(line)
        need(c["class_ordinal"]==rows and c["tick"]==5,"class_order_tick")
        key=c["C_canonical_json"]
        need(sha(key.encode())==c["C_sha256"] and key not in classes,"class_identity")
        classes.add(key)
        view=json.loads(key)
        need(view[0]=="fit53-renewal-consumed-view-v1" and view[2][0]==5,"C_preserves_T_boundary")
        for m in c["members"]:
            member=(m["world"],m["state_index"])
            need(member not in members and m["world"]+"/learned" in keys,"class_membership_unique")
            members.add(member)
        legal,safe,fixed=c["legal_mask"],c["common_safe_mask"],c["fixed_terminal_necessary_mask"]
        need(len(legal)==len(safe)==len(fixed)==6 and all(type(x) is bool for x in legal+safe+fixed),"mask_shapes")
        a0=c["A_action"]; winner=c["original_fixed_terminal_first_index_winner"]
        need(winner in (0,4,5) and legal[winner],"stored_terminal_winner_domain")
        need(fixed==[legal[a] and (a in (1,2,3) or a==winner) for a in range(6)],"terminal_necessary_filter")
        need(safe[a0] and fixed[a0] and all(not safe[a] or legal[a] for a in range(6)),"A_feasible")
        gains={}; roots={}
        need(len(c["action_gains"])==6,"action_slots")
        for a,rec in enumerate(c["action_gains"]):
            need((rec is not None)==legal[a],"legal_gain_coverage")
            if rec is None:continue
            need(rec["action"]==a,"action_index")
            d={k:F(v) for k,v in rec["unweighted_root_delta_exact"].items()}
            need(set(d)<=keys,"gain_root_domain")
            gains[a]=F(rec["equal64_delta_exact"]); roots[a]=d
            need(sum(d.values(),F())/64==gains[a],"action_root_sum")
        need(gains[a0]==0 and all(v==0 for v in roots[a0].values()),"A_zero_gain")
        for family in families:
            allowed=[a for a in range(6) if safe[a] and (family=="common_safe" or fixed[a])]
            cert=c["maxima"][family]
            need(cert["allowed_actions"]==allowed and a0 in allowed,"allowed_set")
            maximum=max(gains[a] for a in allowed)
            ties=[a for a in allowed if gains[a]==maximum]
            selected=a0 if a0 in ties else min(ties)
            need(maximum>=0 and all(gains[a]>=0 for a in allowed),"safe_gain_nonnegative")
            need(F(cert["maximum_equal64_delta_exact"])==maximum and cert["all_utility_maximizers"]==ties and cert["canonical_action"]==selected,"class_max_certificate")
            totals[family]+=maximum
            for k,v in roots[selected].items():byroot[family][k]+=v
            positive[family]+=maximum>0; changed[family]+=selected!=a0; tied[family]+=len(ties)>1
        rows+=1
need(rows==3997 and len(members)==4529,"complete_C_T_counts")
rec=root["class_records"]
need(rows==rec["rows"] and logical_bytes==rec["logical_bytes"] and logical.hexdigest()==rec["logical_sha256"],"class_logical_identity")
need(root["new_DP"] is False and root["existing_witness_source_substitutions_only"] is True,"scope_flags")
output_families={}
for family in families:
    spec=summary["families"][family]
    need(set(root["families"][family])==keys,"family64_domain")
    for k in keys:
        rc=root["families"][family][k]
        need(F(rc["A_root_exact"])==base[k] and F(rc["delta_exact"])==byroot[family][k] and F(rc["action_envelope_root_exact"])==base[k]+byroot[family][k],"root_decomposition")
    need(sum(byroot[family].values(),F())/64==totals[family]==F(spec["optimal_delta_exact"]),"family_total_delta")
    need(J+totals[family]==F(spec["action_envelope_mean_exact"]),"family_total_mean")
    need(positive[family]==spec["positive_class_maxima"]==33 and changed[family]==spec["changed_classes"]==33 and tied[family]==spec["utility_tied_classes"],"family_class_counts")
    groups={}
    for split in ("iid","ood"):
        for law in ("learned","independent"):
            group=f"{split}/{law}"
            kk=[f"{split}_{i:02d}/{law}" for i in range(16)]
            bm=sum((base[k] for k in kk),F())/16
            dm=sum((byroot[family][k] for k in kk),F())/16
            s=spec["four_groups"][group]
            need(bm==F(s["A_mean_exact"]) and dm==F(s["optimal_delta_exact"]) and bm+dm==F(s["action_envelope_mean_exact"]),"group16_mean")
            groups[group]=float(dm)
    output_families[family]={"mean":float(J+totals[family]),"delta":float(totals[family]),"positive_classes":positive[family],"changed_classes":changed[family],"utility_tied_classes":tied[family],"group_deltas":groups}
need(F(root["existing_witness_delta_exact"])==F(summary["prior_label_witness_delta_exact"]),"prior_witness_binding")
need(0<=F(root["existing_witness_delta_exact"])<=totals[families[1]]<=totals[families[0]],"nested_envelopes_and_witness")
for k in ("model_forward_calls","solver_calls","new_value_DP_calls","gradient_updates","native_calls","model_candidates_created"):
    need(result["counts"][k]==0,"zero_scientific_extension")
need(summary["risk_protection_proven"] is False and summary["Q147_or_box_reachability_proven"] is False and summary["whole_NDU_or_all_tick_policy_optimum"] is False,"limitations_retained")
out={"schema":"root-targetfree-T5-independent-certificate-accounting-v1",
"status":"PASS_EXACT_CLASS_MAXIMA_ROOTS_AND_ORIGINAL_IDENTITIES",
"check_counts":dict(counts),"total_checks":sum(counts.values()),
"public_file_identities":len(public),"private_zip":{"bytes":len(zb),"sha256":sha(zb)},
"class_records":rows,"T_members":len(members),"A_mean":float(J),"families":output_families,
"input":{"bytes":len(input_raw),"sha256":sha(input_raw)},
"verifier":{"bytes":len(Path(__file__).read_bytes()),"sha256":sha(Path(__file__).read_bytes())},
"independent_scope":"Original output certificate accounting and complete class maxima/root sums; original Safe/occupancy and source-to-input correctness inherited from pinned producer, not independently rederived.",
"counts":{"producer_imports":0,"model":0,"solver":0,"DP":0,"candidate":0,"cloud":0,"class_rows_decoded":rows},
"elapsed_seconds":time.monotonic()-start,"CPU_seconds":time.process_time()-cpu}
b=(json.dumps(out,sort_keys=True,indent=2)+"\n").encode()
with (ROOT/"ROOT_RESULT.json").open("xb") as f:f.write(b)
print(json.dumps({"status":out["status"],"checks":out["total_checks"],"classes":rows,"T_members":len(members),"families":output_families,"result_bytes":len(b),"result_sha256":sha(b),"elapsed_seconds":out["elapsed_seconds"]},sort_keys=True))
