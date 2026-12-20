#!/usr/bin/env python3
"""One posthoc exact polynomial DP on exposed, fully saved Fresh16 worlds."""
from pathlib import Path
from collections import Counter
from fractions import Fraction as F
import argparse,gzip,importlib.util,json,os,resource,time,traceback,zipfile
from polynomial_core import policy_polynomials,sub,check_endpoints,diagnose_nonnegative
from saved_input_support import need,sha,pinned,verify_profile,decode_fraction,encode,encode_coefficients,saved_actions,Budget,Evidence
from pinned_parent_death_guard import install
ARMS=("parent","reference","r3","accepted_lp")
PAIRS=(("accepted_lp","r3"),("r3","parent"))
BOOT_WALL=time.monotonic();BOOT_CPU=time.process_time()

def check_release(p):
    r=json.loads(pinned(p["root_release_pin"]))
    need(r["status"]=="APPROVED_FOR_ONE_POSTHOC_CONVEX_LAW_EVALUATION","root execution release")
    need(r["event_key"]==p["event_key"],"release event")
    for key in ("source_manifest_pin","input_manifest_pin"):
        need(r[key+"_sha256"]==p[key]["sha256"],"release "+key)
    need(r["max_depth"]==p["max_depth"]==12,"released subdivision cap")
    draft=json.loads(pinned(p["reviewed_draft_pin"]))
    need(r["reviewed_draft_sha256"]==p["reviewed_draft_pin"]["sha256"],"reviewed draft identity")
    restored=dict(p);restored.pop("reviewed_draft_pin")
    restored["root_release_pin"]=None;restored["status"]="PREPARED_NOT_EXECUTABLE"
    need(restored==draft,"only release metadata may change after review")

def load_original_prepare(pin):
    pinned(pin)
    spec=importlib.util.spec_from_file_location("frozen_prepare_law",pin["path"])
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    need(callable(module.prepare_law),"original prepare_law")
    return module.prepare_law

def summary(records):
    c=Counter(r["status"] for r in records)
    negative=[r for r in records if r["status"]=="NEGATIVE_WITNESS"]
    overall="NEGATIVE_WITNESS" if negative else "UNRESOLVED" if c["UNRESOLVED"] else "PROVEN_NONNEGATIVE"
    return {"polynomials":len(records),"status_counts":dict(sorted(c.items())),"overall":overall,
            "most_negative_found_dyadic_value":min((r["value"] for r in negative),default=None),
            "witness_values_are_not_global_minima":True}

def main(args):
    pb=Path(args.protocol).read_bytes()
    need(sha(pb)==args.expected_protocol_sha256,"frozen protocol")
    p=json.loads(pb)
    need(p["status"]=="FROZEN_POSTHOC_CONVEX_LAW" and p["event_key"]=="wsp4e1f-fresh16-convex-law-posthoc-v1","event scope")
    check_release(p)
    need(p["limits"]=={"cpu_seconds":180,"wall_seconds":240,"address_space_bytes":1073741824,
        "output_bytes":134217728,"polynomial_DP_passes":64,"polynomial_state_updates":24788,
        "endpoint_equalities":49576,"comparison_polynomials":12394},"fixed resource/scientific extent")
    need(args.supervisor_pid==os.getppid(),"original supervisor")
    guard=install(args.supervisor_pid)
    resource.setrlimit(resource.RLIMIT_CPU,(180,180))
    resource.setrlimit(resource.RLIMIT_AS,(1073741824,1073741824))
    source_manifest=json.loads(pinned(p["source_manifest_pin"]))
    for item in source_manifest["files"]:pinned(item)
    need(p["original_prepare_law_pin"] in source_manifest["files"],"prepare_law belongs to reviewed source set")
    profile_before=verify_profile(p["python_profile_pin"])
    budget=Budget(240,180);e=Evidence(p["output_root"],p["limits"]["output_bytes"])
    counts={"original_Actor_calls":0,"original_model_calls":0,"RNG_calls":0,"new_worlds":0,
        "optimizer_calls":0,"original_scalar_DP_calls":0,"worlds_started":0,"worlds_completed":0,
        "states_total":0,"saved_forward_containers_read":0,
        "endpoint_equalities_started":0,"endpoint_equalities_completed":0,
        "comparison_polynomials_checked":0,"dyadic_point_checks":0,"bernstein_nodes_checked":0,"bernstein_splits":0}
    current_world=None;current_arm=None;reports=[]
    try:
        manifest=json.loads(pinned(p["input_manifest_pin"]));inputs={}
        for pin in manifest["files"]:
            budget.check();inputs[pin["key"]]=pinned(pin)
        pinned(p["completed_private_packet_pin"])
        with zipfile.ZipFile(p["completed_private_packet_pin"]["path"]) as z:
            for pin in manifest["files"]:
                need(z.read(pin["archive_member"])==inputs[pin["key"]],"completed archive exact bytes")
        oldmanifest=json.loads(inputs["run/MANIFEST.json"])
        for key,b in inputs.items():
            if key.startswith("run/private/"):
                need(oldmanifest["files"][key[4:]]=={"bytes":len(b),"sha256":sha(b)},"original scientific manifest")
        need(json.loads(inputs["SUPERVISOR_RESULT.json"])["status"]=="COMPLETE","original event complete")
        prepare=load_original_prepare(p["original_prepare_law_pin"])
        e.save("STARTED.json",{"posthoc":True,"protocol_sha256":args.expected_protocol_sha256,"parent_guard":guard,"profile_before":profile_before,
            "new_worlds":0,"no_new_original_Actor_or_scalar_DP":True,
            "interpolation":"one common theta; learned=0 independent=1; normalized rows, expected fees and terminal rewards"})
        for wi in range(16):
            budget.check();current_world=wi;counts["worlds_started"]+=1
            prefix="run/private/world_"+format(wi,"02d")+"/"
            data=json.loads(gzip.decompress(inputs[prefix+"INPUTS.json.gz"]))
            saved=json.loads(gzip.decompress(inputs[prefix+"ALL_EXACT_VALUES.json.gz"]))
            receipt=json.loads(inputs[prefix+"WORLD_COMPLETE.json"])
            states=data["states"];masks=data["masks"];n=len(states);root=data["root"]
            need(n==receipt["states"] and root==receipt["root"] and receipt["split"]==("iid" if wi<8 else "ood"),"complete original world identity")
            laws={name:prepare(data["raw_laws"][name],states,masks,counts) for name in ("learned","independent")}
            oldvalues={name:{a:[decode_fraction(v) for v in saved["values"][name][a]] for a in ARMS} for name in laws}
            need(all(len(v)==n for d in oldvalues.values() for v in d.values()),"saved exact extent")
            actions={a:saved_actions(inputs[prefix+a+"_ORIGINAL_FORWARD.npz"],n,masks) for a in ARMS}
            counts["saved_forward_containers_read"]+=4;values={}
            for arm in ARMS:
                budget.check();current_arm=arm
                e.save("private/world_"+format(wi,"02d")+"/"+arm+"_BEFORE_POLYNOMIAL_DP.json",{"world":wi,"arm":arm,"counts":dict(counts)})
                values[arm]=policy_polynomials(laws["learned"],laws["independent"],actions[arm],states,counts,64,24788,budget.check)
                for i,poly in enumerate(values[arm]):
                    counts["endpoint_equalities_started"]+=2
                    need(counts["endpoint_equalities_started"]<=49576,"endpoint cap")
                    check_endpoints(poly,oldvalues["learned"][arm][i],oldvalues["independent"][arm][i])
                    counts["endpoint_equalities_completed"]+=2
            current_arm=None
            packed={a:[encode_coefficients(poly) for poly in vs] for a,vs in values.items()}
            e.compressed("private/world_"+format(wi,"02d")+"/POLYNOMIAL_VALUES.private.json.gz",
                {"encoding":"ascending powers; signed numerator hex and positive denominator hex",
                 "world":wi,"split":receipt["split"],"root":root,"state_order_sha256":receipt["state_order_sha256"],
                 "values":packed,"fixed_actions":actions,"original_inputs_sha256":sha(inputs[prefix+"INPUTS.json.gz"])})
            comparisons={}
            for arm,baseline in PAIRS:
                name=arm+"_minus_"+baseline;records=[]
                for i in range(n):
                    budget.check()
                    record=diagnose_nonnegative(sub(values[arm][i],values[baseline][i]),12,counts,budget.check)
                    need(counts["comparison_polynomials_checked"]<=12394,"comparison cap")
                    records.append(record)
                comparisons[name]={"all_states":summary(records),"root":records[root]}
                e.compressed("private/world_"+format(wi,"02d")+"/"+name+"_CERTIFICATES.private.json.gz",
                    {"world":wi,"root":root,"state_order_sha256":receipt["state_order_sha256"],"records":encode(records)})
            report={"world":wi,"split":receipt["split"],"states":n,"root":root,"comparisons":comparisons}
            reports.append(report);counts["worlds_completed"]+=1;counts["states_total"]+=n
            e.save("WORLD_"+format(wi,"02d")+"_COMPLETE.json",report);current_world=None
            del data,saved,oldvalues,values,packed,laws,actions
            budget.check()
        need(counts["worlds_completed"]==16 and counts["states_total"]==6197,"all worlds/states")
        need(counts["polynomial_DP_passes_started"]==counts["polynomial_DP_passes_completed"]==64,"64 new polynomial passes")
        need(counts["polynomial_state_updates_started"]==counts["polynomial_state_updates_completed"]==24788,"all new polynomial updates")
        need(counts["endpoint_equalities_started"]==counts["endpoint_equalities_completed"]==49576,"all endpoint equalities")
        need(counts["comparison_polynomials_checked"]==12394,"all comparisons")
        aggregates={}
        for split in ("iid","ood"):
            rows=[w for w in reports if w["split"]==split];need(len(rows)==8,"eight worlds per domain")
            for arm,baseline in PAIRS:
                name=arm+"_minus_"+baseline;totals=Counter()
                for w in rows:totals.update(w["comparisons"][name]["all_states"]["status_counts"])
                overall="NEGATIVE_WITNESS" if totals["NEGATIVE_WITNESS"] else "UNRESOLVED" if totals["UNRESOLVED"] else "PROVEN_NONNEGATIVE"
                aggregates[split+"/"+name]={"worlds":8,"states":sum(w["states"] for w in rows),
                    "all_state_status_counts":dict(sorted(totals.items())),"all_state_overall":overall,
                    "root_summary":summary([w["comparisons"][name]["root"] for w in rows])}
        for pin in manifest["files"]:pinned(pin)
        for pin in source_manifest["files"]:pinned(pin)
        pinned(p["source_manifest_pin"]);pinned(p["input_manifest_pin"])
        pinned(p["completed_private_packet_pin"])
        profile_after=verify_profile(p["python_profile_pin"])
        need(sha(Path(args.protocol).read_bytes())==args.expected_protocol_sha256,"protocol unchanged")
        result={"status":"COMPLETE_WORKER_PENDING_SUPERVISOR_ACCOUNTING","posthoc":True,
            "protocol_sha256":args.expected_protocol_sha256,"counts":counts,"worlds":reports,"aggregate":aggregates,
            "law_family":"The same scalar theta in [0,1] at every state: affine normalized kernels, affine expected fee and affine terminal reward.",
            "not_claimed":["arbitrary independent theta at every state/step","physical CTMC parameter interpolation",
                           "new-world generalization","new model outputs","production safety or alpha"],
            "quality_admission":False,"private_coefficients_complete":True,
            "identity_recheck":{"profile_before":profile_before,"profile_after":profile_after,
                "input_files_rechecked":len(manifest["files"]),"source_files_rechecked":len(source_manifest["files"])},
            "inner_wall_seconds_before_final_writes":time.monotonic()-BOOT_WALL,
            "inner_cpu_seconds_before_final_writes":time.process_time()-BOOT_CPU}
        budget.check();e.save("RESULT.json",result,final=True)
        e.save("MANIFEST.json",{"files":dict(e.files),"bytes_before_manifest":e.total,"self_excluded":True},final=True)
        return 0
    except BaseException as error:
        e.save("FAILURE.json",{"status":"INCOMPLETE","type":type(error).__name__,"message":str(error),
            "world":current_world,"arm":current_arm,"counts":counts,"posthoc":True,
            "traceback":traceback.format_exc()[-12000:],"no_retry_or_depth_extension":True},final=True)
        e.save("PARTIAL_MANIFEST.json",{"files":dict(e.files),"self_excluded":True},final=True)
        raise

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--protocol",required=True)
    ap.add_argument("--expected-protocol-sha256",required=True)
    ap.add_argument("--supervisor-pid",required=True,type=int)
    raise SystemExit(main(ap.parse_args()))

