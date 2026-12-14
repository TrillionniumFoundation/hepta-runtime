"""One fixed rational-midpoint encoding, exact geometry, cached screening and conditional oracle."""
from pathlib import Path, PurePosixPath
from fractions import Fraction as F
import argparse
import datetime
import hashlib
import importlib.metadata
import importlib.util
import io
import json
import math
import os
import platform
import resource
import signal
import stat
import struct
import sys
import time
import traceback

PLAN_SHA="dd580ade896d2072d9b98dcf7811abee28af5f234a5685d3f93f80326f88dde7"
PARENT="trained_anchored_folded"
IO_COUNTS={"manual_binding_reads":0,"manual_binding_bytes":0}

def need(value,message):
    if not value:raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def rec(value):
    value=F(value)
    return {"numerator":str(value.numerator),"denominator":str(value.denominator),"approximate":float(value)}

def frac(value):
    return F(int(value["numerator"]),int(value["denominator"]))

def regular(path,cap):
    need(path.is_absolute() and path.resolve(strict=True)==path,"Noncanonical input")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        before=os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_nlink==1,"Expected single-link regular file")
        need(0<=before.st_size<=cap,"File bound differs")
        raw=stream.read(cap+1);after=os.fstat(stream.fileno())
        need(len(raw)==before.st_size and all(getattr(before,k)==getattr(after,k) for k in
            ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")),"Input changed during read")
    IO_COUNTS["manual_binding_reads"]+=1;IO_COUNTS["manual_binding_bytes"]+=len(raw)
    return raw

def bound(item):
    raw=regular(Path(item["path"]),item["bytes"])
    need(len(raw)==item["bytes"] and sha(raw)==item["sha256"],"Frozen input identity differs")
    return raw

def relative(name):
    p=PurePosixPath(name)
    need(not p.is_absolute() and ".." not in p.parts and bool(name),"Unsafe relative path")
    return Path(*p.parts)

def bytes_new(path,body):
    with path.open("xb") as stream:
        stream.write(body);stream.flush();os.fsync(stream.fileno())
    return {"name":path.name,"bytes":len(body),"sha256":sha(body)}

def save(path,value):
    return bytes_new(path,(json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode())

def module(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    out=importlib.util.module_from_spec(spec);sys.modules[name]=out
    spec.loader.exec_module(out)
    return out

def validate_retirement(plan):
    spec=plan["retirement"]
    raw=bound({"path":spec["declaration_path"],"bytes":spec["bytes"],"sha256":spec["sha256"]})
    declared=json.loads(raw)
    need(declared["status"]=="RETIRED_FROM_THIS_RESEARCH_NO_FURTHER_ADVANCE_OR_EXECUTE"
         and declared["actual_scientific_process_starts"]==0 and
         declared["outstanding_original_owner_data_mutations"] is False,"Retirement changed")
    raw=bound({"path":spec["owner_record_path"],"bytes":spec["owner_record_bytes"],
               "sha256":spec["owner_record_sha256"]})
    owner=json.loads(raw)
    need(owner["task_id"]==spec["original_kaggle_request"] and
         owner["task_intent_sha256"]==spec["original_kaggle_intent_sha256"] and
         owner["create_state"]=="NOT_STARTED" and owner["remote_effect_unknown"] is False and
         len(owner["files"])==4 and all(x["start"]=="NOT_STARTED" and x["acknowledged"]==0
                                      and not x.get("complete") for x in owner["files"]),
         "Retired original owner changed")
    notebook=Path(spec["original_notebook_owner_directory"])
    need(not notebook.exists() and not notebook.is_symlink(),"Original notebook owner appeared")
    return {"owner_record_sha256":sha(raw),"original_request_resumed":False,
            "all_original_mutations_not_started":True}

def prepare(plan):
    rt=plan["runtime"];exe=Path(sys.executable)
    need(exe==Path(rt["interpreter"]) and list(sys.version_info[:3])==rt["python_version"],
         "Interpreter identity differs")
    need(sha(regular(exe,67108864))==rt["python_executable_sha256"],"Interpreter ELF differs")
    deps=Path(rt["deps_root"]);need(deps.resolve(strict=True)==deps and deps.is_dir(),"Dependency root differs")
    versions=[(x.metadata["Name"].lower(),x.version) for x in importlib.metadata.distributions(path=[str(deps)])
              if x.metadata["Name"].lower() in ("numpy","scipy")]
    need(len(versions)==2 and dict(versions)=={"numpy":rt["numpy_version"],"scipy":rt["scipy_version"]},
         "Numerical distribution metadata differs")
    core=dict(rt["scipy_core"],path=str(deps/relative(rt["scipy_core"]["path"])))
    bound(core)
    for item in plan["additional_numeric_binary_identities"]:bound(item)
    need(platform.system()=="Linux" and platform.machine()=="x86_64","Numeric platform differs")
    source=Path(plan["source_directory"]);cache=Path(plan["public_source_cache"])
    need(source.resolve(strict=True)==source and cache.resolve(strict=True)==cache,"Source roots differ")
    need(len(plan["source_files"])==67 and len(plan["original_public_inputs"])==14,"Source counts differ")
    for item in plan["source_files"]:
        bound(dict(item,path=str(source/relative(item["path"]))))
    for item in plan["original_public_inputs"]:
        bound(dict(item,path=str(cache/relative(item["path"]))))
    retained=plan["retained_inputs"];root=Path(retained["directory"])
    manifest=bound({"path":retained["original_manifest_path"],"bytes":retained["original_manifest_bytes"],
                    "sha256":retained["original_manifest_sha256"]})
    declared=json.loads(manifest)
    need(declared["is_private"] is True and declared["owning_task"]==retained["original_manifest_owning_task"],
         "Retained private manifest differs")
    need(len(declared["files"])==4 and sorted(p.name for p in root.iterdir())==
         sorted(x["name"] for x in retained["files"]),"Retained file set differs")
    for actual,expected in zip(declared["files"],retained["files"]):
        need({k:actual[k] for k in ("name","bytes","sha256")}==expected and
             actual["path"]==str(root/expected["name"]),"Private member binding differs")
        bound(actual)
    lp_raw=bound(plan["retained_lp"]);ray_raw=bound(plan["ray_evidence"]);bound(plan["ray_helpers"])
    ray=json.loads(ray_raw);lp=json.loads(lp_raw)
    need(ray["status"]=="CERTIFICATE_COMPLETE" and ray["failure"] is None and
         ray["source_sha256"]==plan["original_ray_source_sha256"] and
         ray["scientific_protocol_sha256"]==plan["original_scientific_protocol_sha256"],
         "Ray result source differs")
    item=ray["arithmetic_result"];lam=frac(plan["lambda"])
    need(item["one_rational_witness"]["lambda"]==plan["lambda"] and
         lam==(frac(item["closed_ray_interval"]["lower"])+frac(item["closed_ray_interval"]["upper"]))/2 and
         F(0)<lam<F(1) and item["exact_firstmax_at_witness"]["passed"],
         "Fixed unique midpoint differs")
    need(lp["value_valid"] and len(lp["col_value"])==91 and
         all(type(x) in (int,float) and math.isfinite(x) for x in lp["col_value"]),"LP return differs")
    return source,cache,root,lp,lam,{"interpreter_sha256":rt["python_executable_sha256"],
        "numpy":rt["numpy_version"],"scipy":rt["scipy_version"],"highs_core_sha256":rt["scipy_core"]["sha256"],
        "additional_numeric_files_verified":len(plan["additional_numeric_binary_identities"]),
        "native_highs_version_method_invoked":False,"solver_imported":False}

def encode_once(parent,direction,lam):
    need(len(parent)==1526,"Parent size differs")
    old=struct.unpack("<90d",parent[806:]);new=[];rounding=[]
    for k,(x,d) in enumerate(zip(old,direction)):
        q=F(x)+lam*d
        y=x if d==0 else float(q)
        need(math.isfinite(y),"Encoded word is nonfinite")
        distance=abs(F(y)-q)
        bits=struct.unpack("<Q",struct.pack("<d",y))[0]
        for neighbor in (math.nextafter(y,-math.inf),math.nextafter(y,math.inf)):
            if not math.isfinite(neighbor):continue
            other=abs(F(neighbor)-q)
            need(distance<=other,"Word is not nearest F64")
            if distance==other:need(bits%2==0,"Halfway word does not use ties-to-even")
        new.append(y)
        rounding.append({"coordinate":k,"exact_value":rec(q),"encoded_f64_hex":struct.pack("<d",y).hex(),
                         "exact_rounding_error":rec(F(y)-q),"unchanged_direction_word":d==0})
    raw=parent[:806]+struct.pack("<90d",*new)
    need(raw[:806]==parent[:806] and len(raw)==1526,"Immutable prefix or size changed")
    actual=[F(y)-F(x) for x,y in zip(old,new)]
    return raw,old,actual,rounding

def geometry(features,labels,selection,theta,actual,tau,radius,helpers):
    negatives=[];retention=0;target=0;firstmax_bad=0;low_ties=0;min_r=None;min_e=None
    for rank,position in enumerate(selection["protected"]):
        position=int(position);y=int(labels[position])
        x=tuple(float(v) for v in features[position])
        for j,m,d in helpers.pair_rows(x,y,theta,actual):
            retention+=1;need(retention<=61128,"Retention comparison budget exceeded")
            margin=m+d;min_r=margin if min_r is None else min(min_r,margin)
            bad=margin<0 or (j<y and margin==0)
            firstmax_bad+=int(bad);low_ties+=int(j<y and margin==0)
            if bad:negatives.append({"kind":"R","protected_rank":rank,"position":position,
                "original_row_id":int(selection["original_ids"][position]),"label":y,"competitor":j,
                "parent_margin":rec(m),"actual_direction_dot":rec(d),"new_margin":rec(margin)})
    position=int(selection["target"]);y=int(labels[position])
    for j,m,d in helpers.pair_rows(tuple(float(v) for v in features[position]),y,theta,actual):
        target+=1;slack=m+d-tau;min_e=slack if min_e is None else min(min_e,slack)
        if slack<0:negatives.append({"kind":"E","original_row_id":0,"label":y,"competitor":j,
             "parent_margin":rec(m),"actual_direction_dot":rec(d),"new_margin":rec(m+d),"tau_slack":rec(slack)})
    box_bad=[k for k,d in enumerate(actual) if abs(d)>radius]
    need(retention==61128 and target==9,"Original exact comparison counts differ")
    min_box=min(radius-abs(d) for d in actual)
    out={"passed":not negatives and not box_bad,"retention_comparisons":retention,"target_comparisons":target,
        "box_coordinates":90,"firstmax_violations":firstmax_bad,"lower_class_zero_ties":low_ties,
        "negative_row_count":len(negatives),"box_violation_count":len(box_bad),
        "minimum_retention_margin":rec(min_r),"minimum_target_tau_slack":rec(min_e),
        "minimum_box_slack":rec(min_box),"actual_delta_definition":"Fraction(reloaded new word)-Fraction(parent word)",
        "tolerance":0}
    return out,{"violations":negatives,"box_violations":box_bad}

def cache_head(baseline,params,np,ff,counts):
    output={}
    for split in ("fit","development"):
        old=baseline[split];chunks=[]
        for start in range(0,len(old["features"]),64):
            feature=old["features"][start:start+64]
            counts["cached_head_batches_attempted"]+=1;counts["cached_head_rows_attempted"]+=len(feature)
            need(counts["cached_head_batches_attempted"]<=118 and
                 counts["cached_head_rows_attempted"]<=7494,"Cached head budget exceeded")
            z=feature@params["readout"]+params["offset"]
            need(z.shape==(len(feature),10) and z.dtype==np.float64 and np.isfinite(z).all(),
                 "Invalid cached head logits")
            chunks.append(z)
            counts["cached_head_batches_completed"]+=1;counts["cached_head_rows_completed"]+=len(feature)
        logits=np.concatenate(chunks)
        output[split]={"features":old["features"],"labels":old["labels"],"row_ids":old["row_ids"],
                       "logits":logits,**ff.scores(logits,old["labels"])}
        counts["cached_score_rows"]+=len(logits)
    need(counts["cached_head_batches_completed"]==118 and counts["cached_head_rows_completed"]==7494
         and counts["cached_score_rows"]==7494,"Cached row counts differ")
    return output

def failure_rows(baseline,candidate,np):
    out={}
    for split in ("fit","development"):
        old,new=baseline[split],candidate[split];protected=old["correct"]
        def ids(mask):return [int(v) for v in old["row_ids"][mask]]
        out[split]={"protected_label_changes":ids(protected&(new["prediction"]!=old["prediction"])),
            "protected_ce_increases":ids(protected&(new["ce"]>old["ce"])),
            "protected_brier_increases":ids(protected&(new["brier"]>old["brier"])),
            "all_ce_increases":ids(new["ce"]>old["ce"]),
            "all_brier_increases":ids(new["brier"]>old["brier"]),
            "old_ce":old["ce"].tolist(),"new_ce":new["ce"].tolist(),
            "old_brier":old["brier"].tolist(),"new_brier":new["brier"].tolist(),
            "original_row_ids":old["row_ids"].tolist()}
    return out

def array_save(path,packet,np):
    buffer=io.BytesIO()
    np.savez_compressed(buffer,**{split+"__"+key:value for split,item in packet.items()
                                for key,value in item.items()})
    return bytes_new(path,buffer.getvalue())

def inventory(root):
    out=[]
    for path in sorted(root.iterdir()):
        need(path.is_file() and not path.is_symlink(),"Unexpected evidence path")
        raw=path.read_bytes();need(len(raw)<=67108864,"Evidence member exceeds 64 MiB")
        out.append({"name":path.name,"bytes":len(raw),"sha256":sha(raw)})
    return out

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--source-sha256",required=True);args=ap.parse_args()
    os.umask(0o077);here=Path(__file__).absolute().parent
    need(sha(regular(Path(__file__).absolute(),65536))==args.source_sha256,"Entry source differs")
    plan_raw=regular(here/"MIDPOINT_PLAN.json",65536)
    need(sha(plan_raw)==PLAN_SHA,"Midpoint protocol differs")
    plan=json.loads(plan_raw);need(here==Path(plan["own_directory"]),"Fixed output directory differs")
    attempt=here/"attempt_v1";attempt.mkdir(mode=0o700,exist_ok=False)
    public=attempt/"public";private=attempt/"private";public.mkdir();private.mkdir()
    started=time.monotonic();cpu_started=time.process_time();overall_deadline=started+900
    progress={"stage":"binding"};timings={};counts={"encoding_attempts":0,"encodings":0,"candidate_parameter_decode_attempts":0,"candidate_parameter_decodes":0,
        "cached_head_batches_attempted":0,"cached_head_batches_completed":0,
        "cached_head_rows_attempted":0,"cached_head_rows_completed":0,"cached_score_rows":0}
    result={"schema":"wsp31-single-midpoint-physicalization-result-v1","status":"INCOMPLETE",
        "accepted":False,"parent":PARENT,"fixed_lambda":plan["lambda"],"source_sha256":args.source_sha256,
        "plan_sha256":PLAN_SHA,"original_result_status":"REACHABILITY_UNRESOLVED",
        "original_result_rewritten":False,"retained_artifact":"original_parent","production_writes":0,
        "live_rollback_claim":False,"minimum_norm_claim":False,"new_baseline_full_forwards":0,
        "lp_calls":0,"qp_calls":0,"backpropagation_calls":0,"test_examples":0,
        "new_target_or_scale_search":False,"cache_result_is_full_forward":False,
        "unseen_quality_claim":False,"global_ndu_optimality_claim":False}
    save(public/"STARTED.json",{"utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "source_sha256":args.source_sha256,"plan_sha256":PLAN_SHA,"budgets":plan["budgets"]})
    budget=None;failure=None
    def deadline(signum,frame):raise TimeoutError("Frozen midpoint phase deadline: "+progress["stage"])
    signal.signal(signal.SIGALRM,deadline);signal.setitimer(signal.ITIMER_REAL,120)
    try:
        available=os.sched_getaffinity(0);need(bool(available),"No available CPU")
        os.sched_setaffinity(0,{min(available)})
        resource.setrlimit(resource.RLIMIT_AS,(4294967296,4294967296))
        for name in ("OMP_NUM_THREADS","OPENBLAS_NUM_THREADS","MKL_NUM_THREADS"):os.environ[name]="1"
        tick=time.monotonic();retirement=validate_retirement(plan)
        source,cache,retained,lp,lam,profile=prepare(plan)
        timings["identity_binding_seconds"]=time.monotonic()-tick
        sys.path.insert(0,plan["runtime"]["deps_root"])
        sys.path.insert(0,str(source));sys.path.insert(0,str(source/"label_retention_v1"))
        import numpy as np
        import input_binding as ib
        import full_forward as ff
        import retained_baselines as rb
        import quality_gate as gates
        need(np.__version__==plan["runtime"]["numpy_version"],"Imported NumPy differs")
        need("torch" not in sys.modules and "highs_adapter_v2" not in sys.modules,"Unexpected optimizer import")
        save(public/"NUMERIC_BINDING.json",dict(profile,cpu_affinity=sorted(os.sched_getaffinity(0))))
        old_protocol=json.loads((source/"PROTOCOL_FROZEN.json").read_bytes())
        label_raw=(source/"label_retention_v1/PROTOCOL_FROZEN.json").read_bytes()
        need(sha(label_raw)==plan["original_scientific_protocol_sha256"],"Original label protocol differs")
        label_protocol=json.loads(label_raw)
        tick=time.monotonic();progress["stage"]="bound_input_and_retained_array_reads"
        inputs=ib.load_inputs(old_protocol,cache)
        baseline,selection,baseline_audit=rb.load_retained(retained,PARENT,label_protocol,inputs)
        need(len(selection["protected"])==6792 and selection["target_original_row_id"]==0,
             "Original selection differs")
        timings["original_input_and_cached_baseline_read_seconds"]=time.monotonic()-tick
        save(private/"INPUT_AUDIT.json",inputs["audit"])
        save(public/"BASELINE_BINDING.json",baseline_audit)
        result["read_counts"]={"retained_npz_files_decoded":1,"retained_npz_arrays":16,
            "original_train_rows_loaded":len(inputs["rows"]),"original_loader_parent_decodes":len(inputs["parents"]),
            "official_test_arrays_deserialized":0,"baseline_metric_rows":7494}
        parent=inputs["parents"][PARENT]["bytes"]
        direction=[F(float(v)) for v in lp["col_value"][:90]]
        tick=time.monotonic();progress["stage"]="single_exact_midpoint_encoding"
        counts["encoding_attempts"]+=1;need(counts["encoding_attempts"]==1,"Second encoding attempt forbidden")
        encoded,theta_words,actual,rounding=encode_once(parent,direction,lam)
        counts["encodings"]+=1;need(counts["encodings"]==1,"Second encoding forbidden")
        candidate_path=private/"candidate.hcsnq";candidate_identity=bytes_new(candidate_path,encoded)
        reloaded=candidate_path.read_bytes()
        need(reloaded==encoded and reloaded[:806]==parent[:806],"Serialized candidate readback differs")
        reloaded_words=struct.unpack("<90d",reloaded[806:])
        actual=[F(y)-F(x) for x,y in zip(theta_words,reloaded_words)]
        counts["candidate_parameter_decode_attempts"]+=1
        params=inputs["fmt"].decode(reloaded);counts["candidate_parameter_decodes"]+=1
        need(inputs["fmt"].encode(params)==reloaded,"Candidate format roundtrip differs")
        result["candidate_artifact"]=candidate_identity
        result["physical_edit"]={"immutable_prefix_bytes":806,"immutable_prefix_equal":True,
            "changed_head_words":sum(struct.pack("<d",x)!=struct.pack("<d",y)
                                     for x,y in zip(theta_words,reloaded_words)),
            "linf":rec(max(map(abs,actual))),"squared_norm":rec(sum((d*d for d in actual),F(0))),
            "rounding_mode":"exact rational sum -> nearest-even F64; unchanged words copied"}
        save(private/"ENCODING.json",{"rounding":rounding,"actual_serialized_delta":[rec(x) for x in actual],
             "parent_sha256":sha(parent),"candidate_sha256":sha(reloaded),"fixed_lambda":rec(lam)})
        timings["single_encoding_seconds"]=time.monotonic()-tick
        tick=time.monotonic();progress["stage"]="original_serialized_geometry"
        helpers=module(Path(plan["ray_helpers"]["path"]),"_wsp31_fixed_ray_geometry_only")
        geometric,details=geometry(selection["features"],selection["labels"],selection,
            [F(x) for x in theta_words],actual,F(plan["tau"]),F(plan["radius"]),helpers)
        result["serialized_geometry"]=geometric;save(private/"GEOMETRY_VIOLATIONS.json",details)
        timings["exact_serialized_geometry_seconds"]=time.monotonic()-tick
        if not geometric["passed"]:
            result["status"]="SERIALIZED_GEOMETRY_REJECTED"
        else:
            tick=time.monotonic();progress["stage"]="single_cached_head_screen"
            screened=cache_head(baseline,params,np,ff,counts)
            cached_gate=gates.machine_gate(baseline,screened,selection)
            result["cache_primary_gate"]=cached_gate
            result["cache_features_reused_by_construction"]=True
            result["cached_snapshot"]=array_save(private/"CACHE_SCORES.npz",screened,np)
            save(private/"CACHE_NEGATIVE_ROWS.json",failure_rows(baseline,screened,np))
            timings["cached_head_and_loss_screen_seconds"]=time.monotonic()-tick
            save(public/"CACHE_GATE.json",cached_gate)
            if not cached_gate["primary_pass"]:
                result["status"]="CACHE_PRIMARY_GATE_REJECTED"
            else:
                need(validate_retirement(plan)==retirement,"Retired owner changed before oracle")
                need(time.monotonic()<started+120,"Pre-forward phase exceeded fixed limit")
                class OneForward(ff.ForwardBudget):
                    def __init__(self):super().__init__(118)
                    def begin(self,parent,phase):
                        need(parent==PARENT and phase=="candidate" and not self.evaluations,
                             "Only one fixed candidate forward")
                        super().begin(parent,phase)
                    def before_batch(self,n):
                        need(self.examples_attempted+n<=7494,"Full-forward example cap")
                        super().before_batch(n)
                budget=OneForward()
                progress["stage"]="one_conditional_original_full_forward"
                save(public/"BEFORE_FULL_FORWARD.json",{"counts":counts,"geometry":geometric,
                    "cache_primary_pass":True,"maximum_batches":118,"maximum_examples":7494})
                remaining=min(780,overall_deadline-time.monotonic())
                need(remaining>0,"No full-forward time remains")
                signal.setitimer(signal.ITIMER_REAL,remaining)
                oracle=ib.module(cache/(inputs["qio"].NATIVE+"fixtures/numpy_oracle.py"),
                                 "_wsp31_midpoint_original_oracle")
                candidate,timing=ff.run_full(oracle,params,inputs["rows"],
                    {"fit":inputs["fit_indices"],"development":inputs["dev_indices"]},
                    inputs["qio"].unique_inputs,budget,PARENT,"candidate")
                result["full_forward"]=timing
                result["full_snapshot"]=array_save(private/"FULL_SCORES.npz",candidate,np)
                actual_gate=gates.machine_gate(baseline,candidate,selection)
                result["actual_full_forward_gate"]=actual_gate
                save(public/"ACTUAL_GATE.json",actual_gate)
                save(private/"FULL_NEGATIVE_ROWS.json",failure_rows(baseline,candidate,np))
                result["accepted"]=bool(actual_gate["primary_pass"])
                result["status"]="ACCEPTED_SINGLE_MIDPOINT_REPAIR" if result["accepted"] else "ACTUAL_PRIMARY_GATE_REJECTED"
                if result["accepted"]:result["retained_artifact"]="private_research_candidate"
        need(counts["encodings"]==1 and counts["candidate_parameter_decodes"]==1,"Candidate count changed")
        need("torch" not in sys.modules and "highs_adapter_v2" not in sys.modules,"Unexpected optimizer imported")
        need((cache/old_protocol["parent_artifacts"][PARENT]["path"]).read_bytes()==parent,
             "Original parent changed")
        for item in plan["retained_inputs"]["files"]:
            bound(dict(item,path=str(retained/item["name"])))
        need(sha(bound(plan["retained_lp"]))==plan["retained_lp"]["sha256"],"Retained direction changed")
        need(sha(bound(plan["ray_evidence"]))==plan["ray_evidence"]["sha256"],"Ray receipt changed")
        progress["stage"]="complete"
    except BaseException as error:
        failure={"type":type(error).__name__,"message":str(error),"stage":progress["stage"],
                 "traceback":traceback.format_exc()}
        result["status"]="EXECUTION_FAILED";result["accepted"]=False
        result["retained_artifact"]="original_parent"
    finally:signal.setitimer(signal.ITIMER_REAL,0)
    result.update(failure=failure,progress=progress,counts=counts,timings=timings,
        binding_io_counts=dict(IO_COUNTS),wall_seconds=time.monotonic()-started,
        cpu_seconds=time.process_time()-cpu_started,
        full_forward_budget=budget.summary() if budget is not None else {
            "maximum_original_oracle_batch_calls":118,"original_oracle_batch_calls_attempted":0,
            "original_oracle_batch_calls_completed":0,"examples_attempted":0,"examples_completed":0,
            "full_model_evaluations":[],"backpropagation_calls":0,"official_test_examples":0},
        private_artifacts=inventory(private))
    identity=save(public/"RESULTS.json",result)
    manifest=save(public/"MANIFEST.json",{"public_files":inventory(public),"private_files":inventory(private)})
    save(public/"COMPLETE.json",{"status":result["status"],"accepted":result["accepted"],"failure":failure is not None,
        "result":identity,"manifest":manifest,"counts":counts,"full_forward_budget":result["full_forward_budget"]})
    print(json.dumps({"status":result["status"],"accepted":result["accepted"],"result":identity,
        "counts":counts,"full_forward_budget":result["full_forward_budget"],"lp_calls":0,"qp_calls":0},sort_keys=True),flush=True)
    return 0 if failure is None else 1

if __name__=="__main__":raise SystemExit(main())
