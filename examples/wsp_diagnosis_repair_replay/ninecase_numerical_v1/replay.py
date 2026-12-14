"""Actual nine-checkpoint numerical replay; every selection precedes test forward."""
import argparse, gc, io, json, os, platform, sys, time
from pathlib import Path
import numpy as np
import scipy
import torch
from torch.nn import functional as F
from io_support import (Counters, document, equal_bytes, images, labels, load_author,
    need, read_json, save, sha, tensor_sha, checked_state)
from analysis_tools import admissible, choose, metrics, uncertainty

WEIGHT = "classifier.weight"
BIAS = "classifier.bias"

def tensor_inventory(state):
    return {k:{"shape":list(v.shape),"dtype":str(v.dtype),"bytes":v.numel()*v.element_size(),
               "sha256":tensor_sha(v)} for k,v in sorted(state.items())}

def serialize_state(source,weight,path,original_path=None):
    answer={k:v.detach().clone() for k,v in source.items()}
    answer[WEIGHT]=weight.detach().clone()
    for key in answer:
        if key!=WEIGHT: need(equal_bytes(answer[key],source[key]),"frozen encoder and every bias")
    if original_path is not None:
        raw=Path(original_path).read_bytes()
    else:
        stream=io.BytesIO();torch.save(answer,stream);raw=stream.getvalue()
    return save(path,raw)

def run(protocol,root,out):
    need(protocol["status"]=="FROZEN_FOR_ONE_NUMERICAL_REPLAY","frozen science protocol")
    need(list(sys.version_info[:2])==protocol["numerical_environment"]["python"],"Python major minor")
    need(platform.python_version()==protocol["numerical_environment"]["python_full_version"],"qualified Python patch version")
    env=protocol["numerical_environment"]
    need(np.__version__==env["numpy"] and scipy.__version__==env["scipy"]
         and torch.__version__==env["torch"],"pinned numerical packages")
    need(len(os.sched_getaffinity(0))==1,"one allowed CPU")
    torch.set_num_threads(2);torch.set_num_interop_threads(1)
    torch.use_deterministic_algorithms(True);torch.manual_seed(42)
    factory,methods=load_author(root,torch)
    need(methods.baselines.CONFIG["analytical"]["margin"]==protocol["analytical"]["margin"]
         and methods.baselines.CONFIG["analytical"]["pinv_rtol"]==protocol["analytical"]["pinv_rtol"],
         "bound original direction configuration")
    counters=Counters(torch,methods).install()
    all_selections=[];case_records=[];stage="source_setup";current_case=None
    start=time.monotonic()
    document(out/"NUMERIC_ENVIRONMENT.json",{
        "python":sys.version,"python_executable":sys.executable,
        "numpy":np.__version__,"scipy":scipy.__version__,"torch":torch.__version__,
        "torch_build":torch.__config__.show(),"platform":platform.platform(),
        "processor":platform.processor(),"affinity":sorted(os.sched_getaffinity(0)),
        "intraop_threads":torch.get_num_threads(),"interop_threads":torch.get_num_interop_threads(),
        "deterministic_algorithms":torch.are_deterministic_algorithms_enabled(),
        "device":"cpu","autocast":False,"tf32_used":False,"historical_exact_environment_reproduced":False})
    try:
        for case in protocol["cases"]:
            current_case=case["id"];stage="repair_validation"
            croot=out/"cases"/current_case;croot.mkdir(parents=True)
            original=root/"author"/case["source"]
            need(sha(original.read_bytes())==case["source_sha256"],"source checkpoint original identity")
            state=checked_state(original,factory,torch)
            source_inventory=tensor_inventory(state)
            document(croot/"SOURCE_TENSORS.json",source_inventory)
            cfg=protocol["datasets"][case["dataset"]]
            manifest=read_json(root/"author"/cfg["manifest"])
            yr_all=labels(root,case["dataset"],"train",np)
            rid=manifest["repair_indices"];vid=manifest["validation_indices"]
            yr=torch.from_numpy(yr_all[np.asarray(rid)].copy()).long()
            yv=torch.from_numpy(yr_all[np.asarray(vid)].copy()).long()
            need(torch.bincount(yr,minlength=10).tolist()==[20]*10,"exact balanced repair 200")
            feature_started=time.monotonic()
            xr=images(root,case["dataset"],"train",rid,torch,np)
            xv=images(root,case["dataset"],"train",vid,torch,np)
            Hr=methods.activation(state,xr);Hv=methods.activation(state,xv)
            need(Hr.shape==(200,32) and Hv.shape==(len(vid),32),"original frozen representation")
            feature_seconds=time.monotonic()-feature_started
            row,repair_logits,repair_before=methods.diagnose(Hr,yr,state)
            validation_started=time.monotonic()
            with torch.no_grad():source_logits=F.linear(Hv,state[WEIGHT],state[BIAS])
            source_metrics=metrics(source_logits,yv,torch)
            common_validation_seconds=time.monotonic()-validation_started
            need(source_metrics["balanced_accuracy"]==methods.metric(source_logits.argmax(1),yv)["balanced_accuracy"],
                 "same author validation balanced accuracy")
            source_hash=tensor_sha(state[WEIGHT])
            cache={source_hash:source_metrics}
            chosen={};arm_records={};parameter_states={source_hash:state[WEIGHT].detach().clone()}
            direction_started=time.monotonic()
            directions,ridge=methods.directions(state,xr,yr,row,protocol["analytical"])
            direction_seconds=time.monotonic()-direction_started
            need(torch.get_num_threads()==2,"unmodified original direction thread setting")
            qp_started=time.monotonic()
            qp_menu,qp_audit,qp_direction=methods.constrained_grid(state,Hr,yr,repair_logits,row,
                protocol["analytical"]["margin"],protocol["settings"]["constraint"],
                protocol["settings"]["strengths"])
            qp_seconds=time.monotonic()-qp_started
            document(croot/"QP_AUDIT.json",qp_audit)
            if qp_direction is not None:
                save(croot/"QP_DIRECTION_F64.bin",qp_direction.numpy().tobytes())

            def evaluate(arm,proposals,restricted_row,elapsed_generation=0.0,adam=False):
                rows=[];generation_seconds=elapsed_generation;validation_seconds=0.0
                cached_reads=0;new_evaluations=0;iterator=iter(proposals)
                order=0;selected_epochs=set(protocol["settings"]["adam"]["candidate_epochs"])
                while True:
                    before=time.monotonic()
                    try:proposal=next(iterator)
                    except StopIteration:
                        generation_seconds+=time.monotonic()-before
                        break
                    generation_seconds+=time.monotonic()-before
                    if adam and proposal.metadata["epoch"] not in selected_epochs:continue
                    order+=1
                    need(order<=9,"per-method candidate budget")
                    valid=(proposal.weight is not None and methods.valid_weight(state,proposal.weight,restricted_row)
                           and proposal.metadata.get("constraints_valid",True))
                    item={"id":proposal.id,"order":order,"construction_valid":bool(valid),
                          "metadata":proposal.metadata,"changed":False,"L2":0.0,
                          "weight_sha256":None,"validation":None,"cache_reused":False}
                    if valid:
                        weight=proposal.weight.detach()
                        digest=tensor_sha(weight)
                        item.update(weight_sha256=digest,changed=not equal_bytes(weight,state[WEIGHT]),
                                    L2=float((weight.double()-state[WEIGHT].double()).norm()))
                        if digest in cache:
                            item["cache_reused"]=True;cached_reads+=1
                        else:
                            tick=time.monotonic()
                            with torch.no_grad():z=F.linear(Hv,weight,state[BIAS])
                            cache[digest]=metrics(z,yv,torch)
                            validation_seconds+=time.monotonic()-tick;new_evaluations+=1
                        item["validation"]=cache[digest]
                        if digest not in parameter_states:parameter_states[digest]=weight.clone()
                    rows.append(item)
                selected=choose(rows,source_metrics)
                chosen[arm]=source_hash if selected is None else selected["weight_sha256"]
                arm_records[arm]={"candidate_count":len(rows),"validation_logical_calls":1+len(rows),
                    "actual_new_validation_head_evaluations":new_evaluations,"shared_cache_reads":cached_reads,
                    "generation_seconds":generation_seconds,"additional_validation_seconds":validation_seconds,
                    "selected":"source" if selected is None else selected["id"],
                    "selected_weight_sha256":chosen[arm],"accepted_on_validation":selected is not None,
                    "selected_validation":source_metrics if selected is None else selected["validation"],
                    "all_candidates":rows}
                document(croot/(arm+"_VALIDATION.json"),arm_records[arm])

            evaluate("analytical_all_full",methods.analytical_grid(state,directions["all"],[1.0],
                     protocol["settings"]["direction_order"]),None,direction_seconds)
            evaluate("analytical_row_full",methods.analytical_grid(state,directions["localized"],[1.0],
                     protocol["settings"]["direction_order"],row),row,direction_seconds)
            evaluate("analytical_row_damped",methods.analytical_grid(state,directions["localized"],
                     protocol["settings"]["strengths"],protocol["settings"]["direction_order"],row),row,direction_seconds)
            for arm,restricted_row in (("adam_all_weights",None),("adam_row",row)):
                torch.manual_seed(protocol["settings"]["adam"]["seed"])
                evaluate(arm,methods.adam(state,Hr,yr,restricted_row,protocol["settings"]["adam"]),
                         restricted_row,adam=True)
            evaluate("qp_full",[p for p in qp_menu if p.metadata["alpha"]==1.0],row,qp_seconds)
            evaluate("qp_damped",qp_menu,row,qp_seconds)
            need(set(arm_records)==set(protocol["methods"]),"all predeclared arms completed")
            chosen={"source":source_hash,**chosen}
            artifact_specs={};checkpoint_dir=croot/"checkpoints";checkpoint_dir.mkdir()
            for digest in sorted(set(chosen.values())):
                weight=parameter_states[digest];path=checkpoint_dir/(digest+".pt")
                identity=serialize_state(state,weight,path,original if digest==source_hash else None)
                loaded=checked_state(path,factory,torch)
                need(all(equal_bytes(loaded[k],(weight if k==WEIGHT else state[k])) for k in state),
                     "saved actual complete checkpoint exact tensor readback")
                artifact_specs[digest]={"path":str(path.relative_to(out)),**identity,
                    "classifier_weight_sha256":digest,"full_tensor_identity":tensor_inventory(loaded)}
            need(tensor_inventory(state)==source_inventory,"source state unchanged")
            need(sha(original.read_bytes())==case["source_sha256"],"source serialized checkpoint unchanged")
            record={"case":case,"diagnosed_row":int(row),"target_metadata_used_for_diagnosis":False,
                    "repair_before":repair_before,"source_validation":source_metrics,
                    "common_feature_seconds":feature_seconds,"common_source_validation_seconds":common_validation_seconds,
                    "common_direction_generation_seconds":direction_seconds,"common_qp_generation_seconds":qp_seconds,
                    "common_generation_cost_in_arm_times_is_shared_not_additive":True,
                    "ridge":ridge,"arms":arm_records,"selected":chosen,"artifacts":artifact_specs,
                    "cached_representation":{"repair_H_sha256":tensor_sha(Hr),"validation_H_sha256":tensor_sha(Hv),
                        "repair_shape":list(Hr.shape),"validation_shape":list(Hv.shape)},
                    "test_inference_so_far":counters.values["test_full_batches"]}
            need(record["test_inference_so_far"]==0,"no test before all nine selections")
            spec=document(croot/"SELECTION.json",record)
            all_selections.append({"case_id":current_case,"path":str((croot/"SELECTION.json").relative_to(out)),**spec})
            case_records.append(record)
            document(out/("PROGRESS_SELECTION_"+str(len(case_records)).zfill(2)+".json"),
                     {"completed_cases":len(case_records),"counts":dict(counters.values),"test_started":False})
            del Hr,Hv,xr,xv,parameter_states,loaded,state,source_logits,repair_logits
            gc.collect()
        stage="seal_all_selections";current_case=None
        selection_seal=document(out/"ALL_SELECTIONS_SEALED.json",
                    {"schema":"all-nine-repair-validation-choices-before-any-test-v1",
                     "cases":all_selections,"test_full_batches":0,"methods":protocol["methods"],
                     "test_may_not_change_any_selection":True})
        need(counters.values["adam_returned"]==72000 and counters.values["ridge_returned"]==18
             and counters.values["pinv_returned"]==18 and counters.values["QP_returned"]==9,
             "complete frozen optimization budgets")
        stage="test_only";all_correct={};test_labels={};case_tests=[];test_started=time.monotonic()

        for record in case_records:
            case=record["case"];current_case=case["id"];croot=out/"cases"/current_case
            source=checked_state(root/"author"/case["source"],factory,torch)
            y_np=labels(root,case["dataset"],"test",np);y=torch.from_numpy(y_np.copy()).long()
            test_labels[case["dataset"]]=y_np
            x=images(root,case["dataset"],"test",range(10000),torch,np)
            base_model=factory().cpu().eval();base_model.load_state_dict(source,strict=True)
            with torch.no_grad():frozen_H=[base_model.features(xb) for xb in x.split(1000)]
            per_hash={};logit_arrays={};full_timing={}
            for digest,spec in record["artifacts"].items():
                path=out/spec["path"];raw=path.read_bytes()
                need(len(raw)==spec["bytes"] and sha(raw)==spec["sha256"],"sealed selected artifact")
                loaded=checked_state(path,factory,torch)
                need(tensor_inventory(loaded)==spec["full_tensor_identity"],"sealed full tensor identity")
                for key in source:
                    if key!=WEIGHT:need(equal_bytes(source[key],loaded[key]),"test immutable encoder and all biases")
                model=factory().cpu().eval();model.load_state_dict(loaded,strict=True)
                counters.values["test_model_artifacts"]+=1
                need(counters.values["test_model_artifacts"]<=72,"test artifacts budget")
                outputs=[];tick=time.monotonic()
                with torch.no_grad():
                    for xb,hb in zip(x.split(1000),frozen_H):
                        counters.values["test_full_batches"]+=1
                        need(counters.values["test_full_batches"]<=720,"test forward batch budget")
                        observed=[]
                        hook=model.features.register_forward_hook(lambda module,args,value:observed.append(value))
                        try:full=model(xb)
                        finally:hook.remove()
                        need(len(observed)==1 and equal_bytes(observed[0],hb),
                             "actual full-forward hidden equals same-batch reference")
                        cached=F.linear(hb,loaded[WEIGHT],loaded[BIAS])
                        need(equal_bytes(full,cached),"full forward equals same-batch feature path")
                        outputs.append(full)
                z=torch.cat(outputs);full_timing[digest]=time.monotonic()-tick
                per_hash[digest]=metrics(z,y,torch);logit_arrays["logits_"+digest]=z.numpy()
            source_digest=record["selected"]["source"];base_pred=logit_arrays["logits_"+source_digest].argmax(1)
            all_correct[current_case]={};result={}
            for arm,digest in record["selected"].items():
                prediction=logit_arrays["logits_"+digest].argmax(1)
                correct=prediction==y_np;all_correct[current_case][arm]=correct
                baseline=base_pred==y_np;m=per_hash[digest]
                result[arm]={"metrics":m,"weight_sha256":digest,
                    "balanced_accuracy_gain_pp":100*(m["balanced_accuracy"]-per_hash[source_digest]["balanced_accuracy"]),
                    "per_class_recall_delta":[a-b for a,b in zip(m["recall"],per_hash[source_digest]["recall"])],
                    "original_correct_lost":int((baseline&~correct).sum()),
                    "original_wrong_repaired":int((~baseline&correct).sum()),
                    "full_forward_plus_equivalence_seconds_shared":full_timing[digest],
                    "test_gate_diagnostic_only":arm!="source" and admissible(per_hash[source_digest],m)}
            stream=io.BytesIO();np.savez_compressed(stream,labels=y_np,**logit_arrays)
            logit_spec=save(croot/"TEST_LOGITS.npz",stream.getvalue())
            test={"case_id":current_case,"all_selection_seal":selection_seal,
                  "source_checkpoint_sha256":case["source_sha256"],"methods":result,
                  "unique_full_model_artifacts":len(per_hash),"images_per_artifact":10000,
                  "same_batch_full_feature_equivalence_all_bytes":True,"logits":logit_spec}
            document(croot/"TEST_RESULTS.json",test);case_tests.append(test)
            del x,frozen_H,source,base_model,model,loaded,outputs,z,logit_arrays
            gc.collect()
        stage="fixed_paired_analysis";current_case=None
        intervals=uncertainty(protocol["cases"],all_correct,test_labels,protocol["methods"],
                              protocol["comparisons"],protocol["budgets"]["bootstrap_replicates"],
                              protocol["budgets"]["bootstrap_seed"])
        document(out/"PAIRED_UNCERTAINTY.json",intervals)
        aggregates={}
        for arm in protocol["methods"]:
            per=[c["methods"][arm] for c in case_tests]
            aggregates[arm]={"validation_accepts":sum(r["arms"][arm]["accepted_on_validation"] for r in case_records),
                "test_positive_balanced_accuracy":sum(x["balanced_accuracy_gain_pp"]>0 for x in per),
                "test_retention_and_positive_diagnostic":sum(x["test_gate_diagnostic_only"] for x in per),
                "mean_test_balanced_accuracy_gain_pp":sum(x["balanced_accuracy_gain_pp"] for x in per)/9,
                "mean_test_CE":sum(x["metrics"]["CE"] for x in per)/9,
                "mean_test_Brier_sum_classes":sum(x["metrics"]["Brier_sum_classes"] for x in per)/9,
                "mean_generation_seconds":sum(r["arms"][arm]["generation_seconds"] for r in case_records)/9,
                "sum_additional_validation_seconds":sum(r["arms"][arm]["additional_validation_seconds"] for r in case_records),
                "selected_weight_sha256_by_case":{r["case"]["id"]:r["selected"][arm] for r in case_records}}
        result={"schema":"from-diagnosis-to-repair-nine-public-checkpoint-numerical-replay-v1",
                "status":"COMPLETE","repository":protocol["repository"],"original_commit":protocol["commit"],
                "cases":9,"methods":protocol["methods"],"aggregates":aggregates,"counts":dict(counters.values),
                "all_selections_sealed_before_test":selection_seal,"science_wall_seconds":time.monotonic()-start,
                "test_and_analysis_seconds":time.monotonic()-test_started,"source_training_runs":0,
                "LLM_editor_or_judge_calls":0,"fresh_holdout_claim":False,"general_BP_replacement_claim":False,
                "paper_editor_historical_replay":False,"uncertainty_scope":protocol["uncertainty"],
                "direct_vs_gradient_parameter_support_matched":True,
                "full_saved_selected_model_forward_and_prefix_check":True}
        result_spec=document(out/"RESULTS.json",result)
        document(out/"COMPLETE.json",{"results":result_spec,"counts_exact":True,"status":"COMPLETE"})
        print(json.dumps({"status":"COMPLETE","counts":result["counts"],"aggregates":aggregates},sort_keys=True),flush=True)
        return 0
    except BaseException as error:
        failure={"schema":"numerical-replay-partial-failure-v1","stage":stage,"case_id":current_case,
                 "type":type(error).__name__,"message":str(error)[:4096],"counts":dict(counters.values),
                 "complete_case_selections":len(case_records),"retry_permitted":False,
                 "missing_receipts_are_not_zero_work":True}
        document(out/"FAILURE.json",failure);print(json.dumps(failure,sort_keys=True),flush=True)
        raise
    finally:counters.close()

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--root",type=Path,required=True);ap.add_argument("--output",type=Path,required=True)
    ap.add_argument("--protocol",type=Path,required=True);ap.add_argument("--protocol-sha256",required=True)
    a=ap.parse_args();raw=a.protocol.read_bytes()
    need(sha(raw)==a.protocol_sha256,"exact authorized science protocol")
    a.output.mkdir(mode=0o700,parents=False,exist_ok=False)
    return run(json.loads(raw),a.root,a.output)

if __name__=="__main__":raise SystemExit(main())
