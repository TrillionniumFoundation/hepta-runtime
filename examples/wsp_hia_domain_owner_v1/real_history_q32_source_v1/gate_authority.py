# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Original qualification authority and 24 real binding identities; no native call."""
from pathlib import Path
from axis1_io import need,parse,canonical,identity,sha,checked_read,MiB
from exact_q32 import BINDINGS,GROUPS,encode_bindings
from historical_inputs import exact_h_status
GATE_ROOT=Path("/home/qian-qi/wsp_hia_domain_owner_20261215_5177_v2")

def qualified_gate(here,pins,check):
    metadata={}
    for phase,names in (("qualification_v2_actual",("RESULTS","COMPLETE","OWNER_RESULT","H_STATUS","H_REQUEST","ROOT_REVIEW")),
                        ("build_v2_actual",("BUILD_BINDING","BUILD","H_STATUS","OWNER_RESULT"))):
        metadata[phase]={}
        for name in names:
            if name in ("H_STATUS","H_REQUEST","ROOT_REVIEW"):
                path=here/"metadata"/phase/(name+".json")
            else:
                attempt="qualify" if phase=="qualification_v2_actual" else "build"
                path=GATE_ROOT/(attempt+"_attempt_v1")/("OWNER_RESULT.json" if name=="OWNER_RESULT" else "output/"+name+".json")
            metadata[phase][name]=checked_read(path,pins["metadata"][phase][name],MiB)
    q=metadata["qualification_v2_actual"];b=metadata["build_v2_actual"]
    exact_h_status(q["H_STATUS"],"1a27b6ffdb7-10ced-1e7ea")
    exact_h_status(b["H_STATUS"],"1a27b695e3e-10ced-1e7c8")
    source_protocol=checked_read(GATE_ROOT/"source/PROTOCOL.json",pins["gate_protocol"],MiB)
    protocol=parse(source_protocol);protocol_sha=sha(source_protocol)
    need(protocol_sha==pins["gate_protocol"]["sha256"]
         and protocol["task_root"]==str(GATE_ROOT),"qualified original source protocol")
    for name,pin in protocol["files"].items():
        check();need("/" not in name and "\\" not in name and not name.startswith("."),"gate source basename")
        checked_read(GATE_ROOT/"source"/name,pin,MiB)
    build_root=GATE_ROOT/"build_attempt_v1/output";qual_root=GATE_ROOT/"qualify_attempt_v1/output"
    for name in ("BUILD_BINDING","BUILD"):
        need(checked_read(build_root/(name+".json"),identity(b[name]),MiB)==b[name],"exact original build bytes")
    for name in ("RESULTS","COMPLETE"):
        need(checked_read(qual_root/(name+".json"),identity(q[name]),MiB)==q[name],"exact original52 qualification")
    for phase,raw in (("build",b),("qualify",q)):
        need(checked_read(GATE_ROOT/(phase+"_attempt_v1/OWNER_RESULT.json"),
                         identity(raw["OWNER_RESULT"]),MiB)==raw["OWNER_RESULT"],"exact original reaped gate owner")
        owner=parse(raw["OWNER_RESULT"])
        need(owner["status"]=="COMPLETED" and owner["action"]==phase
             and owner["direct_child_reaped"] is True and type(owner["child_returncode"]) is int
             and owner["child_returncode"]==0 and owner["child_started"]==1
             and owner["launch_attempt_upper_bound"]==1 and owner["error"] is None
             and owner["no_retry"] is True and owner["old_kernel_calls"]==0
             and owner["protocol_sha256"]==protocol_sha,"qualified source-bound gate owner")
        result=b["BUILD_BINDING"] if phase=="build" else q["COMPLETE"]
        need(owner["result_identity"]==identity(result),"owner seals completed bound gate result")
    binding=parse(b["BUILD_BINDING"]);build=parse(b["BUILD"])
    need(binding["schema"]=="wsp-domain-gate-build-binding-v1"
         and binding["compiler_commit"]=="4eb5d1242f49745f5bceb2134e2db5f189952478"
         and binding["entry"]=="wspdomv1_f9" and binding["protocol_sha256"]==protocol_sha
         and binding["native_calls"]==0 and binding["qualification_started"] is False
         and set(binding["files"])=={"owner_gate.hepta","owner_gate.so","BUILD.json"},
         "whole original one-build binding")
    need(build["status"]=="BUILT_NOT_QUALIFIED" and build["shared_build_calls_upper_bound"]==1
         and build["shared_build_calls_returned"]==1 and build["native_calls"]==0
         and build["entry"]==binding["entry"] and build["protocol_sha256"]==protocol_sha,
         "original build completion, never substituted for qualification")
    for name,pin in binding["files"].items():checked_read(build_root/name,pin,4*MiB)
    result=parse(q["RESULTS"]);complete=parse(q["COMPLETE"]);review=parse(q["ROOT_REVIEW"])
    need(complete["results"]==identity(q["RESULTS"]) and complete["native_calls"]==52
         and complete["build_binding_sha256"]==sha(b["BUILD_BINDING"])
         and complete["protocol_sha256"]==protocol_sha,"entire original qualification completion")
    need(result["status"]=="PASS_SYNTHETIC_DOMAIN_MATRIX" and result["failure"] is None
         and result["attempted_calls_upper_bound"]==result["returned_calls"]==result["passed_cases"]==52
         and result["no_retry"] is True and result["entry"]==binding["entry"]
         and result["image"]==binding["files"]["owner_gate.so"]
         and result["build_binding_sha256"]==sha(b["BUILD_BINDING"])
         and result["protocol_sha256"]==protocol_sha,"original52 completed native qualification")
    for key in ("DAG_calls","DP_calls","model_calls","old_controller_calls","old_patch_calls","solver_calls","research_arrays_read"):
        need(result[key]==0,"qualification contains no old scientific run")
    rows=result["cases"];success=refusal=alias=0
    need(len(rows)==52 and len({row["name"] for row in rows})==52,"whole unique52 cases")
    for index,row in enumerate(rows,1):
        need(row["ordinal"]==index and row["actual_full_u64"]==row["expected_full_u64"]
             and row["pass"] is True and row["read_only_packets_unchanged"] is True,
             "each original full64 result and immutable inputs")
        status=int(row["actual_full_u64"])
        need(str(status)==row["actual_full_u64"] and 0<=status<(1<<64),"no full64 truncation")
        observed=bytes.fromhex(row["output_hex"]);need(len(observed)==1024,"entire original1024 output")
        if status==1024:
            need(observed==bytes.fromhex(row["expected_output_hex"]),"whole original successful output")
            success+=1
        else:
            need(row["expected_output_hex"] is None and row["refusal_output_unchanged"] is True,
                 "original rejected output unchanged")
            refusal+=1;alias+=int(status==17179869184)
    need((success,refusal,alias)==(17,35,2),"full52 matrix outcome structure")
    need(review["status"]=="PASS_ORIGINAL_52_SYNTHETIC_NATIVE_CALLS"
         and review["result"]==identity(q["RESULTS"]) and review["cases"]==52
         and review["physical_native_calls"]==52 and review["qualification_repeats"]==0
         and review["H_terminal"]==parse(q["H_STATUS"])
         and review["owner_direct_child_reaped"] is True,"root independent original review authority")
    obj={"schema":"wsp-qualified-real-domain-image-authority-v1",
      "source_protocol":identity(source_protocol),
      "original_metadata":{phase:{k:identity(v) for k,v in items.items()} for phase,items in metadata.items()},
      "original_52_cases":52,"original_successes":17,"original_refusals":35,"original_full_u64_aliases":2,
      "image":binding["files"]["owner_gate.so"],"entry":binding["entry"],
      "root_pinned_H_owner_and_review_trust_required":True}
    return {"path":build_root/"owner_gate.so","image":binding["files"]["owner_gate.so"],
      "entry":binding["entry"],"authority":obj,"metadata":metadata}

def bind24(history,native,gate,consumer_seal):
    archive=history["archive"];source=history["native_source"]
    actor_names=sorted(name for name in archive if name.startswith("actor/"))
    need(len(actor_names)==4,"exact original Actor/feature source closure")
    profile=archive["B/NUMERIC_PROFILE_BEFORE.json"]
    need(profile==archive["B/NUMERIC_PROFILE_AFTER.json"],"entire original numerical profile unchanged")
    extra={
      "feature_pipeline":{"schema":"wsp-original-actual-feature-source-v1",
        "actor_files":{name:identity(archive[name]) for name in actor_names},
        "original_actual_source_seal":identity(archive["source/SOURCE_SEAL.json"]),
        "original_request":identity(archive["request/ACTUAL_REQUEST.json"]),
        "complete_original_predict_calls":45198,"no_new_feature_or_model_calls":True},
      "numerical_profile":{"schema":"wsp-original-actual-numerical-profile-v1",
        "before":identity(profile),"after":identity(archive["B/NUMERIC_PROFILE_AFTER.json"]),
        "profile":parse(profile),"current_model_replay_claim":False},
      "fixed_law_actual_actions":{"schema":"wsp-original-fixed-laws-and-actual-actions-v1",
        "original_data_selection":identity(source["INPUT_SELECTION.json"]),
        "original_data_manifest":identity(source["ORIGINAL_INPUT_MANIFEST.json"]),
        "actual_selection":identity(source["ACTUAL_INPUT_SELECTION.json"]),
        "prepared_call_metadata":identity(history["native_raw"]["private/PREPARED_CALLS.json"]),
        "calls":native["calls"],"actual_reference_disagreement_preserved":1},
      "ndu_objective_schema":{"schema":"wsp-original-five-gate-and-native192-objective-v1",
        "goal_recipe":identity(history["tx_source"]["GOAL_RECIPE.json"]),
        "native_protocol":identity(source["PROTOCOL_FROZEN.json"]),
        "native_error_proof_source":identity(source["lpm_certificates.py"]),
        "risk_reward_source":identity(source["lpm_objectives.py"]),
        "group_order":list(GROUPS),"metric_order":["primary_delta","lower_CVaR_delta","ES0_delta"],
        "CVaR_upper":"exact independently reaggregated original complete-root mixture difference",
        "risk_Q32_fraction_bits":32,"strict_primary_gain":True,"new_threshold_or_scale_search":False},
      "native192_certificate":{"schema":"wsp-original-native192-certificate-v1",
        "certificate":native["certificate"],"complete_results":identity(history["metadata"]["native192"]["RESULTS"]),
        "raw_manifest":identity(history["metadata"]["native192"]["MANIFEST"]),
        "full_native_bytes_audit":native["report"]},
      "native192_authority":{"schema":"wsp-original-native192-H-owner-source-v1",
        "terminal_metadata":{k:identity(v) for k,v in history["metadata"]["native192"].items()},
        "source_seal":identity(source["SOURCE_SEAL.json"]),
        "same_original_actual_authority":history["native_result"]["actual_authority"],
        "prepared_owner_context":native["prepared"]["actual_authority"],
        "root_external_authority_required":True},
      "qualified_kernel_bundle":{"schema":"wsp-real-historical-qualified-kernel-bundle-v1",
        "old_controller":history["binding"]["native"]["controller_files"]["transaction.so"],
        "old_patch":history["binding"]["native"]["patch_files"]["word_patch.so"],
        "old_controller_patch_qualification":identity(history["tx_source"]["PRIOR_REAL_QUALIFICATION.json"]),
        "old_native192":history["native_result"]["image"],
        "old_native192_ABI_authority":identity(source["ORIGINAL_ABI3_ACCEPTANCE.json"]),
        "old_native192_runtime":identity(source["RUNTIME_AND_ABI.json"]),
        "new_gate":gate["authority"],"consumer_source_seal":consumer_seal,
        "new_old_kernel_calls":0}}
    need(set(extra)==set(BINDINGS[17:]),"all seven distinct real authority roles")
    ids=dict(history["original17"])
    ids.update({role:sha(canonical(obj)) for role,obj in extra.items()})
    encoded=encode_bindings(ids)
    need(len(encoded)==768,"full24 binding payload")
    return ids,encoded,extra
