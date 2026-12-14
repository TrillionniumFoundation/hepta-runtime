"""Source/metadata freeze only. No original checkpoint input is read."""
import argparse
import ast
import hashlib
import io
import json
from pathlib import Path
import zipfile

def sha(b): return hashlib.sha256(b).hexdigest()
def encoded(x): return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def put(p,raw):
    with p.open("xb") as f:f.write(raw)
def pin(raw):return {"bytes":len(raw),"sha256":sha(raw)}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--retained-source-root",type=Path,required=True)
    ap.add_argument("--here",type=Path,required=True)
    a=ap.parse_args();h=a.here;old=a.retained_source_root
    q=json.loads((old/"wsp32_source/PROTOCOL_FROZEN.json").read_bytes())
    b=json.loads((old/"four_arm_source/PROTOCOL_FROZEN.json").read_bytes())
    qa=json.loads((old/"wsp32_source/ROOT_ARCHIVE_AUDIT.json").read_bytes())
    ba=json.loads((old/"four_arm_public/ARCHIVE_IDENTITY_AUDIT.json").read_bytes())
    edits=json.loads((old/"four_arm_public/evidence/STORED_WORD_EDITS.json").read_bytes())
    assert q["world_identity"]==b["world_identity"] and q["source_binding"]==b["source_binding"]
    src={}
    for role,prefix,protocol in (("wsp32","wsp32_source",q),("four_arm","four_arm_source",b)):
        names=list(protocol["source_sha256"])+["PROTOCOL_FROZEN.json"]
        if role=="wsp32":names += ["ROOT_ARCHIVE_AUDIT.json","INDEPENDENT_ACTUAL_REVIEW.json"]
        else:names += ["QUALIFICATION.json"]
        for name in names:
            raw=(old/prefix/name).read_bytes()
            if name in protocol["source_sha256"]:assert sha(raw)==protocol["source_sha256"][name]
            src[role+"/"+name]=raw
    for name in ("ARCHIVE_IDENTITY_AUDIT.json","OPERATOR_STATUS.json"):
        src["four_arm/"+name]=(old/"four_arm_public"/name).read_bytes()
    assert len(src)<=64
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w",zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for name,raw in sorted(src.items()):
            info=zipfile.ZipInfo(name,(2026,12,14,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED
            info.external_attr=0o100600<<16;z.writestr(info,raw)
    bundle=buf.getvalue();put(h/"AUTHORITY_SOURCES.zip",bundle)
    a_pin={"bytes":b["baseline_gzip_bytes"],"sha256":b["baseline_gzip_sha256"],"canonical_sha256":b["baseline_canonical_sha256"]}
    q_pin={"bytes":b["Q26"]["gzip_bytes"],"sha256":b["Q26"]["gzip_sha256"],"canonical_sha256":b["Q26"]["canonical_sha256"]}
    b_pin={"bytes":edits["B35"]["checkpoint_gzip_bytes"],"sha256":edits["B35"]["checkpoint_gzip_sha256"],
           "canonical_sha256":edits["B35"]["canonical_checkpoint_sha256"]}
    archives={"Q26":dict(qa["archive"],members=qa["members"],protocol_sha256=b["Q26"]["protocol_sha256"],
        source_publication_commit="50faf73b7555130f05a858add8b44d013e693156",root_review_publication_commit="6490578d74392ec80276b3a54cc3cb0b3a405a48"),
        "B35":{"bytes":ba["archive_bytes"],"sha256":ba["archive_sha256"],
        "members":{x["name"]:{"bytes":x["bytes"],"sha256":x["sha256"]} for x in ba["members"]},
        "protocol_sha256":sha(src["four_arm/PROTOCOL_FROZEN.json"]),
        "source_publication_commit":"c29d01e247cd0574f51d4f37eb75700bc816420a",
        "root_review_publication_commit":"b1c0d7465aafdfbd703511a4a3ac5396744a89b8"}}
    external={"A":{k:a_pin[k] for k in ("bytes","sha256")},"Q26":{k:q_pin[k] for k in ("bytes","sha256")},
        **{name+"_ARCHIVE":{k:record[k] for k in ("bytes","sha256")} for name,record in archives.items()}}
    pins={"schema":"wsp-real-retained-evidence-input-pins-v2","archives":archives,"external_inputs":external,
        "checkpoints":{"A":a_pin,"Q26":q_pin,"B35":b_pin},
        "parent_head_sha256":"cd5aaef2fef36f1185d6f433c01c6fd538e49342d1311824aae24422948f9e44",
        "authority_sources":dict(pin(bundle),members={n:pin(raw) for n,raw in sorted(src.items())}),
        "world_identity":q["world_identity"],"historical_source_binding":q["source_binding"],
        "snapshot_archive_sha256":q["snapshot"]["archive_sha256"],
        "numeric_profile":{"public_report_sha256":"c9902bffce46666d2ea989b344b6ce1087a5aee42a580e3b5c5fa5b63ea5a74e",
            "private_report_sha256":"26e16d4faaac975a1f9c16dad840d305df7f854595ef3fc25a4012495578ee83",
            "selected_public_sha256":"39336929f3b152ebe1c154ea2b63f7f93ce52b112574b210a8629199b9df4e57",
            "selected_private_sha256":"0aa9b31a35053fb64a251b1cb311c05db9aec3806b915dcbb04b0a358f72a291"},
        "truth_boundary":"original trusted executor and root-reviewed retained provenance; no hash-only proof of scientific truth"}
    put(h/"INPUT_PINS.json",encoded(pins))
    for kind in ("Q26","B35"):
        goal={"schema":"wsp-registered-offline-replay-goal-v2","kind":kind,
            "authority_protocol_sha256":archives[kind]["protocol_sha256"],
            "world_identity":q["world_identity"],"source_snapshot_sha256":q["snapshot"]["archive_sha256"],
            "production_adoption":False,"general_NDU_or_holdout_or_global_optimality_claim":False,
            "frozen_before_this_transaction_execution":True,"historical_measurements_already_known":True,
            "metric":"all states, both normalized point laws: V(candidate)-V(A)>=0"}
        if kind=="Q26":goal.update(frobenius_cap=q["frobenius_cap"],search_box=q["search_box"],
            original_acceptance_rule=q["acceptance_rule"],all_original_margin_tie_value_profile_contract_clauses_required=True,
            actual_margin_gate=q["actual_margin_gate"],required_affine_margin=q["required_margin"],
            WSP26_candidate_law_objective_inherited=True,original_H_failure_preserved=True,
            retrospective_policy_for_known_measurement=False)
        else:goal.update(retrospective_policy_for_known_measurement=True,
            original_four_arm_status_not_relabelled=True,original_measurement_status="measurement_complete",
            no_claim_original_four_arm_adoption_gate=True,calibration_is_not_a_gate=True,
            Q26_norm_or_box_not_applied_to_B=True)
        put(h/("GOAL_"+kind+".json"),encoded(goal))
    remote="/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery"
    paths={"A":"/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/research/fit53_historical/value_edit/inputs/fit_53_A.json.gz",
        "Q26":"/home/qian-qi/wsp27_warmstart_20261214_5177_v1/CANDIDATE.json.gz",
        "Q26_ARCHIVE":remote+"/wsp32_c543b3ae_science_attempt_v1/wsp32_snapshot_margin_evidence_private.zip",
        "B35_ARCHIVE":remote+"/q26_b35_four_arm_science_attempt_v3/four_arm_evidence_private.zip"}
    put(h/"ORIGINAL_INPUT_PATHS_ROG.json",encoded(paths))
    names=sorted(p.name for p in h.iterdir() if p.is_file() and p.name!="AUTHORITY_SOURCES.zip")
    for name in names:
        if name.endswith(".py"):ast.parse((h/name).read_text(),filename=name)
    files={n:pin((h/n).read_bytes()) for n in names}
    protocol={"schema":"wsp-real-retained-transaction-qualification-v2","files":files,
        "core_source_protocol_sha256":"c55cf6aba63e68658d8ce1d742e1e76dd25e329fe40433e8bf5ac2039e4f85ce",
        "controller_build_binding_sha256":"a2eeca3c1b88c2291d0b54ebc5cad1e062a53eef092b753e560bcaaf7b6babf9",
        "controller_image_sha256":"5f0530d42120251ff3a884b707240dbe0464204275a920abf911e5bf35877e2c",
        "original_qualified_patch_image_sha256":"a84a6279b54d13f8f1248710d105f5a113e282278f6f90e8904b86b0bb295225",
        "patch_recovery_archive_sha256":"7baf009a13c62252d310ed711f52c65807aa1f46f6ee4a1a014508849131b442",
        "patch_recovery_new_build_sha256":"86f7e04ecd0660d0ce04a270a9902cf431d22c7f5e31fe4b88c247324327c554",
        "model_schema":{"schema":"joint-policy-v1","public_dimensions":43,"head_dimensions":[85,48,4],
            "head_words":196,"row_major_weights_plus_bias":True,"dtype":"little-endian binary64"},
        "fixed_cases":["q26_scoped_accept","b35_finite_value_reject","q26_missing_objective_error"],
        "native_expected":{"controller":43,"patch":5},"native_upper":{"controller":47,"patch":6},
        "native_hard_cap":53,"trace_derived_native_refusals":14,"host_unknown_refusals":1,
        "new_model_solver_training_calls":0,"new_scientific_value_recomputations":0,"new_builds":0,
        "preparation_budget":{"original_input_files":4,"input_passes":2,"original_input_bytes_per_pass":sum(v["bytes"] for v in external.values()),
            "original_input_bytes_both_passes":2*sum(v["bytes"] for v in external.values()),
            "original_archive_members":48,"checkpoint_JSON_decodes":3,"head_words_bound":588,
            "head_word_comparison_pairs":392,"source_bundle_bytes":len(bundle),"source_bundle_members":len(src),
            "private_NPZ_or_value_array_deserializations":0,"native_calls":0},
        "qualification_host_work":"re-authenticate prepared byte copies/whole evidence, repeated 196-word/canonical/full-artifact readback; no new numerical dataset evaluation",
        "per_phase_process_budget":{"single_child":1,"CPU":1,"RLIMIT_AS":268435456,"RLIMIT_CPU":30,"hard_wall":60,"retry":0},
        "retrospective_B35_policy":True,"new_model_quality_experiment":False,
        "whole_gzip_restore_is_host_IO_separate_from_native_inverse":True,
        "root_reviewed_input_binding_SHA_required_before_native_GO":True,
        "production_adoption":False,"global_optimality":False,"execution_started":False}
    raw=encoded(protocol);put(h/"QUALIFICATION_PROTOCOL.json",raw)
    receipt={"schema":"wsp-real-wiring-source-preparation-v2","files":len(files),
        "Python_AST_parses":sum(n.endswith(".py") for n in names),"original_checkpoint_reads":0,
        "native_calls":0,"model_calls":0,"solver_calls":0,"toy_calls":0,
        "qualification_protocol_sha256":sha(raw),"authority_source_bundle":pin(bundle)}
    put(h/"SOURCE_PREPARATION.json",encoded(receipt))
    print(json.dumps(receipt,sort_keys=True))

if __name__=="__main__":main()
