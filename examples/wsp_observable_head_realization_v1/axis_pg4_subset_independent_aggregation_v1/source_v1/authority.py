"""Verify original identities/owners; numerical forward claims stay inherited."""
from audit_io import need,equal,identity
from exact import q
from fractions import Fraction as F
SUPPORT=("CHECKPOINT_IDENTITIES.json","NUMERIC_PROFILE_BEFORE.json","NUMERIC_PROFILE_AFTER.json",
         "STARTED.json","QUALIFICATION_BINDING.json")
def check_group(label,data,raw,expected_status,stage,counters):
    r=data[label+"_RESULTS.json"];m=data[label+"_MANIFEST.json"]
    c=data[label+"_COMPLETE.json"];o=data[label+"_OWNER_RESULT.json"];start=data[label+"_STARTED.json"]
    equal(r["status"],expected_status,"original result status "+label)
    equal(c["status"],r["status"],"COMPLETE status")
    equal(c["results"],identity(raw[label+"_RESULTS.json"]),"complete result original bytes")
    equal(c["manifest"],identity(raw[label+"_MANIFEST.json"]),"complete manifest original bytes")
    equal(m["files"]["RESULTS.json"],c["results"],"manifest/result")
    for name in SUPPORT:
        role=label+"_"+name
        if role in raw:equal(m["files"][name],identity(raw[role]),"manifest original support "+role)
    equal(m["files"]["private/ROOT_RISK_DISTRIBUTIONS.json.gz"],identity(raw[label+"_RISK.json.gz"]),"retained risk gzip identity")
    need(o["status"]=="CHILD_SUCCEEDED" and o["exit_code"]==0 and o["reaped"] is True and o["stage"]==stage,"original completed owner")
    equal(o["child_pid"],start["pid"],"same original child PID")
    equal(o["request"],start["request"],"same original physical request")
    equal(o["execution_context"],r["execution_context"],"same execution context")
    equal(start["source_seal"],r["source_seal"],"started source seal")
    equal(r["source_seal"],identity(raw["PRODUCER_"+label+"_SEAL.json"]),"whole executed source seal")
    equal(r["protocol"],identity(raw["PRODUCER_"+label+"_PROTOCOL.json"]),"whole frozen economic protocol")
    equal(r["counts"],c["counts"],"all original execution counters")
    for k,v in counters.items():equal(r["counts"][k],v,"fixed original operation "+label+"/"+k)
    equal(data[label+"_NUMERIC_PROFILE_BEFORE.json"],data[label+"_NUMERIC_PROFILE_AFTER.json"],"profile before/after")
    equal(data[label+"_CHECKPOINT_IDENTITIES.json"],r["checkpoint_identities"],"original checkpoint identity metadata")
    for k,cp in r["checkpoint_identities"].items():
        equal(m["files"][f"private/candidate_{int(k):02d}.json.gz"],cp["gzip"],"candidate artifact retained identity")
        need(cp["all_other_content_unchanged"] is True,"inherited noneditable content verdict")
        if label=="AXIS":
            need(cp["axis_action"]==2 and abs(q(cp["actual_delta_exact"]))<=F(1,16),"fixed READ-word support and box")
        else:
            need(cp["only_three_Q_bias_words_editable"] is True,"original three-word support metadata")
            equal(max(abs(q(x)) for x in cp["actual_delta_exact"]),q(cp["actual_Linf_exact"]),"exact stored-word norm")
            need(q(cp["actual_Linf_exact"])<=F(1,16),"original box")
    need(r["production_adoption"] is False and r["all_state_or_individual_root_non_drop_gate"] is False,"unchanged research-only gate")
    return r
def check(data,raw):
    axis=check_group("AXIS",data,raw,"COMPLETE_ACTUAL_AXIS_PROPOSALS","VALIDATE",
        {"actual_predict_returned":45198,"actual_predict_started":45198,"candidate_value_passes":128,
         "candidate_value_updates":60264,"risk_distribution_passes":128,"candidate_checkpoint_writes_completed":2,
         "candidate_checkpoint_readbacks":2,"original_role_reads_completed":232,"original_role_bytes":186582561,
         "worlds_read":32,"state_rows_read":15066,"new_H_capture":0,"new_baseline_value_DP":0,
         "new_baseline_risk_DP":0,"native_calls":0,"model_training_steps":0,"solver_calls":0})
    sub=check_group("SUBSETS",data,raw,"COMPLETE_ACTUAL_PG4_SIX_WORD_SUBSETS","SUBSETS",
        {"actual_predict_returned":105462,"actual_predict_started":105462,"candidate_value_passes":384,
         "candidate_value_updates":180792,"risk_distribution_passes":384,"candidate_checkpoint_writes_completed":6,
         "candidate_checkpoint_readbacks":6,"original_role_reads_completed":226,"original_role_bytes":186402025,
         "endpoint_role_reads_completed":38,"endpoint_role_bytes":687516,"worlds_read":32,"state_rows_read":15066,
         "new_H_capture":0,"new_baseline_value_DP":0,"new_baseline_risk_DP":0,
         "native_calls":0,"model_training_steps":0,"solver_calls":0})
    equal(data["AXIS_NUMERIC_PROFILE_BEFORE.json"],data["SUBSETS_NUMERIC_PROFILE_BEFORE.json"],"same original numerical profile")
    for label,entries in {
       "AXIS":(("AXIS_VALIDATOR.py","validate_actual.py"),("AXIS_CONTRACT.py","axis_contract.py"),("AXIS_POOL.py","finite_pool.py")),
       "SUBSETS":(("SUBSETS_STAGE.py","stage_subsets.py"),("SUBSETS_FACTORIAL.py","subset_factorial.py"),
                  ("SUBSETS_CONTRACT.py","matched_contract.py"),("SUBSETS_RISK.py","legacy_risk.py")),
       "PG3":(("PG3_STAGE.py","stage_b.py"),("PG3_CONTRACT.py","matched_contract.py"))}.items():
        seal=data["PRODUCER_"+label+"_SEAL.json"]
        for role,name in entries:equal(seal["files"][name],identity(raw["PRODUCER_"+role]),"producer source read as bytes only "+name)
    for name in ("REFERENCE_AUTHORITY_LINK.json","RUNTIME_BINDING.json"):
        equal(data["AXIS_MANIFEST.json"]["files"][name],identity(raw["AXIS_"+name]),"axis extra metadata")
    equal(axis["reference_authority_link"],data["AXIS_REFERENCE_AUTHORITY_LINK.json"],"same inherited reference proof")
    equal(sub["factorial_report"],data["SUBSETS_MANIFEST.json"]["files"]["FACTORIAL_CONTRASTS.json"],"factorial original pin")
    for role,name in (("SUBSETS_FACTORIAL.json","FACTORIAL_CONTRASTS.json"),("SUBSETS_TABLES.json","ROOT_ENDPOINT_AND_SUBSET_TABLES.json"),
                      ("SUBSETS_ORIGINAL_PG4_BINDING.json","ORIGINAL_PG4_BINDING.json")):
        equal(data["SUBSETS_MANIFEST.json"]["files"][name],identity(raw[role]),"original whole table "+name)
    pg=data["PG3_RESULTS.json"];pc=data["PG3_COMPLETE.json"];pm=data["PG3_MANIFEST.json"];po=data["PG3_OWNER_RESULT.json"]
    equal(pg["status"],"COMPLETE_ACTUAL_PG3_POINTS","original PG3 endpoint completed")
    equal(pc["results"],identity(raw["PG3_RESULTS.json"]),"original PG3 result bytes")
    equal(pc["manifest"],identity(raw["PG3_MANIFEST.json"]),"original PG3 manifest bytes")
    equal(pm["files"]["RESULTS.json"],pc["results"],"PG3 result manifest")
    equal(pm["files"]["private/ROOT_RISK_DISTRIBUTIONS.json.gz"],identity(raw["PG3_RISK.json.gz"]),"PG3 full original risk bytes")
    equal(pg["source_seal"],identity(raw["PRODUCER_PG3_SEAL.json"]),"PG3 original source")
    equal(pg["protocol"],identity(raw["PRODUCER_PG3_PROTOCOL.json"]),"PG3 original contract")
    need(po["status"]=="CHILD_SUCCEEDED" and po["exit_code"]==0 and po["reaped"] is True and po["stage"]=="B","PG3 original reaped owner")
    equal(pc["status"],pg["status"],"PG3 COMPLETE status")
    equal(pc["counts"],pg["counts"],"PG3 completed counters")
    pst=data["PG3_STARTED.json"]
    equal(pm["files"]["STARTED.json"],identity(raw["PG3_STARTED.json"]),"PG3 original start bytes")
    equal(po["child_pid"],pst["pid"],"PG3 same original child")
    equal(po["request"],pst["request"],"PG3 same original request")
    equal(pst["source_seal"],pg["source_seal"],"PG3 source start link")
    equal(po["execution_context"],pg["execution_context"],"PG3 same execution context")
    bound=data["SUBSETS_ORIGINAL_PG4_BINDING.json"]
    need(bound["not_reselected"] is True and bound["source_ordinal_fixed"]==4,"same prior PG4 endpoint")
    equal(bound["original_status"],pg["candidate_evaluations"]["4"]["status"],"same PG4 rejection")
    for name in ("RESULTS","MANIFEST","COMPLETE","OWNER_RESULT"):
        equal(bound["roles"]["B_"+name],identity(raw["PG3_"+name+".json"]),"PG6 inherited endpoint original bytes "+name)
    need(pg["accepted_pool_ordinal"] is None and pg["PG3_is_A_alias"] is True,"old PG3 rejection unaltered")
    need(sub["new_subset_masks"]==list(range(1,7)) and sub["fixed_source_ordinal"]==4 and sub["new_policy_selection"] is False,"no new subset selection")
    equal(sub["full_endpoint_original_status"],pg["candidate_evaluations"]["4"]["status"],"same original full endpoint status")
    return {"metadata_chain":"PASS","complete_actual_forward":"trusted original source-bound completed execution, not rerun",
       "risk_and_value_origin":"retained producer values/distributions, independently aggregated only",
       "candidate_words":"original artifact identities and reported exact support checked; parameter JSON not decoded",
       "full_private_forward_or_archive_reaudit":False,"original_numeric_profile_reexecution":False,
       "risk_primary_distinction":"risk is posterior Bernoulli +/-1 minus terminal charges; primary is normalized stored reward minus stored fee",
       "qualification":"completed original identity inherited, not rerun"}
