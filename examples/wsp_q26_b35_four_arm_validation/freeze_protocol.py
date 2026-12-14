"""Freeze reviewed four-arm metadata after synthetic qualification only."""
from pathlib import Path
import datetime,json,hashlib
HERE=Path(__file__).resolve().parent
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    p=json.loads((HERE/"PROTOCOL_BASE.json").read_text())
    qraw=(HERE/"QUALIFICATION.json").read_bytes();q=json.loads(qraw)
    if q["status"]!="passed" or q["source_files"]!=12:
        raise ValueError("complete synthetic qualification required")
    for key in ("original_policy_or_checkpoint_forward_calls","actual_checkpoint_reads",
                "actual_snapshot_or_graph_reads","actual_LP_calls","actual_native_calls","subprocesses_started"):
        if q[key]!=0:raise ValueError("qualification touched actual science")
    source={name:sha((HERE/name).read_bytes()) for name in sorted(q["source_sha256"])}
    if source!=q["source_sha256"]:raise ValueError("source changed after qualification")
    for name in ("PROTOCOL_DESIGN.json","PHYSICAL_B_AND_VALUE_MAPPING.md"):
        source[name]=sha((HERE/name).read_bytes())
    p.update(stage="frozen",source_sha256=source,qualification_sha256=sha(qraw),
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        actual_scientific_execution_started_before_freeze=False,
        prior_WSP35_historical_unknown_preserved=True,
        qualification_scope="only tiny synthetic arithmetic and mocked control; not a real-checkpoint result",
        no_weight_or_score_rescaling=True,
        no_cache_regeneration_on_failure=True,
        no_old_expected_hash_replacement=True,
        score_calibration_definition="score-implied exact p=(F(stored q5)+1)/2 for all four arms; new returned p is secondary",
        primary_value_scope="Fraction Bellman of frozen normalized finite point-law graph",
        secondary_value_scopes=["exact literal raw stored probability weights","original binary64 DAG arithmetic"],
        fee_eta_definition="F(stored fee)-F(child charges)+F(parent charges)",
        global_NDU_real_profit_or_joint_terminal_repair_claim=False,
        value_pass_counters_are_entered_calls=True)
    private=["B35_CHECKPOINT.json.gz","Q26_B35_CHECKPOINT.json.gz",
        "RUNTIME_BEFORE.json","RUNTIME_AFTER.json","NEW_FORWARD.npz",
        "VALUES_0_learned.json.gz","VALUES_0_independent.json.gz",
        "VALUES_1_learned.json.gz","VALUES_1_independent.json.gz"]
    p["private_output_allowlist"]=private;p["private_required_complete"]=private
    p["public_output_allowlist"]=["RUN_STARTED.json","PROFILE_BEFORE.json","PROFILE_AFTER.json",
        "CACHE_BINDING.json","STORED_WORD_EDITS.json","COMPLETE_FORWARD.json",
        "WORLD_0_learned.json","WORLD_0_independent.json","WORLD_1_learned.json","WORLD_1_independent.json",
        "MEASUREMENT_COUNTERS.json","RESULTS.json","FAILURE.json","MANIFEST.json","COMPLETE.json"]
    with (HERE/"PROTOCOL_FROZEN.json").open("x") as f:
        json.dump(p,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n")
    print(json.dumps(dict(status="frozen_after_synthetic_qualification",
        protocol_sha256=sha((HERE/"PROTOCOL_FROZEN.json").read_bytes()),
        actual_model_or_solver_calls=0),sort_keys=True),flush=True)
if __name__=="__main__":main()
