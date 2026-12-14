"""Freeze only the qualified metric amendment; never execute science."""
from pathlib import Path
import datetime,hashlib,json
HERE=Path(__file__).resolve().parent
def sha(raw):return hashlib.sha256(raw).hexdigest()
def main():
    oldraw=(HERE/"PROTOCOL_PRE_AMENDMENT.json").read_bytes()
    if sha(oldraw)!="30a10b4c3b1aaebe44b329a35ab3eca03f3af3c9740096e7ccf903ea3a7c3ba3":
        raise ValueError("retained unexecuted v1 protocol")
    p=json.loads(oldraw)
    qraw=(HERE/"QUALIFICATION.json").read_bytes()
    if sha(qraw)!=p["qualification_sha256"]:raise ValueError("retained v1 qualification")
    ar=(HERE/"BRIER_AMENDMENT_QUALIFICATION.json").read_bytes();a=json.loads(ar)
    if a["status"]!="passed" or a["source_files"]!=14 or a["prior_qualification_rerun"]:
        raise ValueError("amendment qualification scope")
    for key in ("actual_model_forward_calls","actual_checkpoint_reads","actual_snapshot_or_graph_reads",
                "actual_LP_calls","actual_native_calls","synthetic_or_actual_predict_calls_this_amendment",
                "subprocesses_started","new_installations"):
        if a[key]!=0:raise ValueError("amendment touched science")
    for name,h in a["source_sha256"].items():
        if sha((HERE/name).read_bytes())!=h:raise ValueError("source changed after amendment qualification")
    source=dict(a["source_sha256"])
    for name in ("PROTOCOL_DESIGN.json","PHYSICAL_B_AND_VALUE_MAPPING.md","METRIC_AMENDMENT.md",
                 "BRIER_AMENDMENT_QUALIFICATION.json"):
        source[name]=sha((HERE/name).read_bytes())
    p.update(source_sha256=source,revision=2,utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        supersedes_unexecuted_protocol_sha256=sha(oldraw),
        amendment_qualification_sha256=sha(ar),prior_qualification_scope="retained 23-check v1 qualification; not rerun",
        qualification_scope="retained original tiny qualification plus Fraction-only Brier amendment",
        cumulative_pure_qualification_checks=a["cumulative_pure_checks"],
        actual_scientific_execution_started_before_freeze=False,
        scientific_budget_semantics="planned exact counters expected on one successful future measurement; not observed completed work",
        score_calibration_definition="all arms use exact score-implied p=(F(stored q5)+1)/2; soft-target squared error and expected single-class Bernoulli Brier reported separately; new returned p secondary",
        calibration_metric_definitions=dict(
            soft_target_squared_error="(p-y)^2",
            expected_bernoulli_brier="(p-y)^2+y*(1-y), Y~Bernoulli(y); two-class sum equals twice this",
            legacy_brier_named_fields="compatibility aliases for soft_target_squared_error; explicitly labeled",
            truth_and_prediction_domain="[0,1]",
            weights=["all states uniform","root state","fixed baseline occupancy","own policy occupancy"],
            variance_cancellation_scope="only comparisons using identical state weights; not generally own occupancy"))
    with (HERE/"PROTOCOL_FROZEN.json").open("x") as f:
        json.dump(p,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n")
    print(json.dumps(dict(status="frozen_v2_after_pure_metric_amendment",
        protocol_sha256=sha((HERE/"PROTOCOL_FROZEN.json").read_bytes()),
        actual_scientific_calls=0),sort_keys=True),flush=True)
if __name__=="__main__":main()
