"""Pure Fraction-only qualification of the pre-execution Brier amendment."""
from pathlib import Path
from fractions import Fraction as F
import ast,datetime,hashlib,json,sys
import finite_value as val
HERE=Path(__file__).resolve().parent
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    checks=[]
    def check(name,condition):
        if not condition:raise AssertionError(name)
        checks.append(dict(name=name,passed=True))
    def rejects(name,callback):
        try:callback()
        except ValueError:checks.append(dict(name=name,passed=True))
        else:raise AssertionError(name)
    qraw=(HERE/"QUALIFICATION.json").read_bytes();prior=json.loads(qraw)
    if sha(qraw)!="0ee8bdbf432213f220e9cabaf4b30eb8e0ccf159fe4d4022fe9d8e40d5bca828":
        raise ValueError("retained v1 qualification")
    changed={name for name,h in prior["source_sha256"].items() if sha((HERE/name).read_bytes())!=h}
    check("only_two_original_python_sources_changed",changed=={"finite_value.py","run_four_arm.py"})
    names=sorted(prior["source_sha256"])+["freeze_brier_amendment.py","qualify_brier_amendment.py"]
    for name in names:ast.parse((HERE/name).read_text(),filename=name)
    check("fourteen_source_AST_parse_without_importing_runner",len(names)==14)
    s,e=val.bernoulli_losses([F(1,2)],[F(1,2)])
    check("calibrated_half_soft_zero_expected_quarter",s==[0] and e==[F(1,4)])
    ps=[F(0),F(1),F(0),F(1),F(1,10),F(4,5)]
    ys=[F(0),F(0),F(1),F(1),F(1,4),F(2,3)]
    s,e=val.bernoulli_losses(ps,ys)
    direct=[y*(1-p)**2+(1-y)*p**2 for p,y in zip(ps,ys,strict=True)]
    check("expected_loss_matches_direct_Bernoulli_expectation_exactly",e==direct)
    check("deterministic_truth_endpoints",e[:4]==[0,1,1,0])
    world=dict(states=[{},{}],raw={"law":dict(posterior=[.5,0.])})
    scores=[[0,0,0,0,0,0],[0,0,0,0,1,-1]]
    baseline=[F(1),F(0)]
    first=val.calibration(world,"law",scores,baseline,baseline)
    other=val.calibration(world,"law",scores,[F(1),F(1)],baseline)
    check("all_state_and_root_expected_Brier_include_variance",
          F(first["all_state_mean_soft_target_squared_error_exact"])==0
          and F(first["all_state_mean_expected_bernoulli_brier_exact"])==F(1,8)
          and F(first["root_expected_bernoulli_brier_exact"])==F(1,4))
    check("own_occupancy_variance_does_not_cancel_when_weights_change",
          F(first["own_policy_occupancy_soft_target_squared_error_exact"])==0
          and F(other["own_policy_occupancy_soft_target_squared_error_exact"])==0
          and F(first["own_policy_occupancy_expected_bernoulli_brier_exact"])==F(1,4)
          and F(other["own_policy_occupancy_expected_bernoulli_brier_exact"])==F(1,8))
    check("fixed_baseline_occupancy_keeps_same_weights",
          first["fixed_baseline_occupancy_expected_bernoulli_brier_exact"]
          ==other["fixed_baseline_occupancy_expected_bernoulli_brier_exact"]=="1/4")
    aliases=(("all_state_mean_brier_exact","all_state_mean_soft_target_squared_error_exact"),
             ("root_brier_exact","root_soft_target_squared_error_exact"),
             ("fixed_baseline_occupancy_brier_exact","fixed_baseline_occupancy_soft_target_squared_error_exact"),
             ("own_policy_occupancy_brier_exact","own_policy_occupancy_soft_target_squared_error_exact"),
             ("per_state_brier_sha256","per_state_soft_target_squared_error_sha256"))
    check("legacy_fields_preserved_and_explicitly_soft_target",
          all(first[a]==first[b] for a,b in aliases)
          and first["legacy_brier_named_fields_are_soft_target_squared_error"] is True)
    check("separate_expected_loss_vector_identity",
          first["per_state_expected_bernoulli_brier_sha256"]!=first["per_state_brier_sha256"])
    for name,ys in (("negative_truth",[F(-1,4)]),("truth_over_one",[F(5,4)])):
        rejects(name,lambda ys=ys:val.bernoulli_losses([F(1,2)],ys))
    rejects("invalid_probability",lambda:val.bernoulli_losses([F(5,4)],[F(1,2)]))
    rejects("mismatched_extent",lambda:val.bernoulli_losses([F(1,2)],[]))
    rejects("empty_population",lambda:val.bernoulli_losses([],[]))
    run=(HERE/"run_four_arm.py").read_text()
    check("runner_secondary_and_summary_name_both_metric_definitions",
          "direct_soft,direct_expected=finite_value.bernoulli_losses(ps,truth)" in run
          and '["new_direct_returned_belief_all_state_brier_exact"]=str(direct)' in run
          and '["new_direct_returned_belief_all_state_soft_target_squared_error_exact"]=str(direct)' in run
          and '["new_direct_returned_belief_all_state_expected_bernoulli_brier_exact"]=str(sum(direct_expected,F(0))/len(ps))' in run
          and 'all_state_score_implied_soft_target_squared_error_exact=r["calibration"]["all_state_mean_soft_target_squared_error_exact"]' in run
          and 'all_state_score_implied_expected_bernoulli_brier_exact=r["calibration"]["all_state_mean_expected_bernoulli_brier_exact"]' in run
          and "legacy_summary_brier_field_is_soft_target_squared_error=True" in run)
    receipt=dict(schema="four-arm-Brier-amendment-pure-qualification-v2",status="passed",
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),check_count=len(checks),checks=checks,
        source_sha256={name:sha((HERE/name).read_bytes()) for name in sorted(names)},
        source_files=14,prior_qualification_sha256=sha(qraw),prior_check_count=prior["check_count"],
        prior_qualification_rerun=False,cumulative_pure_checks=prior["check_count"]+len(checks),
        qualification_invocations=2,actual_model_forward_calls=0,actual_checkpoint_reads=0,
        actual_snapshot_or_graph_reads=0,actual_LP_calls=0,actual_native_calls=0,
        synthetic_or_actual_predict_calls_this_amendment=0,subprocesses_started=0,
        actual_scientific_attempt_or_context_created=False,new_installations=0,
        python=sys.version,
        coverage="Fraction-only losses and two-state weight fixture, AST and runner field binding checks. No original model, arrays, solver, runner or launcher imported/executed.")
    path=HERE/"BRIER_AMENDMENT_QUALIFICATION.json"
    with path.open("x") as f:json.dump(receipt,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n")
    print(json.dumps(dict(status="passed",checks=len(checks),cumulative_pure_checks=receipt["cumulative_pure_checks"],
        qualification_sha256=sha(path.read_bytes()),actual_scientific_calls=0),sort_keys=True),flush=True)
if __name__=="__main__":main()
