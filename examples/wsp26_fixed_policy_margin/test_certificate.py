"""Small hand-solvable certificate qualification; zero LP/model-forward calls."""
from pathlib import Path
from fractions import Fraction as F
from types import SimpleNamespace
import argparse
import datetime
import hashlib
import json
import tempfile
import numpy as np
import certificate as c
import run_margin as runner

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=HERE/"CERTIFICATE_QUALIFICATION.json")
    args = parser.parse_args()
    records = []
    margin, radius = F(1,2**16), F(1,4)

    def oracle(name, A, b, delta, y, expected_lower, expected_upper, width=1):
        rows, size = c.exact_rows(A, width)
        result = c.certify(rows, size, b, delta, radius, margin, y)
        assert result["signed_margin_exact"] == (None if expected_lower is None else str(expected_lower))
        assert F(result["upper_exact"]) == expected_upper
        records.append(dict(name=name, signed_margin_exact=result["signed_margin_exact"],
            upper_exact=result["upper_exact"], primal_valid=result["primal_valid"],
            exact_primal_dual_gap=result["exact_primal_dual_gap"]))
        return result

    # delta=-1/4 equalizes 1/4-delta and 3/4+delta at 1/2.
    r = oracle("two_rows_optimum_half", [[1.],[-1.]], [F(1,4),F(3,4)],
               [F(-1,4)],[F(1,2),F(1,2)],F(1,2),F(1,2))
    assert r["exact_primal_dual_gap"] == "0"
    # Nonzero A^T y is legal; its radius correction is essential.
    r = oracle("one_row_box_residual_correction", [[1.]], [F(1,8)],
               [F(-1,4)],[F(1)],F(3,8),F(3,8))
    assert r["upper"]["residual_correction_exact"] == "1/4"
    oracle("t_cap_is_not_uncapped_margin", [[0.]], [F(5,4)],[F(0)],[F(1)],F(1),F(1))
    r = oracle("positive_but_below_required_margin", [[0.]], [margin/2],
               [F(0)],[F(1)],margin/2,margin/2)
    assert r["required_margin_impossible_proved"] and r["primal_valid"]
    r = oracle("negative_maxmin_is_not_primal_feasible", [[0.]], [F(-1,8)],
               [F(0)],[F(1)],F(-1,8),F(-1,8))
    assert not r["primal_valid"] and r["primal_lower_exact"] is None
    assert r["exact_primal_dual_gap"] is None and r["exact_maxmin_gap"] == "0"
    assert r["upper"]["certifies_nonnegative_t_infeasible"]
    r = oracle("upper_equals_m_does_not_exclude", [[0.]], [margin],None,[F(1)],None,margin)
    assert r["unresolved"] and not r["required_margin_impossible_proved"]
    r = oracle("out_of_box_candidate_has_no_lower", [[0.]], [F(1,2)],
               [radius+F(1,2**20)],[F(1)],None,F(1,2))
    assert not r["lower"]["delta_box_pass"]
    oracle("no_marginals_only_trivial_cap", [[0.]], [F(1,2)],None,None,None,F(1))
    r = oracle("vacuous_editable_constraints", [], [],None,None,F(1),F(1))
    assert r["lower"]["vacuous_comparisons"] and r["required_margin_proved"]

    y, normalization = c.normalized_marginals([0.125,-0.5,-1.],3)
    assert y == [F(0),F(1,3),F(2,3)] and sum(y,F(0)) == 1
    for raw, reason in [(None,"unavailable"),([0.,0.],"zero_clipped_mass"),
                        ([float("nan"),-1.],"invalid_marginals")]:
        witness, info = c.normalized_marginals(raw,2)
        assert witness is None and info["status"] == reason
    records.append(dict(name="marginal_sign_clip_normalize_and_fallbacks",pass_exact=True))
    assert c.tie_rule_pass(0,4,0.,0.) and not c.tie_rule_pass(4,0,0.,0.)
    assert c.tie_rule_pass(4,0,F(1,2**20),0.)
    records.append(dict(name="original_lowest_index_terminal_ties",pass_exact=True))

    rejected = []
    rows, width = c.exact_rows([[1.]])
    for name, action in [
        ("negative_y",lambda:c.certify(rows,width,[F(0)],None,radius,margin,[F(-1)])),
        ("unnormalized_y",lambda:c.certify(rows,width,[F(0)],None,radius,margin,[F(2)])),
        ("nonfinite_coefficient",lambda:c.exact_rows([[float("inf")]])),
    ]:
        try:
            action()
        except ValueError:
            rejected.append(name)
        else:
            raise AssertionError("expected exact-domain refusal: "+name)

    # Actual represented delta is new stored word minus old word, not the
    # solver increment. 1+2^-54 rounds back to 1 in binary64.
    theta = np.zeros((4,49))
    theta[0,0],theta[3,0],theta[3,48] = 1.,-0.,0.25
    base = dict(network=dict(w2=theta[:,:48].tolist(),b2=theta[:,48].tolist()),
                marker="synthetic serialization only")
    ctx = SimpleNamespace(head=lambda model:np.c_[model["network"]["w2"],model["network"]["b2"]])
    follow = SimpleNamespace(canonical=lambda model:json.dumps(model,sort_keys=True,separators=(",",":"),allow_nan=False))
    increment = np.zeros(147);increment[0]=2.**-54;increment[1]=0.125
    with tempfile.TemporaryDirectory(prefix="wsp26_hand_oracle_") as directory:
        model, actual, record = runner.serialize_candidate(increment,base,theta,ctx,follow,Path(directory))
    assert actual[0] == 0 and actual[1] == F(1,8) and record["changed_words"] == 1
    assert np.float64(ctx.head(model)[3,0]).view(np.uint64) == np.float64(-0.).view(np.uint64)
    records.append(dict(name="serialized_delta_and_negative_zero_preservation",
                        rounded_away_increment=True, represented_second_delta="1/8"))

    code = ("certificate.py","run_margin.py","freeze_protocol.py","test_certificate.py","fetch_source_bundle.py")
    report = dict(schema="wsp26-hand-oracle-qualification-v1",status="pass",
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        model_forward_calls=0, lp_solver_calls=0, real_checkpoint_reads=0,
        hand_oracle_checks=records, exact_domain_refusals=rejected,
        source_sha256={name:hashlib.sha256((HERE/name).read_bytes()).hexdigest() for name in code},
        scope="tiny rational bounds, tie semantics and a synthetic serialization fixture only")
    with args.output.open("x") as stream:
        json.dump(report,stream,indent=2,sort_keys=True,allow_nan=False);stream.write("\n")
    print(json.dumps(dict(status="pass",hand_oracle_checks=len(records),
                          exact_domain_refusals=len(rejected),lp_solver_calls=0,model_forward_calls=0)))


if __name__ == "__main__":
    main()

