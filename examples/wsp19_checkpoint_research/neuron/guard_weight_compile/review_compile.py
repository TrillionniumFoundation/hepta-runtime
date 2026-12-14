"""Read-only support, identity and numerical KKT review of compiled checkpoints."""
from pathlib import Path
from fractions import Fraction as F
import gzip
import hashlib
import json
import numpy as np
from scipy.optimize import nnls

HERE=Path(__file__).resolve().parent

def sha(data): return hashlib.sha256(data).hexdigest()
def head(model): return np.c_[model["network"]["w2"],model["network"]["b2"]]

def main():
    protocol_bytes=(HERE/"PROTOCOL_FROZEN.json").read_bytes()
    protocol=json.loads(protocol_bytes)
    result=json.loads((HERE/"RESULTS.json").read_text())
    started=json.loads((HERE/"RUN_STARTED.json").read_text())
    assert sha(protocol_bytes)==result["protocol_sha256"]==started["protocol_sha256"]
    assert sha((HERE/"run_compile.py").read_bytes())==started["run_source_sha256"]
    assert not (HERE/"FAILURE.txt").exists()
    baseline_path=HERE.parent/"fit53_historical/value_edit/inputs/fit_53_A.json.gz"
    baseline_bytes=gzip.decompress(baseline_path.read_bytes())
    assert sha(baseline_bytes)==protocol["baseline_A_sha256"]
    baseline=json.loads(baseline_bytes); old=head(baseline)
    cap=F(protocol["solver"]["cap_frobenius"])
    system=np.load(HERE/"private/CONSTRAINTS.npz")
    A,b=system["A"],system["b"]
    assert sha(A.tobytes())==result["setup"]["A_sha256"]
    assert sha(b.tobytes())==result["setup"]["b_sha256"]
    report=[]
    for candidate in result["candidates"]:
        data=gzip.decompress((HERE/"private"/(candidate["name"]+"_checkpoint.json.gz")).read_bytes())
        assert sha(data)==candidate["serialized_checkpoint_sha256"]
        model=json.loads(data); new=head(model)
        changed=(new.view(np.uint64)!=old.view(np.uint64))
        assert not changed[3].any() and int(changed.sum())<=147
        model["network"]["w2"]=baseline["network"]["w2"]
        model["network"]["b2"]=baseline["network"]["b2"]
        assert model==baseline
        squared=sum(((F(float(x))-F(float(y)))**2 for x,y in zip(new[:3].ravel(),old[:3].ravel())),F(0))
        assert (squared<=cap*cap)==candidate["exact_cap_squared_check"]
        row=dict(name=candidate["name"], changed_by_output_row=changed.sum(axis=1).tolist(),
                 cap_verified_exact_fraction=True, scalar_support_preserved=True,
                 target_action_mismatches=candidate["target_action_mismatches"],
                 accepted=candidate["accepted_as_capped_compile"])
        if row["accepted"]:
            assert row["target_action_mismatches"]==0
            for world in candidate["worlds"]:
                assert world["selected_actions_sha256"]==world["target_actions_sha256"]
                assert world["unaccepted_state_action_mismatches"]==0
                for law in world["evaluations"].values():
                    assert law["prior_gate_value_hash_match"] and law["all_state_negative_count"]==0
            delta=(new[:3]-old[:3]).ravel()
            slack=b-A@delta
            active=np.flatnonzero(slack<=1e-8)
            multiplier,_=nnls(A[active].T,-delta,maxiter=10000)
            stationarity=delta+A[active].T@multiplier
            dual=-.5*float(np.linalg.norm(A[active].T@multiplier)**2)-float(b[active]@multiplier)
            primal=.5*float(delta@delta)
            row["numerical_kkt_review"]=dict(active_threshold=1e-8, active_constraints=len(active),
                primal_violation_max=float(max(0.,-slack.min())),
                stationarity_linf=float(np.max(np.abs(stationarity))),
                complementarity_max=float(np.max(np.abs(multiplier*slack[active]))),
                primal_objective=primal, dual_objective=dual, numerical_primal_dual_gap=primal-dual,
                interpretation="Numerical convex-program optimality check; not a formal exact minimum-norm certificate. No checkpoint modification or quality-based tuning.")
        report.append(row)
    output=dict(status="PASS", protocol_sha256=result["protocol_sha256"], candidates=report,
        accepted_capped_candidate_count=sum(x["accepted"] for x in report),
        limits="Saved support/identity/KKT review. Actual full forward and two-law replay are recorded by run_compile.py, not re-run or broadened here.")
    with (HERE/"MECHANICAL_REVIEW.json").open("x") as stream:
        json.dump(output,stream,indent=2,sort_keys=True);stream.write("\n")
    print(json.dumps(output))

if __name__=="__main__":main()
