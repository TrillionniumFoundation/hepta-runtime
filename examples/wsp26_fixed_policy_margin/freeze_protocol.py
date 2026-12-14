"""Freeze the fixed-oldguard margin question after synthetic-only qualification."""
from pathlib import Path
from fractions import Fraction as F
import argparse
import copy
import datetime
import hashlib
import json

HERE = Path(__file__).resolve().parent
CODE = ("certificate.py", "run_margin.py", "freeze_protocol.py",
        "test_certificate.py", "fetch_source_bundle.py")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous-protocol", type=Path,
        default=HERE.with_name("wsp25_known_law_weight_planner")/"PROTOCOL_FROZEN.json")
    parser.add_argument("--output", type=Path, default=HERE/"PROTOCOL_FROZEN.json")
    args = parser.parse_args()
    previous_bytes = args.previous_protocol.read_bytes()
    previous = json.loads(previous_bytes)
    radius, reserve, margin = F(1,16)-F(1,2**32), F(1,2**32), F(1,2**16)
    if previous["schema"] != "wsp25-frozen-known-law-weight-planning-v1":
        raise ValueError("wrong parent scientific protocol")
    if F(previous["search_box"]) != radius or F(previous["search_margin"]) != margin:
        raise ValueError("prior search box/margin differs from requested fixed question")
    qualification_bytes = (HERE/"CERTIFICATE_QUALIFICATION.json").read_bytes()
    qualification = json.loads(qualification_bytes)
    if qualification["status"] != "pass" or qualification["model_forward_calls"] != 0 or qualification["lp_solver_calls"] != 0:
        raise ValueError("synthetic-only certificate qualification not satisfied")
    for name, expected in qualification["source_sha256"].items():
        if sha((HERE/name).read_bytes()) != expected:
            raise ValueError("source changed after qualification: "+name)
    code_identity = {name:sha((HERE/name).read_bytes()) for name in CODE}
    protocol = dict(schema="wsp26-frozen-fixed-oldguard-margin-v1",
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        user_date="2026-12-14 America/New_York",
        previous_wsp25_protocol_sha256=sha(previous_bytes),
        qualification_sha256=sha(qualification_bytes), code_sha256=code_identity,
        source_binding=copy.deepcopy(previous["source_binding"]),
        baseline_canonical_sha256=previous["baseline_canonical_sha256"],
        world_ids=previous["world_ids"], states=1004,
        python_major_minor=[3,12], numpy="2.3.5", scipy="1.17.0",
        target_box=str(radius), work_box=str(radius-reserve), addition_reserve=str(reserve),
        box_scope="R0 is WSP25's original search box, not its larger 1/16 serialization acceptance box",
        required_margin=str(margin), actual_margin_gate=str(F(1,2**17)),
        earlier_frobenius_cap=previous["earlier_frobenius_cap"],
        target_policy="only the already fixed oldguard action at every old1004 state",
        objective="maximize t in [0,1] subject to A*delta+t<=b on every editable comparison",
        editable_support="first three 49-word Q rows; Belief and all other model data fixed",
        exact_affine_model="frozen binary64 H as exact real coefficients, exact Q dot products, cached fixed-terminal scores",
        exact_rhs="guard_weight_compile.exact_rhs(term,theta,Fraction(0))",
        fixed_terminal_rules="original lowest-index argmax tie semantics; checked before LP; no t term",
        editable_tie_rules="original strict/weak rules retained; t=0 alone is only a closed relaxation",
        solver="scipy.optimize.linprog(method='highs')",
        solver_options=dict(time_limit=30.0, presolve=True,
            primal_feasibility_tolerance=1e-9, dual_feasibility_tolerance=1e-9),
        scientific_lp_call_budget=1, qualification_lp_calls=0,
        allowed_no_solve_cases=["precondition/source failure", "fixed terminal incompatibility", "no editable rows: t=1 analytically"],
        no_retry=True, no_repair=True, no_additional_candidate=True, no_hyperparameter_search=True,
        primal_certificate="actual serialized new-minus-old Fraction delta within R0; signed=min(1,min(b-A*delta)); primal_valid only if signed>=0",
        upper_certificate="y>=0,sum(y)=1 exact; U=min(1,y*b+R0*||A.T*y||1); y from clipped -ineqlin.marginals and exact normalization",
        no_dual_witness="all-zero, missing or invalid marginals use only U=1; no division by zero",
        exact_decision="signed>=m proves ideal affine margin; U<m strictly proves that fixed margin unattainable in R0; equality does not exclude feasibility",
        negative_signed_margin="retain signed value; no feasible primal lower bound or primal-dual gap when signed<0; never clamp to zero",
        negative_upper="U<0 proves nonnegative-t affine class infeasible for this fixed policy",
        actual_execution_gate="original complete serialized NumpyPolicy; target actions and original ties; editable margin>=2^-17; exact all-state baseline retention under learned and independent point laws",
        scope="new fixed-policy realizability problem, not WSP25 MILP retry or another policy/value search",
        data_role="already exposed old1004 development only",
        new32_worlds_used=False, new_holdout=False, unknown_law_coverage=False,
        physical_or_online_model_change=False, production_adoption=False,
        native_hia_solver_claim=False, scientific_execution_started=False,
        public_output="source, hashes, exact scalar bounds and aggregate validation only",
        private_output="complete candidate and exact delta/dual witness remain outside public output")
    with args.output.open("x") as stream:
        json.dump(protocol,stream,indent=2,sort_keys=True,allow_nan=False)
        stream.write("\n")
    print(json.dumps(dict(status="frozen", protocol_sha256=sha(args.output.read_bytes()),
                          target_box=protocol["target_box"], work_box=protocol["work_box"])))


if __name__ == "__main__":
    main()

