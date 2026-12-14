"""Freeze development-only compilation of the fixed guard policy into Q147."""
from pathlib import Path
import datetime
import hashlib
import json

HERE = Path(__file__).resolve().parent
FIRST = HERE.parent / "fresh_law_audit"
GUARDED = HERE.parent / "robust_law_followup"

def sha(data):
    return hashlib.sha256(data).hexdigest()

def main():
    old = json.loads((FIRST / "PROTOCOL_FROZEN.json").read_text())
    inputs = {}
    for path in [FIRST / "PROTOCOL_FROZEN.json", FIRST / "FRESH_SCHEDULES.json",
                 GUARDED / "PROTOCOL_FROZEN.json", GUARDED / "RESULTS.json",
                 *sorted((GUARDED / "certificates").glob("*_fixed_learned_interval_*.json.gz"))]:
        inputs[str(path.relative_to(HERE.parent))] = sha(path.read_bytes())
    protocol = dict(
        schema="fit53-fixed-guard-to-q147-development-compile-v1",
        created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        scope="Two already exposed IID/0 and OOD/0 schedules, 1004 lawful states. Compilation/retention mechanism diagnosis, not independent efficacy or future generalization.",
        input_sha256=inputs, baseline_A_sha256=old["model_identities"]["A"]["decompressed_sha256"],
        source_sha256=old["source_sha256"],
        target="Fixed learned-only interval gate policy of prior stage; same 13 IID READ changes and zero OOD changes. Decode topologically ordered local actions through the original legal-action map.",
        support="Only three continuation output rows and their biases: 147 binary64 parameters. Belief49, hidden, physical raw, tables, confusion and other artifact fields fixed.",
        arithmetic="Load original joint_deploy NumpyPolicy definitions without checked-matmul AST rewriting; use actual predict(public,state), with original w2@hidden then bias, after checkpoint serialization and reload.",
        action_rule="Original six-action masks and np.argmax first-index tie break. Desired action a requires q_a>=q_b for b>a, q_a>q_b for b<a. Fixed terminal-only comparisons checked separately.",
        solver=dict(primary="SciPy HiGHS LP minimize Linf delta for fixed strict margin; lower-index competitors require margin 2^-24, higher-index competitors require zero. No candidate chosen by utility.",
                    strict_margin="1/16777216", feasibility_tolerance=1e-9,
                    linprog_time_limit_seconds=30.0, linprog_maxiter=100000,
                    cap_frobenius="1.006604115",
                    capped="If primary constraints are feasible, one convex minimum-Frobenius QP via SLSQP from the LP solution; maxiter400, ftol1e-12, callback CPU limit45s. Its actual serialized delta must satisfy the preset cap.",
                    uncapped="Retain the minimum-Linf LP solution as an explicitly uncapped diagnostic, even if it exceeds the cap.",
                    infeasible_diagnostics="If primary LP is infeasible, solve one closed zero-margin relaxation with minimum nonnegative uniform slack, one maximum strict-margin LP, and one normalized Farkas multiplier LP. No radius/grid search.",
                    exact_witness="Validate nonnegative dyadic multipliers using exact Fraction sums. For capped impossibility use y.b + cap*||A^T y||_1 <0; uncapped infeasibility requires exactly zero residual. Clearly distinguish this frozen-affine certificate from floating optimizer status.",
                    uncertainty="Numerically infeasible is not a rigorous certificate. If a candidate's forward actions disagree, retain it as failed and do not approve from solver success."),
        evaluation=dict(states="All1004 lawful states, including every unaccepted state; verify baseline arithmetic action agreement separately.",
                        mandatory="Serialize candidate JSON, reload as original NumpyPolicy, recompute full represent+hidden+head forward at every state, verify every mask and target action.",
                        quality="Only if actual policy exactly matches the guard target, replay both original floating laws and both rational normalized point laws, verify equality to prior gate values. This is compilation preservation, not new efficacy.",
                        failures="Retain all solver statuses, residuals, candidate hashes, actual forward mismatches and evidence. No tolerance/margin/support retuning."),
        storage="Full checkpoints, features and detailed multipliers stay private; publish generic code, protocol, summary and hashes only.",
    )
    HERE.mkdir(parents=True, exist_ok=True)
    data=(json.dumps(protocol,indent=2,sort_keys=True)+"\n").encode()
    with (HERE/"PROTOCOL_FROZEN.json").open("xb") as stream:stream.write(data)
    print(json.dumps(dict(protocol_sha256=sha(data), path=str(HERE/"PROTOCOL_FROZEN.json"))))

if __name__ == "__main__":
    main()
