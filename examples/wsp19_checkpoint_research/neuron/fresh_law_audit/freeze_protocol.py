"""Create the prospective protocol once, before any policy forward evaluation."""
from pathlib import Path
import datetime
import gzip
import hashlib
import json

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "fit53_historical" / "value_edit"

def digest(data):
    return hashlib.sha256(data).hexdigest()

def main():
    target = HERE / "PROTOCOL_FROZEN.json"
    assert not target.exists(), "refuse to replace frozen protocol"
    old_protocol = json.loads((SOURCE / "vendor/frozen_joint/joint_protocol.json").read_text())
    identities = {}
    for variant in ("A", "C", "M"):
        compressed = (SOURCE / f"inputs/fit_53_{variant}.json.gz").read_bytes()
        data = gzip.decompress(compressed)
        identities[variant] = dict(decompressed_sha256=digest(data), decompressed_bytes=len(data),
                                   gzip_sha256=digest(compressed))
    input_path = SOURCE / "inputs/fit_53_TRAIN_PUBLICS.json.gz"
    publics = json.loads(gzip.decompress(input_path.read_bytes()))
    source_hashes = {
        str(path.relative_to(SOURCE)): digest(path.read_bytes())
        for path in [SOURCE / "task_graph.py", SOURCE / "artifact_io.py",
                     SOURCE / "vendor/planning.py",
                     *sorted((SOURCE / "vendor/frozen_joint").glob("*.py")),
                     SOURCE / "vendor/frozen_joint/joint_protocol.json",
                     SOURCE / "vendor/frozen_joint/truth_transitions.npz"]
    }
    protocol = dict(
        schema="fit53-prospective-known-law-schedule-audit-v1",
        created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        ordering_claim="Local create-only record before policy evaluation; not externally timestamped preregistration.",
        model_identities=identities,
        source_commit="5669aa349fde9eb0b6692dbfaa55a1b9897f6e69",
        source_prefix="tools/hcsn/wsp_native_value_20261105/value_edit/",
        source_sha256=source_hashes,
        training=dict(input_gzip_sha256=digest(input_path.read_bytes()), total_original_worlds=len(publics),
                      selected_indices=list(range(8)), selected_ids=[p["id"] for p in publics[:8]],
                      target="One exact evaluation of original training-final A policy under checkpoint stored T/C law; anchored continuation targets only.",
                      selection="First eight in original TRAIN_PUBLICS file order, fixed without reading quality."),
        fresh_schedules=dict(count_per_split=8, seed=202612140053, ood_seed_offset=1000000,
                             namespace="fit53_prospective_law_audit_20261214_v1",
                             iid_domain=old_protocol["train_domain"], ood_domain=old_protocol["ood_domain"],
                             prior_distances=old_protocol["prior_distances"],
                             sampling="NumPy default_rng independently per split; field order duration, drive, reliability, read_price, read_delay, prior_distance.",
                             qualification="New random public schedules from already disclosed generator and domains; one existing fit. Not new market data, an unseen generator law, or independent model training seeds."),
        state_caps=dict(full_per_world=25000),
        optimization=dict(occupancy_mixture=0.5, ridge_lambda=0.001,
                          support="Exactly 147 weights: first three affine output rows, including bias. All hidden, fourth belief row, physical raw, transition and confusion parameters frozen.",
                          objective="sum_j (1/2 sum_i W_ij ((H_i (theta_A_j+delta_j))-target_ij)^2 + lambda/2 ||delta_j||^2)",
                          direct="Solve each 49x49 positive-definite normal equation once using np.linalg.solve; no clipping or validation selection.",
                          gradient="Independent ordinary full-batch gradient descent from zero delta, step 1/lambda_max(A_j); same precomputed sufficient statistics, no direct-solution warm start.",
                          gradient_steps=[2000, 20000],
                          budgets="Fixed iteration counts before results. Shared sufficient-statistics preparation fully reported. Same-support/same-objective controls, not matched wall-spend or full-model training.",
                          candidate_selection="None: retain direct, both gradient arms, A, historical C and M regardless of results."),
        factorial=dict(heads=["A", "C", "M", "direct_ridge", "gd_2000", "gd_20000"],
                       beliefs=["learned_head", "analytic_own_bank7"],
                       belief_scope="Analytic bank7 substitution is a structural intervention, not a weight-only edit.",
                       references=["own_law_exact_DP", "evaluator_law_exact_DP_upper_bound"]),
        laws=dict(learned="Checkpoint stored transition tables and TRAIN-fitted decoder confusion.",
                  independent="Original pinned 33-state environment CTMC transition tables with the same TRAIN-fitted confusion; evaluator-only.",
                  limit="No true unknown packet decoder, continuum limit, live pocket4, current HeptaTrader market or NDU utility evidence."),
        evaluation=dict(primary="Exact root expected linear utility and paired delta from A learned-head, separately by law and IID/OOD.",
                        secondary=["all lawful state policy-value minimum delta and regression count at tolerance 1e-10", "action changes", "all-state posterior MSE", "law-gap amplification", "same-support quadratic optimization residual"],
                        guard="Any state regression rejects claimed global nonregression certificate in this finite scope; root-mean gain alone is insufficient.",
                        precision="Pinned historical checked NumPy reductions; not current native HIA bit-exact arithmetic certification.",
                        statistics="Exact expectations in each finite world; conditional single-fit means/minima and per-world paired differences, no independent-fit significance claim.",
                        no_retuning="No lambda, target, support, arm, schedule, or acceptance-threshold change after results. Infrastructure-only fixes separately recorded."),
        publish=dict(weights="Local private working directory only; publish generic code, source identities, protocol, summaries and hashes.",
                     deployment="None; no replacement of training, repository or production checkpoint."),
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    encoded=(json.dumps(protocol, indent=2, sort_keys=True, allow_nan=False)+"\n").encode()
    with target.open("xb") as stream:
        stream.write(encoded)
    print(json.dumps(dict(path=str(target), sha256=digest(encoded), created_utc=protocol["created_utc"])))

if __name__ == "__main__":
    main()
