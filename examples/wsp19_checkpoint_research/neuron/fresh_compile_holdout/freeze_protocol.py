"""Create a prospective holdout protocol without loading or scoring a model."""
from pathlib import Path
import datetime
import hashlib
import json

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
HISTORICAL=ROOT/"fit53_historical/value_edit"

def sha(data):return hashlib.sha256(data).hexdigest()

def main():
    first=json.loads((ROOT/"fresh_law_audit/PROTOCOL_FROZEN.json").read_text())
    domain=json.loads((HISTORICAL/"vendor/frozen_joint/joint_protocol.json").read_text())
    research_files=["fresh_law_audit/run_audit.py","fresh_law_audit/PROTOCOL_FROZEN.json",
        "fresh_law_audit/FITTING.json","fresh_law_audit/FRESH_SCHEDULES.json",
        "fresh_law_audit/worlds/iid_0.json","fresh_law_audit/worlds/ood_0.json",
        "robust_law_followup/run_followup.py","robust_law_followup/PROTOCOL_FROZEN.json",
        "robust_law_followup/RESULTS.json","robust_law_followup/vendor/robust_policy_guard.py",
        "guard_weight_compile/run_compile.py","guard_weight_compile/PROTOCOL_FROZEN.json",
        "guard_weight_compile/RESULTS.json"]
    for split in ("iid","ood"):
        for arm in ("direct_ridge_learned_head","own_law_exact_DP"):
            research_files.append(f"robust_law_followup/certificates/{split}_fixed_learned_interval_{arm}.json.gz")
    historical_files=list(first["source_sha256"])+["inputs/fit_53_A.json.gz","inputs/fit_53_TRAIN_PUBLICS.json.gz",
        "inputs/history/fit_53_iid_WORLDS.json.gz","inputs/history/fit_53_ood_WORLDS.json.gz"]
    protocol=dict(schema="fit53-q98-fresh-known-law-holdout-v1",
        created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        scope="New random schedules from disclosed finite synthetic laws; one existing fit. Not market data, unseen generator laws, or independent model fits.",
        no_local_scoring="Prepared locally only. Root launches on Kaggle CPU after an immutable public source binding is supplied.",
        schedule=dict(seed=202612140098,ood_seed_offset=2000000,worlds_per_split=16,
            namespace="fit53_q98_fresh_holdout_20261214_v1",
            iid_domain=domain["train_domain"],ood_domain=domain["ood_domain"],prior_distances=domain["prior_distances"],
            field_order=["duration","drive","reliability","read_price","read_delay","prior_distance"],
            duplicate_policy="Reject entire run without redraw if a dynamic schedule repeats original64 TRAIN, stored historical IID/OOD schedules, prior-stage16 schedules or another new schedule. Ignore id/packet names/hashes for comparison."),
        source_binding=dict(mode="Anonymous public raw GitHub files, full40hex commits and per-file SHA256. Root supplies Runtime commit before execution; no credentials or private weight uploads.",
            research_repository="TrillionniumFoundation/hepta-runtime",
            research_prefix="examples/wsp19_checkpoint_research/neuron/",
            research_files={p:sha((ROOT/p).read_bytes()) for p in research_files},
            historical_repository="TrillionniumFoundation/hepta-private-ci",
            historical_commit=first["source_commit"],historical_prefix=first["source_prefix"],
            historical_files={p:sha((HISTORICAL/p).read_bytes()) for p in historical_files},
            no_source_fallback="Missing source, baseline A or hash mismatch blocks the run. No substitute checkpoint or unpinned latest source."),
        candidates=dict(arms=["A","direct_ridge","gd_20000","compiled_qp"],
            A_raw_sha256=first["model_identities"]["A"]["decompressed_sha256"],
            expected_serialized_sha256={
                "direct_ridge":"624046187a4d2144dabd92dec970ccb71b47abbd610f6dab2e51c330010c6a4e",
                "gd_20000":"cef17a458b0999eed5e6435ca0c16ca8c2705bdb8e5009ece57e2fc2b349ac32",
                "compiled_qp":"c0f827f62727157bb990552e0f8c7edc856c360047b2286c208f6b81736d34bb"},
            reconstruction="Pinned first-stage first8 TRAIN/anchored ridge/GD recipe and third-stage LP+minimum-F QP recipe on old1004 states. All old hyperparameters/supports fixed. Privately reconstruct from public inputs; no checkpoint upload.",
            identity_policy="Require exact serialized-checkpoint hashes for the three rebuilt arms before generating new schedules. No silent cross-platform coefficient substitution.",
            qualification="QP must pass serialization/reload, original complete NumpyPolicy forward on1004 old states, zero target/unaccepted-state mismatches, exact Fraction F-cap, prior two-law value hashes and98 changed words. Otherwise fail closed before new testing.",
            no_retuning="No coefficient repair, margin/radius sweep, new-schedule selection or optimizer-parameter retry."),
        evaluation=dict(belief="Learned Belief only; no structural posterior/DP reference arm.",
            laws=["learned_stored_T_C","independent_pinned_CTMC_plus_same_TRAIN_confusion"],
            forward="Original complete NumpyPolicy predict; not only a feature-matrix surrogate.",
            policy_value="Full finite-law expectation on all lawful states, charges retained. Original floating transition DAG; row-sum errors reported, no silent new-law normalization.",
            primary="Per-split mean root utility delta versus A; every world retained.",
            secondary=["per-world root deltas","all-state negative counts at -1e-10","worst all-state delta","changed actions","action/value hashes"],
            state_cap_per_world=25000,negative_tolerance=1e-10,
            statistics="Single-fit conditional evaluation on32 schedules; no independent-fit, unknown-law or trading significance claim.",
            completion="All32 worlds/four arms/two laws required. Partial runs stay incomplete; no excluding worlds or arms."),
        execution=dict(target="Kaggle CPU",environment=dict(python="3.12",numpy="2.3.5",scipy="1.17.0"),threads=1,
            total_work_wall_limit_seconds=1800,
            storage="Only code/protocol/source identities/candidate hashes/qualification summaries/results in output. Downloaded and rebuilt model arrays live in ephemeral /tmp outside Kaggle working outputs, cleaned on success or failure.",
            ordering="Verify sources -> reconstruct old candidates -> qualify1004 -> seal candidate hashes -> generate/archive32 schedules -> evaluate once -> complete summary."),
        status="frozen_before_any_new_schedule_generation_or_scoring")
    HERE.mkdir(parents=True,exist_ok=True)
    data=(json.dumps(protocol,sort_keys=True,indent=2)+"\n").encode()
    with (HERE/"PROTOCOL_FROZEN.json").open("xb") as f:f.write(data)
    print(json.dumps(dict(path=str(HERE/"PROTOCOL_FROZEN.json"),sha256=sha(data))))

if __name__=="__main__":main()
