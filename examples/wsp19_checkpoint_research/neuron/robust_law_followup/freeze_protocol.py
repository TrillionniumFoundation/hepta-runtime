"""Freeze a two-world, already-exposed mechanism diagnostic; no new efficacy test."""
from pathlib import Path
import datetime
import hashlib
import json

HERE = Path(__file__).resolve().parent
FIRST = HERE.parent / "fresh_law_audit"
GUARD = HERE.parents[1] / "root_audit" / "robust_policy_guard.py"

def sha(data):
    return hashlib.sha256(data).hexdigest()

def main():
    source = GUARD.read_bytes()
    vendor = HERE / "vendor" / "robust_policy_guard.py"
    vendor.parent.mkdir(parents=True, exist_ok=True)
    with vendor.open("xb") as stream:
        stream.write(source)
    old = json.loads((FIRST / "PROTOCOL_FROZEN.json").read_text())
    protocol = dict(
        schema="fit53-supplied-law-robust-guard-mechanism-diagnostic-v1",
        created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        scope="Mechanism diagnosis on two already exposed first-study schedules. Not a fresh held-out efficacy experiment, not a weight edit, and not a deployment certificate.",
        first_protocol_sha256=sha((FIRST / "PROTOCOL_FROZEN.json").read_bytes()),
        schedules_sha256=sha((FIRST / "FRESH_SCHEDULES.json").read_bytes()),
        worlds=[old["fresh_schedules"]["namespace"] + "/iid/0", old["fresh_schedules"]["namespace"] + "/ood/0"],
        baseline="Original training-final A with learned Belief.",
        proposals=["direct_ridge/learned_head", "own_law_exact_DP"],
        proposal_source="Frozen first-study direct checkpoint and own-law DP, without candidate retuning.",
        direct_checkpoint_sha256=json.loads((FIRST / "FITTING.json").read_text())["arms"]["direct_ridge"]["serialized_checkpoint_sha256"],
        A_checkpoint_sha256=old["model_identities"]["A"]["decompressed_sha256"],
        guard_source_sha256=sha(source),
        fixed_interval=dict(probability_radius="1/20", terminal_reward_radius="1/10",
                            probabilities="Each learned-law successor probability +/- 1/20, clipped to [0,1], intersected with exact row simplex.",
                            rewards="SUBMIT_0/SUBMIT_1 learned-law endpoint reward +/- 1/10 clipped to [-1,1]; STOP=0 and continuation immediate reward=0 remain exact.",
                            fees="Outcome-dependent fee remains the exact rational representation of the original binary64 charges difference.",
                            construction="Only the learned law is supplied to this constructor. Independent law is evaluated after construction; never used to choose radii."),
        oracle_interval=dict(construction="Coordinatewise min/max envelope of learned and independent exact-normalized laws and terminal rewards.",
                             scope="Explicit truth-assisted oracle control, not a deployable law estimator. Covers both declared point laws by construction, not all unknown environments."),
        arithmetic=dict(probabilities="Convert each binary64 p_i to Fraction exactly, then divide by exact Fraction sum(p_i) to obtain a row summing exactly to one. Apply independently to learned and independent law.",
                        rewards="Convert evaluated binary64 terminal rewards to exact Fractions; no claim of exact continuum posterior.",
                        changes="Record original row-sum deviation, maximum probability adjustment and full-state utility difference relative to original unnormalized floating DAG.",
                        indices="Stable sort full states by tick, remap all child indices, remove illegal actions and preserve local-to-original action mapping.",
                        limitations="The exact certificate applies to the resulting finite rational DAG; original native runtime equivalence remains a separate gate."),
        acceptance=dict(margin="0", theorem="Accept changed actions only when candidate baseline-continuation lower bound >= baseline value upper bound; unchanged actions retain baseline. All accepted changes are simultaneous.",
                        scope="Conditional nondecrease for every supplied interval model; actual-law containment is checked separately and is mandatory before attaching the guarantee to that law."),
        reports=["proposed and accepted action counts", "exact all-state and root deltas in both point laws", "actual law containment and violating coordinate counts", "normalization perturbation", "proof-condition compliance", "runtime cost"],
        no_retuning="Both worlds, both proposals, fixed radii and oracle control retained regardless of results. No new weight fitting or policy proposal selection.",
        publication="Generic source, protocol and synthetic task summary only. No checkpoint arrays, packet reads or runtime writes.",
    )
    data = (json.dumps(protocol, sort_keys=True, indent=2) + "\n").encode()
    target = HERE / "PROTOCOL_FROZEN.json"
    with target.open("xb") as stream:
        stream.write(data)
    print(json.dumps(dict(path=str(target), sha256=sha(data), guard_source_sha256=sha(source))))

if __name__ == "__main__":
    main()
