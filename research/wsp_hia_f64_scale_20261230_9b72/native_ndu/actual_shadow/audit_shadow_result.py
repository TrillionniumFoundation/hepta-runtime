"""Independent retained-result audit; never imports HIA, Torch, or shadow runners."""
from collections import Counter
from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path
import struct
import time

ROOT = Path(__file__).resolve().parent
RESULT_SHA = "cb47b619730bf053ce8a3375317e4db51e4f8dc91b816809eeb6feffa307fd63"
EVENT_SHA = "d2a1fd71022dabefff1c00551478e55c6de1f1bc13d20eac7109d9042aef1cd2"
PROTOCOL_SHA = "9adbf8b3f5b697c4554aac4f09b5a4538f041a788b6031cef62d60513c54d408"
G_SHA = "fe9c362d7ce9aac42d822ff25aeaf1be4a2c4de0a11f07a964c87c853e4fd75a"
ARMS = ("original_mean", "original_ndu", "context_mean", "context_ndu")
SPLITS = ("train", "validation", "test", "lineage_unseen", "external")
METHODS = ("zero", "constant", "direct", "GD128", "GD512", "permuted")
BETA = Fraction(3602879701896397, 36028797018963968)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    raw = path.read_bytes()
    return {"bytes": len(raw), "sha256": sha(raw)}


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode()


def rational(value):
    return Fraction(int(value["numerator"]), int(value["denominator"]))


def pack(values):
    require(len(values) == 64 and all(type(v) in (float, int) and math.isfinite(v) and -2.25 <= v <= -.25 for v in values),
            "finite64 recorded terminal support")
    return struct.pack("<64d", *values)


def tensor(raw):
    return {"shape": [64], "dtype": "torch.float64", "device": "cpu", "sha256": sha(raw)}


def moments(raw):
    values = tuple(Fraction(v) for v in struct.unpack("<128d", raw))
    mean = sum(values, Fraction()) / 128
    # Centered squares and isqrt differ from shadow's E[Y^2]-E[Y]^2/binary search.
    variance = sum(((v - mean) ** 2 for v in values), Fraction()) / 128
    require(0 <= variance <= 1, "exact support variance")
    r = 1 + variance
    floor = math.isqrt((r.numerator << 256) // r.denominator)
    lo = Fraction(floor, 1 << 128)
    hi = lo if lo * lo == r else Fraction(floor + 1, 1 << 128)
    require(lo * lo <= r <= hi * hi, "independent sqrt enclosure")
    return values, mean, variance, (mean - BETA * (hi - 1), mean - BETA * (lo - 1))


def check_objective(record, raw, value):
    require(record["terminal_bytes_sha256"] == sha(raw), "full128 terminal SHA")
    require(rational(record["mean"]) == value[1] and rational(record["variance"]) == value[2], "independent moments")
    require(tuple(map(rational, record["interval"])) == value[3], "independent exact Q128 interval")


def public_schema_check(value):
    if isinstance(value, dict):
        require(not set(value).intersection({"Y", "image_Y", "speech_Y", "previous_bytes", "candidate_bytes"}), "no raw vector key in public artifact")
        for item in value.values():
            public_schema_check(item)
    elif isinstance(value, list):
        require(not (len(value) in (64, 128) and all(type(v) in (float, int) for v in value)), "no raw terminal vector in public artifact")
        for item in value:
            public_schema_check(item)
    elif isinstance(value, str):
        require(not any(part in value for part in ("/workspace/", "/home/", "/tmp/")), "no absolute private source path in public artifact")


def main():
    started = time.monotonic()
    result_path = ROOT / "run_v1/RESULT.public.json"
    event_path = ROOT / "run_v1/observations.public.ndjson"
    protocol_path = ROOT / "PROTOCOL.declared.public.json"
    require(identity(result_path) == {"bytes": 340031, "sha256": RESULT_SHA}, "root retained result identity")
    require(identity(event_path) == {"bytes": 886991, "sha256": EVENT_SHA}, "retained event identity")
    require(identity(protocol_path)["sha256"] == PROTOCOL_SHA, "frozen protocol identity")
    result = json.loads(result_path.read_bytes())
    protocol = json.loads(protocol_path.read_bytes())
    events = [json.loads(line) for line in event_path.read_bytes().splitlines()]
    start_record = json.loads((ROOT / "run_v1/INVOCATION_STARTED.public.json").read_bytes())
    require(start_record["protocol_sha256"] == PROTOCOL_SHA and start_record["planned_native_calls"] == 120
            and start_record["native_calls_at_record"] == 0 and start_record["unknown_outcome_must_not_be_relaunched"] is True,
            "pre-dispatch invocation record")
    require(result["status"] == "COMPLETED_ALL_120_ACTUAL_TERMINAL_SHADOW_CALLS" and result["phase"] == "completed",
            "completed actual shadow result")
    require(result["protocol_sha256"] == PROTOCOL_SHA and result["source_identities"] == protocol["source_identities"],
            "result protocol/source binding")
    require(result["event_log"] == identity(event_path), "result event binding")
    require(result["groups"] == protocol["groups"] and len(result["groups"]) == 20, "all frozen groups retained")
    require(identity(ROOT / "RULES.declared.public.json") == protocol["rules"] and
            identity(ROOT / "LOCATIONS.private.json") == protocol["private_locations_identity"], "rules and private path materialization binding")
    locations = json.loads((ROOT / "LOCATIONS.private.json").read_bytes())
    files = {}
    for label, expected in protocol["source_identities"].items():
        path = Path(locations["paths"][label])
        require(path.is_absolute() and path.resolve() == path, "retained canonical source path")
        raw = path.read_bytes()
        require({"bytes": len(raw), "sha256": sha(raw)} == expected, "retained source unchanged: " + label)
        files[label] = raw
    require(sha(files["G_result"]) == G_SHA and len(files["G_result"]) == 1074787, "actual G complete file identity")
    g = json.loads(files["G_result"])
    stage = json.loads(files["stage_A_inputs"])
    candidates = json.loads(files["candidates"])
    require(g["execution_completed"] is True and g["matrix_completed"] is True and g["all_before_after_identities_pass"] is True,
            "completed G provenance")
    require(g["original_identities_before"] == g["original_identities_after"] and
            g["additional_identities_before"] == g["additional_identities_after"], "original G source postchecks")
    require(g["counts"]["predictor_completed"] == 2080 and g["counts"]["restores_completed"] == 24 and
            g["counts"]["restore_replay_batches"] == 960, "retained complete G recovery counts")
    require(len(protocol["matrix"]) == len(result["observations"]) == 120 and len(events) == 360, "exact120/360 count")
    require([x["id"] for x in protocol["matrix"]] == [a + "/" + s + "/" + m for a in ARMS for s in SPLITS for m in METHODS],
            "complete unselected Cartesian matrix")
    require([x["arm"] for x in g["arms"]] == [x["arm"] for x in stage["arms"]] == list(ARMS), "four checkpoint order")
    group_lookup = {x["id"]: x for x in protocol["groups"]}
    matrix_lookup = {x["id"]: x for x in protocol["matrix"]}
    observations = {x["id"]: x for x in result["observations"]}
    details, by_split, by_method, by_arm = [], {}, {}, {}
    statuses, quality_counts = Counter(), Counter()
    source_vectors_checked, runtime_generations_checked = 0, 0
    for arm, original, frozen_arm in zip(g["arms"], stage["arms"], candidates["arms"]):
        name = arm["arm"]
        original_arm = json.loads(files["ARM/" + name])
        require({"bytes": len(files["ARM/" + name]), "sha256": sha(files["ARM/" + name])} ==
                {k: original["arm_record"][k] for k in ("bytes", "sha256")}, "four original ARM pins")
        require(original_arm["updates"][-1]["final_generation"] == original["generation"] == arm["generation"], "original generation binding")
        require(original_arm["final_parameter_identities"] == original["all_parameter_identities"] and
                arm["all_original_CURRENT_tensors_unchanged"] is True, "whole original parameter restoration binding")
        expected_old = {k: v for k, v in original["all_parameter_identities"].items() if k.startswith("speech.")}
        require(arm["original_parameter_ids"] == expected_old, "all original speech identities")
        runtime = {}
        for candidate, frozen in zip(arm["candidates"], frozen_arm["methods"]):
            method = candidate["method"]
            require(method == frozen["method"] and candidate["artifact_parent_generation"] == original["generation"], "candidate method/parent")
            ids = {**expected_old, "speech.decoder.2.weight": frozen["weight"], "speech.decoder.2.bias": frozen["bias"]}
            expected_generation = sha(canonical({"parent": original["generation"], "method": method,
                "payload_sha256": frozen["private_weights"]["sha256"], "actual_parameters": ids}))
            require(candidate["runtime_generation"] == expected_generation != original["generation"], "independent runtime generation reconstruction")
            require(candidate["all_original_parameter_bytes_restored"] is True and
                    all(candidate["restore_replays"][s]["all_output_bits_identical"] is True for s in SPLITS), "five full-output restores recorded")
            runtime[method] = candidate
            runtime_generations_checked += 1
        for split in SPLITS:
            group = arm["splits"][split]
            anchor = "test" if split in ("lineage_unseen", "external") else split
            content = (original_arm["final_train"] if anchor == "train" else original_arm["final"][anchor])["content"]
            image = pack(content["continuation"][:64])
            require(group["image_anchor_split"] == anchor and group["image_anchor_identity"] == tensor(image), "original actual image anchor")
            group_id = name + "/" + split
            frozen_group = group_lookup[group_id]
            require(frozen_group["image_anchor_identity"] == tensor(image) and frozen_group["baseline_generation"] == arm["generation"], "shadow image/generation binding")
            require([x["method"] for x in group["methods"]] == ["unchanged", *METHODS], "all fixed G methods")
            baseline = group["methods"][0]
            old_speech = pack(baseline["Y"])
            require(baseline["identities"]["y"] == tensor(old_speech), "actual unchanged speech tensor")
            if split in ("train", "validation", "test"):
                require(old_speech == pack(content["continuation"][64:]), "original unchanged speech bits")
            old_raw = image + old_speech
            old = moments(old_raw)
            check_objective(baseline["rounded_terminal_objective"], old_raw, old)
            check_objective(frozen_group["baseline_objective"], old_raw, old)
            source_vectors_checked += 1
            for candidate in group["methods"][1:]:
                method = candidate["method"]
                case_id = group_id + "/" + method
                frozen, observed = matrix_lookup[case_id], observations[case_id]
                new_speech = pack(candidate["Y"])
                new_raw = image + new_speech
                new = moments(new_raw)
                check_objective(candidate["rounded_terminal_objective"], new_raw, new)
                check_objective(frozen["candidate_objective"], new_raw, new)
                source_vectors_checked += 1
                require(candidate["identities"]["y"] == tensor(new_speech) == frozen["candidate_speech_identity"], "actual candidate speech tensor")
                require(frozen["previous"] == {"bytes": 1024, "sha256": sha(old_raw)} and
                        frozen["candidate"] == {"bytes": 1024, "sha256": sha(new_raw)}, "full native argument bytes")
                require(frozen["candidate_runtime_generation"] == runtime[method]["runtime_generation"] and
                        {k: runtime[method]["host_artifact"][k] for k in ("bytes", "sha256")} == frozen["host_artifact"], "candidate generation and payload")
                improved = sum(y > x for x, y in zip(old[0], new[0]))
                regressed = sum(y < x for x, y in zip(old[0], new[0]))
                counts = {"improved": improved, "regressed": regressed, "equal": 128 - improved - regressed}
                expected_core = 2 if regressed else 1 if improved else 0
                require(counts == frozen["coordinate_counts"] and counts["equal"] >= 64, "exact coordinate relation")
                require((observed["actual_abi"], observed["actual_core"]) == (frozen["expected_abi"], frozen["expected_core"]) == (0, expected_core), "actual native relation")
                require(int(observed["actual_raw_u64"]) == expected_core, "raw u64 status packing")
                difference = (new[3][0] - old[3][1], new[3][1] - old[3][0])
                if old_raw == new_raw:
                    difference = (Fraction(), Fraction())
                    decision = "UNCHANGED"
                else:
                    decision = "NONDEGRADING" if difference[0] >= 0 else "DEGRADING" if difference[1] < 0 else "UNRESOLVED"
                require(tuple(map(rational, frozen["quality_vs_unchanged"]["interval"])) == difference and
                        frozen["quality_vs_unchanged"]["decision"] == candidate["quality_vs_unchanged"]["decision"] == decision,
                        "independent exact fixed F difference")
                require(tuple(map(rational, candidate["quality_vs_unchanged"]["interval"])) == difference, "original G difference unchanged")
                if expected_core == 1:
                    bound = (1 - 2 * BETA) * (new[1] - old[1])
                    require(bound > 0 and difference[0] > 0 and rational(frozen["analytic_gain_lower_bound"]) == bound,
                            "strict actual fixed-law improvement bound")
                else:
                    require(frozen["analytic_gain_lower_bound"] is None, "no dominance claim for state two")
                owner_hashes = [sha(b"\xa5" * 32 + old_raw + b"\x5a" * 32),
                                sha(b"\xb6" * 32 + new_raw + b"\x6b" * 32)]
                require(observed["owner_before_sha256"] == observed["owner_after_sha256"] == owner_hashes and
                        observed["owner_bytes_each"] == 1088 and observed["full_owner_bytes_unchanged"] is True,
                        "full owner and canary before/after identities")
                statuses[str(expected_core)] += 1
                quality_counts[decision] += 1
                for key, table in ((split, by_split), (method, by_method), (name, by_arm)):
                    table.setdefault(key, Counter())[str(expected_core)] += 1
                details.append({"id": case_id, "actual_core": expected_core, "terminal_and_owner_hashes_reconstructed": True,
                    "exact_moments_and_Q128_match": True, "fixed_F_interval_strictly_positive": difference[0] > 0,
                    "complete_G_restore_recorded": True})
    for index, (frozen, observed) in enumerate(zip(protocol["matrix"], result["observations"])):
        dispatch, returned, verified = events[index * 3:index * 3 + 3]
        require([x["event"] for x in (dispatch, returned, verified)] == ["dispatch", "native_return", "verified"], "ordered event triple")
        require(dispatch["index"] == returned["index"] == verified["index"] == index, "one dispatch per case")
        require(all(dispatch[k] == v for k, v in frozen.items()), "dispatch matches frozen complete case")
        require(all(returned[k] == v for k, v in dispatch.items() if k != "event"), "native return follows exact dispatch")
        require({k: v for k, v in returned.items() if k != "event"} == {k: v for k, v in verified.items() if k != "event"} == observed,
                "raw native return preserved before verification")
    require(dict(statuses) == result["native_core_counts"] == {"1": 102, "2": 18}, "actual core aggregate")
    require(dict(quality_counts) == result["fixed_quality_counts"] == {"NONDEGRADING": 120}, "fixed F aggregate")
    require(all(result[k] == 120 for k in ("native_dispatches", "native_returns", "verified_calls")), "all120 observed calls")
    require(all(result[k] == 0 for k in ("new_forward_calls", "new_gradient_calls", "checkpoint_reads", "parameter_writes", "production_adoptions")), "zero additional model activity")
    require(result["all_before_after_identities_pass"] is True and result["all_full_owner_comparisons_pass"] is True,
            "all recorded source/owner postchecks")
    require(result["runtime_adoption_authority"] is False and result["candidate_selection_changed"] is False and result["shadow_only"] is True,
            "shadow scope")
    require(result["native_CPU_seconds"] == 0.0 and all(x["native_CPU_seconds"] == 0.0 for x in result["observations"]),
            "actual CPU timing observation retained")
    require(math.isclose(math.fsum(x["native_seconds"] for x in result["observations"]), result["native_seconds"], rel_tol=1e-12, abs_tol=1e-15),
            "native wall accumulation")
    require(result["CPU_seconds"] <= 60 and result["wall_seconds"] <= 120 and result["peak_rss_bytes"] < (512 << 20), "actual resource bounds")
    public_schema_check(protocol); public_schema_check(result)
    for event in events:
        public_schema_check(event)
    for label, expected in protocol["source_identities"].items():
        require(identity(Path(locations["paths"][label])) == expected, "source unchanged after independent review")
    require(identity(result_path)["sha256"] == RESULT_SHA and identity(event_path)["sha256"] == EVENT_SHA and
            identity(protocol_path)["sha256"] == PROTOCOL_SHA, "original result/event/protocol unchanged")
    review = {"schema": "hepta.ndu-shadow.independent-result-review.v1", "status": "PASSED_RETAINED_ACTUAL_SHADOW_REVIEW",
        "reviewed_at_utc": datetime.now(timezone.utc).isoformat(), "auditor": {"file": Path(__file__).name, **identity(Path(__file__))},
        "original_result": {"file": "run_v1/RESULT.public.json", **identity(result_path)},
        "original_events": {"file": "run_v1/observations.public.ndjson", **identity(event_path)},
        "protocol_sha256": PROTOCOL_SHA, "G_result_sha256": G_SHA, "source_identity_count": len(protocol["source_identities"]),
        "actual_native_calls": 120, "independent_review_native_calls": 0, "independent_review_model_calls": 0,
        "independent_review_remote_jobs": 0, "ordered_event_triples": 120, "events_checked": 360,
        "exact_terminal_vectors_recomputed": source_vectors_checked, "candidate_runtime_generations_recomputed": runtime_generations_checked,
        "original_ARM_files_verified": 4, "complete_G_recovery_records_checked": 120,
        "core_status_counts": dict(statuses), "fixed_quality_counts": dict(quality_counts),
        "fixed_F_strictly_positive_pairs": sum(x["fixed_F_interval_strictly_positive"] for x in details),
        "core_counts_by_split": {k: dict(v) for k, v in by_split.items()},
        "core_counts_by_method": {k: dict(v) for k, v in by_method.items()},
        "core_counts_by_arm": {k: dict(v) for k, v in by_arm.items()},
        "full_owner_hash_pairs_reconstructed": 120, "actual_owner_allocations": 240, "owner_bytes_each": 1088,
        "owner_evidence_scope": "Independently reconstructs complete expected owner hashes including canaries and verifies exact agreement with retained before/after hashes plus actual runner whole-byte comparisons. Postcall raw snapshots are not retained; this audit does not claim to reread vanished memory.",
        "independent_math": "Recorded float words decoded to Fraction, centered-square variance, Q128 isqrt enclosure; no import of shadow_bindings or HIA/native.",
        "publication_paths_and_terminal_vectors_check_pass": True,
        "actual_run_cost": {k: result[k] for k in ("wall_seconds", "CPU_seconds", "peak_rss_bytes", "native_seconds", "native_CPU_seconds")},
        "native_CPU_timing_note": "Reported0 at the process CPU clock sampling resolution; not evidence of zero CPU cost. Total measured run CPU is0.831777884s.",
        "no_end_to_end_speedup_claim": True, "no_new_model_quality_claim": True, "no_adoption_authority": True,
        "review_wall_seconds": time.monotonic() - started, "checks": details}
    raw = (json.dumps(review, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode()
    with (ROOT / "RESULT_REVIEW.json").open("xb") as stream:
        stream.write(raw)
    print(json.dumps({"status": review["status"], "result": {"bytes": len(raw), "sha256": sha(raw)},
        "native_calls_added": 0, "core_counts": dict(statuses), "strict_fixed_F_pairs": review["fixed_F_strictly_positive_pairs"]}))


if __name__ == "__main__":
    main()
