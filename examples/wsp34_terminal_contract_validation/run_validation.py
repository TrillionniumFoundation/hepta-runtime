"""One frozen terminal-contract scan of the WSP30 snapshots.
Replays WSP33 aggregate selection and certifies only the 28 no-continuation
opposite-label terminal states. Private state/reward/probability values stay private.
"""
from pathlib import Path
from fractions import Fraction as F
import argparse
import datetime
import gzip
import hashlib
import io
import json
import os
import signal
import sys
import time
import zipfile
import numpy as np

from terminal_certificate import certify_terminal_state

HERE = Path(__file__).resolve().parent
LAWS = ("learned", "independent")


class ValidationDeadline(RuntimeError):
    pass


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def write(path, value):
    with path.open("x", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, sort_keys=True, allow_nan=False)
        handle.write("\n")


def receipt(raw):
    return dict(bytes=len(raw), sha256=sha(raw))


def bind_inputs(args, protocol):
    need(sha(args.protocol.read_bytes()) == args.protocol_sha256, "outer protocol identity differs")
    need(protocol["schema"] == "wsp34-frozen-terminal-contract-v1", "protocol schema differs")
    need(set(protocol["source_sha256"]) == {"run_validation.py", "terminal_certificate.py", "PROTOCOL.md"},
         "scientific source inventory differs")
    for name, expected in protocol["source_sha256"].items():
        need(sha((HERE / name).read_bytes()) == expected, "frozen scientific source differs")
    need(list(sys.version_info[:2]) == protocol["python_major_minor"], "Python version differs")
    need(np.__version__ == protocol["numpy"], "NumPy version differs")
    need(len(os.sched_getaffinity(0)) == 1, "one CPU affinity required")
    prior_raw = {}
    for name, expected in protocol["wsp33_inputs"].items():
        raw = (args.wsp33_root / name).read_bytes()
        need(receipt(raw) == expected, "bound WSP33 input differs")
        prior_raw[name] = raw
    prior_protocol = json.loads(prior_raw["source/PROTOCOL_FROZEN.json"])
    prior_result = json.loads(prior_raw["run_v1/RESULTS.json"])
    need(prior_protocol["schema"] == "wsp33-frozen-cross-law-terminal-obstruction-v1",
         "WSP33 schema differs")
    need(prior_protocol["source_sha256"]["run_diagnostic.py"] ==
         sha(prior_raw["source/run_diagnostic.py"]), "WSP33 source/protocol linkage differs")
    need(prior_result["schema"] == "wsp33-cross-law-terminal-obstruction-results-v1"
         and prior_result["status"] == "cross_law_strict_label_obstruction_certified"
         and prior_result["protocol_sha256"] == sha(prior_raw["source/PROTOCOL_FROZEN.json"]),
         "WSP33 completion linkage differs")
    need(prior_protocol["snapshot_archive"] == protocol["snapshot_archive"]
         and prior_result["snapshot_archive"] == protocol["snapshot_archive"],
         "WSP33 and WSP34 snapshot identity differs")
    need(prior_result["total"] == protocol["expected_replayed_total"]
         and prior_result["by_world"] == protocol["expected_replayed_by_world"],
         "fixed replay count contract differs")
    need(prior_result["progress"]["states_scanned"] == 1004, "WSP33 was not a complete scan")
    need(protocol["budget"] == dict(attempts=1, full_state_scans=1, states=1004,
         npz_arrays_materialized=6, terminal_certificate_states=28,
         cpu_affinity_count=1, wall_seconds=60, model_forward_calls=0,
         checkpoint_loads=0, original_prepare_calls=0, optimizer_calls=0,
         native_calls=0, parameter_writes=0, hidden_feature_arrays_materialized=0),
         "fixed scientific budget differs")
    need(prior_protocol["total_states"] == 1004
         and prior_protocol["law_order"] == list(LAWS)
         and prior_protocol["continuation_actions"] == [1, 2, 3]
         and prior_protocol["submit0_action"] == 4 and prior_protocol["submit1_action"] == 5,
         "fixed state or action semantics differ")
    return prior_protocol, prior_result


def bind_snapshot(args, protocol):
    raw = args.snapshot_archive.read_bytes()
    if receipt(raw) != protocol["snapshot_archive"]:
        raise ValueError("WSP30 archive identity differs")
    selected = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError("duplicate archive member")
        for name, expected in protocol["members"].items():
            info = archive.getinfo(name)
            if info.file_size != expected["bytes"]:
                raise ValueError("member size differs: " + name)
            data = archive.read(name)
            if receipt(data) != expected:
                raise ValueError("member identity differs: " + name)
            selected[name] = data
    manifest = json.loads(selected["private/SNAPSHOT_MANIFEST.json"])
    previous = json.loads(selected["run/RESULTS.json"])
    if (manifest["schema"] != "wsp30-private-platform-snapshot-v1"
            or manifest["successfully_completed"] is not True
            or manifest["frozen_scientific_inputs_replaced"] is not False
            or manifest["protocol_sha256"] != protocol["wsp30_protocol_sha256"]
            or manifest["world_ids"] != [w["world_id"] for w in protocol["worlds"]]
            or manifest["baseline_canonical_sha256"] != protocol["baseline_canonical_sha256"]):
        raise ValueError("snapshot manifest does not match declared source")
    for name, expected in protocol["members"].items():
        if name.startswith("private/") and name != "private/SNAPSHOT_MANIFEST.json":
            if manifest["files"][name.removeprefix("private/")] != expected:
                raise ValueError("snapshot manifest member differs")
    if (previous["schema"] != "wsp30-platform-identity-diagnostic-results-v1"
            or previous["status"] != "observations_complete"
            or previous["failure"] is not None
            or previous["private_snapshot_manifest_sha256"] != sha(selected["private/SNAPSHOT_MANIFEST.json"])
            or previous["protocol_sha256"] != protocol["wsp30_protocol_sha256"]
            or previous["observations"]["total_states"] != protocol["total_states"]):
        raise ValueError("bound WSP30 completion evidence differs")
    worlds = previous["observations"]["worlds"]
    if len(worlds) != len(protocol["worlds"]):
        raise ValueError("world count differs")
    for old, expected in zip(worlds, protocol["worlds"], strict=True):
        if (old["world_id"] != expected["world_id"] or old["states"] != expected["states"]
                or old["state_order_observed_sha256"] != expected["state_order_sha256"]
                or old["action_map_observed_sha256"] != expected["action_map_sha256"]
                or not all(v for k, v in old["matches"].items() if k != "H")
                or old["H"]["finite"] is not True):
            raise ValueError("bound non-H world identities differ")
    return selected, worlds


def new_counts():
    return dict(states=0, both_submits_legal=0, excluded_submits_not_both_legal=0,
        label_pairs={str(a) + "," + str(b): 0 for a in (-1, 0, 1) for b in (-1, 0, 1)},
        opposite_strict_labels=0, opposite_with_continuation_legal=0,
        opposite_without_continuation_legal=0,
        strict_labels={law: 0 for law in LAWS}, zero_gap_ties={law: 0 for law in LAWS},
        legal_terminal_reward_equalities_checked=0)


def check_counts(counts):
    if (counts["states"] != counts["both_submits_legal"] + counts["excluded_submits_not_both_legal"]
            or sum(counts["label_pairs"].values()) != counts["both_submits_legal"]
            or counts["opposite_strict_labels"] != counts["label_pairs"]["-1,1"] + counts["label_pairs"]["1,-1"]
            or counts["opposite_strict_labels"] != counts["opposite_with_continuation_legal"] + counts["opposite_without_continuation_legal"]):
        raise AssertionError("aggregate partition mismatch")
    for law in LAWS:
        if counts["strict_labels"][law] + counts["zero_gap_ties"][law] != counts["both_submits_legal"]:
            raise AssertionError("per-law partition mismatch")


def scan(args, protocol, progress, started, private_records):
    prior_protocol, prior_result = bind_inputs(args, protocol)
    selected, old_worlds = bind_snapshot(args, prior_protocol)
    total, by_world, first_conflict = new_counts(), [], None
    audit = dict(candidate_states=0, exact_three_action_sets=0,
        zero_stop_checks=0, zero_stop_passes=0,
        antisymmetry_checks=0, antisymmetry_passes=0,
        all_contract_states_passed=0, certificate_states=0,
        randomized_regret_certificates=0, deterministic_regret_certificates=0,
        maximin_payoff_certificates=0, stored_terminal_reward_equalities=0)
    global_index = 0
    progress["stage"] = "semantic_state_scan"
    progress["full_state_scans_started"] = 1
    for wi, expected in enumerate(prior_protocol["worlds"]):
        graph_data = gzip.decompress(selected[f"private/GRAPH_{wi}.json.gz"])
        need(len(graph_data) <= prior_protocol["max_graph_json_bytes"], "graph JSON bound")
        graph = json.loads(graph_data)
        n = expected["states"]
        need(graph["schema"] == "wsp30-private-world-graph-observations-v1"
             and graph["world_id"] == expected["world_id"]
             and graph["public"]["id"] == expected["world_id"]
             and len(graph["states"]) == n and len(graph["action_map"]) == n
             and set(graph["graphs"]) == set(LAWS)
             and sha(canonical([canonical(s) for s in graph["states"]]).encode()) == expected["state_order_sha256"]
             and sha(canonical(graph["action_map"]).encode()) == expected["action_map_sha256"],
             "world/state/action identity differs")
        with np.load(io.BytesIO(selected[f"private/WORLD_{wi}.npz"]), allow_pickle=False) as archive:
            masks = archive["masks"]
            progress["npz_arrays_materialized"] += 1
            rewards = {}
            for law in LAWS:
                rewards[law] = archive[law + "__terminal_rewards"]
                progress["npz_arrays_materialized"] += 1
        need(masks.shape == (n, 6) and masks.dtype == np.dtype("bool")
             and sha(masks.tobytes()) == old_worlds[wi]["masks"]["native_bytes_sha256"],
             "mask identity differs")
        for law in LAWS:
            arr = rewards[law]
            need(arr.shape == (n, 6) and arr.dtype.str == "<f8" and bool(np.isfinite(arr).all())
                 and sha(arr.tobytes()) == old_worlds[wi]["graphs"][law]["terminal_rewards"]["native_bytes_sha256"]
                 and len(graph["graphs"][law]["normalized_point_graph"]) == n,
                 "terminal reward identity differs")
        local_counts = new_counts()
        for si, state in enumerate(graph["states"]):
            need(time.perf_counter() - started < 60, "fixed scan deadline exceeded")
            need(progress["states_started"] < 1004, "state budget exhausted")
            progress["states_started"] += 1
            mask = [bool(x) for x in masks[si]]
            actions = graph["action_map"][si]
            need(actions == [a for a, legal in enumerate(mask) if legal], "legal action map differs")
            exact = {law: {} for law in LAWS}
            comparisons = 0
            for law in LAWS:
                row = graph["graphs"][law]["normalized_point_graph"][si]
                need(len(row) == len(actions), "point graph action extent differs")
                for action in (0, 4, 5):
                    if not mask[action]:
                        continue
                    value = F(float(rewards[law][si, action]))
                    entry = row[actions.index(action)]
                    need(not entry["edges"] and F(entry["reward_lower"]) == F(entry["reward_upper"])
                         and F(entry["reward_lower"]) == value, "terminal point reward differs")
                    exact[law][action] = value
                    comparisons += 1
            labels = gaps = None
            if mask[4] and mask[5]:
                gaps = {law: exact[law][5] - exact[law][4] for law in LAWS}
                labels = {law: int(gaps[law] > 0) - int(gaps[law] < 0) for law in LAWS}
            opposite = labels is not None and labels[LAWS[0]] * labels[LAWS[1]] == -1
            continuation = any(mask[a] for a in (1, 2, 3))
            for current in (local_counts, total):
                current["states"] += 1
                current["legal_terminal_reward_equalities_checked"] += comparisons
                if labels is None:
                    current["excluded_submits_not_both_legal"] += 1
                else:
                    current["both_submits_legal"] += 1
                    current["label_pairs"][str(labels[LAWS[0]]) + "," + str(labels[LAWS[1]])] += 1
                    for law in LAWS:
                        current["strict_labels" if labels[law] else "zero_gap_ties"][law] += 1
                    if opposite:
                        current["opposite_strict_labels"] += 1
                        current["opposite_with_continuation_legal" if continuation else "opposite_without_continuation_legal"] += 1
            if opposite:
                context = dict(public=graph["public"], state=state, mask=mask)
                if first_conflict is None:
                    first_conflict = dict(global_state_index=global_index, world_index=wi, state_index=si,
                        labels=labels, preferred_submit={law: 5 if labels[law] == 1 else 4 for law in LAWS},
                        context_sha256=sha(canonical(context).encode()), continuation_legal=continuation)
                if not continuation:
                    audit["candidate_states"] += 1
                    action_pass = actions == [0, 4, 5]
                    audit["exact_three_action_sets"] += int(action_pass)
                    checks = {}
                    for law in LAWS:
                        stop = 0 in exact[law] and exact[law][0] == 0
                        antisym = exact[law][4] + exact[law][5] == 0
                        audit["zero_stop_checks"] += 1
                        audit["zero_stop_passes"] += int(stop)
                        audit["antisymmetry_checks"] += 1
                        audit["antisymmetry_passes"] += int(antisym)
                        checks[law] = dict(stop_exact_zero=stop, submits_exact_antisymmetry=antisym)
                    passed = action_pass and all(v for row in checks.values() for v in row.values())
                    private_record = dict(world_index=wi, state_index=si, global_state_index=global_index,
                        context=context, context_sha256=sha(canonical(context).encode()), labels=labels,
                        legal_actions=actions, contract_checks=checks, all_contracts_pass=passed,
                        exact_terminal_rewards={law: {str(a): str(v) for a, v in row.items()}
                                                for law, row in exact.items()},
                        terminal_reward_binary64_hex={law: {str(a): float(rewards[law][si, a]).hex()
                                                          for a in (0, 4, 5) if mask[a]} for law in LAWS})
                    private_records.append(private_record)
                    if passed:
                        audit["all_contract_states_passed"] += 1
                        certificate = certify_terminal_state(exact)
                        private_record["certificate"] = certificate
                        private_record["certificate_sha256"] = sha(canonical(certificate).encode())
                        for key in ("certificate_states", "randomized_regret_certificates",
                                    "deterministic_regret_certificates", "maximin_payoff_certificates"):
                            audit[key] += 1
            global_index += 1
            progress["states_scanned"] += 1
        check_counts(local_counts)
        by_world.append(dict(world_index=wi, counts=local_counts))
    check_counts(total)
    need(total == protocol["expected_replayed_total"] and by_world == protocol["expected_replayed_by_world"],
         "fixed WSP33 aggregate replay mismatch")
    need(first_conflict == prior_result["first_conflict"], "original first-conflict selection mismatch")
    need(global_index == 1004 and progress["states_scanned"] == 1004
         and progress["npz_arrays_materialized"] == 6, "fixed enumeration budget mismatch")
    need(audit["candidate_states"] == 28, "fixed terminal candidate count mismatch")
    audit["stored_terminal_reward_equalities"] = total["legal_terminal_reward_equalities_checked"]
    all_contracts = (audit["exact_three_action_sets"] == 28
        and audit["zero_stop_checks"] == audit["zero_stop_passes"] == 56
        and audit["antisymmetry_checks"] == audit["antisymmetry_passes"] == 56
        and audit["all_contract_states_passed"] == audit["certificate_states"] == 28)
    progress["stage"] = "complete"
    return dict(schema="wsp34-terminal-contract-results-v1",
        status="all_28_terminal_contracts_and_certificates_verified" if all_contracts else "terminal_contract_failure_observed",
        all_declared_contracts_verified=all_contracts,
        protocol_sha256=args.protocol_sha256,
        wsp33_protocol_sha256=protocol["wsp33_inputs"]["source/PROTOCOL_FROZEN.json"]["sha256"],
        wsp33_results_sha256=protocol["wsp33_inputs"]["run_v1/RESULTS.json"]["sha256"],
        snapshot_archive=protocol["snapshot_archive"], replayed_total=total, replayed_by_world=by_world,
        original_first_conflict_replayed=True, audit=audit,
        formulas=dict(randomized_minimax_regret="a*b/(a+b)", randomized_q_submit1="a/(a+b)",
            deterministic_three_action_minimax_regret="min(a,b,max(a,b)/2)",
            deterministic_two_submit_minimax_regret="min(a,b)",
            maximin_expected_terminal_payoff="0; attained by STOP or half-half submits"),
        proof_scope="all three legal terminal actions at each selected fixed state; two stored point laws; same law-blind action distribution",
        reward_semantics="exact rational values of saved binary64 expected rewards; not unrounded CTMC truth",
        global_ndu_claim=False, all_policy_regret_claim=False, unknown_law_claim=False,
        new_holdout=False, model_quality_gain_claim=False, parameter_edit=False,
        baseline_policy_improvement_claim=False, production_adoption=False,
        original_wsp33_results_changed=False, original_wsp28_wsp29_expected_hashes_changed=False)


def disjoint(left, right):
    return left != right and left not in right.parents and right not in left.parents


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot-archive", type=Path, required=True)
    parser.add_argument("--wsp33-root", type=Path, required=True)
    parser.add_argument("--protocol", type=Path, default=HERE / "PROTOCOL_FROZEN.json")
    parser.add_argument("--protocol-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--private-output", type=Path, required=True)
    args = parser.parse_args()
    args.wsp33_root = args.wsp33_root.resolve(strict=True)
    args.snapshot_archive = args.snapshot_archive.resolve(strict=True)
    args.output, args.private_output = args.output.resolve(), args.private_output.resolve()
    for target in (args.output, args.private_output):
        need(disjoint(target, HERE) and disjoint(target, args.wsp33_root), "output overlaps frozen source/input")
        need(target != args.snapshot_archive and target not in args.snapshot_archive.parents,
             "output overlaps snapshot input")
    need(disjoint(args.output, args.private_output), "public/private outputs overlap")
    os.umask(0o077)
    args.output.mkdir(parents=True, exist_ok=False, mode=0o700)
    args.private_output.mkdir(parents=True, exist_ok=False, mode=0o700)
    started = time.perf_counter()
    progress = dict(stage="source_validation", full_state_scans_started=0,
        states_started=0, states_scanned=0, npz_arrays_materialized=0,
        hidden_feature_arrays_materialized=0, model_forward_calls=0, checkpoint_loads=0,
        original_prepare_calls=0, optimizer_calls=0, native_calls=0, parameter_writes=0)
    private_records = []
    write(args.output / "RUN_STARTED.json", dict(schema="wsp34-single-attempt-start-v1",
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        protocol_sha256=args.protocol_sha256, retry_permitted=False,
        selection_rule="original world/state order; opposite strict labels and no action 1/2/3 legal; all 28, no subset"))
    def alarm(signum, frame):
        raise ValidationDeadline("fixed 60-second scientific deadline")
    previous_handler = signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, 60)
    try:
        protocol = json.loads(args.protocol.read_bytes())
        result = scan(args, protocol, progress, started, private_records)
    except BaseException as error:
        signal.setitimer(signal.ITIMER_REAL, 0)
        write(args.private_output / "PARTIAL_CERTIFICATES.json",
              dict(schema="wsp34-private-partial-records-v1", records=private_records, progress=progress,
                   private_state_and_reward_values=True))
        write(args.output / "FAILURE.json", dict(schema="wsp34-failure-v1",
            exception=type(error).__name__, message=str(error), progress=progress,
            wall_seconds=time.perf_counter() - started, retry_permitted=False))
        raise
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)
    private_path = args.private_output / "CERTIFICATES.json"
    write(private_path, dict(schema="wsp34-private-terminal-contract-certificates-v1",
        protocol_sha256=args.protocol_sha256, records=private_records,
        record_count=len(private_records), contains_private_states_rewards_and_probabilities=True))
    result.update(private_certificates=receipt(private_path.read_bytes()), progress=progress,
        wall_seconds=time.perf_counter() - started,
        runtime=dict(python=sys.version, numpy=np.__version__, cpu_affinity_count=len(os.sched_getaffinity(0))))
    write(args.output / "RESULTS.json", result)
    files = {p.name: receipt(p.read_bytes()) for p in sorted(args.output.iterdir()) if p.is_file()}
    write(args.output / "MANIFEST.json", dict(schema="wsp34-public-run-manifest-v1", files=files))
    write(args.output / "COMPLETE.json", dict(status=result["status"],
        all_declared_contracts_verified=result["all_declared_contracts_verified"],
        results_sha256=sha((args.output / "RESULTS.json").read_bytes()),
        manifest_sha256=sha((args.output / "MANIFEST.json").read_bytes())))
    print(json.dumps(dict(status=result["status"], audit=result["audit"],
                          progress=progress), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
