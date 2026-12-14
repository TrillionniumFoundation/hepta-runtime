"""One read-only exact cross-law label scan of the bound WSP30 snapshot.

No hidden features, checkpoint, model code, solver or native runtime are loaded.
The proof concerns a shared law-blind terminal-direction function only.
"""
from pathlib import Path
from fractions import Fraction as F
import argparse
import datetime
import gzip
import hashlib
import io
import json
import math
import os
import sys
import time
import zipfile
import numpy as np

HERE = Path(__file__).resolve().parent
LAWS = ("learned", "independent")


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


def bind(args, protocol):
    if sha(args.protocol.read_bytes()) != args.protocol_sha256:
        raise ValueError("protocol identity differs from launcher seal")
    for name, expected in protocol["source_sha256"].items():
        if sha((HERE / name).read_bytes()) != expected:
            raise ValueError("source identity differs: " + name)
    if list(sys.version_info[:2]) != protocol["python_major_minor"]:
        raise ValueError("Python major/minor differs")
    if np.__version__ != protocol["numpy"]:
        raise ValueError("NumPy version differs")
    if len(os.sched_getaffinity(0)) != 1:
        raise ValueError("exactly one CPU affinity required")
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


def scan(args, protocol, progress, start):
    selected, old_worlds = bind(args, protocol)
    progress["stage"] = "scan"
    total = new_counts()
    by_world = []
    first = None
    global_index = 0
    for wi, expected in enumerate(protocol["worlds"]):
        graph_data = gzip.decompress(selected[f"private/GRAPH_{wi}.json.gz"])
        if len(graph_data) > protocol["max_graph_json_bytes"]:
            raise ValueError("graph JSON resource bound")
        graph = json.loads(graph_data)
        n = expected["states"]
        if (graph["schema"] != "wsp30-private-world-graph-observations-v1"
                or graph["world_id"] != expected["world_id"]
                or graph["public"]["id"] != expected["world_id"]
                or len(graph["states"]) != n or len(graph["action_map"]) != n
                or set(graph["graphs"]) != set(LAWS)
                or sha(canonical([canonical(s) for s in graph["states"]]).encode()) != expected["state_order_sha256"]
                or sha(canonical(graph["action_map"]).encode()) != expected["action_map_sha256"]):
            raise ValueError("world graph or state identity differs")
        with np.load(io.BytesIO(selected[f"private/WORLD_{wi}.npz"]), allow_pickle=False) as archive:
            # NPZ is lazy. Do not access H, scores, posterior or action arrays.
            masks = archive["masks"]
            rewards = {law: archive[law + "__terminal_rewards"] for law in LAWS}
            progress["npz_arrays_materialized"] += 3
        if (masks.shape != (n, 6) or masks.dtype != np.dtype("bool")
                or sha(masks.tobytes()) != old_worlds[wi]["masks"]["native_bytes_sha256"]):
            raise ValueError("mask schema or identity differs")
        for law in LAWS:
            arr = rewards[law]
            if (arr.shape != (n, 6) or arr.dtype.str != "<f8" or not np.isfinite(arr).all()
                    or sha(arr.tobytes()) != old_worlds[wi]["graphs"][law]["terminal_rewards"]["native_bytes_sha256"]
                    or len(graph["graphs"][law]["normalized_point_graph"]) != n):
                raise ValueError("terminal reward schema or identity differs")
        counts = new_counts()
        for si, state in enumerate(graph["states"]):
            if time.perf_counter() - start > protocol["budget"]["wall_seconds"]:
                raise TimeoutError("single scan time budget exceeded")
            mask = [bool(x) for x in masks[si]]
            actions = graph["action_map"][si]
            if actions != [a for a, legal in enumerate(mask) if legal]:
                raise ValueError("same-state legal action map differs")
            exact = {law: {} for law in LAWS}
            comparisons = 0
            for law in LAWS:
                local_row = graph["graphs"][law]["normalized_point_graph"][si]
                if len(local_row) != len(actions):
                    raise ValueError("local action extent differs")
                for action in (0, 4, 5):
                    if not mask[action]:
                        continue
                    value = F(float(rewards[law][si, action]))
                    entry = local_row[actions.index(action)]
                    if (entry["edges"] or F(entry["reward_lower"]) != F(entry["reward_upper"])
                            or F(entry["reward_lower"]) != value):
                        raise ValueError("stored binary64 terminal reward differs from point graph")
                    exact[law][action] = value
                    comparisons += 1
            labels = gaps = None
            if mask[4] and mask[5]:
                gaps = {law: exact[law][5] - exact[law][4] for law in LAWS}
                labels = {law: int(gaps[law] > 0) - int(gaps[law] < 0) for law in LAWS}
            opposite = labels is not None and labels[LAWS[0]] * labels[LAWS[1]] == -1
            continuation = any(mask[a] for a in (1, 2, 3))
            for current in (counts, total):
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
            if opposite and first is None:
                context = dict(public=graph["public"], state=state, mask=mask)
                public = dict(global_state_index=global_index, world_index=wi, state_index=si,
                    labels=labels, preferred_submit={law: 5 if labels[law] == 1 else 4 for law in LAWS},
                    context_sha256=sha(canonical(context).encode()), continuation_legal=continuation)
                first = dict(public=public, context=context,
                    exact_submit_rewards={law: {str(a): str(exact[law][a]) for a in (4, 5)} for law in LAWS},
                    submit_reward_binary64_hex={law: {str(a): float(rewards[law][si, a]).hex() for a in (4, 5)} for law in LAWS},
                    exact_submit_gaps={law: str(gaps[law]) for law in LAWS})
            global_index += 1
            progress["states_scanned"] = global_index
        check_counts(counts)
        by_world.append(dict(world_index=wi, counts=counts))
    check_counts(total)
    if global_index != protocol["total_states"]:
        raise ValueError("full fixed state population not scanned")
    if receipt(args.snapshot_archive.read_bytes()) != protocol["snapshot_archive"]:
        raise ValueError("source archive changed during read-only scan")
    if first is not None:
        # These coefficients prove cancellation for every common finite feature
        # vector. No sampled hidden-coordinate equality is asserted or needed.
        signs = [first["public"]["labels"][law] for law in LAWS]
        if sum((F(1, 2) * sign for sign in signs), F(0)) != 0:
            raise AssertionError("symbolic two-row stationarity failed")
        witness = dict(schema="wsp33-private-first-cross-law-witness-v1", **first)
        write(args.private_output / "FIRST_CONFLICT.json", witness)
        private_receipt = receipt((args.private_output / "FIRST_CONFLICT.json").read_bytes())
        certificate = dict(available=True, conditional_on_shared_law_blind_input=True,
            lambda_exact=["1/2", "1/2"], sum_lambda_exact="1",
            shared_feature_coefficient_exact="0", normalized_upper_exact="0",
            normalized_lower_exact="0", normalized_optimum_exact="0",
            lower_witness="beta=0, t=0", constraints="signed shared feature rows >= t",
            normalization="each beta coordinate and t lie in [-1,1]",
            feature_dimension="any common finite dimension; WSP29 uses augmented hidden48 width49",
            includes_unbounded_beta_no_strict_separator=True)
    else:
        private_receipt = None
        certificate = dict(available=False, reason="no opposite strict cross-law labels observed",
            absence_does_not_prove_affine_separability=True)
    progress["stage"] = "scan_complete"
    return dict(schema="wsp33-cross-law-terminal-obstruction-results-v1",
        status="cross_law_strict_label_obstruction_certified" if first else "no_cross_law_conflict_observed",
        protocol_sha256=args.protocol_sha256, snapshot_archive=protocol["snapshot_archive"],
        input_members=protocol["members"], fixed_selection_rule=protocol["selection_rule"],
        total=total, by_world=by_world, first_conflict=None if first is None else first["public"],
        certificate=certificate, private_first_witness=private_receipt,
        proof_scope="stored point-law expected terminal-submit direction under the same law-blind input",
        reward_semantics="exact rational values of saved binary64 expectations; not unrounded CTMC truth",
        original_wsp29_execution_passed=False, original_expected_hashes_changed=False,
        same_law_feature_alias_diagnosed=False, single_law_belief_impossibility_claim=False,
        common_ndu_compromise_impossibility_claim=False, full_policy_optimal_action_claim=False,
        unknown_law_coverage=False, new_holdout=False, parameter_edit=False,
        model_quality_or_profit_gain_claim=False, production_adoption=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot-archive", type=Path, required=True)
    parser.add_argument("--protocol", type=Path, default=HERE / "PROTOCOL_FROZEN.json")
    parser.add_argument("--protocol-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--private-output", type=Path, required=True)
    args = parser.parse_args()
    protocol = json.loads(args.protocol.read_text())
    if protocol["schema"] != "wsp33-frozen-cross-law-terminal-obstruction-v1":
        raise ValueError("wrong protocol schema")
    args.output = args.output.resolve()
    args.private_output = args.private_output.resolve()
    for left, right in ((args.output, args.private_output), (HERE, args.private_output)):
        if left == right or left in right.parents or right in left.parents:
            raise ValueError("source/public/private output directories must be disjoint")
    os.umask(0o077)
    args.output.mkdir(parents=True, exist_ok=False, mode=0o700)
    args.private_output.mkdir(parents=True, exist_ok=False, mode=0o700)
    progress = dict(stage="source_validation", states_scanned=0, npz_arrays_materialized=0,
        hidden_feature_arrays_materialized=0, original_prepare_calls=0, checkpoint_loads=0,
        model_forward_calls=0, lp_calls=0, qp_calls=0, native_calls=0, parameter_writes=0)
    started = time.perf_counter()
    write(args.output / "RUN_STARTED.json", dict(protocol_sha256=args.protocol_sha256,
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(), retry_permitted=False,
        budget=protocol["budget"], input_labels_not_yet_scanned=True))
    try:
        result = scan(args, protocol, progress, started)
    except Exception as error:
        write(args.output / "FAILURE.json", dict(exception=type(error).__name__,
            message=str(error), progress=progress, wall_seconds=time.perf_counter() - started))
        raise
    result.update(progress=progress, wall_seconds=time.perf_counter() - started,
        runtime=dict(python=sys.version, numpy=np.__version__, cpu_affinity_count=len(os.sched_getaffinity(0))))
    write(args.output / "RESULTS.json", result)
    files = {p.name: receipt(p.read_bytes()) for p in sorted(args.output.iterdir()) if p.is_file()}
    write(args.output / "MANIFEST.json", dict(schema="wsp33-public-run-manifest-v1", files=files))
    write(args.output / "COMPLETE.json", dict(status="complete",
        results_sha256=sha((args.output / "RESULTS.json").read_bytes()),
        manifest_sha256=sha((args.output / "MANIFEST.json").read_bytes())))
    print(json.dumps(dict(status=result["status"], states=progress["states_scanned"],
        opposite_strict_labels=result["total"]["opposite_strict_labels"], progress=progress)))


if __name__ == "__main__":
    main()
