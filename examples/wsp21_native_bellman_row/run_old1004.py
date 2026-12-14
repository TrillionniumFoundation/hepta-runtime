"""Link native single-row bounds to the already-exposed old1004 guard inputs.

Reconstruct only the two source-bound old worlds, verify their exact graph and
policy identities, and read the existing Fraction guard certificates. Baseline
envelopes remain host-owned and are checked by their Bellman recurrences. No
new schedule, candidate, training, full-policy value experiment or live I/O.
"""
from __future__ import annotations

import argparse
from fractions import Fraction as F
import gzip
import importlib
import json
import os
from pathlib import Path
import struct
import sys
import time
import traceback

for _name in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[_name] = "1"

from api import Branch, NativeBellmanRow, Row, decode_valid_packet, encode_row, sha
import contract as c
from reference import rounded_native_reference, row_bounds

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[1]


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def save_new(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")


def prepared_world(follow, ctx, public, baseline, direct, old):
    """Read-only reconstruction of precisely run_followup's old interval inputs."""
    import numpy as np
    audit = follow.audit
    policy = ctx.NumpyPolicy(baseline)
    state_map = audit.p.enumerate_states(ctx, public, True, 25000)
    old_keys = list(state_map)
    pairs = sorted(state_map.items(), key=lambda item: item[1]["tick"])
    keys, states = [x[0] for x in pairs], [x[1] for x in pairs]
    indices = {key: i for i, key in enumerate(keys)}
    if sha(canonical(keys)) != old["topological_state_order_sha256"]:
        raise ValueError("old state order differs")
    masks = np.asarray([ctx.legal(public, state) for state in states])
    feature_policy = audit.p.WorldPolicy(ctx, public, policy, None)
    features = [feature_policy.feature(state)[0] for state in states]
    raw = audit.law_graph(ctx, public, states, indices,
        ctx.Oracle(public, audit.p.OwnTableLaw(policy, ctx), policy.confusion))
    own, action_map, _normalization = follow.normalize_point_graph(raw, masks)
    if sha(canonical(action_map)) != old["action_map_sha256"]:
        raise ValueError("old legal-action mapping differs")
    declaration = json.loads((follow.HERE / "PROTOCOL_FROZEN.json").read_bytes())
    fixed = follow.fixed_interval(own, action_map,
        F(declaration["fixed_interval"]["probability_radius"]),
        F(declaration["fixed_interval"]["terminal_reward_radius"]))
    actions = {}
    for name, model in (("A", baseline), ("direct_ridge/learned_head", direct)):
        scores = np.asarray([ctx.predicted(ctx.head(model), feature)[0] for feature in features])
        actions[name] = np.argmax(np.where(masks, scores, -np.inf), axis=1).astype(np.int64)
    _, actions["own_law_exact_DP"] = audit.optimal_values(list(range(len(states))), masks, raw)
    split = public["id"].rsplit("/", 2)[1]
    first = json.loads((follow.FIRST / "worlds" / (split + "_0.json")).read_bytes())
    for name in actions:
        source_name = "A/learned_head" if name == "A" else name
        original_order = np.asarray(actions[name], dtype=np.int64)[[indices[key] for key in old_keys]]
        if sha(original_order.tobytes()) != first["results"]["learned"]["arms"][source_name]["selected_actions_sha256"]:
            raise ValueError("existing proposal or baseline action identity differs: " + name)
    local = {name: [action_map[state].index(int(action)) for state, action in enumerate(row)]
             for name, row in actions.items()}
    independent_raw = audit.law_graph(ctx, public, states, indices,
        ctx.Oracle(public, ctx.law, policy.confusion))
    independent, other_map, _other_normalization = follow.normalize_point_graph(independent_raw, masks)
    if other_map != action_map:
        raise ValueError("old laws disagree on the legal-action mapping")
    intervals = dict(fixed_learned_interval=fixed, oracle_envelope=follow.oracle_envelope(own, independent))
    for name, graph in intervals.items():
        if follow.graph_digest(graph) != old["results"][name]["interval_graph_sha256"]:
            raise ValueError("old exact interval graph identity differs: " + name)
    return dict(states=states, action_map=action_map, local=local, intervals=intervals, split=split)


def source_row(action, lower, upper, baseline_upper, margin, changed):
    return Row(action.reward_lower, action.reward_upper, tuple(
        Branch(edge.lower, edge.upper, lower[edge.child], upper[edge.child], edge.fee, edge.fee)
        for edge in action.edges), baseline_upper, margin, changed)


def evaluate_old_world(follow, prepared, old, native, protocol, packet_stream, output_stream):
    import numpy as np
    groups = []
    for interval_name in protocol["old_data"]["intervals"]:
        graph = prepared["intervals"][interval_name]
        for proposal in protocol["old_data"]["proposals"]:
            baseline, proposed = prepared["local"]["A"], prepared["local"][proposal]
            follow.gate.validate(graph, baseline, proposed)
            name = prepared["split"] + "_" + interval_name + "_" + proposal.replace("/", "_") + ".json.gz"
            raw = (follow.HERE / "certificates" / name).read_bytes()
            saved_arm = old["results"][interval_name]["arms"][proposal]
            if sha(raw) != saved_arm["certificate_sha256"]:
                raise ValueError("old guard certificate changed")
            certificate = json.loads(gzip.decompress(raw))
            checks = certificate["checks"]
            if len(checks) != len(graph) or [x["state"] for x in checks] != list(range(len(graph))):
                raise ValueError("old certificate state coverage differs")
            lower = [F(x["baseline_value_lower"]) for x in checks]
            upper = [F(x["baseline_value_upper"]) for x in checks]
            margin = F(protocol["old_data"]["margin"])
            chosen, additional, original_changes = [], [], 0
            maximum_lower = maximum_upper = maximum_advantage_loss = F(0)
            maximum_outcomes = 0
            inputs, outputs = [], []
            for state, (old_action, new_action, check) in enumerate(zip(baseline, proposed, checks, strict=True)):
                # Checking each acyclic baseline equation verifies the cached
                # host envelope without substituting a new baseline or policy.
                baseline_row = source_row(graph[state][old_action], lower, upper, upper[state], margin, False)
                if row_bounds(baseline_row) != (lower[state], upper[state]):
                    raise AssertionError("cached baseline Fraction recurrence differs")
                source = source_row(graph[state][new_action], lower, upper, upper[state], margin, old_action != new_action)
                source_lower, source_upper = row_bounds(source)
                if (source_lower, source_upper) != (F(check["candidate_q_lower"]), F(check["candidate_q_upper"])):
                    raise AssertionError("source-bound candidate row differs from original guard input")
                original_accept = source.proposal_changed and source_lower-upper[state] >= margin
                if original_accept != check["changed"]:
                    raise AssertionError("original exact gate decision differs")
                if certificate["policy"][state] != (new_action if original_accept else old_action):
                    raise AssertionError("original selected policy mapping differs")
                packet = encode_row(source)
                actual = native.apply(packet)
                if actual != rounded_native_reference(decode_valid_packet(packet)):
                    raise AssertionError("actual old row disagrees with the independent Fraction reference")
                n = len(source.branches)
                allowed_loss = F(1, c.VALUE_SCALE) if n == 0 else F(4, c.VALUE_SCALE)+F(48*n, c.PROBABILITY_SCALE)
                lower_loss, upper_loss = source_lower-actual["lower"], actual["upper"]-source_upper
                if not F(0) <= lower_loss <= allowed_loss or not F(0) <= upper_loss <= allowed_loss:
                    raise AssertionError("old row violates the proven enclosure or error bound")
                if actual["accepted"] and not original_accept:
                    raise AssertionError("native gate introduced a false acceptance")
                selected = new_action if actual["accepted"] else old_action
                chosen.append(selected)
                original_changes += int(original_accept)
                if original_accept and not actual["accepted"]:
                    additional.append(state)
                maximum_lower = max(maximum_lower, lower_loss)
                maximum_upper = max(maximum_upper, upper_loss)
                maximum_advantage_loss = max(maximum_advantage_loss, source_lower-upper[state]-actual["advantage_lower"])
                maximum_outcomes = max(maximum_outcomes, n)
                packet_stream.write(struct.pack("<I", len(packet)))
                packet_stream.write(packet)
                result_words = [int(actual["lower"]*c.VALUE_SCALE)+c.OUTPUT_BIAS,
                    int(actual["upper"]*c.VALUE_SCALE)+c.OUTPUT_BIAS,
                    actual["shifted_numerator_lower"], actual["shifted_numerator_upper"],
                    int(actual["advantage_lower"]*c.VALUE_SCALE)+c.ADVANTAGE_BIAS, int(actual["accepted"])]
                result_bytes = struct.pack("<6Q", *result_words)
                output_stream.write(result_bytes)
                inputs.append(sha(packet)); outputs.append(sha(result_bytes))
            selected_original = follow.original_policy(chosen, prepared["action_map"])
            selected_sha = sha(np.asarray(selected_original, dtype=np.int64).tobytes())
            if original_changes != saved_arm["accepted_action_changes"]:
                raise AssertionError("old accepted-action count differs")
            equal = chosen == certificate["policy"]
            if (selected_sha == saved_arm["selected_actions_sha256"]) != equal:
                raise AssertionError("selected action hash and exact comparison disagree")
            groups.append(dict(interval=interval_name, proposal=proposal, rows=len(graph),
                certificate_sha256=sha(raw), interval_graph_sha256=follow.graph_digest(graph),
                source_proposed_changes=sum(a!=b for a,b in zip(baseline,proposed,strict=True)),
                original_guard_accepted_changes=original_changes,
                native_guard_accepted_changes=original_changes-len(additional),
                additional_conservative_rejections=len(additional),
                additional_rejection_state_indices=additional, false_acceptances=0,
                selected_actions_identical_to_original_guard=equal,
                original_selected_actions_sha256=saved_arm["selected_actions_sha256"],
                native_selected_actions_sha256=selected_sha,
                input_packet_hash_sequence_sha256=sha(canonical(inputs)),
                output_hash_sequence_sha256=sha(canonical(outputs)),
                maximum_outcomes=maximum_outcomes,
                maximum_lower_widening_exact=str(maximum_lower),
                maximum_upper_widening_exact=str(maximum_upper),
                maximum_advantage_loss_exact=str(maximum_advantage_loss),
                cached_baseline_fraction_recurrence_verified=True,
                original_fraction_row_inputs_reproduced=True,
                native_quantized_fraction_reference_exact=True))
    return dict(world_id=old["world_id"], unique_states=len(prepared["states"]), groups=groups)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit-root",required=True,type=Path)
    parser.add_argument("--target",required=True,type=Path)
    parser.add_argument("--private-out",required=True,type=Path)
    parser.add_argument("--report",type=Path,default=HERE/"evidence/old1004_integration.json")
    args=parser.parse_args()
    private=args.private_out.resolve()
    if private.exists() or private.is_relative_to(REPOSITORY) or args.report.exists():
        raise ValueError("fresh private output outside the repository and a new public receipt are required")
    os.umask(0o077);private.mkdir(parents=True,exist_ok=False)
    protocol_bytes=(HERE/"PROTOCOL_FROZEN.json").read_bytes();protocol=json.loads(protocol_bytes)
    start_cpu,start_wall=time.process_time(),time.perf_counter()
    stage="identity_binding"
    try:
        for name,digest in protocol["source_sha256"].items():
            if sha((HERE/name).read_bytes())!=digest:raise ValueError("frozen source changed: "+name)
        if protocol["integer_contract"]!=c.HIA_CONSTANTS:
            raise ValueError("frozen integer domain changed")
        build_raw=(args.target/"build.json").read_bytes()
        if sha(build_raw)!=protocol["build_receipt_sha256"] or json.loads(build_raw)["build"]["artifact_sha256"]!=protocol["native_image_sha256"]:
            raise ValueError("target build differs from the frozen executable identity")
        root=args.audit_root.resolve(strict=True)
        for name,digest in protocol["old_data"]["files_sha256"].items():
            if sha((root/name).read_bytes())!=digest:raise ValueError("old source changed: "+name)
        save_new(private/"RUN_STARTED.json",dict(protocol_sha256=sha(protocol_bytes),no_new_schedule=True,
            source_sha256=protocol["source_sha256"],all_old_input_identities_bound=True))
        sys.path.insert(0,str(root/"robust_law_followup"));follow=importlib.import_module("run_followup")
        if Path(follow.__file__).resolve()!=root/"robust_law_followup/run_followup.py":
            raise ValueError("wrong old guard source import")
        baseline_raw=gzip.decompress((root/"fit53_historical/value_edit/inputs/fit_53_A.json.gz").read_bytes())
        direct_raw=gzip.decompress((root/"fresh_law_audit/private/direct_ridge_checkpoint.json.gz").read_bytes())
        if sha(baseline_raw)!=protocol["old_data"]["baseline_raw_sha256"] or sha(direct_raw)!=protocol["old_data"]["direct_checkpoint_sha256"]:
            raise ValueError("original checkpoint identity differs")
        baseline,direct=json.loads(baseline_raw),json.loads(direct_raw)
        ctx=follow.audit.p.load_context(follow.audit.SOURCE/"vendor/frozen_joint")
        old_results=json.loads((root/"robust_law_followup/RESULTS.json").read_bytes())
        exposed=json.loads((root/"fresh_law_audit/FRESH_SCHEDULES.json").read_bytes())
        by_id={item["public"]["id"]:item["public"] for item in exposed}
        if [w["world_id"] for w in old_results["worlds"]]!=protocol["old_data"]["world_ids"]:
            raise ValueError("old-world allowlist changed")
        native=NativeBellmanRow(args.target)
        rows=[]
        with (private/"row_inputs.bin").open("xb") as inputs,(private/"row_outputs.bin").open("xb") as outputs:
            for old in old_results["worlds"]:
                stage="old_world_"+old["world_id"].rsplit("/",2)[1]
                prepared=prepared_world(follow,ctx,by_id[old["world_id"]],baseline,direct,old)
                rows.append(evaluate_old_world(follow,prepared,old,native,protocol,inputs,outputs))
        if sum(row["unique_states"] for row in rows)!=1004:
            raise ValueError("old1004 unique state coverage differs")
        groups=[group for row in rows for group in row["groups"]]
        if len(groups)!=8 or sum(x["rows"] for x in groups)!=4016:
            raise ValueError("fixed old-world/interval/proposal coverage differs")
        for name,digest in protocol["old_data"]["files_sha256"].items():
            if sha((root/name).read_bytes())!=digest:raise ValueError("read-only old source changed during execution: "+name)
        result=dict(schema="wsp21-native-old1004-row-integration-v1",status="pass",
            scope="Single-row native bounds and gate on eight old exposed world/interval/proposal groups; no new efficacy experiment",
            protocol_sha256=sha(protocol_bytes),source_sha256=protocol["source_sha256"],
            build_receipt_sha256=sha((args.target/"build.json").read_bytes()),
            native_image_sha256=native.receipt["build"]["artifact_sha256"],worlds=rows,
            summary=dict(unique_old_states=1004,worlds=2,groups=8,native_row_calls=4016,
                fraction_reference_mismatches=0,enclosure_violations=0,false_acceptances=0,
                original_accepted_changes=sum(x["original_guard_accepted_changes"] for x in groups),
                native_accepted_changes=sum(x["native_guard_accepted_changes"] for x in groups),
                additional_conservative_rejections=sum(x["additional_conservative_rejections"] for x in groups),
                all_selected_policies_identical=all(x["selected_actions_identical_to_original_guard"] for x in groups),
                maximum_outcomes=max(x["maximum_outcomes"] for x in groups)),
            private_inputs_sha256=sha((private/"row_inputs.bin").read_bytes()),
            private_outputs_sha256=sha((private/"row_outputs.bin").read_bytes()),
            source_files_unchanged=True,total_cpu_seconds=time.process_time()-start_cpu,
            total_wall_seconds=time.perf_counter()-start_wall,
            claims=dict(native_single_row_bellman_and_gate=True,host_baseline_envelopes=True,
                host_graph_and_action_validation=True,full_dag_native=False,
                actual_unknown_law_containment=False,new_holdout=False,new_weight_edit=False,
                model_quality_improvement=False,global_ndu_optimizer=False,production_adoption=False))
        save_new(args.report,result)
        print(json.dumps(dict(status="pass",**result["summary"]),sort_keys=True))
    except BaseException as error:
        save_new(private/"FAILURE.json",dict(status="failed_closed",stage=stage,
            error=type(error).__name__+": "+str(error),traceback=traceback.format_exc(),
            protocol_sha256=sha(protocol_bytes),no_new_schedule=True))
        raise


if __name__=="__main__":
    main()
