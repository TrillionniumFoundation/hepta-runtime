"""Two exposed fit53 schedules: conditional robust policy gate and containment.

No weight fitting. The truth-enclosing interval is an explicit oracle control.
"""
from pathlib import Path
from fractions import Fraction as F
import datetime
import gzip
import json
import sys
import time
import traceback
import numpy as np

HERE = Path(__file__).resolve().parent
FIRST = HERE.parent / "fresh_law_audit"
sys.path.insert(0, str(HERE / "vendor"))
import robust_policy_guard as gate
sys.path.insert(0, str(FIRST))
import run_audit as audit
from artifact_io import canonical, save, sha
from task_graph import backward_values


def graph_digest(graph):
    encoded = [[[str(a.reward_lower), str(a.reward_upper),
                 [[e.child, str(e.lower), str(e.upper), str(e.fee)] for e in a.edges]]
                for a in actions] for actions in graph]
    return sha(canonical(encoded).encode())


def normalize_point_graph(raw, masks):
    graph, original_actions = [], []
    row_error, adjustment, row_count = F(0), F(0), 0
    for state, mask in enumerate(masks):
        actions, ids = [], []
        for action, legal in enumerate(mask):
            if not legal:
                continue
            ids.append(action)
            if action in audit.TERMINAL:
                reward = F(float(raw["terminal_rewards"][state, action]))
                actions.append(gate.Action(reward, reward))
            else:
                outgoing = raw["edges"][state][action - 1]
                total = sum((F(probability) for probability, _, _ in outgoing), F(0))
                assert total > 0
                row_error = max(row_error, abs(total - 1))
                row_count += 1
                edges = []
                for probability, child, fee in outgoing:
                    exact = F(probability) / total
                    adjustment = max(adjustment, abs(exact - F(probability)))
                    edges.append(gate.Edge(child, exact, exact, F(fee)))
                assert sum(e.lower for e in edges) == 1
                actions.append(gate.Action(F(0), F(0), tuple(edges)))
        graph.append(tuple(actions))
        original_actions.append(ids)
    return graph, original_actions, dict(rows_normalized=row_count,
        original_row_sum_error_max=float(row_error), original_row_sum_error_exact=str(row_error),
        probability_adjustment_max=float(adjustment), probability_adjustment_exact=str(adjustment))


def fixed_interval(learned_graph, action_map, probability_radius, reward_radius):
    """Independent law is deliberately absent from this constructor."""
    result = []
    for state, actions in enumerate(learned_graph):
        row = []
        for local, a in enumerate(actions):
            if not a.edges:
                row.append(a if action_map[state][local] == 0 else gate.Action(
                    max(F(-1), a.reward_lower - reward_radius), min(F(1), a.reward_upper + reward_radius)))
            else:
                row.append(gate.Action(F(0), F(0), tuple(gate.Edge(
                    e.child, max(F(0), e.lower - probability_radius),
                    min(F(1), e.upper + probability_radius), e.fee) for e in a.edges)))
        result.append(tuple(row))
    return result


def oracle_envelope(own_graph, independent_graph):
    result = []
    for own_row, independent_row in zip(own_graph, independent_graph):
        row = []
        for own, independent in zip(own_row, independent_row):
            assert len(own.edges) == len(independent.edges)
            edges = []
            for left, right in zip(own.edges, independent.edges):
                assert left.child == right.child and left.fee == right.fee
                edges.append(gate.Edge(left.child, min(left.lower, right.lower),
                                       max(left.upper, right.upper), left.fee))
            row.append(gate.Action(min(own.reward_lower, independent.reward_lower),
                                   max(own.reward_upper, independent.reward_upper), tuple(edges)))
        result.append(tuple(row))
    return result


def containment(interval_graph, point_graph, action_map):
    reward_bad, probability_bad, fee_bad = 0, 0, 0
    worst, examples = F(0), []
    for state, (uncertain_row, point_row) in enumerate(zip(interval_graph, point_graph)):
        for local, (uncertain, point) in enumerate(zip(uncertain_row, point_row)):
            assert len(uncertain.edges) == len(point.edges)
            excess = max(F(0), uncertain.reward_lower - point.reward_lower,
                         point.reward_upper - uncertain.reward_upper)
            if excess:
                reward_bad += 1
                worst = max(worst, excess)
                if len(examples) < 8:
                    examples.append(dict(state=state, original_action=action_map[state][local],
                                         coordinate="reward", excess=float(excess)))
            for edge_index, (bound, actual) in enumerate(zip(uncertain.edges, point.edges)):
                assert bound.child == actual.child
                fee_bad += int(bound.fee != actual.fee)
                excess = max(F(0), bound.lower - actual.lower, actual.upper - bound.upper)
                if excess:
                    probability_bad += 1
                    worst = max(worst, excess)
                    if len(examples) < 8:
                        examples.append(dict(state=state, original_action=action_map[state][local],
                                             coordinate="probability", edge=edge_index, excess=float(excess)))
    return dict(contained=not (reward_bad or probability_bad or fee_bad),
                reward_coordinate_violations=reward_bad, probability_coordinate_violations=probability_bad,
                fee_mismatches=fee_bad, maximum_excess=float(worst), examples=examples)


def exact_values(graph, policy):
    lower, upper = gate.bounds(graph, policy)
    assert lower == upper
    return lower


def original_policy(policy, action_map):
    return np.asarray([action_map[state][local] for state, local in enumerate(policy)], dtype=np.int64)


def value_report(point, raw, policy, baseline, action_map):
    values, old_values = exact_values(point, policy), exact_values(point, baseline)
    delta = [x - y for x, y in zip(values, old_values)]
    order = list(range(len(point)))
    floating = backward_values(order, original_policy(policy, action_map), raw["terminal_rewards"], raw["edges"])
    floating_base = backward_values(order, original_policy(baseline, action_map), raw["terminal_rewards"], raw["edges"])
    return dict(root_utility=float(values[0]), root_delta=float(delta[0]),
                all_state_min_delta=float(min(delta)), all_state_negative_count=sum(x < 0 for x in delta),
                all_state_positive_count=sum(x > 0 for x in delta), all_state_zero_count=sum(x == 0 for x in delta),
                root_delta_exact=str(delta[0]), all_state_min_delta_exact=str(min(delta)),
                original_float_root_utility=float(floating[0]),
                original_float_root_delta=float(floating[0] - floating_base[0]),
                original_float_all_state_min_delta=float(np.min(floating - floating_base)),
                original_float_negative_count_at_1e_10=int(np.count_nonzero(floating - floating_base < -1e-10)),
                normalization_value_perturbation_max=float(max(abs(float(x) - y) for x, y in zip(values, floating))),
                exact_value_sha256=sha(canonical([str(x) for x in values]).encode()))


def run_world(ctx, public, models, direct_model, protocol):
    cpu, wall = time.process_time(), time.perf_counter()
    policy = ctx.NumpyPolicy(models["A"])
    state_map = audit.p.enumerate_states(ctx, public, True, 25000)
    old_keys = list(state_map)
    pairs = sorted(state_map.items(), key=lambda item: item[1]["tick"])
    keys, states = [x[0] for x in pairs], [x[1] for x in pairs]
    indices = {key: i for i, key in enumerate(keys)}
    assert keys[0] == canonical(ctx.initial(public))
    masks = np.asarray([ctx.legal(public, state) for state in states])
    world = audit.p.WorldPolicy(ctx, public, policy, None)
    H = np.asarray([world.feature(state)[0] for state in states])
    raw_own = audit.law_graph(ctx, public, states, indices,
        ctx.Oracle(public, audit.p.OwnTableLaw(policy, ctx), policy.confusion))
    own, action_map, norm_own = normalize_point_graph(raw_own, masks)
    fixed = fixed_interval(own, action_map, F(protocol["fixed_interval"]["probability_radius"]),
                           F(protocol["fixed_interval"]["terminal_reward_radius"]))
    fixed_before_truth = graph_digest(fixed)
    actions = {}
    for name, model in (("A", models["A"]), ("direct_ridge/learned_head", direct_model)):
        scores = np.asarray([ctx.predicted(ctx.head(model), h)[0] for h in H])
        actions[name] = np.argmax(np.where(masks, scores, -np.inf), axis=1)
    _, actions["own_law_exact_DP"] = audit.optimal_values(list(range(len(states))), masks, raw_own)
    split = public["id"].rsplit("/", 2)[1]
    first_world = json.loads((FIRST / "worlds" / (split + "_0.json")).read_text())
    for name in ("direct_ridge/learned_head", "own_law_exact_DP"):
        old_order = actions[name][[indices[key] for key in old_keys]]
        assert sha(old_order.tobytes()) == first_world["results"]["learned"]["arms"][name]["selected_actions_sha256"]
    local = {name: [action_map[state].index(int(action)) for state, action in enumerate(row)]
             for name, row in actions.items()}
    raw_independent = audit.law_graph(ctx, public, states, indices,
        ctx.Oracle(public, ctx.law, policy.confusion))
    independent, independent_map, norm_independent = normalize_point_graph(raw_independent, masks)
    assert independent_map == action_map and graph_digest(fixed) == fixed_before_truth
    intervals = {"fixed_learned_interval": fixed, "oracle_envelope": oracle_envelope(own, independent)}
    points = {"learned": own, "independent": independent}
    raw = {"learned": raw_own, "independent": raw_independent}
    results = {}
    for interval_name, interval in intervals.items():
        coverage = {law: containment(interval, point, action_map) for law, point in points.items()}
        if interval_name == "oracle_envelope":
            assert all(x["contained"] for x in coverage.values())
        arm_reports = {}
        for name in protocol["proposals"]:
            guard_cpu, guard_wall = time.process_time(), time.perf_counter()
            certificate = gate.guard(interval, local["A"], local[name], margin=F(protocol["acceptance"]["margin"]))
            guard_cost = dict(cpu_seconds=time.process_time() - guard_cpu, wall_seconds=time.perf_counter() - guard_wall)
            selected = certificate["policy"]
            for state, check in enumerate(certificate["checks"]):
                if check["changed"]:
                    assert F(check["sufficient_advantage_lower"]) >= 0 and selected[state] == local[name][state]
                else:
                    assert selected[state] == local["A"][state]
            evaluations = {}
            for law, point in points.items():
                proposed = value_report(point, raw[law], local[name], local["A"], action_map)
                guarded = value_report(point, raw[law], selected, local["A"], action_map)
                if coverage[law]["contained"]:
                    assert guarded["all_state_negative_count"] == 0, "conditional theorem failed"
                evaluations[law] = dict(proposal=proposed, guarded=guarded,
                                        conditional_certificate_applies=coverage[law]["contained"])
            changed = [state for state, (before, after) in enumerate(zip(local["A"], selected)) if before != after]
            selected_original = original_policy(selected, action_map)
            cert_sha = save(HERE / "certificates" / (split + "_" + interval_name + "_" + name.replace("/", "_") + ".json.gz"), certificate)
            arm_reports[name] = dict(proposed_action_changes=sum(a != b for a, b in zip(local["A"], local[name])),
                accepted_action_changes=len(changed),
                accepted_by_original_action={str(a): int(sum(selected_original[s] == a for s in changed)) for a in range(6)},
                selected_actions_sha256=sha(selected_original.tobytes()), certificate_sha256=cert_sha,
                evaluations=evaluations, guard_cost=guard_cost,
                interpretation="A state-policy table only; no neural weights compiled or deployed.")
        results[interval_name] = dict(interval_graph_sha256=graph_digest(interval), containment=coverage, arms=arm_reports)
    return dict(world_id=public["id"], full_states=len(states),
                original_state_order_sha256=sha(canonical(old_keys).encode()),
                topological_state_order_sha256=sha(canonical(keys).encode()), action_map_sha256=sha(canonical(action_map).encode()),
                normalization=dict(learned=norm_own, independent=norm_independent),
                proposals_exactly_reproduce_first_study_action_hashes=True,
                fixed_interval_constructed_before_independent_graph=True,
                results=results, cpu_seconds=time.process_time() - cpu, wall_seconds=time.perf_counter() - wall)


def main():
    cpu, wall = time.process_time(), time.perf_counter()
    data = (HERE / "PROTOCOL_FROZEN.json").read_bytes()
    protocol = json.loads(data)
    assert sha((HERE / "vendor/robust_policy_guard.py").read_bytes()) == protocol["guard_source_sha256"]
    assert sha((FIRST / "PROTOCOL_FROZEN.json").read_bytes()) == protocol["first_protocol_sha256"]
    assert sha((FIRST / "FRESH_SCHEDULES.json").read_bytes()) == protocol["schedules_sha256"]
    save(HERE / "RUN_STARTED.json", dict(protocol_sha256=sha(data), run_source_sha256=sha(Path(__file__).read_bytes()),
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat()))
    models = audit.load_bound_inputs(json.loads((FIRST / "PROTOCOL_FROZEN.json").read_text()))
    direct_bytes = gzip.decompress((FIRST / "private/direct_ridge_checkpoint.json.gz").read_bytes())
    assert sha(direct_bytes) == protocol["direct_checkpoint_sha256"]
    ctx = audit.p.load_context(audit.SOURCE / "vendor/frozen_joint")
    schedules = json.loads((FIRST / "FRESH_SCHEDULES.json").read_text())
    selected = {row["public"]["id"]: row["public"] for row in schedules}
    rows = []
    for world_id in protocol["worlds"]:
        row = run_world(ctx, selected[world_id], models, json.loads(direct_bytes), protocol)
        rows.append(row)
        print(json.dumps(dict(world_id=world_id, states=row["full_states"], cpu_seconds=row["cpu_seconds"])), flush=True)
    summary = dict(protocol_sha256=sha(data), guard_source_sha256=protocol["guard_source_sha256"],
                   total_cpu_seconds=time.process_time() - cpu, total_wall_seconds=time.perf_counter() - wall,
                   status="completed_without_protocol_changes", worlds=rows, scope=protocol["scope"])
    save(HERE / "RESULTS.json", summary)
    print(json.dumps(dict(status=summary["status"], cpu_seconds=summary["total_cpu_seconds"],
                          wall_seconds=summary["total_wall_seconds"])), flush=True)


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        with (HERE / "FAILURE.txt").open("x") as stream:
            stream.write(traceback.format_exc())
        raise
