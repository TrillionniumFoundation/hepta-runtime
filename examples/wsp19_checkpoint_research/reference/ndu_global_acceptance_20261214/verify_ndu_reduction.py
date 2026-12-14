#!/usr/bin/env python3
"""Exact synthetic distinctions, not Hepta model or Rust execution."""
import argparse
from fractions import Fraction as F
import hashlib
import json
import os
from pathlib import Path
import resource
import sys
import time

CASE_IDS = ["nonlinear_terminal_utility", "two_event_clipped_recursion"]


def encoded(x):
    if isinstance(x, F):
        return f"{x.numerator}/{x.denominator}"
    if isinstance(x, dict):
        return {k: encoded(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [encoded(v) for v in x]
    return x


def write_new(path, value):
    with path.open("x", encoding="utf-8") as f:
        json.dump(encoded(value), f, ensure_ascii=False, sort_keys=True, indent=2)
        f.write("\n")


def terminal_example():
    def utility(w):
        return w - w*w/8

    parent = [(F(1), F(1, 2))]
    candidate = [(F(1, 2), F(-1)), (F(1, 2), F(3))]
    money = [sum((p*w for p, w in rows), F(0)) for rows in (parent, candidate)]
    value = [sum((p*utility(w) for p, w in rows), F(0)) for rows in (parent, candidate)]
    assert money == [F(1, 2), F(1)]
    assert value == [F(15, 32), F(3, 8)]
    assert money[1] > money[0] and value[1] < value[0]
    # g'=1-w/4 >= 1/4 on [-1,3]; g''=-1/4.
    return dict(case_id=CASE_IDS[0], status="PASS",
                fixed_utility="g(w)=w-w*w/8 on [-1,3]",
                derivative_lower_bound=F(1, 4), second_derivative=F(-1, 4),
                parent_distribution=parent, candidate_distribution=candidate,
                expected_money=money, expected_utility=value,
                money_change=money[1]-money[0], utility_change=value[1]-value[0],
                decision_count=1, maximum_terminal_outcomes=2)


def clipped_example():
    lo, hi, terminal, discount = F(-1), F(1), F(1), F(1)
    instants = [[F(1), F(-1)], [F(-3, 4), F(1)]]
    paths, counts = [], []
    for rewards in instants:
        values, count = [terminal], 0
        for instant in reversed(rewards):
            assert lo <= instant <= hi
            raw = instant + discount*values[0]
            projected = min(hi, max(lo, raw))
            count += int(raw != projected)
            values.insert(0, projected)
        paths.append(values)
        counts.append(count)
        assert all((x*2**32).denominator == 1
                   for x in rewards + values + [lo, hi, discount])
    additive = [terminal+sum(rewards, F(0)) for rewards in instants]
    assert additive == [F(1), F(5, 4)]
    assert paths == [[F(1), F(0), F(1)], [F(1, 4), F(1), F(1)]]
    assert counts == [0, 1]
    assert additive[1] > additive[0] and paths[1][0] < paths[0][0]
    return dict(case_id=CASE_IDS[1], status="PASS", bounds=[lo, hi],
                terminal=terminal, discount=discount, instants=instants,
                values_U0_U1_U2=paths, projection_counts=counts,
                additive_totals=additive,
                additive_change=additive[1]-additive[0],
                recursive_change=paths[1][0]-paths[0][0],
                q32_rounding_is_identity_for_all_products=True,
                minimum_events_for_strict_reversal_with_discount_one=2,
                minimality_basis="At one event clip(instant+terminal) is monotone in that same sum.")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--protocol", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    source_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    protocol_bytes = args.protocol.read_bytes()
    protocol = json.loads(protocol_bytes)
    protocol_sha = hashlib.sha256(protocol_bytes).hexdigest()
    assert protocol["verifier_sha256"] == source_sha
    assert protocol["case_ids"] == CASE_IDS
    assert protocol["model_calls"] == protocol["solver_calls"] == 0
    args.output_dir.mkdir(exist_ok=False)
    started = time.perf_counter()
    write_new(args.output_dir/"ATTEMPT.json", dict(
        schema="wsp-ndu-reduction-exact-attempt-v1",
        source_sha256=source_sha, protocol_sha256=protocol_sha,
        exclusive_attempt_directory=True, status="STARTED"))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    resource.setrlimit(resource.RLIMIT_CPU, (3, 3))
    resource.setrlimit(resource.RLIMIT_AS, (128*1024*1024, 128*1024*1024))
    results = [terminal_example(), clipped_example()]
    wall = time.perf_counter()-started
    assert wall < 10
    result = dict(schema="wsp-ndu-reduction-exact-result-v1", status="PASS",
                  source_sha256=source_sha, protocol_sha256=protocol_sha,
                  cases=results, synthetic_case_count=2,
                  elapsed_seconds_before_serialization=wall,
                  python_version=sys.version, cpu_affinity=sorted(os.sched_getaffinity(0)),
                  counters=dict(checkpoint_loads=0, dataset_loads=0, model_calls=0,
                                solver_calls=0, rust_calls=0, hia_calls=0,
                                weight_edits=0, production_writes=0,
                                old_law_counterexamples_reexecuted=0),
                  scope="Two synthetic exact arithmetic separations only; no execution or qualification of Rust recursion or a general NDU solver.")
    write_new(args.output_dir/"RESULT.json", result)
    print(json.dumps({"status": result["status"], "synthetic_case_count": 2,
                      "elapsed_seconds_before_serialization": wall}))


if __name__ == "__main__":
    main()
