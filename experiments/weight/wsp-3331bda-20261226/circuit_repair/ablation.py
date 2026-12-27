"""Counterfactuals on the existing 21 cases, using Python and byte arrays only."""
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

from repair import (APPENDED, CASES, HERE, MAIN, PRIOR, SCOPE, challenge, check, compare, cd, decode, digest,
                    load_public, observe, protect, real, reference)


def overwrite(raw, tensor, index, value):
    """Patch an in-memory copy by offset, independently of the generated key name."""
    n = int.from_bytes(raw[:8], "little")
    offsets = sorted(d["data_offsets"] for d in json.loads(raw[8:8+n]).values())
    start, end = offsets[tensor]
    check(start <= start+8*index < end and (end-start) % 8 == 0, "wrong interval")
    output = bytearray(raw)
    struct.pack_into("<d", output, 8+n+start+8*index, value)
    return bytes(output)


def run(path):
    model, rows = load_public(path)
    hold = protect(model, rows)
    observed = json.loads((HERE/"golden.json").read_bytes())["records"]
    levels = defaultdict(list)
    methods = defaultdict(list)
    ablate = defaultdict(list)

    for name in CASES:
        if name in APPENDED:
            continue
        a, b, ticket, labels, correct = challenge(name, model, hold, rows)
        audit = observed[name]
        result, _ = cd.decision(reference, a, b, PRIOR)
        if result is None or result[-1] is None:
            check(not audit["created"], "unresolved")
            continue
        (t, j), (u, k), sign = result[-1]
        anchor, old = real(decode(a)[t][1][j]), real(decode(b)[u][1][k])
        ideal = sign*anchor
        predicted = overwrite(b, u, k, ideal)
        trusted = (ticket is not None and ticket.scope == SCOPE and ticket.anchor == digest(a)
                   and ticket.before == digest(b))
        valid = trusted and ticket.expected == digest(predicted)
        exact = digest(predicted) == correct
        check(valid == audit["created"], "gate mismatch")
        for key, enabled in (("coordinate_only", True), ("plus_source_and_scope", trusted),
                             ("plus_expected_digest", valid)):
            if enabled:
                levels[key].append((name, exact))
        if name in MAIN:
            descent = [old]
            for _ in range(8):
                descent.append(descent[-1] - (descent[-1] - ideal))
            for method, new in (("untouched", old), ("copy_without_sign", anchor),
                                ("one_scalar_gd", descent[1]), ("two_scalar_gd", descent[2]),
                                ("eight_scalar_gd", descent[8]), ("signed_copy", ideal)):
                changed = overwrite(b, u, k, new)
                err = compare(observe(changed, rows), labels)
                methods[method].append((name, digest(changed) == correct, err))
        if not valid:
            continue
        check(audit["clean_bytes"] == exact, "wrong byte target")
        check(audit["binding"] == digest((digest(a)+digest(b)+digest(predicted)).encode()), "binding")
        if name == "interrupted":
            continue
        before, after = compare(observe(b, rows), labels), compare(observe(predicted, rows), labels)
        check(audit["before"] == before and audit["after"] == after, "behavior")
        for label, accepted in (
            ("without_all_behavior", True),
            ("without_score", before[0] > 0 and not after[2]),
            ("without_action", before[0] > 0 and not after[1]),
            ("without_initial_deficit", not after[0]),
            ("all", before[0] > 0 and not after[0])):
            if accepted:
                ablate[label].append((name, exact))
        check(audit["admitted"] == (before[0] > 0 and not after[0]), "verdict")

    def describe(v):
        return dict(n=len(v), wrong_bytes=[k for k, good in v if not good],
                    extra_vs_primary=[k for k, good in v if k not in MAIN])

    return dict(python_only=True, separate_new_trials=False,
                would_create={k: describe(v) for k, v in levels.items()},
                would_pass_after_reload={k: describe(v) for k, v in ablate.items()},
                main_methods={k: dict(exact=sum(ok for _, ok, _ in v),
                                       wrong_bytes=[n for n, ok, _ in v if not ok],
                                       wrong_scores=sum(e[1] for _, _, e in v),
                                       wrong_actions=sum(e[2] for _, _, e in v))
                              for k, v in methods.items()})


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1])), indent=2, sort_keys=True))
