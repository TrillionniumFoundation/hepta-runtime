# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Audit unresolved actions from already retained native output; no new DP/forward."""
import argparse
from collections import Counter
from fractions import Fraction as F
import gzip
import hashlib
import json
from pathlib import Path
import time

from risk_contract import (HEADER, OUT_ROW, PROFILE_SHA, UNKNOWN_ACTION, canonical,
                           decode_output, exact_point, pin, reference)


def audit(bundle, raw, report):
    assert report["complete_first_world"] is True
    assert report["mode"] == "expected_next_absolute"
    assert report["profile_sha256"] == bundle["profile_sha256"] == PROFILE_SHA
    assert report["bundle_sha256"] == hashlib.sha256(canonical(bundle)).hexdigest()
    assert len(report["observations"]) == 1
    observed = report["observations"][0]
    assert observed["start"] == 0 and observed["rows"] == len(bundle["rows"])
    assert pin(raw) == observed["input"]
    code, output = reference(raw, HEADER+len(bundle["rows"])*OUT_ROW)
    assert code == 0 and pin(output) == observed["output"]
    decoded = decode_output(output)
    counts, tie_sets, witnesses, positive = Counter(), Counter(), [], []
    for index, (source, result) in enumerate(zip(bundle["rows"], decoded["rows"])):
        assert source["source_index"] == index
        assert source["state_fee_sha256"] == result["state_fee_sha256"]
        if result["certified_action"] != UNKNOWN_ACTION:
            continue
        values = exact_point(F(source["fee"]), F(bundle["eta"]), F(source["posterior"]),
                             [F(v) for v in source["expected_next"]], source["tick"], 1)
        scores = [F(0), values["WAIT"], values["READ"], values["REPAIR"], values["PUT"], values["CALL"]]
        legal = [i for i in range(6) if source["mask"] & (1 << i)]
        assert all(scores[i] == F(source["teacher_normalized"][i-1]) for i in legal if 1 <= i <= 3)
        ranked = sorted(legal, key=lambda i: (-scores[i], i))
        assert ranked[0] == source["teacher_action"]
        margin = scores[ranked[0]] - scores[ranked[1]]
        ties = [i for i in legal if scores[i] == scores[ranked[0]]]
        classification = "exact_tie" if margin == 0 else "positive_margin_below_interval_resolution"
        counts[classification] += 1
        if margin == 0:
            tie_sets[",".join(map(str, ties))] += 1
        else:
            assert margin > 0
            positive.append(margin)
        witnesses.append(dict(source_index=index, state_fee_sha256=source["state_fee_sha256"],
            classification=classification, exact_margin=str(margin), exact_ties=ties,
            teacher_action=source["teacher_action"]))
    assert len(witnesses) == report["unresolved_actions"]
    return dict(completed=True, scope="complete first-world precision audit; no changed score rule",
        teacher_rows=len(bundle["rows"]), unresolved=len(witnesses), counts=dict(counts),
        tie_sets=dict(tie_sets), minimum_positive_margin=str(min(positive)) if positive else None,
        source_output=pin(output), witnesses_sha256=hashlib.sha256(canonical(witnesses)).hexdigest(),
        new_native_calls=0, new_Actor_calls=0, new_teacher_DPs=0, model_quality_claim=False,
        note="Independent interval boxes do not imply equality/correlation merely because endpoints match.")


def main():
    p = argparse.ArgumentParser()
    for name in ("bundle", "input", "report", "output"):
        p.add_argument("--"+name, required=True)
    args = p.parse_args()
    start, cpu = time.monotonic(), time.process_time()
    bodies = {name: Path(getattr(args, name)).read_bytes() for name in ("bundle", "input", "report")}
    result = audit(json.loads(gzip.decompress(bodies["bundle"])), bodies["input"], json.loads(bodies["report"]))
    result.update(schema="hepta.risk53.precision-audit.v1", sources={k:pin(v) for k,v in bodies.items()},
                  source=pin(Path(__file__).read_bytes()), self_cpu_seconds=time.process_time()-cpu,
                  wall_seconds=time.monotonic()-start)
    destination = Path(args.output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("xb") as handle:
        handle.write(canonical(result))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
