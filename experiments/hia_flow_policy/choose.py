# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Live MCP client. Generate and prove acyclic proposals. Never install, link or run objects."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys


HERE = Path(__file__).resolve().parent


def paths():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--install", type=Path, required=True)
    p.add_argument("--hepta-root", type=Path, required=True)
    p.add_argument("--policy", type=Path, default=HERE.parent / "hia_x64_policy")
    p.add_argument("--editor", type=Path, default=HERE.parent / "hia_agent_edits")
    p.add_argument("--queries", action="store_true")
    p.add_argument("--replay", action="store_true")
    args = p.parse_args()
    if (not sys.flags.isolated or not sys.dont_write_bytecode or sys.flags.optimize or
            any(k.startswith("HEPTA_HIA_") for k in os.environ)):
        raise ValueError("use python -IB without HEPTA_HIA_* selectors")
    home, root, policy, editor = [x.resolve(strict=True) for x in
                                  (args.install, args.hepta_root, args.policy, args.editor)]
    sys.path[:0] = list(map(str, (HERE, editor, home / "guide", root, policy)))
    from edit import check, MANIFEST, HEPTA, POLICY
    check(home / "SHA256SUMS", MANIFEST)
    subprocess.run(["/usr/bin/sha256sum", "--strict", "--quiet", "-c", "SHA256SUMS"], cwd=home, check=True)
    for directory, pins in ((root / "hepta", HEPTA), (policy, POLICY)):
        for name, pin in pins.items():
            check(directory / name, pin)
    import z3
    if z3.get_version_string() != "4.15.4":
        raise ValueError("expected z3-solver 4.15.4.0")
    return home, args


def plan(editor, job, proofs):
    import z3 as z
    from flow_machine import decode_flow
    from flow_core import Flow, flatten
    from machine import require

    require(type(job) is dict and set(job) == {"source","profile","alternatives","stack_limit",
            "objective","rollback"}, "job fields")
    base = Flow(job["source"])
    workload = job["profile"]
    require(type(workload) is list and 1 <= len(workload) <= 64, "profile rows")
    for row in workload:
        require(type(row) is list and len(row) == base.arity + 1
                and all(type(v) is int and 0 <= v < 2**32 for v in row)
                and 1 <= row[0] <= 1000000, "expected [weight, positional u32 ...]")
    require(type(job["stack_limit"]) is int and 1 <= job["stack_limit"] <= 8192
            and job["objective"] in ("weighted_instructions","text_bytes")
            and type(job["rollback"]) is bool, "policy fields")
    require(type(job["alternatives"]) is list and len(job["alternatives"]) <= 3, "alternatives")
    words = [z.BitVec("word"+str(i),64) for i in range(base.arity)]

    def sample(cost, row):
        pairs = [(w,z.BitVecVal(v,64)) for w,v in zip(words,row[1:],strict=True)]
        return z.simplify(z.substitute(cost,*pairs)).as_long()

    def build(f, name):
        value = f.evaluate(words)
        obj, receipt = editor.pair(f.source, f.verified)
        actual, cost, stats = decode_flow(obj, f.symbol, words)
        proof = proofs.compare(value, actual, words, 32)
        require(proof["different"] == "unsat", "Core/object mismatch")
        counts = [sample(cost,row) for row in workload]
        stats.update(dynamic_by_row=counts, weighted_instructions=sum(
            row[0]*n for row,n in zip(workload,counts,strict=True)))
        return (dict(name=name, receipt=receipt, cost=stats, core_to_machine=proof),
                f.source, obj, value, actual)

    def confirm(record):
        report, source, obj, _, _ = record
        meta, raw = editor.guide.assemble(dict(mode="elf", source=source))
        require(raw == obj and meta["source_sha256"] == report["receipt"]["source_sha256"]
                and meta["sha256"] == sha256(raw).hexdigest(), "live confirmation failed")
        return dict(name=report["name"], generation=meta["generation"],
                    source_sha256=meta["source_sha256"], object_sha256=meta["sha256"])

    original = best = build(base,"baseline")
    candidates = [("external"+str(i),text) for i,text in enumerate(job["alternatives"])]
    try:
        proposed = flatten(base)
    except ValueError:
        proposed = None
    if proposed is not None:
        candidates.append(("flatten",proposed))
    rows = []
    metric = job["objective"]
    for name, text in candidates:
        try:
            f = Flow(text)
            require(f.interface == base.interface, "interface change")
            f.evaluate(words)
        except ValueError:
            rows.append(dict(name=name, decision="outside_model_or_interface"))
            continue
        record = build(f,name)
        row = record[0]
        rows.append(row)
        row.update(core_change=proofs.compare(original[3],record[3],words,32),
                   machine_change=proofs.compare(original[4],record[4],words,32))
        if any(row[k]["different"] != "unsat" for k in ("core_change","machine_change")):
            row.update(decision="different_return", restored=confirm(original))
        elif row["cost"]["stack_bytes"] > job["stack_limit"]:
            row["decision"] = "stack_limit"
        elif row["cost"][metric] >= original[0]["cost"][metric]:
            row["decision"] = "no_strict_improvement"
        else:
            row["decision"] = "eligible"
            if row["cost"][metric] < best[0]["cost"][metric]:
                best = record

    decision = confirm(best)
    rollback = confirm(original) if best is not original and job["rollback"] else None
    return dict(baseline=original[0], candidates=rows, objective=metric,
                total_weight=sum(r[0] for r in workload), selected=decision, selected_source=best[1],
                restored=rollback, active_source=original[1] if rollback else best[1],
                changed=not rollback and best is not original, generated=proposed is not None,
                profile_sha256=sha256(json.dumps(workload,separators=(",",":")).encode()).hexdigest(),
                executed=False, installed=False)


def main():
    home, args = paths()
    from run import Guide, Client, decode
    from session import Editor
    from policy import Proofs
    proofs = Proofs(args.queries)
    with Client(home) as client:
        guide = Guide(client.rpc)
        info = guide.describe()
        editor = Editor(guide)
        if args.replay:
            from examples import suite
            results = suite(editor, proofs, plan)
        else:
            raw = sys.stdin.buffer.read(131073)
            if len(raw) > 131072:
                raise ValueError("job exceeds 128 KiB")
            results = plan(editor,decode(raw),proofs)
        out = dict(assembler=info["assembler_sha256"], rpc=client.count,
                   proof_counts=proofs.count, decisions=results)
        if args.queries:
            out.update(queries=proofs.queries)
    print(json.dumps(out, sort_keys=True, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
