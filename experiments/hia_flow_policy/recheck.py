# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Re-solve all recorded QF_BV obligations and bind them to a fresh replay."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import json
import sys
import z3 as z


def require(ok):
    if not ok:
        raise ValueError("unresolved query or report mismatch")


def main():
    report = json.load(sys.stdin)
    queries = report.pop("queries")
    observed = json.loads((Path(__file__).parent/"observed.json").read_text())
    require(report == observed)
    results = Counter()
    references = Counter()

    def visit(obj):
        if isinstance(obj,dict):
            if "query_sha256" in obj:
                key = obj["query_sha256"]
                references[key] += 1
                require(queries[key]["expected"] == obj["different"])
            for v in obj.values():
                visit(v)
        elif isinstance(obj,list):
            for v in obj:
                visit(v)
    visit(report["decisions"])
    require(set(references) == set(queries))
    for key,entry in queries.items():
        text = entry["smt2"]
        require(sha256(text.encode()).hexdigest() == key and text.startswith("(set-logic QF_BV)\n"))
        require(entry["uses"] == references[key])
        formula, = z.parse_smt2_string(text)
        solver = z.SolverFor("QF_BV")
        solver.set(timeout=10000)
        solver.add(formula)
        outcome = str(solver.check())
        require(outcome in ("sat","unsat") and outcome == entry["expected"])
        results[outcome] += references[key]
    require(results == report["proof_counts"])
    print(json.dumps(dict(distinct=len(queries),results=results),sort_keys=True))


if __name__ == "__main__":
    main()
