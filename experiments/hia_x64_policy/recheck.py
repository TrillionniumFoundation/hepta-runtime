# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay this experiment's own emitted SMT-LIB in a fresh Z3 process."""
from hashlib import sha256
import json
import sys
import z3 as z


def check(ok):
    if not ok:
        raise ValueError("Inconsistent or inconclusive query replay")


def main():
    raw = sys.stdin.buffer.read(2**22 + 1)
    check(len(raw) <= 2**22)
    report = json.loads(raw)
    check(report["schema"] == "hepta.hia.agent-local-fold.v1")
    entries = report["queries"]
    check(1 <= len(entries) <= 256)
    counts = {"sat": 0, "unsat": 0}
    for key, entry in entries.items():
        smt = entry["smt2"]
        check(sha256(smt.encode("ascii")).hexdigest() == key)
        check(smt.startswith("(set-logic QF_BV)\n") and smt.endswith("\n(check-sat)\n"))
        check(type(entry["uses"]) is int and entry["uses"] > 0)
        formula, = z.parse_smt2_string(smt)
        solver = z.SolverFor("QF_BV")
        solver.set(timeout=10000)
        solver.add(formula)
        status = str(solver.check())
        check(status in counts and status == entry["expected"])
        counts[status] += entry["uses"]
    check(counts == report["obligations"])
    print(json.dumps({"distinct_queries": len(entries), "obligations": counts,
                      "solver": z.get_version_string()}, sort_keys=True))


if __name__ == "__main__":
    main()
