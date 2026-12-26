#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Recheck three immutable disagreement formulas with cvc5, without running HIA."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

import cvc5

PINS = {
    "machine": "e940136e6f1bb156e5f120dafbf627bb5864ccf74f8ef6b1b070b2285d081c92",
    "policy": "671856254f5d0fa6921ecfb0ce2a0369984bcf2d33813ac74a81aa3a5b78d8d4",
    "direct": "6f86a4d57b83bd8664d978c60985bf02224c401c433824983fa57b3d318b2a7c",
}


def solve(source):
    solver = cvc5.Solver()
    solver.setLogic("QF_BV")
    solver.setOption("tlimit-per", "15000")
    parser = cvc5.InputParser(solver)
    parser.setStringInput(cvc5.InputLanguage.SMT_LIB_2_6, source, "selector")
    commands = Counter()
    while True:
        command = parser.nextCommand()
        if command.isNull():
            break
        name = command.getCommandName()
        if commands["check-sat"] or name not in ("declare-fun", "assert", "check-sat"):
            raise ValueError("unexpected command")
        commands[name] += 1
        if name != "check-sat" and command.invoke(solver, parser.getSymbolManager()) != "":
            raise ValueError("unexpected solver response")
    if commands != Counter({"declare-fun": 6, "assert": 1, "check-sat": 1}):
        raise ValueError("incomplete query")
    return str(solver.checkSat())


def replay(root):
    if cvc5.__version__ != "1.3.1":
        raise ValueError("expected cvc5 1.3.1")
    outcomes = {}
    for tag, pin in PINS.items():
        data = (root / ("selector-" + tag + ".smt2")).read_bytes()
        if sha256(data).hexdigest() != pin:
            raise ValueError("query identity mismatch: " + tag)
        answer = solve(data.decode("ascii"))
        if answer != "unsat":
            raise ValueError("disagreement or incomplete solve: " + tag)
        outcomes[tag] = dict(result=answer, sha256=pin)
    return {"solver": "cvc5", "version": cvc5.__version__, "queries": outcomes}


if __name__ == "__main__":
    print(json.dumps(replay(Path(__file__).resolve().parent), sort_keys=True))
