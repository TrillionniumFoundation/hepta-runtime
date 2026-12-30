# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""A target-local incumbent for the paired policy. Keep the original x64 path unchanged."""
from base64 import b64encode
import os
from pathlib import Path
import subprocess

import z3 as z

import arm_read
import baseline_read
import paired
from paired import ARM, X64, TARGETS
import plan
from native_gate import need

HERE = Path(__file__).resolve().parent
FLOW = HERE / "hia-flow"
PIN = "ca17f062954162f563f91c798c7a85ee2d3436aade790a2af34339f6572c708a"
PREFIX = b"linux64\n"


class BaselineRefusal(ValueError):
    pass


def ensure(ok):
    if not ok:
        raise BaselineRefusal("ordinary ARM baseline not verified")


def identity():
    st = FLOW.lstat()
    ensure(FLOW.is_file() and not FLOW.is_symlink() and st.st_uid == os.getuid())
    ensure(not st.st_mode & 0o222 and os.access(FLOW,os.X_OK) and plan.sha(FLOW.read_bytes()) == PIN)
    return PIN


def paths():
    env = paired.paths()
    identity()
    return env


def targets(env):
    result = paired.targets(env)
    result[ARM].update(baseline=True, baseline_assembler=identity(), baseline_contract="portable_flow/linux64",
                       baseline_checker="baseline_read.py+Z3", frame_bytes=576, max_framed_core_bytes=65536,
                       max_ssa=128, max_block_parameters=12, max_edge_arguments=40)
    return result


def ordinary(core):
    identity()
    ensure(len(PREFIX)+len(core) <= 65536)
    p = subprocess.run([FLOW], input=PREFIX+core, env={"PATH":"", "LC_ALL":"C"},
                       cwd=HERE, capture_output=True, timeout=15)
    ensure(p.returncode == 0 and not p.stderr and 640 <= len(p.stdout) <= 16384)
    return p.stdout


def incumbent(f, result, words, profile):
    core = f.verified.canonical_bytes
    ensure(result["core_sha256"] == f.verified.sha256 == plan.sha(core))
    obj = ordinary(core)
    try:
        value, cost = baseline_read.decode(obj, f.symbol, words, profile)
        proof = plan.prove(words, f.evaluate(words), value)
    except ValueError as exc:
        raise BaselineRefusal from exc
    ensure(proof["different"] == "unsat")
    result["baseline"] = dict(target=ARM, machine=183, object_sha256=plan.sha(obj),
                              input_sha256=plan.sha(PREFIX+core), assembler_sha256=PIN, cost=cost, core=proof)
    return obj, value, cost


def request(params, env):
    # The paired implementation validates the complete request, assembles the x64
    # reference and both register variants, then checks both native receipts.
    result = paired.request(params, env)
    if result["target"] == X64:
        return result
    from flow_core import Flow
    f = Flow(params["source"])
    words = [z.BitVec("arg"+str(i),64) for i in range(f.arity)]
    original, value, cost = incumbent(f, result, words, params["profile"])
    objective = params["objective"]
    best = cost[objective]
    chosen = original
    winner = None
    seal = None

    for row in result["candidates"]:
        if "native_check" not in row:
            need(row["status"] in ("wrong_interface","invalid_plan"))
            continue
        # Re-bind the target-only comparison to exactly the same checked ARM artifact.
        obj = env.arm.assemble(row["plan"])
        need(plan.sha(obj) == row["object_sha256"])
        need(env.arm.inspect(f.arity,f.symbol,obj) == row["native_check"])
        actual, stats = arm_read.decode(obj,f.symbol,words)
        stats["weighted_instructions"] = stats["instructions"] * sum(p[0] for p in params["profile"])
        need(stats == row["cost"])
        row["target_baseline"] = plan.prove(words,value,actual)
        need(row["target_baseline"]["different"] == row["core"]["different"])
        if row["status"] == "different":
            need(row["target_baseline"]["different"] == "sat")
            row["restored"] = plan.sha(original)
            continue
        need(row["target_baseline"]["different"] == row["machine"]["different"] == "unsat")
        if row["status"] == "too_large":
            continue
        need(row["status"] == "eligible")
        if stats[objective] >= cost[objective]:
            row["status"] = "no_improvement"
        elif stats[objective] < best:
            best, winner, chosen = stats[objective], row, obj

    # Never forward paired's artifact. The new result always comes from this
    # target's incumbent or a strictly cheaper, re-confirmed target object.
    ensure(ordinary(f.verified.canonical_bytes) == original)
    if winner is not None:
        need(result["selected"] == winner["name"] and result["selected_sha256"] == plan.sha(chosen))
        seal = winner["native_check"]["receipt_sha256"]
        need(result["native_validation"]["confirmed_receipt_sha256"] == seal)
    changed = winner is not None and not result["rollback"]
    active = chosen if changed else original
    result.pop("reason",None)
    if not changed:
        result["reason"] = "rollback" if result["rollback"] else "no_eligible_improvement"
    result.update(selected=winner["name"] if winner else "baseline", selected_sha256=plan.sha(chosen),
                  active_sha256=plan.sha(active), object_base64=b64encode(active).decode("ascii"),
                  action="Replace" if changed else "KeepBaseline", changed=changed)
    result["native_validation"].update(confirmed_receipt_sha256=seal, active_receipt_sha256=seal if changed else None)
    return result
