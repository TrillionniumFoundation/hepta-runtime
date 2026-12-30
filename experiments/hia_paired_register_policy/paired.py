# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit target selection with an x86-64 reference and two native HIA object checkers."""
from base64 import b64encode
import os
from pathlib import Path
import subprocess

import z3 as z
import arm_read
from native_gate import FRAME, need, match
import plan

HERE = Path(__file__).resolve().parent
X64 = "x86_64-linux-gnu"
ARM = "aarch64-linux-gnu"
TARGETS = (X64, ARM)
A64_ASM = "f59de527ae018eab37ac774c3a8851e090775f83168b581616f5247f38d9a764"
A64_CHECK = "662850c71fe81983ea50286b0c3238ba8181bc71dcc933db9c0f2dbc5a412e9f"


class ArmGate:
    def __init__(self):
        self.reg = HERE / "hia-reg-arm64"
        self.checker = HERE / "hia-reg-arm64-check"
        self.identity()

    def identity(self):
        need(HERE.stat().st_uid == os.getuid() and not HERE.stat().st_mode & 0o077)
        for path, pin in ((self.reg, A64_ASM), (self.checker, A64_CHECK)):
            st = path.lstat()
            need(path.is_file() and not path.is_symlink() and st.st_uid == os.getuid())
            need(not st.st_mode & 0o222 and os.access(path, os.X_OK) and plan.sha(path.read_bytes()) == pin)
        return A64_CHECK

    def assemble(self, source):
        self.identity()
        return plan.compile_source(self.reg, source)

    def inspect(self, arity, symbol, obj):
        self.identity()
        need(1 <= arity <= 6 and 600 <= len(obj) <= 1696 and obj[18:20] == b"\xb7\x00")
        header = f"HIAREG01 {arity} {symbol}\n".encode("ascii")
        p = subprocess.run([self.checker], input=header+obj, capture_output=True, timeout=5,
                           cwd=HERE, env={"PATH":"", "LC_ALL":"C"})
        out = p.stdout
        need(not p.returncode and not p.stderr and len(out) == 64+len(obj) and out[64:] == obj)
        magic, count, width, extent, size, ins, bits, flags = FRAME.unpack_from(out)
        need((magic, count, width, extent) == (b"HIAOKR01", arity, len(symbol), len(obj)))
        initial = ((1 << arity)-1) | (1 << 9)
        need(bits & initial == initial and not bits & ~0xe3f and flags in (0,1,2))
        need(12 <= size <= 1032 and ins*4 == size)
        return dict(header_sha256=plan.sha(header), receipt_sha256=plan.sha(out),
                    text_bytes=size, instructions=ins, defined_mask=bits, condition_class=flags)


def paths():
    env = plan.paths()
    env.arm = ArmGate()
    return env


def targets(env):
    return {
        X64: dict(machine=62, abi="SysV", assembler=plan.sha(env.reg.read_bytes()),
                  checker=env.gate.identity(), baseline=True),
        ARM: dict(machine=183, abi="AAPCS64", assembler=A64_ASM, checker=env.arm.identity(), baseline=False),
    }


def request(params, env):
    plan.require(type(params) is dict and params.get("target") in TARGETS, "explicit target")
    job = dict(params)
    target = job.pop("target")
    # Always verify the original request, Core, reference baseline and x64 proposals.
    # Its rank, budget results and any base64 output are local to x86-64.
    reference = plan.request(job, env)
    if target == X64:
        reference.update(target=X64, machine=62, register_assembler=plan.PIN,
                         action="Replace" if reference["changed"] else "KeepBaseline")
        return reference
    return arm_request(job, env, reference)


def arm_request(job, env, reference):
    from flow_core import Flow
    from register_check import decode
    f = Flow(job["source"])
    need(reference["core_sha256"] == f.verified.sha256 and reference["baseline"]["core"]["different"] == "unsat")
    words = [z.BitVec("arg"+str(i),64) for i in range(f.arity)]
    goal = f.evaluate(words)
    objective, budget = job["objective"], job.get("max_text",65536)
    weight = sum(row[0] for row in job["profile"])
    candidates = []
    winner = None
    chosen = None
    for x in reference["candidates"]:
        src = x["plan"]
        row = {k:x[k] for k in ("name", "plan", "plan_sha256")}
        candidates.append(row)
        if x["status"] == "wrong_interface":
            row["status"] = "wrong_interface"
            continue
        obj = env.arm.assemble(src)
        if x["status"] == "invalid_plan":
            need(not obj)
            row["status"] = "invalid_plan"
            continue
        need(obj and src.startswith(f"HIAREG01 {f.arity} {f.symbol}\n"))
        receipt = env.arm.inspect(f.arity, f.symbol, obj)
        value, cost = arm_read.decode(obj, f.symbol, words)
        match(receipt, cost)
        # Recover the same x64 candidate from text. Its checked digest is already bound to the RPC.
        xobj = plan.compile_source(env.reg, src)
        need(plan.sha(xobj) == x["object_sha256"])
        need(env.gate.inspect(f.arity, f.symbol, xobj) == x["native_check"])
        ref, _ = decode(xobj, f.symbol, words)
        machine = plan.prove(words, ref, value)
        core = plan.prove(words, goal, value)
        need(machine["different"] == "unsat" and core["different"] == x["core"]["different"])
        cost["weighted_instructions"] = cost["instructions"]*weight
        row.update(object_sha256=plan.sha(obj), cost=cost, native_check=receipt, core=core, machine=machine,
                   reference_object_sha256=x["object_sha256"],
                   reference_receipt_sha256=x["native_check"]["receipt_sha256"])
        if core["different"] != "unsat" or x["machine"]["different"] != "unsat":
            row["status"] = "different"
        elif cost["text_bytes"] > budget:
            row["status"] = "too_large"
        else:
            row["status"] = "eligible"
            if winner is None or cost[objective] < winner["cost"][objective]:
                winner, chosen = row, obj

    seal = None
    if winner is not None:
        confirmed = env.arm.assemble(winner["plan"])
        need(confirmed == chosen)
        again = env.arm.inspect(f.arity, f.symbol, confirmed)
        need(again == winner["native_check"])
        seal = again["receipt_sha256"]
    rollback = job.get("rollback", False)
    active = winner is not None and not rollback
    # Deliberately construct a separate response. No x64 object or fallback can appear here.
    result = {k:reference[k] for k in ("source_sha256", "core_sha256", "objective", "profile_sha256")}
    result.update(target=ARM, machine=183, register_assembler=A64_ASM, baseline=None,
                  reference=dict(target=X64, checker=env.gate.identity(),
                                 baseline_sha256=reference["baseline"]["object_sha256"]),
                  action="Assemble" if active else "NoUpdate",
                  selected=winner["name"] if winner else None, rollback=rollback,
                  selected_sha256=winner["object_sha256"] if winner else None, candidates=candidates,
                  native_validation=dict(checker_sha256=env.arm.identity(),
                                         checked_candidates=sum("native_check" in c for c in candidates),
                                         confirmed_receipt_sha256=seal,
                                         active_receipt_sha256=seal if active else None),
                  installed=False, executed=False)
    if active:
        result.update(active_sha256=plan.sha(chosen), object_base64=b64encode(chosen).decode("ascii"))
    else:
        result["reason"] = "rollback" if rollback else "no_eligible_target_plan"
    return result
