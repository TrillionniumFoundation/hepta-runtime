# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reviewed register proposals, separate from the original flow sources."""
from fixtures import program
from comparisons import suite


def proposals(reg):
    extra = {
        "flow_mix": (2, ["mov r0 r1", "mul r0 r2", "mov r3 r1", "xor r3 r2",
                         "cmp r1 r2", "cge r0 r3"]),
        "flow_difference": (4, ["mov r5 r1", "xor r5 r2", "mov r0 r3", "and r0 r4",
                                "sub r1 r2", "cmp r5 r3", "cgt r0 r1"]),
        # With lt true, (lt OR le) is true. With both true, gt is true,
        # so the final choice is special. Otherwise use lt ? normal : special.
        "flow_logic": (6, [
            "mov r7 r3", "inv r7", "and r7 r4", "ior r7 r5",
            "mov r8 r7", "xor r8 r6", "mov r0 r1", "add r0 r2", "mul r0 r8",
            "cmp r2 r3", "cne r8 r0", "sub r0 r4", "cmp r1 r2", "ceq r7 r0",
            "mov r0 r7", "cmp r3 r4", "clt r0 r8", "mov r8 r0", "cmp r5 r6",
            "cgt r8 r7", "cmp r6 r1", "cge r0 r8"]),
        "flow_edges": (6, ["mov r0 r1", "add r0 r2", "mov r7 r0", "add r0 r3",
                           "add r0 r4", "add r0 r5", "add r0 r6", "lit r8 00000006",
                           "mul r0 r8", "add r0 r7", "sub r0 r6"]),
        "flow_chain": (1, ["mov r0 r1", "lit r2 9e3779b1"] +
                       [("mul", "add", "xor", "sub")[i % 4]+" r0 r2" for i in range(126)]),
        "flow_exchange": (3, ["lit r0 00000001", "and r3 r0", "lit r0 00000000",
                              "cmp r3 r0", "mov r0 r1", "cne r0 r2"]),
    }
    for cond in ("eq", "ne", "lt", "le", "gt", "ge"):
        extra["flow_"+cond] = (2, ["lit r0 000003db", "lit r3 0000007b", "cmp r1 r2",
                                  "c"+cond+" r0 r3"])
    extra["flow_"+"z"*58] = (5, ["mov r0 r5", "add r0 r4"])
    for src, plan, origin in suite(reg):
        name = src.split(b"exports(")[1].split(b")")[0].decode()
        if name in extra:
            n, steps = extra.pop(name)
            yield src, program(n, name, steps), "flow"
        elif plan is not None:
            yield src, plan, origin
    if extra:
        raise ValueError(extra.keys())
