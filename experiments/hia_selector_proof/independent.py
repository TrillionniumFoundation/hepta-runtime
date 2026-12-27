#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Recheck one pinned ET_REL via GNU objdump, explicit control stack and a direct 65-bit objective.

No project modules are imported. No supplied machine code is executed. Trusted
components include the interpreter, GNU binutils, this model, Z3 and the host's
normal x86-64 SysV call environment. Requires an aligned, private, nonwrapping
1336-byte writable/readable stack interval and an intact readable caller return.
"""

from collections import Counter
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import re
import subprocess
import sys
import z3 as z

PIN = "ab1dd7efc6f268707d661f4842360fa39a224bdec5cdb6aa19b5195c9233ed05"
TEXT = "48919946ef8579e984dc1e3233821ff3163a97b1c0637bccd05d0e7256de4d4f"
ENTRY = 0x365


def must(value, msg):
    if not value:
        raise ValueError(msg)


def tool(argv):
    return subprocess.check_output(
        argv, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, text=True, timeout=10
    )


def disassemble(obj):
    must(len(obj) == 1624 and sha256(obj).hexdigest() == PIN, "object pin")
    text = obj[64 : 64 + 968]
    must(sha256(text).hexdigest() == TEXT, "text pin")
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "selector.o"
        path.write_bytes(obj)
        elf = tool(["/usr/bin/readelf", "-WSsr", str(path)])
        must(
            re.search(
                r"\[\s*1\]\s+\.text\s+PROGBITS\s+0+\s+000040\s+0003c8\s+00\s+AX", elf
            ),
            "wrong executable section",
        )
        must(
            re.search(r"0000000000000365\s+99 FUNC\s+GLOBAL DEFAULT\s+1 choose\b", elf)
            and "There are no relocations in this file." in elf,
            "wrong export or relocations",
        )
        dump = tool(
            ["/usr/bin/objdump", "-dw", "-j", ".text", "-M", "intel", str(path)]
        )
    decoded = {}
    pos = 0
    for line in dump.splitlines():
        if not re.match(r"^\s*[0-9a-f]+:\t", line):
            continue
        address, raw, asm = line.strip().split("\t")
        data = bytes.fromhex(raw)
        must(
            int(address[:-1], 16) == pos and data == text[pos : pos + len(data)],
            "uncovered or changed bytes",
        )
        parts = asm.strip().split(None, 1)
        decoded[pos] = (
            pos + len(data),
            parts[0],
            parts[1].split(",") if len(parts) > 1 else [],
        )
        pos += len(data)
    must(pos == 968 and len(decoded) == 176, "coverage")
    return decoded


def interpret(ins, words):
    caller_rbp, caller_return = object(), object()
    r = dict(zip(("rdi", "rsi", "rdx", "rcx", "r8", "r9"), words, strict=True))
    r.update(rbp=caller_rbp, rsp=0)
    stack = {0: caller_return}
    visited = set()
    reads, writes, control_reads, control_writes = [], [], [], []
    flags = None
    pc = ENTRY

    def address(operand):
        match = re.fullmatch(r"\[(rbp|rsp|rdi|rdx)([+-]0x[0-9a-f]+)?\]", operand)
        must(match is not None, "unknown address mode")
        base = match[1]
        must(type(r[base]) is int, "untyped address")
        at = r[base] + int(match[2] or "0", 0)
        must(
            at % 8 == 0 and (-1336 <= at <= -192 or -168 <= at <= -16),
            "data overlaps control or external memory",
        )
        if base == "rdi":
            must(at in range(-168, -87, 16), "input argument interval")
        if base == "rdx":
            must(at == -72, "result pointer")
        if base == "rbp":
            must(
                (r[base] == -8 and at >= -168) or (r[base] == -184 and at <= -192),
                "frame isolation",
            )
        return at

    def value(operand):
        if operand.startswith("QWORD PTR "):
            at = address(operand[10:])
            reads.append(at)
            if at not in stack:
                must(
                    at == -1336 and pc == 11 and operand == "QWORD PTR [rsp]",
                    "uninitialized data read",
                )
                return z.BitVec("arbitrary_probe", 64)
            return stack[at]
        if operand.startswith("0x"):
            return z.BitVecVal(int(operand, 16), 64)
        return r[operand]

    def put(operand, v):
        if operand.startswith("QWORD PTR "):
            at = address(operand[10:])
            must(
                operand.startswith("QWORD PTR [rbp")
                or (operand == "QWORD PTR [rdx+0x0]" and at == -72),
                "unreviewed destination",
            )
            writes.append(at)
            stack[at] = v
        else:
            must(
                operand in ("rax", "rcx", "rdx", "rdi", "rsi", "rbp"), "register write"
            )
            r[operand] = v

    def push(v):
        r["rsp"] -= 8
        addr = r["rsp"]
        must(addr in (-8, -176, -184) and addr not in stack, "implicit write")
        control_writes.append(addr)
        stack[addr] = v

    def pop():
        at = r["rsp"]
        must(at in (-8, -176, -184, 0), "implicit read")
        control_reads.append(at)
        r["rsp"] += 8
        return stack[at]

    while pc is not caller_return:
        must(pc in ins and pc not in visited, "control flow")
        visited.add(pc)
        nxt, op, a = ins[pc]
        if op == "push":
            must(a == ["rbp"], "frame save")
            push(r["rbp"])
        elif op == "call":
            must(
                r["rsp"] == -168
                and (8 + r["rsp"]) % 16 == 0
                and a[0].split()[0] == "0",
                "private ABI",
            )
            must(r["rdi"] == -168 and r["rsi"] == -72, "wrapper pointers")
            push(nxt)
            nxt = 0
        elif op == "leave":
            r["rsp"] = r["rbp"]
            r["rbp"] = pop()
        elif op == "ret":
            nxt = pop()
            must(
                nxt is caller_return
                or (nxt == 0x3BF and r["rbp"] == -8 and r["rsp"] == -168),
                "control return",
            )
        elif op == "lea":
            put(a[0], address(a[1]))
        elif op in ("mov", "movabs"):
            put(a[0], value(a[1]))
        elif op == "sub" and a[0] == "rsp":
            r["rsp"] -= int(a[1], 16)
            must(
                r["rsp"] in (-168, -1336) and (r["rsp"] + 8) % 16 == 0,
                "frame allocation",
            )
        elif op in ("sub", "add", "and"):
            x, y = map(value, a)
            put(a[0], {"sub": x - y, "add": x + y, "and": x & y}[op])
            flags = None
        elif op == "cmp":
            x, y = map(value, a)
            difference = z.ZeroExt(1, x) - z.ZeroExt(1, y)
            flags = {
                "cf": z.Extract(64, 64, difference) == 1,
                "zf": z.Extract(63, 0, difference) == 0,
            }
        elif op in ("seta", "setae", "setb", "setbe"):
            must(a == ["al"], "byte register")
            cf, zf = flags["cf"], flags["zf"]
            bit = {
                "seta": z.Not(z.Or(cf, zf)),
                "setae": z.Not(cf),
                "setb": cf,
                "setbe": z.Or(cf, zf),
            }[op]
            r["rax"] = z.Concat(
                z.Extract(63, 8, r["rax"]),
                z.If(bit, z.BitVecVal(1, 8), z.BitVecVal(0, 8)),
            )
            flags = None
        elif op == "movzx":
            must(a == ["eax", "al"], "unsigned extension")
            r["rax"] = z.ZeroExt(56, z.Extract(7, 0, r["rax"]))
        elif op == "test":
            x, y = map(value, a)
            flags = {"zf": (x & y) == 0}
        elif op == "cmovne":
            put(a[0], z.If(flags["zf"], value(a[0]), value(a[1])))
            flags = None
        else:
            raise ValueError(op)
        pc = nxt
    must(
        visited == set(ins) and r["rbp"] is caller_rbp and r["rsp"] == 8,
        "ABI preservation",
    )
    must(
        control_reads == [-184, -176, -8, 0] and control_writes == [-8, -176, -184],
        "control trace",
    )
    must(
        min(reads) == -1336 and reads[-1] == writes[-1] == -72,
        "private interval and result chain",
    )
    return r["rax"], dict(
        instructions=len(visited),
        explicit_qword_reads=len(reads),
        explicit_qword_writes=len(writes),
        implicit_reads=control_reads,
        implicit_writes=control_writes,
        final_rsp_delta=8,
        caller_rbp_restored=True,
        caller_return_preserved=True,
    )


def check(obj):
    must(z.get_version_string() == "4.15.4", "unexpected Z3 version")
    words = [z.BitVec(k, 64) for k in ("d", "p", "l", "pfee", "lfee", "gain")]
    actual, shape = interpret(disassemble(obj), words)
    d, p, l, pfee, lfee, gain = [z.ZeroExt(1, w) for w in words]
    ptotal, ltotal = p + pfee, l + lfee
    active = z.And(
        d < (1 << 64) - 1, gain > 0, gain <= d
    )  # zero-extended 64-bit values have sign bit zero
    planned = z.And(
        active, p != 0, z.ULE(ptotal, d - gain), z.Or(l == 0, z.ULT(ptotal, ltotal))
    )
    leaf = z.And(
        active, l != 0, z.ULE(ltotal, d - gain), z.Or(p == 0, z.ULT(ltotal, ptotal))
    )
    must_be = z.If(
        planned, z.BitVecVal(1, 64), z.If(leaf, z.BitVecVal(2, 64), z.BitVecVal(0, 64))
    )
    solver = z.SolverFor("QF_BV")
    solver.add(z.Or(actual != must_be, z.And(planned, leaf)))
    query = (solver.sexpr() + "\n(check-sat)\n").encode()
    solver.set(timeout=15000)
    answer = solver.check()
    must(answer == z.unsat, "inconclusive or incorrect model")
    return dict(
        scope="Fixed object and ABI only, no compiler provenance, linked image or execution claim",
        object_sha256=PIN,
        text_sha256=TEXT,
        independent_objective_bits=65,
        solver=z.get_version_string(),
        disagreement=str(answer),
        query_sha256=sha256(query).hexdigest(),
        disassembler=tool(["/usr/bin/objdump", "--version"]).splitlines()[0],
        structure=shape,
    )


if __name__ == "__main__":
    raw = sys.stdin.buffer.read(16385)
    must(len(raw) <= 16384, "input limit")
    obj = bytes.fromhex(json.loads(raw)["object_hex"])
    print(json.dumps(check(obj), indent=2))
