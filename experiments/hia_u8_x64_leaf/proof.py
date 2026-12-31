# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""QF_BV checks on the x86-64 leaf instruction subset. Never execute object bytes."""
from hashlib import sha256
from pathlib import Path
import sys
import z3 as z

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from check import inspect_leaf, need, WINDOWS


def low(x):
    return z.Extract(7, 0, x)


def _operand(x, win, reg):
    # Input arrives in RCX on Windows or RDI under SysV.
    need(reg == (1 if win else 7), "argument register")
    return x


def effect(code, win, x):
    """Interpret bytes directly. Only EAX/AL and arithmetic flags may be written."""
    need(code[-1] == 0xc3, "near return")
    i, eax, trace = 0, None, []
    at = lambda: code[i:]
    while i < len(code)-1:
        pos = i
        if at().startswith(b"\x31\xc0"):
            eax = z.BitVecVal(0, 32)
            i += 2
        elif code[i] in (0xb0, 0x04):
            need(eax is not None, "AL defined")
            value = z.BitVecVal(code[i+1], 8)
            if code[i] == 4:
                value += low(eax)
            eax = z.Concat(z.Extract(31, 8, eax), value)
            i += 2
        elif at().startswith(b"\x0f\xb6\xc0"):
            need(eax is not None, "AL defined")
            eax = z.ZeroExt(24, low(eax))
            i += 3
        elif at().startswith(b"\x0f\xb6\xc1") or at().startswith(b"\x40\x0f\xb6\xc7"):
            rex = int(code[i] == 0x40)
            need(bool(rex) != win, "byte register")
            eax = z.ZeroExt(24, low(_operand(x, win, code[i+2+rex] & 7)))
            i += 3 + rex
        elif code[i] == 0x89:
            reg = code[i+1]
            need(reg & 0xc7 == 0xc0, "MOV EAX")
            eax = z.Extract(31, 0, _operand(x, win, (reg >> 3) & 7))
            i += 2
        elif code[i] == 0x6b:
            modrm = code[i+1]
            need(modrm & 0xf8 == 0xc0, "IMUL EAX")
            arg = z.Extract(31, 0, _operand(x, win, modrm & 7))
            eax = arg * z.SignExt(24, z.BitVecVal(code[i+2], 8))
            i += 3
        elif at().startswith(b"\x0f\xaf\xc0"):
            need(eax is not None, "EAX defined")
            eax = eax * eax
            i += 3
        elif code[i] == 0x8d:
            mod, rm = code[i+1] >> 6, code[i+1] & 7
            need(mod < 2 and code[i+1] & 56 == 0, "LEA EAX")
            i += 2
            if rm == 4:
                sib = code[i]
                addr = _operand(x, win, sib & 7)
                addr = addr + (_operand(x, win, (sib >> 3) & 7) << (sib >> 6))
                i += 1
            else:
                addr = _operand(x, win, rm)
            if mod == 1:
                addr = addr + z.SignExt(56, z.BitVecVal(code[i], 8))
                i += 1
            eax = z.Extract(31, 0, addr)
        else:
            raise ValueError("instruction")
        trace.append((pos, code[pos:i].hex()))
    need(eax is not None and i == len(code)-1, "exact boundary")
    return z.ZeroExt(32, eax), trace + [(i, "c3")]


def prove(target, obj, plan):
    report = inspect_leaf(target, obj, plan)
    x = z.BitVec("argument", 64)
    result, trace = effect(report["text"], target == WINDOWS, x)
    factor = low(x) if plan["shape"] == "square" else z.BitVecVal(plan["multiplier"], 8)
    expected = z.ZeroExt(56, low(x) * factor + plan["offset"])
    solver = z.SolverFor("QF_BV")
    solver.set(timeout=10000)
    solver.add(result != expected)
    need(solver.check() == z.unsat, "64-bit counterexample or unknown")
    return dict(target=target, object=report["sha256"], text=report["text_sha256"],
                plan=plan, instructions=trace, formula="unsat",
                table=sha256(report["values"]).hexdigest())


if __name__ == "__main__":
    import json
    from verify import frozen
    results = [prove(*args) for args in frozen()]
    need(len(results) == 52, "suite")
    print(json.dumps(dict(proved=len(results), arguments=64, observations="rax_after_body",
                          results=results), sort_keys=True, separators=(",", ":")))
