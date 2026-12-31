# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Decode just the A64 words in the three frozen ET_REL objects. Never load them."""
import hashlib
import struct
import z3


def require(ok, why):
    if not ok:
        raise ValueError(str(why))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def extract(data, export):
    def fields(fmt, start):
        return struct.unpack_from("<" + fmt, data, start)

    head = fields("16sHHIQQQIHHHHHH", 0)
    ident, kind, arch, version, entry, ph, sh, flags, hdr, psz, pn, ssz, count, names = head
    require(ident == b"\x7fELF\x02\x01\x01" + bytes(9) and (kind, arch, version) == (1, 183, 1),
            "little-endian ELF64 ET_REL AArch64")
    require((entry, ph, flags, hdr, psz, pn, ssz, count, names) == (0, 0, 0, 64, 0, 0, 64, 5, 4),
            "ELF layout")
    require(sh + ssz * count == len(data), "section extent")
    sections = [fields("IIQQQQIIQQ", sh + i * ssz) for i in range(count)]

    def section(i):
        off, n = sections[i][4:6]
        require(64 <= off < off + n <= sh, "section bounds")
        return data[off:off + n]

    def label(strings, index):
        return strings[index:strings.index(0, index)].decode("ascii")

    require(not any(sections[0]), "null section")
    require([label(section(4), s[0]) for s in sections[1:]] ==
            [".text", ".symtab", ".strtab", ".shstrtab"], "section names")
    require([s[1] for s in sections] == [0, 1, 2, 3, 3] and sections[1][2:5] == (6, 0, 64),
            "closed object without relocations")
    code, table, names = map(section, (1, 2, 3))
    require(sections[2][6] == 3 and sections[2][9] == 24 and not len(table) % 24
            and table[:24] == bytes(24), "symbol table")
    labels, end, globals_ = {}, 0, []
    for offset in range(24, len(table), 24):
        pos, info, other, section_id, first, size = struct.unpack_from("<IBBHQQ", table, offset)
        name = label(names, pos)
        require(info in (2, 18) and (other, section_id) == (0, 1), "function symbol")
        require(name not in labels and first == end and size > 0 and size % 4 == 0, "symbol extent")
        if info == 18:
            globals_.append(name)
        end = first + size
        labels[name] = (first, end)
    require(globals_ == [export] and end == len(code), "one public entry and full .text")
    words = [word for word, in struct.iter_unpack("<I", code)]
    return words, labels, digest(code)


def signed(imm, n):
    bit = 1 << (n - 1)
    return (imm ^ bit) - bit


def bv(n):
    return z3.BitVecVal(n, 64)


def expect(formula, status=z3.unsat):
    solver = z3.SolverFor("QF_BV")
    solver.set(timeout=5000)
    solver.add(formula)
    actual = solver.check()
    require(actual == status, (actual, status, formula))


def paths(words, labels, entry, x0):
    """PC is a byte offset relative to .text. SP is relative to entry SP.
    The code and stack are disjoint. A word load must have a store in its
    own active frame. A local BL saves a fresh return obligation.
    """
    lr, base = z3.BitVecs("caller_lr code_base", 64)
    finished = []

    def walk(pc, fn, sp, parent, regs, slots, zero, guard, trace, returns, closed, low):
        start, stop = labels[fn]
        require(start <= pc < stop and not pc % 4 and pc not in trace, ("acyclic PC", fn, pc))
        trace = trace + [pc]
        w = words[pc // 4]
        nxt = pc + 4
        if w == 0xD14007FF:                           # sub sp, sp, #1, lsl #12
            require(sp == parent and pc == start, "frame open")
            sp -= 4096
            low = min(low, sp)
        elif w == 0x914007FF:                         # add sp, sp, #1, lsl #12
            require(sp == parent - 4096, "frame close")
            sp = parent
            slots = {key: value for key, value in slots.items() if key >= sp}
        elif w & 0xFFC003E0 in (0xF90003E0, 0xF94003E0):  # STR/LDR Xt, [SP,#imm12*8]
            r, delta = w & 31, ((w >> 10) & 4095) * 8
            require(r in (0, 1, 30) and sp == parent - 4096 and delta + 8 <= 4096, "frame slot")
            address = sp + delta
            if w & (1 << 22):
                require(address in slots, "read before store")
                regs[r] = slots[address]
            else:
                slots[address] = regs[r]
        elif w in (0xD3401C00, 0xD3400000):          # UBFM X0,X0,#0,#7 or #0
            regs[0] = regs[0] & bv((1 << (((w >> 10) & 63) + 1)) - 1)
        elif w & 0xFF80001F in (0xD2800000, 0xF2800000):  # MOVZ or MOVK X0
            shift, val = 16 * ((w >> 21) & 3), (w >> 5) & 65535
            keep = (regs[0] & ~bv(65535 << shift)) if w & (1 << 29) else bv(0)
            regs[0] = keep | bv(val << shift)
        elif w == 0x8B010000:                        # ADD X0, X0, X1
            regs[0] = regs[0] + regs[1]
        elif w == 0xCB010000:                        # SUB X0, X0, X1
            regs[0] = regs[0] - regs[1]
        elif w == 0xEB01001F:                        # SUBS XZR,X0,X1. Only Z is used.
            zero = regs[0] - regs[1] == bv(0)
        elif w == 0x9A9F17E0:                        # CSINC X0,XZR,XZR,NE
            require(zero is not None, "undefined Z")
            regs[0] = z3.If(zero, bv(1), bv(0))
        elif w & 0xFF00001F == 0xB4000000:           # CBZ X0, #imm19
            cond = regs[0] == bv(0)
            target = pc + 4 * signed((w >> 5) & 0x7FFFF, 19)
            walk(target, fn, sp, parent, dict(regs), dict(slots), zero, z3.And(guard, cond),
                 trace, returns, closed, low)
            guard = z3.And(guard, z3.Not(cond))
        elif w >> 26 in (0x05, 0x25):                # B or BL #imm26 from this instruction
            target = pc + 4 * signed(w & 0x3FFFFFF, 26)
            if w >> 26 == 0x25:
                callee, = [key for key, (lo, _) in labels.items() if lo == target]
                require(callee != fn and sp == parent - 4096, "local call")
                regs[30] = base + bv(nxt)
                returns = returns + [(fn, parent, nxt)]
                fn, parent = callee, sp
            nxt = target
        elif w == 0xD65F03C0:                        # RET X30
            require(sp == parent, "balanced frame")
            if returns:
                fn, parent, nxt = returns[-1]
                returns = returns[:-1]
                # Continuing at nxt is conditional on discharging this goal.
                closed = closed + [regs[30] == base + bv(nxt)]
            else:
                require(sp == 0 and not slots, "final stack balance")
                finished.append((guard, regs[0], z3.And(*closed, regs[30] == lr), trace, -low))
                return
        else:
            raise ValueError(f"unsupported word at {pc:#x}: {w:08x}")
        walk(nxt, fn, sp, parent, regs, slots, zero, guard, trace, returns, closed, low)

    walk(labels[entry][0], entry, 0, 0, {0: x0, 30: lr}, {}, None, z3.BoolVal(True), [], [], [], 0)
    require({pc for row in finished for pc in row[3]} == set(range(0, 4 * len(words), 4)),
            "unvisited .text bytes")
    return finished


def prove(data, export, meaning, expected, contrast):
    words, labels, text_sha = extract(data, export)
    full = z3.BitVec("original_x0", 64)
    x = z3.Extract(7, 0, full)
    source = meaning(x)
    formula = expected(x)
    require(source.size() == formula.size() == 8, "result type")
    expect(source != formula)
    rows = paths(words, labels, export, full)
    expect(z3.Not(z3.Or(*(r[0] for r in rows))))
    evidence = []
    for i, (guard, out, returned, trace, depth) in enumerate(rows):
        expect(guard, z3.sat)
        for previous in rows[:i]:
            expect(z3.And(guard, previous[0]))
        expect(z3.And(guard, z3.Not(returned)))
        expect(z3.And(guard, out != z3.ZeroExt(56, source)))
        # Characterize the exact input domain of every successful path.
        if len(rows) == 1:
            domain = "all"
        else:
            require(len(rows) == 2, "unexpected path count")
            domain = "zero" if i == 1 else "nonzero"
            expect(guard != (x == 0 if domain == "zero" else x != 0))
        evidence.append({"domain": domain, "trace": trace, "stack_bytes": depth,
                         "wrong_return_address": "unsat", "wrong_x0": "unsat"})
    # A deliberately different arithmetic specification must be distinguishable.
    expect(z3.Or(*(z3.And(cond, out != z3.ZeroExt(56, contrast(x)))
                   for cond, out, *_ in rows)), z3.sat)
    return {"text_sha256": text_sha, "symbols": labels,
            "words": [f"{word:08x}" for word in words], "paths": evidence,
            "source_difference": "unsat", "uncovered_inputs": "unsat",
            "alternative_difference": "sat"}
