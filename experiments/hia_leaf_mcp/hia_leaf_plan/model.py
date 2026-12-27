"""Independent limited decoder for admitted register forms, x86 semantics and two SMT checks."""

import struct
import z3 as z
import cvc5
from .base import need, Reject, sha


def object_code(raw, name, alignment):
    need(
        raw[:7] == b"\x7fELF\x02\x01\x01"
        and struct.unpack_from("<HH", raw, 16) == (1, 62),
        "ET_REL",
    )
    shoff = struct.unpack_from("<Q", raw, 40)[0]
    need(
        struct.unpack_from("<HHH", raw, 58) == (64, 7, 5)
        and len(raw) == shoff + 7 * 64,
        "sections",
    )
    sections = [
        struct.unpack_from("<IIQQQQIIQQ", raw, shoff + 64 * i) for i in range(7)
    ]

    def section(i):
        offset, n = sections[i][4:6]
        need(offset + n <= shoff, "bounds")
        return raw[offset : offset + n]

    def label(i):
        return section(5)[sections[i][0] :].split(b"\0", 1)[0]

    need(
        [label(i) for i in range(7)]
        == [
            b"",
            b".text",
            b".rela.text",
            b".symtab",
            b".strtab",
            b".shstrtab",
            b".note.GNU-stack",
        ],
        "section names",
    )
    need(
        [s[2] for s in sections] == [0, 6, 0, 0, 0, 0, 0]
        and not section(2)
        and not section(6),
        "permissions",
    )
    need(
        sections[1][8] == alignment and sections[1][4] % alignment == 0,
        "declared alignment",
    )
    text = section(1)
    need(
        len(section(3)) == 72
        and sections[3][6:8] == (4, 2)
        and struct.unpack_from("<IBBHQQ", section(3), 48) == (1, 18, 0, 1, 0, len(text))
        and section(4) == b"\0" + name.encode() + b"\0",
        "one exact entry",
    )
    return text


ALLOWED = {0, 1, 2, 6, 7, 8, 9, 10, 11}
NAMES = ("rax", "rcx", "rdx", None, None, None, "rsi", "rdi", "r8", "r9", "r10", "r11")
CONDS = {2: "b", 3: "ae", 4: "e", 5: "ne", 6: "be", 7: "a"}


def machine(text, params, events):
    """RSP is not expressible. Sole RET uses its ABI return slot. Track all other reads."""
    regs = dict(zip((7, 6, 2, 1, 8, 9), params))
    writers = {}
    last_flags = None
    flags = {}
    sites = []
    used = set()
    pos = 0

    def take(n, signed=False):
        nonlocal pos
        need(pos + n <= len(text), "truncated instruction")
        result = int.from_bytes(text[pos : pos + n], "little", signed=signed)
        pos += n
        return result

    def read(i):
        need(i in ALLOWED and i in regs, "uninitialized or forbidden register")
        if i in writers:
            inputs.add(writers[i])
        else:
            incoming.add(i)
        return regs[i]

    def write(i, v):
        need(i in ALLOWED and z.is_bv(v) and v.size() == 64, "invalid write")
        nonlocal dest
        dest = i
        used.add(i)
        regs[i] = v

    def condition(cc):
        need(cc in CONDS and CONDS[cc] in flags, "undefined flags")
        need(last_flags is not None, "undefined flags")
        inputs.add(last_flags)
        return flags[CONDS[cc]]

    def fields(rex):
        bits = take(1)
        need(bits >= 192, "memory addressing")
        return ((bits >> 3) & 7) + ((rex & 4) << 1), (bits & 7) + ((rex & 1) << 3)

    while pos < len(text):
        begin = pos
        inputs = set()
        incoming = set()
        dest = None
        prefix = take(1)
        if prefix == 0xC3:
            need(pos == len(text), "early return")
            sites.append([begin, pos, "ret"])
            answer = read(0)
            events.append((begin, pos, "ret", inputs, answer, ("ret",), incoming))
            return answer, {
                "instructions": len(sites),
                "register_writes": sorted(used),
                "sites": sites,
            }
        if prefix in (0x40, 0x41) and text[pos : pos + 1] == b"\x0f":
            take(1)
            cc = take(1)
            need(0x90 <= cc <= 0x9F, "setcc")
            index, d = fields(prefix)
            need(index == 0, "setcc field")
            write(d, (read(d) & bv(~255)) | z.If(condition(cc & 15), bv(1), bv(0)))
            mnemonic = "set." + CONDS[cc & 15]
            form = (mnemonic, NAMES[d])
        elif 0xB8 <= prefix <= 0xBF or prefix == 0x41:
            op = take(1) if prefix == 0x41 else prefix
            need(0xB8 <= op <= 0xBF, "imm32")
            d = (op - 0xB8) + (8 if prefix == 0x41 else 0)
            literal = take(4)
            write(d, bv(literal))
            form = ("mov32", NAMES[d], literal)
            mnemonic = "mov32"
        elif prefix in (0x40, 0x41):
            raise Reject("unsupported REX")
        else:
            need(prefix in (0x48, 0x49, 0x4C, 0x4D), "unrecognized opcode")
            op = take(1)
            if 0xB8 <= op <= 0xBF:
                need(prefix in (0x48, 0x49), "wide mov")
                d = op - 0xB8 + ((prefix & 1) << 3)
                literal = take(8)
                write(d, bv(literal))
                form = ("mov64", NAMES[d], literal)
                mnemonic = "mov64"
            elif op == 0x0F:
                second = take(1)
                d, s = fields(prefix)
                if second == 0xAF:
                    write(d, read(d) * read(s))
                    mnemonic = "imul"
                    flags = {}
                else:
                    need(0x40 <= second <= 0x4F, "cmov")
                    write(d, z.If(condition(second & 15), read(s), read(d)))
                    mnemonic = "cmov." + CONDS[second & 15]
                form = (mnemonic, NAMES[d], NAMES[s])
            elif op == 0xC1:
                group, d = fields(prefix)
                count = take(1)
                need(group in (4, 5) and 1 <= count <= 63, "shift")
                write(d, read(d) << count if group == 4 else z.LShR(read(d), count))
                flags = {}
                mnemonic = "shl" if group == 4 else "shr"
                form = (mnemonic, NAMES[d], count)
            else:
                index, d = fields(prefix)
                if op in (0x83, 0x81):
                    need(index in (0, 1, 4, 5, 6, 7), "ALU group")
                    mnemonic = {
                        0: "add",
                        1: "or",
                        4: "and",
                        5: "sub",
                        6: "xor",
                        7: "cmp",
                    }[index]
                    literal = take(1 if op == 0x83 else 4, True)
                    rhs = bv(literal)
                    form = (
                        mnemonic + (".i8" if op == 0x83 else ".i32"),
                        NAMES[d] if d in ALLOWED else None,
                        literal,
                    )
                else:
                    decode = {
                        1: "add",
                        9: "or",
                        0x21: "and",
                        0x29: "sub",
                        0x31: "xor",
                        0x39: "cmp",
                        0x89: "mov",
                    }
                    need(op in decode, "register opcode")
                    mnemonic = decode[op]
                    rhs = read(index)
                    form = (mnemonic, NAMES[d] if d in ALLOWED else None, NAMES[index])
                if mnemonic == "mov":
                    write(d, rhs)
                elif mnemonic == "cmp":
                    lhs = read(d)
                    flags = {
                        "b": z.ULT(lhs, rhs),
                        "be": z.ULE(lhs, rhs),
                        "a": z.UGT(lhs, rhs),
                        "ae": z.UGE(lhs, rhs),
                        "e": lhs == rhs,
                        "ne": lhs != rhs,
                    }
                else:
                    lhs = read(d)
                    value = {
                        "add": lambda: lhs + rhs,
                        "sub": lambda: lhs - rhs,
                        "and": lambda: lhs & rhs,
                        "or": lambda: lhs | rhs,
                        "xor": lambda: lhs ^ rhs,
                    }[mnemonic]()
                    write(d, value)
                    flags = {"e": value == 0, "ne": value != 0}
        if dest is not None:
            writers[dest] = begin
        if mnemonic in ("cmp", "and", "or", "xor", "add", "sub"):
            last_flags = begin
        events.append(
            (
                begin,
                pos,
                mnemonic,
                inputs,
                flags if dest is None else regs[dest],
                form,
                incoming,
            )
        )
        sites.append([begin, pos, mnemonic])
    raise Reject("missing return")


def bv(value):
    return z.BitVecVal(value, 64)


# Closed SSA interpreter and dual-solver bridge adapted from v5-wsp-timing.
def core(fn, x):
    # Interpret only the finite primitive vocabulary of this scalar profile.
    d = {a["name"]: b for a, b in zip(fn["params"], x, strict=True)}
    (block,) = fn["blocks"]
    assert fn["params"] == block["params"] and all(
        q["type"] == "u64" for q in fn["params"]
    )
    dispatch = {
        "int.add.wrap": lambda a, b: a + b,
        "int.sub.wrap": lambda a, b: a - b,
        "int.mul.wrap": lambda a, b: a * b,
        "bit.xor": lambda a, b: a ^ b,
        "bit.and": lambda a, b: a & b,
        "bit.or": lambda a, b: a | b,
        "select": z.If,
        "bool.or": z.Or,
        "bool.and": z.And,
        "compare.eq": lambda a, b: a == b,
        "compare.lt": z.ULT,
        "compare.le": z.ULE,
        "compare.gt": z.UGT,
        "compare.ge": z.UGE,
    }
    for r in block["ops"]:
        (out,) = r["out"]
        op = r["op"]
        v = (
            bv(r["attrs"]["value"])
            if op == "const"
            else dispatch[op](*[d[k] for k in r["args"]])
        )
        assert out["name"] not in d and (
            (z.is_bv(v) and out["type"] == "u64")
            or (z.is_bool(v) and out["type"] == "bool")
        )
        d[out["name"]] = v
    (out,) = block["term"]["values"]
    assert block["term"]["op"] == "ret"
    return d[out], d


def permute(predicate):
    """For cvc5 only, commute bvadd/bvmul in a shared DAG and prove both identities."""
    memo = {}
    count = 0
    ops = (z.Z3_OP_BADD, z.Z3_OP_BMUL)

    def walk(node):
        nonlocal count
        key = node.get_id()
        if key in memo:
            return memo[key]
        children = node.children()
        if not children:
            memo[key] = node
            return node
        kids = [walk(c) for c in children]
        if (
            node.decl().kind() in ops
            and len(kids) == 2
            and kids[0].hash() > kids[1].hash()
        ):
            kids.reverse()
            count += 1
        result = node.decl()(*kids)
        memo[key] = result
        return result

    sorted_predicate = walk(predicate)
    if not count:
        return predicate, 0
    x, y = z.BitVecs("lemma_x lemma_y", 64)
    return z.Or(sorted_predicate, x + y != y + x, x * y != y * x), count


def query(items, phase):
    """Reject any mismatched assertion. Unknown or timeout never counts as success."""
    need(bool(items), "empty assertions")
    predicate = z.Or(*[bad for _, bad in items])
    solver = z.SolverFor("QF_BV")
    solver.set(timeout=2000)
    solver.add(predicate)

    def serialize(s):
        smt = "(set-logic QF_BV)\n" + s.sexpr() + "\n(check-sat)\n"
        need(len(smt) <= 2**20, "query limit")
        return smt

    original = serialize(solver)
    zans = solver.check()
    if zans == z.sat:
        model = solver.model()
        bad = [
            line
            for line, cond in items
            if z.is_true(model.eval(cond, model_completion=True))
        ]
        raise Reject("not_equivalent", phase, lines=bad)
    need(zans == z.unsat, "solver_unknown", phase, solver="z3")
    reordered, swaps = permute(predicate)
    printer = z.SolverFor("QF_BV")
    printer.add(reordered)
    smt = serialize(printer)
    other = cvc5.Solver()
    other.setOption("tlimit-per", "2000")
    parser = cvc5.InputParser(other)
    parser.setStringInput(cvc5.InputLanguage.SMT_LIB_2_6, smt, "hia-plan")
    answers = []
    while True:
        command = parser.nextCommand()
        if command.isNull():
            break
        value = command.invoke(other, parser.getSymbolManager()).strip()
        if value:
            answers.append(value)
    need(answers == ["unsat"], "solver_inconclusive", phase, solver="cvc5")
    return {
        "z3_query_sha256": sha(original.encode()),
        "cvc5_query_sha256": sha(smt.encode()),
        "cvc5_commuted_bvadd_bvmul_nodes": swaps,
        "assertions": len(items),
        "z3": "unsat",
        "cvc5": "unsat",
    }
