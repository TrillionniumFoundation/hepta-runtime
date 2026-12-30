# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Propose an affine rewrite over HIA text and separately interpret verified Core."""
from dataclasses import dataclass
from hashlib import sha256
import re
import z3 as z
from machine import require


NAME = r"[A-Za-z_][A-Za-z0-9_]{0,127}"


@dataclass(frozen=True)
class Program:
    source: str
    module: str
    symbol: str
    width: int
    params: tuple
    lines: tuple
    result: str

    @property
    def interface(self):
        return self.symbol, self.width, len(self.params)


def parse(text):
    """A deliberately small spelling of the v2 format, without Python evaluation."""
    require(type(text) is str and text.isascii() and 1 <= len(text) <= 8192
            and text.endswith("\n") and "\r" not in text, "source envelope")
    lines = text[:-1].split("\n")
    require(6 <= len(lines) <= 54 and lines[3] == "block start(*)" and lines[-1] == "end",
            "expected one block with at most 48 operations")
    module = re.fullmatch(fr"hia-asm\.v2 hepta\.hia\.program\.v8 ({NAME})", lines[0])
    fn = re.fullmatch(fr"fn ({NAME})\(([^()]+)\) -> \((u8|u32)\) effects\(\) entry\(start\)", lines[2])
    require(module and fn and lines[1] == f"exports({fn[1]})", "expected one pure scalar export")
    params = tuple(fn[2].split(","))
    require(1 <= len(params) <= 8 and all(re.fullmatch(fr"{NAME}:{fn[3]}", x) for x in params),
            "expected one to eight same-width arguments")
    names = tuple(p.split(":")[0] for p in params)
    defined = set(names)
    require(len(defined) == len(params), "duplicate parameter")
    width = int(fn[3][1:])
    ops, literals = [], set()
    for line in lines[4:-2]:
        op = re.fullmatch(fr"  ({NAME}):{fn[3]} = (?:const (0|[1-9][0-9]{{0,9}})|"
                          fr"int\.(add|sub|mul)\.wrap\(({NAME}),({NAME})\))", line)
        require(op and op[1] not in defined, "unsupported instruction or duplicate SSA value")
        if op[2] is not None:
            require(int(op[2]) < 1 << width, "literal out of range")
            ops.append((op[1], "const", int(op[2]), None))
            literals.add(op[1])
        else:
            require(op[4] in defined and op[5] in defined, "unknown operand")
            require(op[3] != "mul" or op[4] in literals or op[5] in literals, "nonlinear product")
            ops.append((op[1], op[3], op[4], op[5]))
        defined.add(op[1])
    ret = re.fullmatch(fr"  ret\(({NAME})\)", lines[-2])
    require(ret and ret[1] in defined, "unknown result")
    return Program(text, module[1], fn[1], width, names, tuple(ops), ret[1])


def propose(p):
    """Represent a scalar by its constant and one coefficient per argument."""
    mod = 1 << p.width
    n = len(p.params)
    env = {x: [0] + [int(i == j) for j in range(n)] for i, x in enumerate(p.params)}
    for dest, kind, a, b in p.lines:
        if kind == "const":
            env[dest] = [a] + [0]*n
        elif kind == "mul":
            left, right = env[a], env[b]
            if any(left[1:]):
                left, right = right, left
            require(not any(left[1:]), "constant multiplier required")
            env[dest] = [(left[0]*x) % mod for x in right]
        else:
            sign = 1 if kind == "add" else -1
            env[dest] = [(x + sign*y) % mod for x, y in zip(env[a], env[b])]
    bias, *coeff = env[p.result]
    lines = p.source.splitlines()[:4]
    used = set(p.params)
    constants = {}

    def operation(rhs):
        i = len(lines)
        while f"fold{i}" in used:
            i += 1
        name = f"fold{i}"
        used.add(name)
        lines.append(f"  {name}:u{p.width} = {rhs}")
        return name

    def literal(k):
        if k not in constants:
            constants[k] = operation(f"const {k}")
        return constants[k]

    positive, negative = [], []
    for x, factor in zip(p.params, coeff):
        if factor == 1:
            positive.append(x)
        elif factor == mod - 1:
            negative.append(x)
        elif factor:
            positive.append(operation(f"int.mul.wrap({x},{literal(factor)})"))
    if bias or not positive:
        positive.append(literal(bias))
    value = positive[0]
    for kind, terms in (("add", positive[1:]), ("sub", negative)):
        for term in terms:
            value = operation(f"int.{kind}.wrap({value},{term})")
    lines.extend((f"  ret({value})", "end"))
    return "\n".join(lines) + "\n"


def reference(p, inputs):
    """Interpret the official verified Core, never the proposal's coefficient table."""
    from hepta.hia_agent_assembly import assemble_program

    verified = assemble_program(p.source.encode("ascii"))
    doc = verified.as_dict()
    fn, = doc["functions"]
    block, = fn["blocks"]
    typ = f"u{p.width}"
    params = [{"name": name, "type": typ} for name in p.params]
    require(doc["schema"] == "hepta.hia.program.v8" and doc["module"] == p.module
            and doc["exports"] == [p.symbol] and fn["name"] == p.symbol and not fn["effects"]
            and fn["params"] == block["params"] == params and fn["returns"] == [typ]
            and fn["entry"] == block["id"] == "start", "Core interface differs")
    env = {name: z.Extract(p.width-1, 0, x) for name, x in zip(p.params, inputs, strict=True)}
    for row in block["ops"]:
        dest, = row["out"]
        require(dest["type"] == typ, "mixed Core type")
        op = row["op"]
        if op == "const":
            value = z.BitVecVal(row["attrs"]["value"], p.width)
        else:
            a, b = (env[k] for k in row["args"])
            if op == "int.add.wrap":
                value = a + b
            elif op == "int.sub.wrap":
                value = a - b
            elif op == "int.mul.wrap" and (z.is_bv_value(a) or z.is_bv_value(b)):
                value = a * b
            else:
                raise ValueError("unsupported Core operation")
        env[dest["name"]] = value
    require(block["term"] == {"op": "ret", "values": [p.result]}, "Core return differs")
    return z.ZeroExt(64-p.width, env[p.result]), {
        "symbol": p.symbol, "width": p.width, "arity": len(inputs), "core_sha256": verified.sha256,
        "source_sha256": sha256(p.source.encode("ascii")).hexdigest(),
        "multiply_ops": sum(op["op"] == "int.mul.wrap" for op in block["ops"]),
    }
