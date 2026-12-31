# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Decode each pinned loop. Prove lane equality and inductive index bounds."""
from hashlib import sha256
import json
from pathlib import Path
import z3 as z


def need(test, label):
    if not test:
        raise ValueError(label)


def obligation(bad, label, result=z.unsat):
    solver = z.Solver()
    solver.set(timeout=60000)
    solver.add(bad)
    status = solver.check()
    need(status == result, (label, status, solver.reason_unknown()))


def expected(name, args):
    a, b, c, d, e, f = args
    mask = (d & ~c) | e
    altered = mask ^ f
    product = (a + b) * altered
    return {
        'mix': z.If(z.ULT(a, b), a * b, a ^ b),
        'exchange': z.If((c & 1) != 0, b, a),
        'logic': z.If(z.And(z.ULT(c, d), z.Or(z.ULE(e, f), z.ULT(f, a))),
                      z.If(b != c, product, altered), z.If(a == b, product - d, mask)),
        'saturate': z.If(z.ULT(a + b, a), z.BitVecVal(-1, 32), a + b),
        'z': a * 65537 + b,
    }[name]


def lane(arity, words, result, args):
    mask = lambda x: z.If(x, z.BitVecVal(-1, 32), z.BitVecVal(0, 32))
    binary = {
        0x4ea08400: lambda a, b: a + b,
        0x6ea08400: lambda a, b: a - b,
        0x4ea09c00: lambda a, b: a * b,
        0x6e201c00: lambda a, b: a ^ b,
        0x4e201c00: lambda a, b: a & b,
        0x4ea01c00: lambda a, b: a | b,
        0x4e601c00: lambda a, b: a & ~b,
        0x6ea03400: lambda a, b: mask(z.UGT(a, b)),
        0x6ea03c00: lambda a, b: mask(z.UGE(a, b)),
        0x6ea08c00: lambda a, b: mask(a == b),
    }
    unary = {
        0x4f305400: lambda x: x << 16,
        0x4f3f5400: lambda x: x << 31,
        0x4f210400: lambda x: x >> 31,
    }
    reg = dict(enumerate(args[:arity]))
    for w in words:
        d, n, m = w & 31, w >> 5 & 31, w >> 16 & 31
        need(d < 8 or d >= 16, 'callee-saved vector')
        key = w & ~0x1f03ff
        if (w & ~1023) in unary:
            reg[d] = unary[w & ~1023](reg[n])
        elif key == 0x6e601c00:
            reg[d] = (reg[d] & reg[n]) | (~reg[d] & reg[m])
        else:
            reg[d] = binary[key](reg[n], reg[m])
    return reg[result]


def branch(code, pc, base, target):
    w = code[pc]
    need(w & ~0xffffe0 == base, 'branch family')
    imm = (w >> 5) & 0x7ffff
    need(pc + (imm if imm < 0x40000 else imm - 0x80000) == target, 'branch target')


def contract(case):
    name, arity = case['name'].removeprefix('hia_batch_'), case['params']
    need(arity == {'mix': 2, 'exchange': 3, 'logic': 6, 'saturate': 2, 'z': 2}[name], name)
    code = [int(w, 16) for w in case['words']]
    raw = b''.join(w.to_bytes(4, 'little') for w in code)
    need(sha256(raw).hexdigest() == case['objects'][0]['text'], 'text digest')
    # Two loops with identical lane bodies. Decode the branch displacement
    # relative to each individual PC, including both empty-loop exits.
    k, residual = divmod(len(code) - 11, 2)
    need(not residual and k >= arity, 'loop size')
    pivot, tail, end = 3 + k, 7 + k, len(code) - 3
    need(code[0] == 0xf10010ff and code[pivot:pivot+2] == [0xd10010e7, 0xf10010ff]
         and code[end] == 0xf10004e7 and code[-1] == 0xd65f03c0, 'count and ret')
    branch(code, 1, 0x54000003, tail-1)
    branch(code, pivot+2, 0x54000002, 2)
    branch(code, tail-1, 0xb4000007, end+2)
    branch(code, end+1, 0x54000001, tail)
    args = z.BitVecs('a b c d e f', 32)
    spec = expected(name, args)
    for start, stop, load, store in [(2, pivot, 0x3cc10400, 0x3c8104c0),
                                     (tail, end, 0xbc404400, 0xbc0044c0)]:
        need(code[start:start+arity] == [load + j*33 for j in range(arity)], 'post loads')
        need(code[stop-1] & ~31 == store, 'post store')
        v = lane(arity, code[start+arity:stop-1], code[stop-1] & 31, args)
        obligation(v != spec, (name, start))
        # Substituting the first input for the store must admit a witness.
        obligation(args[0] != spec, (name, 'wrong store'), z.sat)
    print('NEON lane equality', name, len(code), 'two bodies and two controls')


def invariant():
    # A valid input interval and the disjoint output both contain n u32s.
    # The address assumption includes a representable one-past pointer.
    n, i, r, p = z.Ints('n i r p')
    state = z.And(n >= 0, i >= 0, r >= 0, i + r == n, p >= 0, p + 4*n < 2**64)
    for step in (1, 4):
        pre = z.And(state, r >= step, r < 4 if step == 1 else True)
        new_i, new_r = i + step, r - step
        post = z.And(new_i + new_r == n, new_r >= 0, new_r < r,
                     p <= p + 4*i, p + 4*i + 4*step <= p + 4*n,
                     p + 4*i + 4*step == p + 4*new_i, new_i <= n)
        obligation(z.And(pre, z.Not(post)), ('step', step))
        obligation(z.And(pre, p + 4*i + 4*(step+1) > p + 4*n),
                   ('wrong width', step), z.sat)
    obligation(z.And(state, r == 0, i != n), 'exit')
    print('NEON index invariant and termination under range contracts')


if __name__ == '__main__':
    data = Path(__file__).with_name('bindings.json').read_bytes()
    need(sha256(data).hexdigest() == '694f781c5795da683f7715aa6395e0be438ec54181deb289a9fad43a9f8d8f30',
         'binding digest')
    for record in json.loads(data)['cases']:
        contract(record)
    invariant()
