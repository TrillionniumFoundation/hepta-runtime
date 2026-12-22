# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import importlib.util
from contract import MAGIC, OUT_MAGIC, TARGET, MAX_ROWS, MAX_MASS, MAX_LOSS, SCALE, OUT_BYTES


def source_text():
    helper = Path(__file__).resolve().parents[1] / 'hia_support_edit_reachability_20261221_0b80/source/hia_builder.py'
    spec = importlib.util.spec_from_file_location('cvar_hia_builder', helper)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    b = module.Builder()
    b.lines[0] = 'hia-asm.v1 hepta.hia.program.v9 wsp_loss_tail_q20_v1'
    k = lambda x: b.const(x, 'u64')
    choose = lambda test, x, y: b.op('select', [test, x, y], x.typ)
    neg = lambda x: b.binary('int.sub.wrap', k(0), x)
    biased = lambda x: b.binary('bit.xor', x, k(1 << 63))
    c = b.fn(TARGET, [('g', 'readbuf'), ('out', 'mutbuf')], ['read', 'write', 'trap'])
    c['length'] = b.op('buffer.len', [c['g']], 'usize')
    c['outlen'] = b.op('buffer.len', [c['out']], 'usize')
    c = b.guard(b.cmp('ge', c['length'], b.const(64)), 1, c)
    for key, at in [('magic', 0), ('version', 8), ('count', 16), ('mass', 24),
                    ('p', 32), ('q', 40), ('scale', 48), ('reserved', 56)]:
        c[key] = b.load(c['g'], b.const(at))
    c = b.guard(b.all(*[b.cmp('eq', c[key], k(value)) for key, value in
                       [('magic', MAGIC), ('version', 1), ('scale', SCALE), ('reserved', 0)]]), 2, c)
    c = b.guard(b.all(b.cmp('ge', c['count'], k(1)), b.cmp('le', c['count'], k(MAX_ROWS)),
                     b.cmp('ge', c['mass'], k(1)), b.cmp('le', c['mass'], k(MAX_MASS)),
                     b.cmp('ge', c['p'], k(1)), b.cmp('le', c['p'], c['q']),
                     b.cmp('le', c['q'], k(256))), 3, c)
    c['n'] = b.cast(c['count'], 'usize')
    c = b.guard(b.all(b.cmp('eq', c['length'], b.add(b.const(64), b.mul(c['n'], b.const(16)))),
                     b.cmp('eq', c['outlen'], b.const(OUT_BYTES))), 1, c)
    base = [('g', 'readbuf'), ('out', 'mutbuf'), ('n', 'usize'), ('mass', 'u64'), ('p', 'u64'), ('q', 'u64')]
    state = base + [('i', 'usize'), ('previous', 'u64'), ('total', 'u64'), ('remaining', 'u64'),
                    ('mean_pos', 'u64'), ('mean_neg', 'u64'), ('tail_pos', 'u64'), ('tail_neg', 'u64'), ('selected', 'u64')]
    b.jump('scan', [c[x] for x, _ in base] + [b.const(0), k(MAX_LOSS), k(0), b.mul(c['p'], c['mass'])] + [k(0)] * 5)
    c = b.block('scan', state)
    b.branch(b.cmp('lt', c['i'], c['n']), 'row', list(c.values()), 'finish', list(c.values()))
    c = b.block('row', state)
    at = b.add(b.const(64), b.mul(c['i'], b.const(16)))
    c['loss'] = b.load(c['g'], at)
    c['weight'] = b.load(c['g'], at, 8)
    c['magnitude'] = choose(b.cmp('gt', c['loss'], k(MAX_LOSS)), neg(c['loss']), c['loss'])
    c = b.guard(b.cmp('le', c['magnitude'], k(MAX_LOSS)), 4, c)
    c = b.guard(b.all(b.cmp('ge', c['weight'], k(1)), b.cmp('le', c['weight'], c['mass'])), 5, c)
    c = b.guard(b.cmp('le', biased(c['loss']), biased(c['previous'])), 6, c)
    c['new_total'] = b.add(c['total'], c['weight'])
    c = b.guard(b.cmp('le', c['new_total'], c['mass']), 5, c)
    negative = b.cmp('gt', c['loss'], k(MAX_LOSS))
    capacity = b.mul(c['q'], c['weight'])
    take = choose(b.cmp('lt', capacity, c['remaining']), capacity, c['remaining'])
    mean = b.mul(c['magnitude'], c['weight'])
    tail = b.mul(c['magnitude'], take)
    mp = b.add(c['mean_pos'], choose(negative, k(0), mean))
    mn = b.add(c['mean_neg'], choose(negative, mean, k(0)))
    tp = b.add(c['tail_pos'], choose(negative, k(0), tail))
    tn = b.add(c['tail_neg'], choose(negative, tail, k(0)))
    selected = b.add(c['selected'], choose(b.cmp('gt', take, k(0)), k(1), k(0)))
    b.jump('scan', [c[x] for x, _ in base] + [b.add(c['i'], b.const(1)), c['loss'], c['new_total'],
           b.binary('int.sub.checked', c['remaining'], take), mp, mn, tp, tn, selected])
    c = b.block('finish', state)
    c = b.guard(b.all(b.cmp('eq', c['total'], c['mass']), b.cmp('eq', c['remaining'], k(0))), 5, c)

    def bounds(pos, minus, denominator):
        negative = b.cmp('gt', minus, pos)
        magnitude = choose(negative, b.binary('int.sub.wrap', minus, pos), b.binary('int.sub.wrap', pos, minus))
        floor = b.binary('int.div.checked', magnitude, denominator)
        remainder = b.binary('int.rem.checked', magnitude, denominator)
        ceil = b.add(floor, choose(b.cmp('ne', remainder, k(0)), k(1), k(0)))
        return choose(negative, neg(ceil), floor), choose(negative, neg(floor), ceil)

    mean_lo, mean_hi = bounds(c['mean_pos'], c['mean_neg'], c['mass'])
    tail_capacity = b.mul(c['p'], c['mass'])
    tail_lo, tail_hi = bounds(c['tail_pos'], c['tail_neg'], tail_capacity)
    words = [k(OUT_MAGIC), k(1), b.cast(c['n'], 'u64'), c['mass'], c['p'], c['q'],
             mean_lo, mean_hi, tail_lo, tail_hi, tail_capacity, c['selected'],
             c['mean_pos'], c['mean_neg'], c['tail_pos'], c['tail_neg']]
    for i, word in enumerate(words):
        b.op('buffer.store.u64.le', [c['out'], b.const(i * 8), word])
    b.ret(b.const(0, 'u32'))
    b.end()
    return '\n'.join(b.lines) + '\n'


if __name__ == '__main__':
    Path(__file__).with_name('loss_tail.hepta').write_text(source_text())
