# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate the actual scalar HIA transition implementation; no compiler call."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'native'))
from hia_builder import Builder
from transition_contract import TARGET


def source_text():
    b = Builder()
    b.lines[0] = 'hia-asm.v1 hepta.hia.program.v9 lottery_trajectory_v1'
    c = b.fn(TARGET, [('s', 'u64'), ('event', 'u64'), ('edges', 'u64')], ['trap'])

    def u(x): return b.const(x, 'u64')
    def band(x, y): return b.binary('bit.and', x, y)
    def shr(x, n): return b.binary('int.shr.checked', x, u(n))
    def field(x, start, mask): return band(shr(x, start), u(mask))
    def eq(x, y): return b.cmp('eq', x, u(y))
    def either(x, values): return b.any(*[eq(x, v) for v in values])

    for name, at, mask in [('node', 0, 511), ('tick', 9, 7), ('cursor', 12, 7),
                           ('mask', 15, 63), ('action', 21, 7), ('phase', 24, 3), ('ticket', 26, 3)]:
        c[name] = field(c['s'], at, mask)
    c = b.guard(b.all(b.cmp('lt', c['s'], u(1 << 28)),
        b.cmp('lt', c['node'], u(396)), b.cmp('le', c['tick'], u(6)),
        b.cmp('eq', c['cursor'], c['tick']), either(c['mask'], (49, 51, 55, 59)),
        b.cmp('lt', c['action'], u(6))), 1, c)
    time_matches = b.cmp('eq', eq(c['tick'], 6), eq(c['mask'], 49))
    present = b.cmp('ne', band(c['mask'], b.binary('int.shl.checked', u(1), c['action'])), u(0))
    c = b.guard(b.all(time_matches, present), 1, c)
    for name, at, mask in [('op', 0, 3), ('expected', 2, 7), ('child', 5, 511), ('child_tick', 14, 7)]:
        c[name] = field(c['event'], at, mask)
    c = b.guard(b.all(b.cmp('lt', c['event'], u(1 << 17)), b.cmp('le', c['op'], u(1))), 2, c)
    c['count'] = field(c['edges'], 27, 3)
    for i in range(3): c['e' + str(i)] = field(c['edges'], 9 * i, 511)
    c['terminal'] = either(c['action'], (0, 4, 5))
    counts_ok = b.op('select', [c['terminal'], eq(c['count'], 0), either(c['count'], (1, 3))], 'bool')
    valid = [b.cmp('lt', c['edges'], u(1 << 29)), counts_ok]
    for i in range(3):
        active = b.cmp('gt', c['count'], u(i))
        valid.append(b.op('select', [active, b.cmp('lt', c['e' + str(i)], u(396)), eq(c['e' + str(i)], 511)], 'bool'))
    unique = b.all(b.cmp('ne', c['e0'], c['e1']), b.cmp('ne', c['e0'], c['e2']), b.cmp('ne', c['e1'], c['e2']))
    valid.append(b.any(b.cmp('ne', c['count'], u(3)), unique))
    c = b.guard(b.all(*valid), 3, c)
    c = b.guard(eq(c['phase'], 0), 4, c)
    c = b.guard(b.cmp('eq', c['ticket'], c['op']), 5, c)
    c = b.guard(b.cmp('eq', c['expected'], c['cursor']), 6, c)
    c['issue'] = eq(c['op'], 0)
    no_child = b.all(eq(c['child'], 511), eq(c['child_tick'], 7))
    at_edge = b.any(*[b.all(b.cmp('gt', c['count'], u(i)), b.cmp('eq', c['child'], c['e' + str(i)])) for i in range(3)])
    continuation = b.all(at_edge, b.cmp('eq', c['child_tick'], b.add(c['tick'], u(1))))
    valid_child = b.op('select', [b.any(c['issue'], c['terminal']), no_child, continuation], 'bool')
    c = b.guard(valid_child, 7, c)
    advance = b.all(b.op('bool.not', [c['issue']], 'bool'), b.op('bool.not', [c['terminal']], 'bool'))
    node = b.op('select', [advance, c['child'], c['node']], 'u64')
    tick = b.op('select', [advance, b.add(c['tick'], u(1)), c['tick']], 'u64')
    cursor = b.op('select', [advance, b.add(c['cursor'], u(1)), c['cursor']], 'u64')
    done = b.all(b.op('bool.not', [c['issue']], 'bool'), c['terminal'])
    ticket = b.op('select', [c['issue'], u(1), u(2)], 'u64')
    fields = [(node, 8), (cursor, 17), (tick, 20), (c['action'], 23),
              (b.op('select', [done, u(1), u(0)], 'u64'), 26), (ticket, 27)]
    result = u(0)
    for value, shift in fields:
        result = b.binary('bit.or', result, b.binary('int.shl.checked', value, u(shift)))
    b.ret(b.cast(result, 'u32'))
    b.end()
    return '\n'.join(b.lines) + '\n'


if __name__ == '__main__':
    Path(sys.argv[1]).write_text(source_text())
