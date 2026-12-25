# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit finite counterexamples, independent of HIA code generation."""
from transition_contract import state, event, edges


def append_negative_cases(add, valid, continuations):
    for index, first in [(0, 28), (1, 17), (2, 29)]:
        for bit in range(first, 64):
            args = list(valid)
            args[index] |= 1 << bit
            add(f'reserved-word{index}-bit{bit}', args, index + 1, 'reserved_high_bits')
    n, t, m, a, children = next(r for r in continuations if len(r[4]) == 3)
    cont = [state(n, t, t, m, a, ticket=1), event(1, t, children[0], t + 1), edges(children)]
    offsets = {'node': (0, 511), 'tick': (9, 7), 'cursor': (12, 7),
               'mask': (15, 63), 'action': (21, 7), 'phase': (24, 3), 'ticket': (26, 3)}
    bad = [('node', 396, 1), ('node', 511, 1), ('tick', 7, 1), ('cursor', 7, 1),
           ('mask', 0, 1), ('mask', 1, 1), ('mask', 63, 1), ('mask', 49, 1),
           ('action', 6, 1), ('action', 7, 1)]
    bad += [('phase', x, 4) for x in (1, 2, 3)]
    bad += [('ticket', x, 5) for x in (0, 2, 3)]
    for field, value, code in bad:
        at, mask = offsets[field]
        args = list(cont)
        args[0] = (args[0] & ~(mask << at)) | value << at
        add(f'invalid-{field}-{value}', args, code, 'invalid_fields')
    for cursor in range(7):
        if cursor != t:
            add(f'stale-cursor-{cursor}', [cont[0], event(1, cursor, children[0], t + 1), cont[2]], 6, 'stale_cursor')
    for op in (2, 3):
        add(f'invalid-opcode-{op}', [cont[0], event(op, t), cont[2]], 2, 'invalid_opcode')
    for count in (0, 2):
        add(f'invalid-edge-count-{count}', [cont[0], cont[1], (cont[2] & ((1 << 27) - 1)) | count << 27], 3, 'invalid_edges')
    for slot in range(3):
        for value in (396, 511):
            eword = (cont[2] & ~(511 << (9 * slot))) | value << (9 * slot)
            add(f'bad-child-slot{slot}-{value}', [cont[0], cont[1], eword], 3, 'invalid_edges')
    repeated = children[0] | children[0] << 9 | children[2] << 18 | 3 << 27
    add('duplicate-edge', [cont[0], cont[1], repeated], 3, 'invalid_edges')
    for first, second in ((0, 2), (1, 2)):
        values = list(children)
        values[second] = values[first]
        repeated = sum(v << (9 * i) for i, v in enumerate(values)) | 3 << 27
        add(f'duplicate-edge-{first}-{second}', [cont[0], cont[1], repeated], 3, 'invalid_edges')
    for illegal in (2, 3):
        add(f'legal-mask-missing-action-{illegal}',
            [state(n, t, t, 51, illegal, ticket=1), cont[1], cont[2]], 1, 'invalid_fields')
    add('nonterminal-mask-at-tick6', [state(395, 6, 6, 51, 0), event(0, 6), edges([])], 1, 'invalid_fields')
    add('continuation-without-child', [cont[0], event(1, t), cont[2]], 7, 'illegal_terminal_event')
    add('issue-sentinel-wrong-tick', [valid[0], event(0, 0, 511, 0), valid[2]], 7, 'illegal_terminal_event')
    one_bad_unused = children[0] | 0 << 9 | 511 << 18 | 1 << 27
    add('one-edge-bad-unused-slot', [cont[0], cont[1], one_bad_unused], 3, 'invalid_edges')
    inactive = list(valid)
    inactive[2] &= ~511
    add('inactive-edge-not-sentinel', inactive, 3, 'invalid_edges')
    for n, t, m, a, children in continuations:
        wrong = next(c for c in range(396) if c not in children)
        args = [state(n, t, t, m, a, ticket=1), event(1, t, wrong, t + 1), edges(children)]
        add(f'node{n}-action{a}-wrong-edge', args, 7, 'every_continuation_wrong_edge')
        args = [args[0], event(1, t, children[0], t), args[2]]
        add(f'node{n}-action{a}-wrong-tick', args, 7, 'every_continuation_wrong_tick')
    add('issue-with-child', [valid[0], event(0, 0, 0, 0), valid[2]], 7, 'illegal_terminal_event')
    add('terminal-with-child', [valid[0] | 1 << 26, event(1, 0, 0, 0), valid[2]], 7, 'illegal_terminal_event')
    for ticket in (1, 2, 3):
        add(f'issue-ticket-state-{ticket}', [valid[0] | ticket << 26, valid[1], valid[2]], 5, 'invalid_ticket')
