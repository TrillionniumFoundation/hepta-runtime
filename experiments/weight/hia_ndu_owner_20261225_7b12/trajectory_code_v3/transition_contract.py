# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Closed three-word ABI for one root-lottery trajectory transition.

The caller owns full artifact identities, version fences and persistence.
This module neither selects a model nor authorizes an external action.
"""
TARGET = 'hia_lottery_trajectory_v1'
NODES = 396
NONE = 511
MASKS = (49, 51, 55, 59)
U64 = (1 << 64) - 1


def word(value):
    if type(value) is not int or not 0 <= value <= U64:
        raise ValueError('an exact unsigned 64-bit integer is required')
    return value


def state(node, tick, cursor, mask, action, phase=0, ticket=0):
    fields = ((node, 9), (tick, 3), (cursor, 3), (mask, 6),
              (action, 3), (phase, 2), (ticket, 2))
    out = shift = 0
    for value, bits in fields:
        if type(value) is not int or not 0 <= value < 1 << bits:
            raise ValueError('state field cannot be represented exactly')
        out |= value << shift
        shift += bits
    return out


def event(opcode, expected_cursor, child=NONE, child_tick=7):
    fields = ((opcode, 2), (expected_cursor, 3), (child, 9), (child_tick, 3))
    out = shift = 0
    for value, bits in fields:
        if type(value) is not int or not 0 <= value < 1 << bits:
            raise ValueError('event field cannot be represented exactly')
        out |= value << shift
        shift += bits
    return out


def edges(children):
    if type(children) not in (list, tuple) or len(children) not in (0, 1, 3):
        raise ValueError('the frozen graph has zero, one or three selected edges')
    if any(type(c) is not int or not 0 <= c < NODES for c in children):
        raise ValueError('complete child node is outside the frozen graph')
    if len(set(children)) != len(children):
        raise ValueError('repeated edge node')
    values = list(children) + [NONE] * (3 - len(children))
    return sum(v << (9 * i) for i, v in enumerate(values)) | len(children) << 27


def unpack_state(value):
    return {'node': value & 511, 'tick': (value >> 9) & 7,
            'cursor': (value >> 12) & 7, 'mask': (value >> 15) & 63,
            'action': (value >> 21) & 7, 'phase': (value >> 24) & 3,
            'ticket': (value >> 26) & 3}


def output(node, tick, cursor, action, done, ticket):
    return (node << 8) | (cursor << 17) | (tick << 20) | (action << 23) | (done << 26) | (ticket << 27)


def reference(arguments):
    """Independent integer contract; no native, model, probability or RNG call."""
    if type(arguments) not in (list, tuple) or len(arguments) != 3:
        raise ValueError('three u64 arguments required')
    s, command, es = [word(x) for x in arguments]
    v = unpack_state(s)
    n, t, c, m, a = [v[k] for k in ('node', 'tick', 'cursor', 'mask', 'action')]
    if s >= 1 << 28 or n >= NODES or t > 6 or c != t or m not in MASKS or a > 5:
        return 1
    if (t == 6) != (m == 49) or not m & (1 << a):
        return 1
    op, expected = command & 3, (command >> 2) & 7
    child, child_tick = (command >> 5) & 511, (command >> 14) & 7
    if command >= 1 << 17 or op > 1:
        return 2
    count = (es >> 27) & 3
    children = [(es >> (9 * i)) & 511 for i in range(3)]
    terminal = a in (0, 4, 5)
    if es >= 1 << 29 or count not in ((0,) if terminal else (1, 3)):
        return 3
    if any(x >= NODES for x in children[:count]) or any(x != NONE for x in children[count:]):
        return 3
    if len(set(children[:count])) != count:
        return 3
    if v['phase'] != 0:
        return 4
    if v['ticket'] != op:
        return 5
    if expected != c:
        return 6
    if op == 0:
        if child != NONE or child_tick != 7:
            return 7
        return output(n, t, c, a, 0, 1)
    if terminal:
        if child != NONE or child_tick != 7:
            return 7
        return output(n, t, c, a, 1, 2)
    if child not in children[:count] or child_tick != t + 1:
        return 7
    return output(child, t + 1, c + 1, a, 0, 2)


def decode(value):
    word(value)
    code = value & 255
    if code:
        if not 1 <= code <= 7 or value != code:
            raise ValueError('invalid error return or nonzero error payload')
        return {'code': code}
    if value >= 1 << 29:
        raise ValueError('noncanonical successful output')
    result = {'code': 0, 'node': (value >> 8) & 511,
              'cursor': (value >> 17) & 7, 'tick': (value >> 20) & 7,
              'action': (value >> 23) & 7, 'done': (value >> 26) & 1,
              'ticket': (value >> 27) & 3}
    if result['node'] >= NODES or result['tick'] > 6 or result['cursor'] != result['tick'] or result['action'] > 5 or result['ticket'] not in (1, 2):
        raise ValueError('successful output outside bounded trajectory domain')
    return result
