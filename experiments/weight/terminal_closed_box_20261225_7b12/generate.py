"""Generate a 59-op u64 Core gate for complete clipped Q16 cells."""
import json

SCALE = 65536
MAX_OPS = 64


def build(scale=SCALE):
    if type(scale) is not int or scale not in (2, 4, 8, SCALE):
        raise ValueError('only the frozen even qualification scales are admitted')
    ops = []

    def emit(name, op, args=(), typ='u64', attrs=None):
        ops.append({'op': op, 'args': list(args), 'out': [{'name': name, 'type': typ}], 'attrs': attrs or {}})
        return name

    constants = {'zero': 0, 'one': 1, 'put': 4, 'call': 5, 'abstain': 6, 'invalid': 7,
                 'scale': scale, 'bound': 2 * scale, 'five_scale': 5 * scale,
                 'seven_scale': 7 * scale, 'five_square': 5 * scale * scale}
    for name, value in constants.items():
        emit(name, 'const', attrs={'value': value})
    add = lambda name, a, b: emit(name, 'int.add.wrap', (a, b))
    sub = lambda name, a, b: emit(name, 'int.sub.wrap', (a, b))
    mul = lambda name, a, b: emit(name, 'int.mul.wrap', (a, b))
    gt = lambda name, a, b: emit(name, 'compare.gt', (a, b), 'bool')
    le = lambda name, a, b: emit(name, 'compare.le', (a, b), 'bool')
    choose = lambda name, c, a, b: emit(name, 'select', (c, a, b))
    both = lambda name, a, b: emit(name, 'bool.and', (a, b), 'bool')

    # Midpoint of the p cell; odd word center means the cell only touches 1/2.
    add('p2', 'p', 'p')
    add('p_center', 'p2', 'one')
    gt('call_side', 'p_center', 'scale')
    sub('p_positive', 'p_center', 'scale')
    sub('p_negative', 'scale', 'p_center')
    choose('a_center', 'call_side', 'p_positive', 'p_negative')
    sub('a_min', 'a_center', 'one')
    add('a_max_raw', 'a_center', 'one')
    gt('a_max_clipped', 'a_max_raw', 'scale')
    choose('a_max', 'a_max_clipped', 'scale', 'a_max_raw')

    # Exact nearest/farthest z-cell distances, including both upper end cells.
    le('right_side', 'eta', 'fee')
    sub('positive_distance', 'fee', 'eta')
    sub('negative_distance', 'eta', 'fee')
    choose('distance', 'right_side', 'positive_distance', 'negative_distance')
    choose('larger_endpoint', 'right_side', 'fee', 'eta')
    gt('endpoint_extends', 'bound', 'larger_endpoint')
    choose('extension', 'endpoint_extends', 'one', 'zero')
    add('distance_max', 'distance', 'extension')
    sub('distance_min_raw', 'distance', 'one')
    gt('distance_positive', 'distance', 'zero')
    choose('distance_min', 'distance_positive', 'distance_min_raw', 'zero')

    le('p_valid', 'p', 'scale')
    le('fee_valid', 'fee', 'bound')
    le('eta_valid', 'eta', 'bound')
    both('first_valid', 'p_valid', 'fee_valid')
    both('valid', 'first_valid', 'eta_valid')

    for label, distance in [('min', 'distance_min'), ('max', 'distance_max')]:
        a = 'a_' + label
        mul(label + '_five_a', 'call', a)
        add(label + '_right_coefficient', 'five_scale', label + '_five_a')
        sub(label + '_left_coefficient', 'five_scale', label + '_five_a')
        choose(label + '_coefficient', 'right_side', label + '_right_coefficient', label + '_left_coefficient')
        mul(label + '_base', 'seven_scale', a)
        mul(label + '_offset', label + '_coefficient', distance)
        add(label + '_score', label + '_base', label + '_offset')
        if label == 'min':
            gt('trade_score_positive', 'min_score', 'five_square')
        else:
            gt('stop_strict', 'five_square', 'max_score')
    gt('a_min_positive', 'a_min', 'zero')
    both('trade_strict', 'a_min_positive', 'trade_score_positive')
    choose('direction', 'call_side', 'call', 'put')
    choose('nontrade', 'stop_strict', 'zero', 'abstain')
    choose('choice', 'trade_strict', 'direction', 'nontrade')
    choose('answer', 'valid', 'choice', 'invalid')
    if len(ops) != 59 or len(ops) > MAX_OPS:
        raise ValueError('unchanged 64-op profile exceeded')
    params = [{'name': name, 'type': 'u64'} for name in ('p', 'fee', 'eta')]
    return {'schema': 'hepta.hia.program.v6', 'module': 'terminal_closed_box_q16',
            'exports': ['gate'], 'functions': [{'name': 'gate', 'params': params,
              'returns': ['u64'], 'effects': [], 'entry': 'entry',
              'blocks': [{'id': 'entry', 'params': params, 'ops': ops,
                          'term': {'op': 'ret', 'values': ['answer']}}]}]}


def canonical(program):
    return json.dumps(program, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
