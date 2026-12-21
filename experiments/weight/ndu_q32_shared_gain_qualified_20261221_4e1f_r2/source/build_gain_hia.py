"""Prepared finite-domain gain HIA; the original Q32 helper is copied unchanged."""
import copy
SCALE, SIGN, BOUND, MASK = 1 << 32, 1 << 63, 1 << 60, (1 << 64) - 1
ARGUMENTS = ('instant_low', 'instant_high', 'discount', 'future',
             'future_prime', 'instant_shift', 'lower', 'upper')

def param(name):
    return {'name': name, 'type': 'u64'}

class Builder:
    def __init__(self, prefix):
        self.prefix, self.ops, self.biased = prefix, [], {}
        self.sign = self.const('sign', SIGN)
    def emit(self, op, args, label, kind='u64', attrs=None):
        name = '%s_%03d_%s' % (self.prefix, len(self.ops), label)
        self.ops.append({'op': op, 'args': args, 'out': [{'name': name, 'type': kind}],
                         'attrs': attrs or {}})
        return name
    def const(self, label, value):
        return self.emit('const', [], label, attrs={'value': value & MASK})
    def bias(self, value):
        if value not in self.biased:
            self.biased[value] = self.emit('bit.xor', [value, self.sign], 'biased')
        return self.biased[value]
    def cmp(self, op, left, right):
        return self.emit('compare.' + op, [self.bias(left), self.bias(right)], 'signed_' + op, 'bool')
    def minimum(self, left, right):
        return self.emit('select', [self.cmp('le', left, right), left, right], 'minimum')
    def maximum(self, left, right):
        return self.emit('select', [self.cmp('ge', left, right), left, right], 'maximum')
    def conjunction(self, tests):
        result = tests[0]
        for test in tests[1:]:
            result = self.emit('bool.and', [result, test], 'valid', 'bool')
        return result

def gain_function(side):
    if side not in ('lower', 'upper'):
        raise ValueError('FIXED_TWO_SIDES')
    inputs = [param(n) for n in ARGUMENTS]
    e = Builder('entry')
    neg, pos, scale = e.const('negative_bound', -BOUND), e.const('positive_bound', BOUND), e.const('scale', SCALE)
    tests = []
    for n in ('lower', 'upper', 'instant_shift'):
        tests.extend((e.cmp('ge', n, neg), e.cmp('le', n, pos)))
    tests.extend((e.cmp('le', 'lower', 'upper'), e.cmp('le', 'instant_low', 'instant_high'),
        e.cmp('ge', 'instant_low', 'lower'), e.cmp('le', 'instant_high', 'upper'),
        e.cmp('ge', 'future', 'lower'), e.cmp('le', 'future', 'upper'),
        e.cmp('ge', 'future_prime', 'lower'), e.cmp('le', 'future_prime', 'upper'),
        e.emit('compare.le', ['discount', scale], 'discount_valid', 'bool')))
    valid = e.conjunction(tests)
    sn = {n: 'shift_' + n for n in ARGUMENTS}
    s = Builder('shift')
    sl = s.emit('int.add.wrap', [sn['instant_low'], sn['instant_shift']], 'shifted_low')
    sh = s.emit('int.add.wrap', [sn['instant_high'], sn['instant_shift']], 'shifted_high')
    shifted_valid = s.conjunction([s.cmp('ge', sl, sn['lower']), s.cmp('le', sh, sn['upper'])])
    n = {key: 'gain_' + key for key in ARGUMENTS}
    c = Builder('gain')
    zero, full_lower, full_upper = c.const('zero', 0), c.const('full_lower', -SIGN), c.const('full_upper', SIGN - 1)
    # With I=0 and full i64 clamp bounds, the unchanged helper returns RNE(DU/S).
    # The public domain may therefore include L==H without changing the helper.
    a = c.emit('call', [zero, n['discount'], n['future'], full_lower, full_upper],
               'rounded_a', attrs={'function': 'ndu_q32_step'})
    rp = c.emit('call', [zero, n['discount'], n['future_prime'], full_lower, full_upper],
                'rounded_prime', attrs={'function': 'ndu_q32_step'})
    b = c.emit('int.add.wrap', [n['instant_shift'], rp], 'shifted_b')
    positive = c.cmp('le', a, b)
    p = c.emit('select', [positive, a, b], 'offset_min')
    q = c.emit('select', [positive, b, a], 'offset_max')
    def overlap_at(instant):
        iq = c.emit('int.add.wrap', [instant, q], 'shifted_top')
        ip = c.emit('int.add.wrap', [instant, p], 'shifted_bottom')
        top, bottom = c.minimum(n['upper'], iq), c.maximum(n['lower'], ip)
        gap = c.emit('int.sub.wrap', [top, bottom], 'overlap_gap')
        negative = c.emit('compare.ge', [gap, c.sign], 'negative_gap', 'bool')
        return c.emit('select', [negative, zero, gap], 'overlap')
    at_low, at_high = overlap_at(n['instant_low']), overlap_at(n['instant_high'])
    low_first = c.emit('compare.le', [at_low, at_high], 'endpoint_order', 'bool')
    minimum = c.emit('select', [low_first, at_low, at_high], 'overlap_minimum')
    peak = c.emit('int.sub.wrap', [n['lower'], p], 'peak')
    peak = c.minimum(n['instant_high'], c.maximum(n['instant_low'], peak))
    maximum = overlap_at(peak)
    pos_result, neg_magnitude = (minimum, maximum) if side == 'lower' else (maximum, minimum)
    neg_result = c.emit('int.sub.wrap', [zero, neg_magnitude], 'negative_result')
    answer = c.emit('select', [positive, pos_result, neg_result], 'gain_bound')
    return {'name': 'ndu_q32_shared_gain_' + side, 'params': inputs, 'returns': ['u64'],
        'effects': ['trap'], 'entry': 'entry', 'blocks': [
            {'id': 'entry', 'params': inputs, 'ops': e.ops,
             'term': {'op': 'branch', 'cond': valid,
                'then': {'target': 'shift_check', 'args': list(ARGUMENTS)},
                'else': {'target': 'invalid', 'args': []}}},
            {'id': 'shift_check', 'params': [param(sn[k]) for k in ARGUMENTS], 'ops': s.ops,
             'term': {'op': 'branch', 'cond': shifted_valid,
                'then': {'target': 'gain', 'args': [sn[k] for k in ARGUMENTS]},
                'else': {'target': 'invalid', 'args': []}}},
            {'id': 'gain', 'params': [param(n[k]) for k in ARGUMENTS], 'ops': c.ops,
             'term': {'op': 'ret', 'values': [answer]}},
            {'id': 'invalid', 'params': [], 'ops': [], 'term': {'op': 'trap', 'code': 'bounds'}},
        ]}

def program(original_step):
    helper = copy.deepcopy(original_step['functions'][0])
    if helper['name'] != 'ndu_q32_step':
        raise ValueError('ORIGINAL_STEP_FUNCTION')
    return {'schema': 'hepta.hia.program.v1', 'module': 'ndu_q32_shared_instant_gain_b60',
        'exports': ['ndu_q32_shared_gain_lower', 'ndu_q32_shared_gain_upper'],
        'functions': [helper, gain_function('lower'), gain_function('upper')]}
