"""Hand-fixed synthetic test definitions, with no actual checkpoint input."""
from copy import deepcopy
from head_layout import *

F32_ONE = 0x3f800000
F32_MAX = 0x7f7fffff
F32_SIGN = 1 << 31
F64_SIGN = 1 << 63


def row(hidden=None, terminal=None, legal=63, safe=63, group_id=17):
    return {'hidden': list(hidden) if hidden is not None else [0]*48+[F64_ONE],
            'terminal': list(terminal) if terminal is not None else [0, 0],
            'legal': legal, 'safe': safe, 'group_id': group_id}


def build_cases():
    cases = []

    def add(name, q=None, rows=None, actions=None):
        cases.append({'name': name, 'q': list(q) if q is not None else [0]*147,
                      'rows': deepcopy(rows if rows is not None else [row()]),
                      'expected_status': 0, 'manual_actions': actions, 'mutations': []})

    add('all_zero_first_STOP', actions=[0])
    add('negative_zero_words', [F32_SIGN if i % 2 else 0 for i in range(147)],
        [row([F64_SIGN]*48+[F64_ONE], [F64_SIGN, F64_SIGN])], [0])
    q = [0]*147; q[0] = 1
    h = [0]*48+[F64_ONE]; h[0] = 1
    add('smallest_product_exact_positive_one_grid_unit', q, [row(h)], [1])
    add('smallest_product_empty_safe_is_not_format_error', q, [row(h, safe=0)], [1])
    q[0] = F32_SIGN | 1
    add('smallest_negative_product_legal_only_negative', q, [row(h, legal=2, safe=2)], [1])
    add('smallest_negative_product_STOP_wins', q, [row(h)], [0])
    add('terminal_plus_one_exact_tie_first_terminal', rows=[row(terminal=[F64_ONE, F64_ONE])], actions=[4])
    add('terminal_negative_first_argmax', rows=[row(terminal=[F64_SIGN|F64_ONE, F64_SIGN|1], legal=48)], actions=[5])
    add('terminal_smallest_positive_grid_lift', rows=[row(terminal=[1, 0])], actions=[4])
    add('terminal_negative_zero_tie', rows=[row(terminal=[F64_SIGN, 0], legal=48)], actions=[4])
    add('49_maximum_positive_products', [F32_MAX]*147, [row([F64_ONE]*49)], [1])
    add('49_maximum_negative_products', [F32_SIGN|F32_MAX]*147,
        [row([F64_ONE]*49, legal=14)], [1])
    q = [0]*147; q[0] = F32_MAX
    h = [0]*48+[F64_ONE]; h[0] = F64_ONE-1
    add('77bit_mantissa_product', q, [row(h)], [1])
    for reverse in (False, True):
        q = [0]*147
        q[0], q[1], q[2] = (F32_SIGN|F32_MAX, F32_MAX, 1) if reverse else (F32_MAX, F32_SIGN|F32_MAX, 1)
        q[49], q[50], q[51] = F32_MAX, F32_SIGN|F32_MAX, F32_SIGN|1
        h = [0]*48+[F64_ONE]; h[0] = h[1] = F64_ONE; h[2] = 1
        add('huge_cancellation_tiny_residual_' + ('negative_prefix' if reverse else 'positive_prefix'), q, [row(h)], [1])
    for action in (1, 2, 3):
        q = [0]*147; q[(action-1)*49+48] = F32_ONE
        add('bias_only_action_' + str(action), q, actions=[action])
    q = [0]*147; q[48] = q[97] = F32_ONE
    add('equal_positive_Q_first_legal', q, [row(legal=6)], [1])
    add('equal_positive_Q_illegal_first', q, [row(legal=4)], [2])
    q[146] = F32_MAX
    add('illegal_higher_score_ignored', q, [row(legal=3)], [1])
    add('single_STOP_legal_safe_only_illegal_action', q, [row(legal=1, safe=32)], [0])
    q = [0]*147; q[48] = F32_SIGN|F32_ONE; q[97] = F32_SIGN|1
    add('negative_sign_comparison_less_negative_wins', q, [row(legal=6)], [2])
    q = [0]*147; q[0] = F32_SIGN|F32_ONE
    h = [0]*48+[F64_ONE]; h[0] = F64_SIGN|F64_ONE
    add('two_negative_factors_positive', q, [row(h)], [1])
    for shift in (0, 1, 31, 32, 33, 63, 64, 65, 149, 1022, 1171, 1215, 1216, 1275):
        eq = max(1, shift-1022+1)
        eh = shift-(eq-1)+1
        q = [0]*147; q[0] = (eq << 23) | ((1 << 23)-1)
        h = [0]*48+[F64_ONE]; h[0] = (eh << 52) | (0 if eh == 1023 else (1 << 52)-1)
        add('product_shift_' + str(shift), q, [row(h)], [1])
    q = [0]*147; q[0] = 0x007fffff; q[49] = 0x00800000
    h = [0]*48+[F64_ONE]; h[0] = 0x0010000000000000
    add('F32_normal_subnormal_seam', q, [row(h)], [2])
    q = [0]*147; q[0] = q[49] = F32_ONE
    h1 = [0]*48+[F64_ONE]; h1[0] = 0x000fffffffffffff
    h2 = [0]*48+[F64_ONE]; h2[0] = 0x0010000000000000
    add('F64_normal_subnormal_seam', q, [row(h1), row(h2, group_id=18)], [1, 1])
    q = [0]*147; q[48], q[97], q[146] = F32_ONE, F32_SIGN|F32_ONE, 0
    masks = [row(legal=legal, safe=(legal*17) & 63, group_id=1000+legal) for legal in range(1, 64)]
    add('all_63_nonempty_legal_masks', q, masks)
    capacity = [row(legal=(index % 63)+1, safe=index % 64, group_id=2000+index) for index in range(MAX_ROWS)]
    add('maximum_256_rows', q, capacity)

    # Rejections are fixed byte mutations of a two-row synthetic baseline.
    def reject(name, status, mutation):
        cases.append({'name': name, 'q': [0]*147, 'rows': [row(), row(group_id=18)],
                      'expected_status': status, 'manual_actions': None, 'mutations': [mutation]})

    def raw_word(offset, value):
        return {'kind': 'input_word', 'offset': offset, 'value': value}

    for index in (0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11):
        reject('bad_fixed_header_' + str(index), 1, {'kind': 'xor_input_word', 'offset': index*8, 'value': 1})
    reject('zero_rows', 2, raw_word(16, 0))
    reject('too_many_rows', 2, raw_word(16, MAX_ROWS+1))
    reject('declared_row_count_mismatch', 2, raw_word(16, 1))
    for name, mutation in [('short_input', {'kind': 'input_trim', 'bytes': 1}),
                           ('long_input', {'kind': 'input_append', 'bytes': 8}),
                           ('short_expected', {'kind': 'expected_trim', 'bytes': 1}),
                           ('short_output', {'kind': 'output_resize', 'delta': -1}),
                           ('long_output', {'kind': 'output_resize', 'delta': 8})]:
        reject(name, 2, mutation)
    reject('expected_header_mismatch', 3, {'kind': 'xor_expected_word', 'offset': 12*8, 'value': 1})
    for index in (0, 73, 146):
        for name, raw in [('nan', 0x7fc00001), ('positive_inf', 0x7f800000), ('negative_inf', 0xff800000)]:
            reject('Q_' + str(index) + '_' + name, 4, raw_word(Q_AT+index*8, raw))
    reject('Q_slot_upper_bits', 4, raw_word(Q_AT+146*8, 1 << 32))
    last = INPUT_ROWS_AT + INPUT_ROW_BYTES
    reject('last_ordinal_mismatch', 2, raw_word(last, 0))
    reject('last_row_reserved', 1, raw_word(last+INPUT_RESERVED_AT, 1))
    for name, offset, value in [('empty_legal', 16, 0), ('legal_bit6', 16, 64),
                                ('legal_high_bit', 16, 1 << 63), ('safe_bit6', 24, 64),
                                ('safe_high_bit', 24, 1 << 63)]:
        reject(name, 6, raw_word(last+offset, value))
    for index in (0, 47, 48):
        for name, raw in [('nan', 0x7ff8000000000001), ('positive_inf', 0x7ff0000000000000),
                          ('negative_inf', 0xfff0000000000000)]:
            reject('last_H_' + str(index) + '_' + name, 4, raw_word(last+H_AT+index*8, raw))
    for sign in (0, F64_SIGN):
        reject('last_hidden_over_one_' + str(sign), 5, raw_word(last+H_AT+47*8, sign | (F64_ONE+1)))
    for name, value in [('zero', 0), ('negative_zero', F64_SIGN), ('negative_one', F64_SIGN|F64_ONE),
                        ('below_one', F64_ONE-1)]:
        reject('bias_not_exact_positive_one_' + name, 5, raw_word(last+H_AT+48*8, value))
    for index in (0, 1):
        for name, raw in [('nan', 0x7ff8000000000001), ('positive_inf', 0x7ff0000000000000),
                          ('negative_inf', 0xfff0000000000000)]:
            reject('terminal_' + str(index) + '_' + name, 4, raw_word(last+TERMINAL_AT+index*8, raw))
        for sign in (0, F64_SIGN):
            reject('terminal_' + str(index) + '_over_one_' + str(sign), 5,
                   raw_word(last+TERMINAL_AT+index*8, sign | (F64_ONE+1)))
    if len({case['name'] for case in cases}) != len(cases):
        raise ValueError('unique fixed case names')
    return cases
