"""Emit legal first-argmax, safe membership and the bounded batch entry."""
from head_layout import *
from head_primitives import at, put, selected, word_bool, checked
from head_validate import row_at
from head_linear import output_row_at


def score_address(b, output_row, scratch, action):
    answer = at(b, scratch, ZERO_REL)
    for index in range(1, 6):
        address = (at(b, output_row, SCORE_AT + (index-1)*SLOT_BYTES) if index < 4
                   else at(b, scratch, TERMINAL4_REL + (index-4)*SLOT_BYTES))
        answer = selected(b, b.cmp('eq', action, b.const(index)), address, answer)
    return answer


def emit_argmax(b):
    c = b.fn('head_argmax_row', [('g', 'readbuf'), ('out', 'mutbuf'), ('scratch', 'usize'), ('row', 'usize')],
             ['read', 'write', 'trap'])
    c['dst'] = output_row_at(b, c['row'])
    c['legal'] = b.load(c['g'], row_at(b, c['row']), 16)
    c['safe'] = b.load(c['g'], row_at(b, c['row']), 24)
    base_fields = [(key, value.typ) for key, value in c.items()]
    fields = base_fields + [('i', 'usize'), ('best', 'usize'), ('comparisons', 'u64')]
    b.jump('loop', list(c.values()) + [b.const(0), b.const(6), b.const(0, 'u64')])
    c = b.block('loop', fields)
    b.branch(b.cmp('lt', c['i'], b.const(ACTIONS)), 'consider', list(c.values()), 'done', list(c.values()))
    c = b.block('consider', fields)
    allowed = b.binary('bit.and', b.binary('int.shr.checked', c['legal'], b.cast(c['i'], 'u64')), b.const(1, 'u64'))
    b.branch(b.cmp('eq', allowed, b.const(1, 'u64')), 'legal', list(c.values()), 'next', list(c.values()))
    c = b.block('legal', fields)
    b.branch(b.cmp('eq', c['best'], b.const(6)), 'first', list(c.values()), 'compare', list(c.values()))
    c = b.block('first', fields)
    b.jump('next', [c[key] for key, _ in base_fields] + [c['i'], c['i'], c['comparisons']])
    c = b.block('compare', fields)
    left = score_address(b, c['dst'], c['scratch'], c['i'])
    right = score_address(b, c['dst'], c['scratch'], c['best'])
    c['greater'] = b.call('head_signed_greater22', [c['out'], left, right])
    c = b.guard(b.cmp('le', c['greater'], b.const(1, 'u32')), 7, c)
    best = selected(b, b.cmp('eq', c['greater'], b.const(1, 'u32')), c['i'], c['best'])
    b.jump('next', [c[key] for key, _ in base_fields] + [c['i'], best, b.add(c['comparisons'], b.const(1, 'u64'))])
    c = b.block('next', fields)
    b.jump('loop', [c[key] for key, _ in base_fields] + [b.add(c['i'], b.const(1)), c['best'], c['comparisons']])
    c = b.block('done', fields)
    c = b.guard(b.cmp('lt', c['best'], b.const(ACTIONS)), 7, c)
    safe = b.binary('bit.and', b.binary('int.shr.checked', c['safe'], b.cast(c['best'], 'u64')), b.const(1, 'u64'))
    values = [b.cast(c['row'], 'u64'), b.load(c['g'], row_at(b, c['row']), 8), c['legal'], c['safe'],
              b.cast(c['best'], 'u64'), safe, c['comparisons'], b.const(0, 'u64')]
    for index, value in enumerate(values):
        put(b, c['out'], at(b, c['dst'], index*8), value)
    b.ret(b.const(0, 'u32')); b.end()


def emit_row(b):
    fields = [('g', 'readbuf'), ('out', 'mutbuf'), ('scratch', 'usize'), ('row', 'usize')]
    c = b.fn('head_complete_row', fields, ['read', 'write', 'trap'])
    for index in range(3):
        c = checked(b, 'head_q49', [c['g'], c['out'], c['scratch'], c['row'], b.const(index)], c)
    for index in range(2):
        c = checked(b, 'head_terminal', [c['g'], c['out'], c['scratch'], c['row'], b.const(index)], c)
    c = checked(b, 'head_argmax_row', [c['g'], c['out'], c['scratch'], c['row']], c)
    b.ret(b.const(0, 'u32')); b.end()


def emit_entry(b):
    c = b.fn(EXPORT, [('g', 'readbuf'), ('expected', 'readbuf'), ('out', 'mutbuf')], ['read', 'write', 'trap'])
    c = b.guard(b.all(b.cmp('ge', b.op('buffer.len', [c['g']], 'usize'), b.const(HEADER_BYTES)),
                     b.cmp('eq', b.op('buffer.len', [c['expected']], 'usize'), b.const(EXPECTED_BYTES))), 2, c)
    fixed = [(0, MAGIC), (1, VERSION), (3, Q_WORDS), (4, H_WORDS), (5, INPUT_ROW_BYTES),
             (6, OUTPUT_ROW_BYTES), (7, SCALE), (8, LIMBS), (9, FLAGS), (10, MAX_ROWS), (11, 0)]
    checks = [b.cmp('eq', b.load(c['g'], b.const(index*8)), b.const(value, 'u64')) for index, value in fixed]
    c = b.guard(b.all(*checks), 1, c)
    c['nword'] = b.load(c['g'], b.const(16))
    c = b.guard(b.all(b.cmp('ge', c['nword'], b.const(1, 'u64')),
                     b.cmp('le', c['nword'], b.const(MAX_ROWS, 'u64'))), 2, c)
    c['n'] = b.cast(c['nword'], 'usize')
    c['scratch'] = b.add(b.const(OUTPUT_HEADER_BYTES), b.mul(c['n'], b.const(OUTPUT_ROW_BYTES)))
    input_size = b.add(b.const(INPUT_ROWS_AT), b.mul(c['n'], b.const(INPUT_ROW_BYTES)))
    output_size = b.add(c['scratch'], b.const(SCRATCH_BYTES))
    c = b.guard(b.all(b.cmp('eq', b.op('buffer.len', [c['g']], 'usize'), input_size),
                     b.cmp('eq', b.op('buffer.len', [c['out']], 'usize'), output_size)), 2, c)
    for index in range(HEADER_BYTES // 8):
        c = b.guard(b.cmp('eq', b.load(c['g'], b.const(index*8)),
                         b.load(c['expected'], b.const(index*8))), 3, c)
    base_fields = [('g', 'readbuf'), ('out', 'mutbuf'), ('n', 'usize'), ('scratch', 'usize')]
    fields = base_fields + [('i', 'usize')]
    b.jump('validate_q', [c[key] for key, _ in base_fields] + [b.const(0)])
    c = b.block('validate_q', fields)
    b.branch(b.cmp('lt', c['i'], b.const(Q_WORDS)), 'validate_one_q', list(c.values()),
             'validate_rows', [c[key] for key, _ in base_fields] + [b.const(0)])
    c = b.block('validate_one_q', fields)
    status = b.call('head_validate_q', [c['g'], c['i']])
    b.branch(b.cmp('eq', status, b.const(0, 'u32')), 'validate_q',
             [c[key] for key, _ in base_fields] + [b.add(c['i'], b.const(1))], 'prevalidation_failed', [status])
    c = b.block('validate_rows', fields)
    b.branch(b.cmp('lt', c['i'], c['n']), 'validate_one_row', list(c.values()),
             'all_valid', [c[key] for key, _ in base_fields])
    c = b.block('validate_one_row', fields)
    status = b.call('head_validate_row', [c['g'], c['i']])
    b.branch(b.cmp('eq', status, b.const(0, 'u32')), 'validate_rows',
             [c[key] for key, _ in base_fields] + [b.add(c['i'], b.const(1))], 'prevalidation_failed', [status])
    c = b.block('prevalidation_failed', [('status', 'u32')]); b.ret(c['status'])
    c = b.block('all_valid', base_fields)
    b.op('buffer.fill', [c['out'], b.const(0, 'u8')])
    for index, value in [(1, VERSION), (3, SCALE), (4, LIMBS), (5, OUTPUT_ROW_BYTES), (6, 1)]:
        put(b, c['out'], b.const(index*8), b.const(value, 'u64'))
    put(b, c['out'], b.const(16), b.cast(c['n'], 'u64'))
    for index in range(HEADER_BYTES // 8):
        put(b, c['out'], b.const(HEADER_BYTES + index*8), b.load(c['g'], b.const(index*8)))
    b.jump('rows', [c[key] for key, _ in base_fields] + [b.const(0)])
    c = b.block('rows', fields)
    b.branch(b.cmp('lt', c['i'], c['n']), 'one', list(c.values()), 'finish', [c[key] for key, _ in base_fields])
    c = b.block('one', fields)
    c = checked(b, 'head_complete_row', [c['g'], c['out'], c['scratch'], c['i']], c)
    row = output_row_at(b, c['i'])
    safe = b.load(c['out'], row, 40)
    comparisons = b.load(c['out'], row, 48)
    put(b, c['out'], b.const(6*8), b.binary('bit.and', b.load(c['out'], b.const(6*8)), safe))
    put(b, c['out'], b.const(13*8), b.add(b.load(c['out'], b.const(13*8)), comparisons))
    put(b, c['out'], b.const(14*8), b.add(b.load(c['out'], b.const(14*8)), word_bool(b, b.cmp('eq', safe, b.const(0, 'u64')))))
    completed = b.add(c['i'], b.const(1))
    put(b, c['out'], b.const(7*8), b.cast(completed, 'u64'))
    b.jump('rows', [c[key] for key, _ in base_fields] + [completed])
    c = b.block('finish', base_fields)
    c = b.guard(b.cmp('eq', b.load(c['out'], b.const(7*8)), b.cast(c['n'], 'u64')), 7, c)
    for index, multiplier in [(9, H_WORDS), (10, 2), (11, Q_WORDS), (12, Q_WORDS*2), (15, 1)]:
        put(b, c['out'], b.const(index*8), b.cast(b.mul(c['n'], b.const(multiplier)), 'u64'))
    put(b, c['out'], b.const(8*8), b.const(Q_WORDS, 'u64'))
    b.op('buffer.fill_range', [c['out'], c['scratch'], b.const(SCRATCH_BYTES), b.const(0, 'u8')])
    put(b, c['out'], b.const(0), b.const(DONE, 'u64'))
    b.ret(b.const(0, 'u32')); b.end()


def emit_kernel(b):
    emit_argmax(b)
    emit_row(b)
    emit_entry(b)
