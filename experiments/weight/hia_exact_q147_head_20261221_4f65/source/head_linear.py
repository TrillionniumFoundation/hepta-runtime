"""Emit three complete Q49 integer forms and exact terminal lifts."""
from head_layout import *
from head_primitives import at, put, checked, parts
from head_validate import row_at


def output_row_at(b, ordinal):
    return b.add(b.const(OUTPUT_HEADER_BYTES), b.mul(ordinal, b.const(OUTPUT_ROW_BYTES)))


def emit_one_term(b):
    fields = [('g', 'readbuf'), ('out', 'mutbuf'), ('scratch', 'usize'),
              ('row', 'usize'), ('form', 'usize'), ('i', 'usize')]
    c = b.fn('head_accumulate_one', fields, ['read', 'write', 'trap'])
    index = b.add(b.mul(c['form'], b.const(H_WORDS)), c['i'])
    q = b.load(c['g'], b.add(b.const(Q_AT), b.mul(index, b.const(Q_SLOT_BYTES))))
    h = b.load(c['g'], at(b, row_at(b, c['row']), H_AT, c['i']))
    c['mq'], c['sq'], c['signq'] = parts(b, q, 23, 8)
    c['mh'], c['sh'], c['signh'] = parts(b, h, 52, 11)
    c = checked(b, 'head_u24_u53', [c['out'], c['scratch'], c['mq'], c['mh']], c)
    low = b.load(c['out'], at(b, c['scratch'], PRODUCT_REL))
    high = b.load(c['out'], at(b, c['scratch'], PRODUCT_REL + 8))
    c = checked(b, 'head_make_term', [c['out'], c['scratch'], low, high, b.add(c['sq'], c['sh'])], c)
    b.branch(b.cmp('eq', c['signq'], c['signh']), 'positive', [c['out'], c['scratch']],
             'negative', [c['out'], c['scratch']])
    for label, operation in [('positive', 'head_add22'), ('negative', 'head_sub22')]:
        c = b.block(label, [('out', 'mutbuf'), ('scratch', 'usize')])
        c = checked(b, operation, [c['out'], c['scratch']], c)
        b.ret(b.const(0, 'u32'))
    b.end()


def emit_q49(b):
    fields = [('g', 'readbuf'), ('out', 'mutbuf'), ('scratch', 'usize'), ('row', 'usize'), ('form', 'usize')]
    c = b.fn('head_q49', fields, ['read', 'write', 'trap'])
    c = b.guard(b.cmp('lt', c['form'], b.const(3)), 7, c)
    b.op('buffer.fill_range', [c['out'], at(b, c['scratch'], SUM_REL), b.const(SLOT_BYTES), b.const(0, 'u8')])
    loop_fields = fields + [('i', 'usize')]
    b.jump('loop', list(c.values()) + [b.const(0)])
    c = b.block('loop', loop_fields)
    b.branch(b.cmp('lt', c['i'], b.const(H_WORDS)), 'one', list(c.values()),
             'done', [c[key] for key, _ in fields])
    c = b.block('one', loop_fields)
    c = checked(b, 'head_accumulate_one', list(c.values()), c)
    b.jump('loop', [c[key] for key, _ in fields] + [b.add(c['i'], b.const(1))])
    c = b.block('done', fields)
    top = b.load(c['out'], at(b, c['scratch'], SUM_REL + (LIMBS-1)*8))
    extension = b.binary('int.shr.checked', top, b.const(MAX_PARTIAL_BITS - 64*(LIMBS-1), 'u64'))
    c = b.guard(b.any(b.cmp('eq', extension, b.const(0, 'u64')),
                     b.cmp('eq', extension, b.const((1 << (64*LIMBS-MAX_PARTIAL_BITS)) - 1, 'u64'))), 7, c)
    destination = b.add(at(b, output_row_at(b, c['row']), SCORE_AT), b.mul(c['form'], b.const(SLOT_BYTES)))
    c = checked(b, 'head_copy22', [c['out'], destination, at(b, c['scratch'], SUM_REL)], c)
    b.ret(b.const(0, 'u32')); b.end()


def emit_terminal(b):
    fields = [('g', 'readbuf'), ('out', 'mutbuf'), ('scratch', 'usize'), ('row', 'usize'), ('terminal', 'usize')]
    c = b.fn('head_terminal', fields, ['read', 'write', 'trap'])
    c = b.guard(b.cmp('lt', c['terminal'], b.const(2)), 7, c)
    word = b.load(c['g'], at(b, row_at(b, c['row']), TERMINAL_AT, c['terminal']))
    c['mantissa'], c['shift'], c['sign'] = parts(b, word, 52, 11)
    c = checked(b, 'head_make_term', [c['out'], c['scratch'], c['mantissa'], b.const(0, 'u64'),
                                     b.add(c['shift'], b.const(149))], c)
    b.op('buffer.fill_range', [c['out'], at(b, c['scratch'], SUM_REL), b.const(SLOT_BYTES), b.const(0, 'u8')])
    short = [('out', 'mutbuf'), ('scratch', 'usize'), ('terminal', 'usize')]
    args = [c[key] for key, _ in short]
    b.branch(b.cmp('eq', c['sign'], b.const(0, 'u64')), 'positive', args, 'negative', args)
    for label, operation in [('positive', 'head_add22'), ('negative', 'head_sub22')]:
        c = b.block(label, short)
        c = checked(b, operation, [c['out'], c['scratch']], c)
        b.jump('copy', list(c.values()))
    c = b.block('copy', short)
    destination = b.add(at(b, c['scratch'], TERMINAL4_REL), b.mul(c['terminal'], b.const(SLOT_BYTES)))
    c = checked(b, 'head_copy22', [c['out'], destination, at(b, c['scratch'], SUM_REL)], c)
    b.ret(b.const(0, 'u32')); b.end()


def emit_linear(b):
    emit_one_term(b)
    emit_q49(b)
    emit_terminal(b)
