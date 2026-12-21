"""Emit complete original-reference196 exact F64 squared-radius verification."""
from r4_layout import *
from r4_primitives import selected, bit_as_word, store_word, checked_internal


def input_at(b, ordinal):
    return b.add(b.const(HEADER_BYTES), b.mul(ordinal, b.const(ROW_BYTES)))


def out_word(b, out, index, value):
    store_word(b, out, b.const(index * 8), value)


def finite64(b, word):
    exponent = b.binary('bit.and', b.binary('int.shr.checked', word, b.const(52, 'u64')), b.const(2047, 'u64'))
    return b.cmp('ne', exponent, b.const(2047, 'u64'))


def emit_validation(b):
    c = b.fn('r4_validate_row', [('g', 'readbuf'), ('ordinal', 'usize')], ['read', 'trap'])
    at = input_at(b, c['ordinal'])
    c['actual'] = b.load(c['g'], at)
    c['reference'] = b.load(c['g'], at, 8)
    c['candidate'] = b.load(c['g'], at, 16)
    c['reserved'] = b.load(c['g'], at, 24)
    c = b.guard(b.cmp('eq', c['actual'], b.cast(c['ordinal'], 'u64')), 2, c)
    c = b.guard(b.cmp('eq', c['reserved'], b.const(0, 'u64')), 1, c)
    c = b.guard(b.all(finite64(b, c['reference']), finite64(b, c['candidate'])), 4, c)
    b.ret(b.const(0, 'u32')); b.end()


def decode_parts(b, word):
    exponent = b.binary('bit.and', b.binary('int.shr.checked', word, b.const(52, 'u64')), b.const(2047, 'u64'))
    fraction = b.binary('bit.and', word, b.const((1 << 52) - 1, 'u64'))
    normal = b.cmp('ne', exponent, b.const(0, 'u64'))
    mantissa = selected(b, normal, b.binary('bit.or', fraction, b.const(1 << 52, 'u64')), fraction)
    shift = selected(b, normal, b.binary('int.sub.wrap', exponent, b.const(1, 'u64')), b.const(0, 'u64'))
    sign = b.binary('int.shr.checked', word, b.const(63, 'u64'))
    return mantissa, b.cast(shift, 'usize'), sign


def emit_coordinate(b):
    c = b.fn('r4_accumulate_coordinate', [('g', 'readbuf'), ('out', 'mutbuf'), ('ordinal', 'usize')], ['read', 'write', 'trap'])
    at = input_at(b, c['ordinal'])
    a = b.load(c['g'], at, 8)
    z = b.load(c['g'], at, 16)
    c['ma'], c['sa'], c['sign_a'] = decode_parts(b, a)
    c['mb'], c['sb'], c['sign_b'] = decode_parts(b, z)
    c = checked_internal(b, 'r4_make_term', [c['out'], c['ma'], c['ma'], b.mul(c['sa'], b.const(2))], c)
    c = checked_internal(b, 'r4_add66', [c['out']], c)
    c = checked_internal(b, 'r4_make_term', [c['out'], c['mb'], c['mb'], b.mul(c['sb'], b.const(2))], c)
    c = checked_internal(b, 'r4_add66', [c['out']], c)
    shift = b.add(b.add(c['sa'], c['sb']), b.const(1))
    c = checked_internal(b, 'r4_make_term', [c['out'], c['ma'], c['mb'], shift], c)
    b.branch(b.cmp('eq', c['sign_a'], c['sign_b']), 'same_sign', [c['out']], 'opposite_sign', [c['out']])
    c = b.block('same_sign', [('out', 'mutbuf')])
    c = checked_internal(b, 'r4_sub66', [c['out']], c)
    b.ret(b.const(0, 'u32'))
    c = b.block('opposite_sign', [('out', 'mutbuf')])
    c = checked_internal(b, 'r4_add66', [c['out']], c)
    b.ret(b.const(0, 'u32')); b.end()


def emit_entry(b):
    c = b.fn(EXPORT, [('g', 'readbuf'), ('expected', 'readbuf'), ('out', 'mutbuf')], ['read', 'write', 'trap'])
    sizes = [('g', INPUT_BYTES), ('expected', EXPECTED_BYTES), ('out', OUTPUT_BYTES)]
    checks = [b.cmp('eq', b.op('buffer.len', [c[name]], 'usize'), b.const(size)) for name, size in sizes]
    c = b.guard(b.all(*checks), 2, c)
    fixed = [(0, MAGIC), (1, VERSION), (3, ROW_BYTES), (4, OUTPUT_BYTES),
             (5, RADIUS_SQUARED), (6, SQUARED_GRID_POWER), (7, FLAGS)]
    checks = [b.cmp('eq', b.load(c['g'], b.const(word * 8)), b.const(value, 'u64')) for word, value in fixed]
    c = b.guard(b.all(*checks), 1, c)
    c = b.guard(b.cmp('eq', b.load(c['g'], b.const(16)), b.const(DIM, 'u64')), 2, c)
    for word in range(HEADER_BYTES // 8):
        c = b.guard(b.cmp('eq', b.load(c['g'], b.const(word * 8)),
                         b.load(c['expected'], b.const(word * 8))), 3, c)
    short = [('g', 'readbuf'), ('out', 'mutbuf')]
    rows = short + [('i', 'usize')]
    b.jump('validate', [c['g'], c['out'], b.const(0)])
    c = b.block('validate', rows)
    b.branch(b.cmp('lt', c['i'], b.const(DIM)), 'validate_one', list(c.values()), 'all_valid', [c['g'], c['out']])
    c = b.block('validate_one', rows)
    status = b.call('r4_validate_row', [c['g'], c['i']])
    b.branch(b.cmp('eq', status, b.const(0, 'u32')), 'validate',
             [c['g'], c['out'], b.add(c['i'], b.const(1))], 'validation_failed', [status])
    c = b.block('validation_failed', [('status', 'u32')]); b.ret(c['status'])
    c = b.block('all_valid', short)
    b.op('buffer.fill', [c['out'], b.const(0, 'u8')])
    for word, value in [(1, VERSION), (2, DIM), (3, RADIUS_SQUARED),
                        (4, SQUARED_GRID_POWER), (6, SUM_LIMBS), (9, MAX_SUM_BITS)]:
        out_word(b, c['out'], word, b.const(value, 'u64'))
    for word in range(HEADER_BYTES // 8):
        out_word(b, c['out'], 64 + word, b.load(c['g'], b.const(word * 8)))
    b.jump('accumulate', [c['g'], c['out'], b.const(0)])
    c = b.block('accumulate', rows)
    b.branch(b.cmp('lt', c['i'], b.const(DIM)), 'one', list(c.values()), 'finish', [c['g'], c['out']])
    c = b.block('one', rows)
    status = b.call('r4_accumulate_coordinate', [c['g'], c['out'], c['i']])
    b.branch(b.cmp('eq', status, b.const(0, 'u32')), 'coordinate_done', list(c.values()), 'arithmetic_failed', [status])
    c = b.block('arithmetic_failed', [('status', 'u32')]); b.ret(c['status'])
    c = b.block('coordinate_done', rows)
    completed = b.add(c['i'], b.const(1))
    out_word(b, c['out'], 7, b.cast(completed, 'u64'))
    b.jump('accumulate', [c['g'], c['out'], completed])
    c = b.block('finish', short)
    top = b.load(c['out'], b.const(SUM_AT + (SUM_LIMBS - 1) * 8))
    c = b.guard(b.cmp('eq', b.binary('int.shr.checked', top, b.const(46, 'u64')), b.const(0, 'u64')), 7, c)
    c = b.guard(b.cmp('eq', b.load(c['out'], b.const(7 * 8)), b.const(DIM, 'u64')), 7, c)
    c['relation'] = b.call('r4_compare_fixed16', [c['out']])
    c = b.guard(b.cmp('le', c['relation'], b.const(2, 'u32')), 7, c)
    out_word(b, c['out'], 5, bit_as_word(b, b.cmp('ne', c['relation'], b.const(2, 'u32'))))
    out_word(b, c['out'], 8, b.cast(c['relation'], 'u64'))
    b.op('buffer.fill_range', [c['out'], b.const(TERM_AT), b.const(OUTPUT_BYTES - TERM_AT), b.const(0, 'u8')])
    out_word(b, c['out'], 0, b.const(DONE, 'u64'))
    b.ret(b.const(0, 'u32')); b.end()
